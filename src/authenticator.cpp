#include "axiam/authenticator.hpp"

#include <algorithm>
#include <exception>
#include <limits>
#include <set>

#include <nlohmann/json.hpp>
#include <openssl/crypto.h>

#include "numeric_date.hpp"
#include "uri_text.hpp"

namespace axiam {

using json = nlohmann::json;

namespace {

std::int64_t system_now_seconds() {
    return static_cast<std::int64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                         std::chrono::system_clock::now().time_since_epoch())
                                         .count());
}

/// Read a NumericDate claim. Distinguishes "absent" from "present but not a time"
/// so the caller can fail closed on either.
enum class ClaimRead { kOk, kAbsent, kMalformed };

ClaimRead read_numeric_claim(const json& payload, const char* name, std::int64_t& out) {
    if (!payload.contains(name)) return ClaimRead::kAbsent;
    const auto value = detail::numeric_date(
        payload.at(name), std::string_view(name) == "exp" ? detail::Round::kDown : detail::Round::kUp);
    if (!value) return ClaimRead::kMalformed;
    out = *value;
    return ClaimRead::kOk;
}

bool audience_contains(const json& payload, const std::vector<std::string>& expected) {
    const auto aud = payload.find("aud");
    if (aud == payload.end()) return false;
    const auto wanted = [&expected](const json& entry) {
        return entry.is_string() && std::find(expected.begin(), expected.end(),
                                              entry.get<std::string>()) != expected.end();
    };
    if (aud->is_array()) return std::any_of(aud->begin(), aud->end(), wanted);
    return wanted(*aud);
}

bool blank(const std::string& s) { return s.find_first_not_of(" \t\r\n\f\v") == std::string::npos; }

/// CONTRACT.md §10.1 "Rule 6 at start-up": the audiences the options name, or an
/// empty list when they name none. Throws when they contradict each other.
std::vector<std::string> configured_audiences(const AuthenticatorOptions& options) {
    const auto& list = options.expected_audiences;
    if (std::any_of(list.begin(), list.end(), blank)) {
        throw std::invalid_argument(
            "TokenAuthenticator: expected_audiences holds a blank member (an unset "
            "configuration value?)");
    }
    const auto& single = options.expected_audience;
    if (!single || blank(*single)) return list;
    if (!list.empty() &&
        std::set<std::string>(list.begin(), list.end()) != std::set<std::string>{*single}) {
        throw std::invalid_argument(
            "TokenAuthenticator: expected_audience and expected_audiences name different "
            "sets; set one of them");
    }
    return {*single};
}

/// CONTRACT.md §10.1 rule 14 item 3: the RPT's permission list, or nullopt when
/// the claim is not well-formed.
std::optional<std::vector<UmaRptPermission>> read_permissions(const json& claim) {
    if (!claim.is_array()) return std::nullopt;
    std::vector<UmaRptPermission> out;
    for (const auto& entry : claim) {
        if (!entry.is_object()) return std::nullopt;
        const auto id = entry.find("resource_id");
        const auto scopes = entry.find("resource_scopes");
        const auto exp = entry.find("exp");
        if (id == entry.end() || !id->is_string() ||
            !detail::looks_like_uuid(id->get<std::string>()) || scopes == entry.end() ||
            !scopes->is_array() || exp == entry.end()) {
            return std::nullopt;
        }
        const auto until = detail::numeric_date(*exp, detail::Round::kDown);
        if (!until) return std::nullopt;
        UmaRptPermission permission;
        permission.resource_id = id->get<std::string>();
        for (const auto& scope : *scopes) {
            if (!scope.is_string()) return std::nullopt;
            permission.resource_scopes.push_back(scope.get<std::string>());
        }
        permission.exp = static_cast<long>(
            std::min<std::int64_t>(*until, std::numeric_limits<long>::max()));
        out.push_back(std::move(permission));
    }
    return out;
}

std::string trim(const std::string& s) {
    const auto first = s.find_first_not_of(" \t");
    if (first == std::string::npos) return {};
    const auto last = s.find_last_not_of(" \t");
    return s.substr(first, last - first + 1);
}

/// The value of the first non-empty cookie named exactly `name` in a `Cookie`
/// header value.
std::optional<std::string> cookie_value(const std::string& cookie_header, const std::string& name) {
    std::size_t pos = 0;
    while (pos <= cookie_header.size()) {
        const auto end = cookie_header.find(';', pos);
        const std::string pair =
            trim(cookie_header.substr(pos, end == std::string::npos ? std::string::npos : end - pos));
        const auto eq = pair.find('=');
        if (eq != std::string::npos && pair.substr(0, eq) == name) {
            const std::string value = trim(pair.substr(eq + 1));
            if (!value.empty()) return value;
            return std::nullopt;
        }
        if (end == std::string::npos) break;
        pos = end + 1;
    }
    return std::nullopt;
}

}  // namespace

TokenAuthenticator::TokenAuthenticator(JwksVerifier& jwks, std::string expected_tenant_id,
                                       AuthenticatorOptions options)
    : jwks_(&jwks), tenant_id_(std::move(expected_tenant_id)), options_(std::move(options)) {
    if (tenant_id_.empty()) {
        throw std::invalid_argument(
            "TokenAuthenticator: expected_tenant_id must not be empty (an empty "
            "expectation would disable the cross-tenant check)");
    }
    // §10.1 rule 7: the leeway is bounded. An operator who could set it to an
    // arbitrary value could re-open the expiry window indefinitely, which is
    // exactly what rule 2 exists to close — so the ceiling is not configurable.
    if (options_.clock_skew.count() < 0) {
        throw std::invalid_argument("TokenAuthenticator: clock_skew must not be negative");
    }
    if (options_.clock_skew > kMaxClockSkew) {
        throw std::invalid_argument(
            "TokenAuthenticator: clock_skew exceeds the maximum permitted leeway "
            "(kMaxClockSkew, 60s) — a larger window would keep expired tokens valid");
    }
    // §10.1 "Rule 6 at start-up" (contract 1.75) and §28.5 rule 2: an impossible
    // audience configuration surfaces here, before any request exists.
    audiences_ = configured_audiences(options_);
    const bool any_audience = options_.accept_any_tenant_audience;
    if (any_audience && !audiences_.empty()) {
        throw std::invalid_argument(
            "TokenAuthenticator: accept_any_tenant_audience cannot be combined with "
            "expected_audience / expected_audiences");
    }
    if (any_audience && options_.resource_metadata_url.has_value()) {
        throw std::invalid_argument(
            "TokenAuthenticator: resource_metadata_url requires expected_audience and cannot "
            "be combined with accept_any_tenant_audience (CONTRACT.md §28.5 rule 2)");
    }
    // mcp_challenges() itself refuses a resource_metadata_url set without an
    // expected_audience, naming both options.
    if (options_.resource_metadata_url.has_value()) {
        // §28.5 rule 3: the announced resource is the ONLY audience; comparing
        // one of several with the document would admit the others' tokens.
        for (const auto& audience : audiences_) {
            if (audience != audiences_.front()) {
                throw std::invalid_argument(
                    "TokenAuthenticator: with resource_metadata_url, expect exactly one "
                    "audience in expected_audience / expected_audiences (CONTRACT.md §28.5 "
                    "rule 3)");
            }
        }
        mcp_challenges_ = axiam::mcp_challenges(
            *options_.resource_metadata_url,
            audiences_.empty() ? std::string() : audiences_.front());
    }
    if (audiences_.empty() && !any_audience) {
        throw std::invalid_argument(
            "TokenAuthenticator: no expected audience. Set expected_audience (\"axiam:user\" "
            "for a resource server that serves people, \"axiam:m2m\" for one that serves "
            "machines), or set accept_any_tenant_audience to admit any audience of the tenant "
            "(CONTRACT.md §10.1)");
    }
}

AxiamUser TokenAuthenticator::authenticate_sender_constrained(
    const std::string& token,
    const std::optional<std::string>& presented_thumbprint) const {
    return authenticate_checked(token, presented_thumbprint);
}

AxiamUser TokenAuthenticator::authenticate(const std::string& token) const {
    // CONTRACT.md §10.1 rule 9 (contract 1.51 fix — SEC-071/SEC-080's shape,
    // found again here): this is the DEFAULT, no-evidence entry point — the one
    // AxiamUser, the §11 macros and the §28 guard all reach, the one
    // guard_authenticator() wires into AxiamGuard, and the one this SDK's own
    // README and examples call "the" verifier. Passing `std::nullopt` as the
    // presented thumbprint is not "skip rule 9" — verify_certificate_binding()
    // still runs, and an ABSENT `cnf` still passes (an unbound token is a
    // bearer token, accepted with or without a certificate, per the rule's own
    // first row). What `nullopt` closes is the PRESENT-`cnf` rows: no thumbprint
    // can equal a `cnf.x5t#S256` this call was never given, so a token that
    // claims a sender constraint is refused here rather than silently honoured
    // as an ordinary bearer token.
    //
    // Before this fix `authenticate()` never looked at `cnf` at all: a device
    // token minted by authenticate_device() (§6.1 rule 9) — or any other
    // certificate-bound or DPoP-bound token — verified as a plain bearer
    // token through this entry point. A caller who lifted such a token off a
    // device (from a log line, a flash dump, a debugger) and replayed it
    // through any guard built on the plain authenticate() was admitted with no
    // proof of possession, exactly the bypass rule 9 exists to close. This is
    // a BREAKING change for a deployment that was relying on that gap,
    // recorded as such in CHANGELOG.md — the fix is the intended behaviour,
    // not a regression.
    //
    // A resource server that DOES want to accept bound tokens calls
    // authenticate_sender_constrained() with the peer certificate's thumbprint
    // instead — the documented, correctly-named escape hatch, never this one.
    return authenticate_checked(token, std::nullopt);
}

AxiamUser TokenAuthenticator::authenticate_checked(
    const std::string& token,
    const std::optional<std::string>& presented_thumbprint) const {
    if (token.empty()) {
        throw AuthError("authentication_failed: no token presented");
    }

    // (1)(2) signature + alg. The expert primitive stops here; everything below
    // is the part a guard must not be left to hand-add.
    // This is the ACCESS-token path, so §10.1 rules 10 (`typ`) and 12 (`kid`
    // required, no single-key fallback) apply to the header (contract 1.68, N14).
    const JwtVerification jv = jwks_->verify_access_token_signature_unchecked(token);
    if (!jv.ok) {
        // Rules 10 and 12 get their own fixed messages so an operator rolling the SDK
        // out ahead of the server sees the typ change, not a phantom key problem.
        if (jv.detail == JwtVerification::kDetailTypNotAccessToken) {
            throw AuthError("authentication_failed: token typ is not at+jwt");
        }
        if (jv.detail == JwtVerification::kDetailNoKid) {
            throw AuthError("authentication_failed: token has no kid");
        }
        throw AuthError("authentication_failed: token signature is not valid");
    }

    const auto payload = json::parse(jv.payload_json, nullptr, /*allow_exceptions=*/false);
    if (payload.is_discarded() || !payload.is_object()) {
        throw AuthError("authentication_failed: token payload is not a JSON object");
    }

    // §10.1 rule 11 (contract 1.68, N14): a token whose claim set contains a
    // `purpose` member is an MFA challenge, an MFA setup token or a WebAuthn
    // ceremony state -- signed with the access-token key, never an access token.
    // Whatever the value (`null` included) and whatever `typ` says.
    if (payload.contains("purpose")) {
        throw AuthError("authentication_failed: token is a purpose token, not an access token");
    }

    // §10.1 rule 14: a `permissions` member marks a UMA permission token, whatever
    // its value. Refused unless the application is a UMA resource server.
    const auto permissions = payload.find("permissions");
    if (permissions != payload.end() && !options_.accept_permission_tokens) {
        throw AuthError("authentication_failed: token is a UMA permission token, not a sign-in");
    }

    const std::int64_t now = options_.now ? options_.now() : system_now_seconds();
    const std::int64_t skew = static_cast<std::int64_t>(options_.clock_skew.count());

    // The form of every time claim is judged before any time is compared.
    std::int64_t exp = 0;
    std::int64_t nbf = 0;
    std::int64_t iat = 0;
    const ClaimRead has_exp = read_numeric_claim(payload, "exp", exp);
    const ClaimRead has_nbf = read_numeric_claim(payload, "nbf", nbf);
    if (has_exp == ClaimRead::kMalformed) {
        throw AuthError("authentication_failed: token exp claim is not a time");
    }
    if (has_nbf == ClaimRead::kMalformed) {
        throw AuthError("authentication_failed: token nbf claim is not a time");
    }
    if (read_numeric_claim(payload, "iat", iat) == ClaimRead::kMalformed) {
        throw AuthError("authentication_failed: token iat claim is not a time");
    }

    // (3) exp — required. A token without a usable exp never expires, which is
    // exactly what the 15-minute access-token bound exists to prevent.
    if (has_exp == ClaimRead::kAbsent) {
        throw AuthError("authentication_failed: token has no exp claim");
    }
    if (now > exp + skew) {
        throw AuthError("authentication_failed: token has expired");
    }

    // (4) nbf — optional, but must be reached when present.
    if (has_nbf == ClaimRead::kOk && now + skew < nbf) {
        throw AuthError("authentication_failed: token is not yet valid");
    }

    // (5) tenant binding — the JWKS endpoint is org-wide, so a good signature
    // does not imply the token belongs to the tenant this server serves.
    if (!payload.contains("tenant_id") || !payload.at("tenant_id").is_string()) {
        throw AuthError("authentication_failed: token has no tenant_id claim");
    }
    const std::string token_tenant = payload.at("tenant_id").get<std::string>();
    if (token_tenant.empty() || token_tenant != tenant_id_) {
        throw AuthError("authentication_failed: token tenant_id does not match the configured tenant");
    }

    // (6) optional issuer / audience pinning.
    if (options_.expected_issuer.has_value()) {
        if (!payload.contains("iss") || !payload.at("iss").is_string() ||
            payload.at("iss").get<std::string>() != *options_.expected_issuer) {
            throw AuthError("authentication_failed: token iss claim does not match the expected issuer");
        }
    }
    if (!audiences_.empty() && !audience_contains(payload, audiences_)) {
        throw AuthError("authentication_failed: token aud claim does not include the expected audience");
    }

    // §10.4 (contract 1.44) — last, and only ever a rejection. Every rule above
    // has already decided the token is valid; a feed that is absent or cannot be
    // read, and a token with no session behind it, all change nothing here.
    //
    // The message names the session rather than the credential: "the session is
    // gone" is not "this token was never valid", and a guard that conflated them
    // would report an expired credential for a logout.
    if (options_.revocation_feed != nullptr && payload.contains("sid") &&
        payload.at("sid").is_string()) {
        const std::string sid = payload.at("sid").get<std::string>();
        if (options_.revocation_feed->is_revoked(sid)) {
            throw AuthError("authentication_failed: the session behind this token has been revoked");
        }
    }

    // (9) CONTRACT.md §10.1 rule 9 — sender constraint. Checked LAST, after
    // every other rule has already decided the token would otherwise be
    // accepted: reporting a binding failure on a token that was going to be
    // rejected anyway (expired, wrong tenant, …) would tell the caller the
    // wrong thing about why. `presented_thumbprint` is `std::nullopt` from
    // authenticate() — the default entry point has no transport evidence — and
    // the peer certificate's thumbprint from authenticate_sender_constrained().
    // verify_certificate_binding() implements the full table: an ABSENT `cnf`
    // passes regardless of evidence (an unbound token is a bearer token); a
    // PRESENT `cnf` needs a thumbprint that matches it exactly, so `nullopt`
    // here refuses every bound token rather than silently downgrading it to a
    // bearer token.
    if (!verify_certificate_binding(jv.payload_json, presented_thumbprint)) {
        throw AuthError("authentication_failed: token sender constraint (cnf) not satisfied — "
                        "this is a certificate- or DPoP-bound token and was not accepted "
                        "as a bearer token (CONTRACT.md §10.1 rule 9); a resource server "
                        "that intends to accept it must call "
                        "authenticate_sender_constrained() with the peer certificate's "
                        "thumbprint");
    }

    AxiamUser user;
    user.tenant_id = token_tenant;
    if (permissions != payload.end()) {
        user.permissions = read_permissions(*permissions);
        if (!user.permissions) {
            throw AuthError("authentication_failed: token permissions claim is not well-formed");
        }
        user.permissions_leeway = options_.clock_skew;
        user.now = options_.now;
    }
    // `sub` is who every later decision is made for: a token naming nobody
    // authenticates nobody, and require_access would have no subject to send.
    if (!payload.contains("sub") || !payload.at("sub").is_string() ||
        payload.at("sub").get<std::string>().empty()) {
        throw AuthError("authentication_failed: token has no sub claim");
    }
    user.user_id = payload.at("sub").get<std::string>();
    // §11.2 rule 11(b): `roles` is usable only as a JSON array of strings. Absent and
    // malformed are both "the token says nothing about roles" and keep no partial
    // list -- `["admin", 7]` must not leave "admin" behind. An empty array is the
    // distinct case ("the user holds none") and keeps `roles_claim_present`.
    user.roles_claim_present = false;
    const auto roles_it = payload.find("roles");
    if (roles_it != payload.end() && roles_it->is_array()) {
        std::vector<std::string> roles;
        bool well_formed = true;
        for (const auto& role : *roles_it) {
            if (!role.is_string()) {
                well_formed = false;
                break;
            }
            roles.push_back(role.get<std::string>());
        }
        if (well_formed) {
            user.roles = std::move(roles);
            user.roles_claim_present = true;
        }
    }
    // §11.2 rule 11(d): the `scope` claim, kept verbatim for require_scope.
    const auto scope_it = payload.find("scope");
    if (scope_it != payload.end() && scope_it->is_string()) {
        user.scope = scope_it->get<std::string>();
    }
    return user;
}

std::optional<AxiamUser> TokenAuthenticator::try_authenticate(const std::string& token) const {
    try {
        return authenticate(token);
    } catch (const AxiamError&) {
        return std::nullopt;
    } catch (const std::exception&) {
        // Documented non-throwing (C4): whatever else escapes the verification
        // path -- a vendored JSON exception, bad_alloc from a hostile token --
        // is a refusal, never a throw into the host's request handler.
        return std::nullopt;
    }
}

std::optional<std::string> TokenAuthenticator::bearer_from_authorization(
    const std::string& header_value) {
    const std::string value = trim(header_value);
    const std::string prefix = "bearer ";
    if (value.size() <= prefix.size()) return std::nullopt;
    std::string scheme = value.substr(0, prefix.size());
    for (char& c : scheme) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    if (scheme != prefix) return std::nullopt;
    const std::string token = trim(value.substr(prefix.size()));
    if (token.empty()) return std::nullopt;
    return token;
}

std::optional<std::string> TokenAuthenticator::token_from_cookie_header(const std::string&) {
    // CONTRACT.md §3a: without the request method this cannot tell a read from a
    // state-changing request, so no cookie credential is handed out at all.
    return std::nullopt;
}

std::optional<std::string> TokenAuthenticator::token_from_cookie_header(
    const std::string& cookie_header, const std::string& method, const std::string& csrf_header) {
    auto token = cookie_value(cookie_header, "axiam_access");
    if (!token.has_value()) return std::nullopt;
    // Exact, case-sensitive: HTTP methods are.
    if (method == "GET" || method == "HEAD" || method == "OPTIONS") return token;
    const auto cookie = cookie_value(cookie_header, "axiam_csrf");
    if (!cookie.has_value() || csrf_header.size() != cookie->size() ||
        CRYPTO_memcmp(csrf_header.data(), cookie->data(), cookie->size()) != 0) {
        throw AuthzError("authorization_denied: CSRF validation failed");
    }
    return token;
}

}  // namespace axiam
