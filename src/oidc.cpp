// §12 OIDC relying party, §12.7 logout, §14 device grant, §15 token exchange.
//
// See include/axiam/oidc.hpp for the design notes and for why contract 1.11
// un-deferred this section here. Three things are worth repeating where the
// code lives:
//
//  * Client::oidc_begin touches NO network and does not acquire the transport
//    (§12.6). It computes a URL and a verifier and returns them.
//  * The five tenant-scoped operations refuse a slug CLIENT-SIDE, with no wire
//    call (§12.3 rule 4). Sending a slug where the server wants a UUID would
//    fail anyway; refusing here is about not making the caller read a server
//    error to learn something the SDK already knew.
//  * Nothing here adopts a token. Every operation returns one; the client's own
//    credential is untouched.

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <ctime>
#include <stdexcept>
#include <thread>
#include <utility>

#include "client_impl.hpp"
#include "jose.hpp"
#include "numeric_date.hpp"
#include "uri_text.hpp"
#include "url_origin.hpp"
#include "json_safe.hpp"

namespace axiam {
namespace {

using detail::percent_encode;  // form values and query parameters (RFC 3986)

/// A form body under construction.
///
/// §12.1: "MUST omit (rather than send empty/null) any optional field the caller
/// did not supply". Every optional field in this file routes through add(), so
/// the rule is enforced in one place rather than at each call site.
class Form {
public:
    void add(const std::string& key, const std::string& value) {
        if (value.empty()) return;
        if (!body_.empty()) body_.push_back('&');
        body_ += percent_encode(key);
        body_.push_back('=');
        body_ += percent_encode(value);
    }
    /// A string literal is convertible to both std::string and
    /// std::optional<std::string>, so without this the two-overload set is
    /// ambiguous at every `add("grant_type", "…")` call site.
    void add(const std::string& key, const char* value) { add(key, std::string(value)); }
    void add(const std::string& key, const std::optional<std::string>& value) {
        if (value) add(key, *value);
    }
    const std::string& str() const { return body_; }

private:
    std::string body_;
};

/// The request every `/oauth2/*` form call sends. §12.1 rule 1: form-encoded, not
/// JSON. §5 rule 2: `X-Tenant-ID`, unconditionally. §12.1 note 8: /oauth2 is
/// unauthenticated, so no `axiam_csrf` cookie exists yet and §3 step 3 says omit the
/// header rather than invent a value. §12.1 rule 3: client_secret_post, so no
/// Authorization header either. §6.1 rule 11: sessionless -- no session cookie, no
/// X-CSRF-Token. The caller decides `replayable` (§34.2 P11).
HttpRequest oauth_form_request(const Client::Impl& impl, std::string url, const Form& form) {
    HttpRequest req;
    req.method = "POST";
    req.url = std::move(url);
    req.headers["X-Tenant-ID"] = impl.tenant_header;
    req.headers["Accept"] = "application/json";
    req.headers["Content-Type"] = "application/x-www-form-urlencoded";
    req.body = form.str();
    req.sessionless = true;
    return req;
}

/// The endpoint a call should use, preferring its RFC 8705 §5 alias when this
/// client presents a §6.1 certificate (CONTRACT.md §21.3 rule 2).
///
/// Three things this deliberately does NOT do, each of them a documented way to
/// get rule 2 wrong:
///
///  - An absent `mtls_endpoint_aliases` is never an error. It means "no separate
///    mTLS host", not "mTLS unsupported" — a deployment running
///    `client_auth = optional` on one listener serves both populations at the
///    conventional endpoints and correctly publishes nothing.
///  - `pick` can only reach MtlsEndpointAliases, so `authorization_endpoint`,
///    `end_session_endpoint` and `jwks_uri` are unreachable rather than merely
///    unused: they are front-channel or public, and an mTLS host would raise a
///    certificate-chooser dialog in the user's browser.
///  - `issuer` is untouched. It is an identifier, not an endpoint, and §12.4
///    rule 3 still compares a token's `iss` against `config.issuer` by exact
///    string — including for a token minted at an alias endpoint.
///
/// A disengaged result for a conditionally-advertised endpoint still means "this
/// server does not support the feature" — the caller raises that, and never
/// concatenates a URL onto the issuer.
/// The scheme of `url`, lowercased, or empty when there is no `://`.
std::string scheme_of(std::string_view url) {
    const std::size_t sep = url.find("://");
    if (sep == std::string_view::npos || sep == 0) return {};
    std::string scheme(url.substr(0, sep));
    for (char& c : scheme) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return scheme;
}

/// Refuse an `mtls_endpoint_aliases` entry that cannot carry a client
/// certificate (CONTRACT.md §21.3.1 vector C, contract 1.43).
///
/// Falling back to the top-level endpoint looks like the safe answer and is the
/// dangerous one: the caller asked to authenticate with a certificate, the
/// operator published something unusable, and sending the certificate to the
/// front-channel host authenticates nothing while appearing to work.
///
/// Two defects, each a refusal on its own:
///
///  - **Not an absolute URL.** A relative alias resolves against nothing the
///    client holds, and the base that might seem obvious — the issuer's host —
///    is precisely the host the alias exists to name a different one from.
///  - **A scheme weaker than the endpoint it replaces.** An alias substitutes
///    for exactly one top-level endpoint, so that is what it is compared
///    against: `https` -> `http` is a downgrade, while `http` -> `http` is a
///    development deployment, which AXIAM's own `build_mtls_aliases` supports
///    and this suite's harness is.
///
/// The refusal is an AuthError, matching every other "the discovery document
/// advertises something this client cannot use" in this file. It also matters
/// operationally: §16.3 retries NetworkError and only NetworkError, so the
/// other choice would have attempted a permanent, deterministic
/// misconfiguration three times and reported it as transient.
void assert_usable_mtls_alias(const std::string& alias, std::string_view replaces) {
    const std::string scheme = scheme_of(alias);
    // An absolute URL is scheme://authority — a `://` with something before it
    // AND something after it. "https://" alone names no host.
    if (scheme.empty() || alias.size() <= scheme.size() + 3) {
        throw AuthError("mtls_endpoint_aliases publishes \"" + alias +
                        "\", which is not an absolute URL. Refusing rather than falling back to "
                        "the top-level endpoint: this call presents a client certificate, and "
                        "sending it to the front-channel host would authenticate nothing while "
                        "appearing to work (CONTRACT.md §21.3.1 vector C)");
    }
    if (scheme_of(replaces) == "https" && scheme != "https") {
        throw AuthError("mtls_endpoint_aliases publishes \"" + alias + "\", whose scheme is \"" +
                        scheme +
                        "\", in place of an https endpoint. That is a downgrade, and mutual TLS "
                        "over cleartext is a contradiction; refusing rather than falling back to "
                        "the top-level endpoint (CONTRACT.md §21.3.1 vector C)");
    }
}

std::optional<std::string> preferred_endpoint(
    const Client::Impl& impl, const OidcConfiguration& config,
    const std::optional<std::string>& (*pick)(const MtlsEndpointAliases&),
    const std::optional<std::string>& top_level, const char* member) {
    // §6: every discovered endpoint is judged by itself, before the first request to it.
    const auto judged = [member](const std::string& url) {
        if (!detail::is_secure_or_loopback(url)) {
            throw AuthError(std::string("oidc discovery: ") + member +
                            " is not an https URL (CONTRACT.md §6)");
        }
        return url;
    };
    if (impl.presents_client_certificate && config.mtls_endpoint_aliases) {
        const std::optional<std::string>& alias = pick(*config.mtls_endpoint_aliases);
        if (alias && !alias->empty()) {
            assert_usable_mtls_alias(*alias, top_level ? std::string_view(*top_level)
                                                       : std::string_view{});
            return alias;
        }
    }
    if (top_level && !top_level->empty()) return judged(*top_level);
    return top_level;
}

/// preferred_endpoint() for the token endpoint, the one a document must always advertise.
std::string preferred_token_endpoint(const Client::Impl& impl, const OidcConfiguration& config,
                                     const std::optional<std::string>& (*pick)(
                                         const MtlsEndpointAliases&)) {
    const std::optional<std::string> chosen =
        preferred_endpoint(impl, config, pick, config.token_endpoint, "token_endpoint");
    return chosen ? *chosen : std::string();
}

/// The seven aliasable endpoints, as selectors. Naming them as a closed set is
/// what keeps `authorization_endpoint`, `end_session_endpoint` and `jwks_uri`
/// unreachable through preferred_endpoint() rather than merely unused.
namespace alias_of {
const std::optional<std::string>& token(const MtlsEndpointAliases& a) { return a.token_endpoint; }
const std::optional<std::string>& userinfo(const MtlsEndpointAliases& a) {
    return a.userinfo_endpoint;
}
const std::optional<std::string>& revocation(const MtlsEndpointAliases& a) {
    return a.revocation_endpoint;
}
const std::optional<std::string>& introspection(const MtlsEndpointAliases& a) {
    return a.introspection_endpoint;
}
const std::optional<std::string>& device_authorization(const MtlsEndpointAliases& a) {
    return a.device_authorization_endpoint;
}
const std::optional<std::string>& pushed_authorization_request(const MtlsEndpointAliases& a) {
    return a.pushed_authorization_request_endpoint;
}
const std::optional<std::string>& backchannel_authentication(const MtlsEndpointAliases& a) {
    return a.backchannel_authentication_endpoint;
}
}  // namespace alias_of

/// A URL split into the part before the query, the raw `key=value` pairs of the
/// query, and the fragment (including its leading `#`).
///
/// The pairs keep their ORIGINAL percent-encoding: they are put back on the wire
/// verbatim, so re-encoding them would corrupt any value that legitimately
/// contains a `%`.
struct SplitUrl {
    std::string before_query;
    std::vector<std::string> pairs;
    std::string fragment;
};

SplitUrl split_url(const std::string& url) {
    SplitUrl out;
    // The fragment comes off FIRST: RFC 3986 §3.4 ends the query at the first
    // `#`, so a `?` that appears after one is an ordinary fragment character and
    // not a query delimiter.
    const std::size_t hash = url.find('#');
    const std::string addressable = (hash == std::string::npos) ? url : url.substr(0, hash);
    if (hash != std::string::npos) out.fragment = url.substr(hash);

    const std::size_t q = addressable.find('?');
    if (q == std::string::npos) {
        out.before_query = addressable;
        return out;
    }
    out.before_query = addressable.substr(0, q);
    const std::string query = addressable.substr(q + 1);
    std::size_t at = 0;
    while (at <= query.size()) {
        const std::size_t amp = query.find('&', at);
        const std::size_t end = (amp == std::string::npos) ? query.size() : amp;
        if (end > at) out.pairs.push_back(query.substr(at, end - at));
        if (amp == std::string::npos) break;
        at = amp + 1;
    }
    return out;
}

/// Percent-decode a query value (no `+` handling: oidc_begin emits RFC 3986 `%20`).
std::string pct_decode(const std::string& in) {
    auto hex = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    };
    std::string out;
    out.reserve(in.size());
    for (std::size_t i = 0; i < in.size(); ++i) {
        if (in[i] == '%' && i + 2 < in.size() && hex(in[i + 1]) >= 0 && hex(in[i + 2]) >= 0) {
            out.push_back(static_cast<char>(hex(in[i + 1]) * 16 + hex(in[i + 2])));
            i += 2;
        } else {
            out.push_back(in[i]);
        }
    }
    return out;
}

/// The `axiam_idp_hint` a begin URL carries (§26.2 rule 8, D-N36), decoded; disengaged when
/// the URL has none. Only the first occurrence is read: oidc_begin emits it exactly once.
std::optional<std::string> begin_url_idp_hint(const std::string& url) {
    static const char kKey[] = "axiam_idp_hint=";
    static const std::size_t kLen = sizeof(kKey) - 1;
    for (const std::string& pair : split_url(url).pairs) {
        if (pair.compare(0, kLen, kKey) == 0) return pct_decode(pair.substr(kLen));
    }
    return std::nullopt;
}

/// True when a raw query pair names `tenant_id`, with or without a value.
bool is_tenant_pair(const std::string& pair) {
    static const char kKey[] = "tenant_id";
    static const std::size_t kLen = sizeof(kKey) - 1;
    return pair.compare(0, kLen, kKey) == 0 && (pair.size() == kLen || pair[kLen] == '=');
}

/// Set `tenant_id` on an endpoint URL: REPLACE any the endpoint already carried,
/// keep every other query parameter.
///
/// §12.1 note 2: `tenant_id` is a QUERY parameter and never a body field —
/// TokenRequest, IntrospectRequest and RevokeRequest have no such property.
///
/// **Contract 1.42.** Discovery now publishes the tenant INSIDE the advertised
/// token / revocation / introspection / device-authorization / PAR URLs whenever
/// the discovery request named a tenant or the deployment sets
/// `oauth2_default_tenant_id` (upstream `tenant_scoped()`); it did not before.
/// This function appended unconditionally, which against such a document
/// produced `?tenant_id=A&tenant_id=B` — and which of the two a server reads is
/// not a thing a client may leave to a query parser.
///
/// The RESOLVED value wins on disagreement: it is the tenant the caller or the
/// session actually authenticated against, and a deterministic answer beats a
/// silent one. Every OTHER parameter survives, because RFC 6749 §3.1/§3.2
/// require a client to retain the endpoint's own query component rather than
/// rebuild the URL from its path.
std::string with_tenant(const std::string& endpoint, const std::string& tenant) {
    const SplitUrl split = split_url(endpoint);
    std::string url = split.before_query;
    url += '?';
    for (const std::string& pair : split.pairs) {
        if (is_tenant_pair(pair)) continue;
        url += pair;
        url += '&';
    }
    url += "tenant_id=" + percent_encode(tenant);
    url += split.fragment;
    return url;
}

using detail::looks_like_uuid;

json parse_or_object(const std::string& body) {
    auto j = json::parse(body, nullptr, false);
    return j.is_discarded() ? json::object() : j;
}

std::optional<std::string> opt_string(const json& j, const char* key) {
    if (!j.contains(key) || !j[key].is_string()) return std::nullopt;
    auto v = j[key].get<std::string>();
    if (v.empty()) return std::nullopt;
    return v;
}

std::vector<std::string> string_array(const json& j, const char* key) {
    std::vector<std::string> out;
    if (!j.contains(key)) return out;
    const auto& v = j[key];
    // RFC 7519 §4.1.3 permits `aud` as a bare string or an array; a non-string
    // member of an array is skipped rather than fataling the call.
    if (v.is_string()) {
        out.push_back(v.get<std::string>());
        return out;
    }
    if (!v.is_array()) return out;
    for (const auto& item : v) {
        if (item.is_string()) out.push_back(item.get<std::string>());
    }
    return out;
}

/// A number no int64 holds reads as absent: converting it would be undefined.
std::optional<std::int64_t> opt_int(const json& j, const char* key) {
    if (!j.contains(key)) return std::nullopt;
    return detail::wire_int(j[key]);
}

/// A signed token's NumericDate (`exp`, `iat`, `nbf`), range checked.
std::optional<std::int64_t> opt_time(const json& j, const char* key) {
    if (!j.contains(key)) return std::nullopt;
    return detail::numeric_date(
        j[key], std::string_view(key) == "exp" ? detail::Round::kDown : detail::Round::kUp);
}

/// base64url without padding (RFC 4648 §5).
std::string b64url(const unsigned char* data, std::size_t len) {
    static const char* kAlphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve((len + 2) / 3 * 4);
    for (std::size_t i = 0; i < len; i += 3) {
        unsigned v = static_cast<unsigned>(data[i]) << 16;
        std::size_t have = 1;
        if (i + 1 < len) { v |= static_cast<unsigned>(data[i + 1]) << 8; have = 2; }
        if (i + 2 < len) { v |= static_cast<unsigned>(data[i + 2]); have = 3; }
        out.push_back(kAlphabet[(v >> 18) & 0x3F]);
        out.push_back(kAlphabet[(v >> 12) & 0x3F]);
        if (have > 1) out.push_back(kAlphabet[(v >> 6) & 0x3F]);
        if (have > 2) out.push_back(kAlphabet[v & 0x3F]);
    }
    return out;
}

/// 32 CSPRNG bytes, base64url unpadded — 43 characters, which is both §12.1's
/// RECOMMENDED code_verifier construction and comfortably over the 16-byte floor
/// for `state` and `nonce`.
std::string random_b64url() {
    std::array<unsigned char, 32> raw{};
    if (RAND_bytes(raw.data(), static_cast<int>(raw.size())) != 1) {
        throw NetworkError("oidc_begin: could not draw cryptographic randomness",
                           "rand_failure");
    }
    std::string out = b64url(raw.data(), raw.size());
    OPENSSL_cleanse(raw.data(), raw.size());
    return out;
}

/// §12.1 rule 3: `code_challenge = BASE64URL(SHA256(ASCII(verifier)))`.
std::string s256_challenge(const std::string& verifier) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (ctx == nullptr) throw NetworkError("oidc_begin: digest init failed", "digest");
    const bool ok = EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1 &&
                    EVP_DigestUpdate(ctx, verifier.data(), verifier.size()) == 1 &&
                    EVP_DigestFinal_ex(ctx, digest, &len) == 1;
    EVP_MD_CTX_free(ctx);
    if (!ok) throw NetworkError("oidc_begin: digest failed", "digest");
    return b64url(digest, len);
}

/// Hex SHA-256, for the §9 single-flight key. Keyed on the DIGEST rather than
/// the token so the flight registry never holds a second copy of a live
/// credential.
std::string digest_hex(const std::string& s) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (ctx == nullptr) throw NetworkError("oidc_refresh: digest init failed", "digest");
    const bool ok = EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1 &&
                    EVP_DigestUpdate(ctx, s.data(), s.size()) == 1 &&
                    EVP_DigestFinal_ex(ctx, digest, &len) == 1;
    EVP_MD_CTX_free(ctx);
    if (!ok) throw NetworkError("oidc_refresh: digest failed", "digest");
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (unsigned i = 0; i < len; ++i) {
        out.push_back(kHex[digest[i] >> 4]);
        out.push_back(kHex[digest[i] & 0xF]);
    }
    return out;
}

/// Constant-time string equality, for the §12.4 rule 6 nonce comparison.
///
/// The nonce is not a secret in the §7 sense — it is returned to the caller as a
/// plain string — but rule 6 names constant-time comparison explicitly, and the
/// reason is timing: a variable-time compare against an attacker-chosen nonce
/// leaks a prefix oracle, and recovering the expected nonce byte by byte is
/// enough to forge the one check standing between a replayed ID token and
/// acceptance.
bool ct_equal(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i] ^ b[i]);
    }
    return diff == 0;
}

std::int64_t now_seconds() {
    return static_cast<std::int64_t>(std::time(nullptr));
}

/// §12.3 rule 3 / §14.2 rule 5 / §15.3: dispatch on the body's `error` field
/// FIRST and at any status.
///
/// A `400` from `/oauth2/token` therefore surfaces as OAuthProtocolError with
/// the code intact rather than as the generic §2 400 row — which is exactly what
/// §12.3 rule 3 requires and what lets §14.2's five answers be told apart. A body
/// that is not an OAuth2ErrorResponse at all (a proxy's HTML 502) falls back to
/// the §2 status mapping.
[[noreturn]] void raise_grant_error(const HttpResponse& resp, const std::string& context) {
    // §12.1 rule 3 (C165-25): no redirect is followed and a `3xx` is a NetworkError. The status
    // is read BEFORE the body, so an intermediary's `3xx` that happens to carry an `error` member
    // is not mistaken for an authorization-server answer. The Location header is never read.
    if (resp.status >= 300 && resp.status < 400) {
        throw NetworkError(context + " (HTTP " + std::to_string(resp.status) + ")",
                           "http_" + std::to_string(resp.status));
    }
    const json j = parse_or_object(resp.body);
    if (j.contains("error") && j["error"].is_string() &&
        !j["error"].get<std::string>().empty()) {
        const auto code = j["error"].get<std::string>();
        std::optional<std::string> description;
        if (j.contains("error_description") && j["error_description"].is_string() &&
            !j["error_description"].get<std::string>().empty()) {
            description = j["error_description"].get<std::string>();
        }
        // §12.3 rule 3 fixes the message shape as "<error>: <error_description>".
        // The description is server free text; it is copied because the contract
        // specifies that shape, and no token, secret or verifier from this SDK
        // ever reaches it.
        const std::string message = description ? (code + ": " + *description) : (code + " (" + context + ")");
        std::optional<std::chrono::milliseconds> retry_after;
        if (const auto hint = resp.headers.find("Retry-After"); hint != resp.headers.end()) {
            retry_after = detail::retry_after_from_header(hint->second);
        }
        throw OAuthProtocolError(message, code, std::move(description), retry_after, resp.status);
    }
    if (resp.status == 401) throw AuthError(context);
    if (resp.status == 403 || resp.status == 409) throw AuthzError(context);
    throw NetworkError(context + " (HTTP " + std::to_string(resp.status) + ")",
                       "http_" + std::to_string(resp.status));
}

}  // namespace

// ---------------------------------------------------------------------------
// §12.7.2 logout_url — pure local computation, no client involved
// ---------------------------------------------------------------------------

std::optional<std::string> logout_url(const OidcConfiguration& config,
                                      const std::string& id_token,
                                      std::optional<std::string> post_logout_redirect_uri,
                                      std::optional<std::string> state) {
    // §12.7.2 rule 1: the endpoint comes from DISCOVERY. Building
    // "{issuer}/oauth2/end_session" happens to work against AXIAM and breaks
    // against every other OP the same code is pointed at, which is the whole
    // reason discovery exists. A server that advertises none gets nullopt rather
    // than a guess.
    if (!config.end_session_endpoint || config.end_session_endpoint->empty()) {
        return std::nullopt;
    }
    // §12.7.1: there is no hint-less mode. `id_token_hint` is the only parameter
    // on the wire that names the user, and an SDK that invented a `sub`-based
    // alternative would be encouraging exactly the request the server refuses to
    // act on.
    if (id_token.empty()) return std::nullopt;

    Form q;
    q.add("id_token_hint", id_token);
    // Rule 3: NOT pre-validated against a local list. The allow-list lives in
    // the client's server-side registration; a client-side copy would drift and
    // would reject a URI an operator had just registered.
    q.add("post_logout_redirect_uri", post_logout_redirect_uri);
    // Rule 2: passed through unmodified, and never invented — the value only
    // means something to the application that will receive it back.
    q.add("state", state);

    std::string url = *config.end_session_endpoint;
    url += (url.find('?') == std::string::npos) ? '?' : '&';
    url += q.str();
    return url;
}

// ---------------------------------------------------------------------------
// Impl helpers
// ---------------------------------------------------------------------------

namespace {

const std::string& require_client_id(const Client::Impl& impl, const char* operation) {
    if (impl.oidc_client_id && !impl.oidc_client_id->empty()) return *impl.oidc_client_id;
    // §12.1: fail fast with NO wire call. A missing client registration is a
    // deployment mistake, not an authentication outcome.
    throw AuthError(std::string(operation) +
                    " requires an OIDC client_id; set it on the builder "
                    "(CONTRACT.md §12.1: it is configuration, not a per-call argument)");
}

const std::string& require_client_secret(const Client::Impl& impl, const char* operation) {
    if (impl.oidc_client_secret && !detail::reveal(*impl.oidc_client_secret).empty()) {
        return detail::reveal(*impl.oidc_client_secret);
    }
    throw AuthError(std::string(operation) +
                    " is a confidential-client operation and requires an OIDC client_secret; "
                    "a public client cannot call it (CONTRACT.md §12.1 rule 4)");
}

std::string require_tenant_uuid(const Client::Impl& impl,
                                const std::optional<std::string>& explicit_id,
                                const char* operation) {
    std::string tenant = (explicit_id && !explicit_id->empty())
                             ? *explicit_id
                             : impl.tenant_id.value_or(std::string{});
    if (looks_like_uuid(tenant)) return tenant;
    // §12.3 rule 4 and §12.1 note 2's "a slug-only client cannot call five of
    // the nine operations". The header and the query parameter legitimately
    // disagree in FORM — X-Tenant-ID carries whatever the client was built with,
    // which may be a slug — but a slug is never a valid substitute in the query
    // parameter, and sending one is what this refuses. The remedy is in the
    // message because an operator hitting this needs to know it is a
    // construction choice, not an outage.
    throw AuthError(
        std::string(operation) +
        " requires a tenant_id UUID for the /oauth2 query parameter; this client has only a "
        "tenant slug and a slug is never a substitute (CONTRACT.md §12.3 rule 4). "
        "Construct the client with tenant_id, or pass one per call.");
}

/// The client's §12.4 rule 5 skew, already clamped at build().
std::int64_t clock_skew(const Client::Impl& impl) {
    return static_cast<std::int64_t>(impl.oidc_clock_skew.count());
}

}  // namespace

// ---------------------------------------------------------------------------
// §12.1 oidc_discover
// ---------------------------------------------------------------------------

OidcConfiguration Client::oidc_discover() {
    p_->ensure_open();

    // §12.3 rule 6's single-flight, in its simplest correct form: the lock is
    // held across the FETCH, not just around the cache read. A second caller
    // arriving mid-fetch blocks here and then finds the cache warm, so a burst
    // of N concurrent callers produces exactly one wire call — the observable §9
    // rule 2 asks for. A leader/follower arrangement would buy nothing: there is
    // one document and every waiter wants the same one.
    std::lock_guard<std::mutex> lock(p_->oidc_config_mtx);
    if (p_->oidc_config && std::chrono::steady_clock::now() < p_->oidc_config_expires_at) {
        return *p_->oidc_config;
    }

    HttpRequest req;
    req.method = "GET";
    req.url = p_->base_url + "/.well-known/openid-configuration";
    req.headers["X-Tenant-ID"] = p_->tenant_header;  // §5 rule 2, unconditional
    req.headers["Accept"] = "application/json";

    const HttpResponse resp = p_->send_raw(req);
    if (resp.status < 200 || resp.status >= 300) {
        throw NetworkError("oidc discovery failed (HTTP " + std::to_string(resp.status) + ")",
                           "http_" + std::to_string(resp.status));
    }
    const json j = parse_or_object(resp.body);

    OidcConfiguration cfg;
    cfg.issuer = detail::str_or(j, "issuer");
    cfg.authorization_endpoint = detail::str_or(j, "authorization_endpoint");
    cfg.token_endpoint = detail::str_or(j, "token_endpoint");
    cfg.jwks_uri = detail::str_or(j, "jwks_uri");
    // The four §12 cannot work without. The optional endpoints stay unset and
    // the operations that need them say so by name — a server without an
    // `end_session_endpoint` should fail at logout_url(), not at discovery,
    // which every other operation depends on.
    if (cfg.issuer.empty() || cfg.authorization_endpoint.empty() ||
        cfg.token_endpoint.empty() || cfg.jwks_uri.empty()) {
        throw NetworkError(
            "oidc discovery: missing issuer / authorization_endpoint / token_endpoint / jwks_uri",
            "malformed_body");
    }
    cfg.userinfo_endpoint = opt_string(j, "userinfo_endpoint");
    cfg.introspection_endpoint = opt_string(j, "introspection_endpoint");
    cfg.revocation_endpoint = opt_string(j, "revocation_endpoint");
    cfg.end_session_endpoint = opt_string(j, "end_session_endpoint");
    cfg.device_authorization_endpoint = opt_string(j, "device_authorization_endpoint");
    cfg.pushed_authorization_request_endpoint =
        opt_string(j, "pushed_authorization_request_endpoint");
    // §21.3 rule 2 / RFC 8705 §5 (contract 1.40): absent means "no separate mTLS
    // host", never "mTLS unsupported", and each member is read independently so
    // a partial object — which RFC 8705 §5 permits — aliases what it names and
    // leaves the rest falling back, rather than failing the whole document.
    if (j.contains("mtls_endpoint_aliases") && j["mtls_endpoint_aliases"].is_object()) {
        const json& a = j["mtls_endpoint_aliases"];
        MtlsEndpointAliases aliases;
        aliases.token_endpoint = opt_string(a, "token_endpoint");
        aliases.userinfo_endpoint = opt_string(a, "userinfo_endpoint");
        aliases.revocation_endpoint = opt_string(a, "revocation_endpoint");
        aliases.introspection_endpoint = opt_string(a, "introspection_endpoint");
        aliases.device_authorization_endpoint = opt_string(a, "device_authorization_endpoint");
        aliases.pushed_authorization_request_endpoint =
            opt_string(a, "pushed_authorization_request_endpoint");
        aliases.backchannel_authentication_endpoint =
            opt_string(a, "backchannel_authentication_endpoint");
        cfg.mtls_endpoint_aliases = std::move(aliases);
    }
    // §21.5 (contract 1.58): the four CIBA members, each optional.
    cfg.backchannel_authentication_endpoint = opt_string(j, "backchannel_authentication_endpoint");
    cfg.backchannel_token_delivery_modes_supported =
        string_array(j, "backchannel_token_delivery_modes_supported");
    cfg.backchannel_authentication_request_signing_alg_values_supported =
        string_array(j, "backchannel_authentication_request_signing_alg_values_supported");
    if (j.contains("backchannel_user_code_parameter_supported") &&
        j["backchannel_user_code_parameter_supported"].is_boolean()) {
        cfg.backchannel_user_code_parameter_supported =
            j["backchannel_user_code_parameter_supported"].get<bool>();
    }
    cfg.scopes_supported = string_array(j, "scopes_supported");
    cfg.response_types_supported = string_array(j, "response_types_supported");
    cfg.id_token_signing_alg_values_supported =
        string_array(j, "id_token_signing_alg_values_supported");
    // Contract 1.42. `openapi.json` marks both required; both are read as
    // absent-able lists anyway, per §21.5: RFC 8414 defines no default for
    // `code_challenge_methods_supported`, so its absence does not mean `S256`,
    // and this model must still parse a non-AXIAM OP's document. Empty here
    // means "the server said nothing", never "the server said S256".
    cfg.code_challenge_methods_supported = string_array(j, "code_challenge_methods_supported");
    cfg.token_endpoint_auth_signing_alg_values_supported =
        string_array(j, "token_endpoint_auth_signing_alg_values_supported");
    // §21.5 (contract 1.60): `openapi.json` marks these four required because
    // this server always sends them; a server before 1.0.0 sends none, so each
    // is read as optional. Informational: authentication is unchanged.
    cfg.revocation_endpoint_auth_methods_supported =
        string_array(j, "revocation_endpoint_auth_methods_supported");
    cfg.revocation_endpoint_auth_signing_alg_values_supported =
        string_array(j, "revocation_endpoint_auth_signing_alg_values_supported");
    cfg.introspection_endpoint_auth_methods_supported =
        string_array(j, "introspection_endpoint_auth_methods_supported");
    cfg.introspection_endpoint_auth_signing_alg_values_supported =
        string_array(j, "introspection_endpoint_auth_signing_alg_values_supported");

    p_->oidc_config = cfg;
    p_->oidc_config_expires_at = std::chrono::steady_clock::now() + p_->oidc_discovery_ttl;
    return cfg;
}

// ---------------------------------------------------------------------------
// §12.1 oidc_begin — PKCE, state, nonce. No network I/O.
// ---------------------------------------------------------------------------

namespace {

/// §12.1 `idp_hint` rule 2: emptiness and length, nothing else. The value is the
/// caller's and is sent as given -- not trimmed, case-folded, parsed as a UUID,
/// looked up against `sso_providers` or checked against the kind-name list -- so
/// the only two things this may refuse are the two the server would otherwise drop
/// silently. std::invalid_argument is C++'s local ValidationError mapping
/// (CONTRACT.md §28.7). The message names no part of the value.
void check_idp_hint(const std::optional<std::string>& idp_hint, const char* operation) {
    if (!idp_hint) return;
    if (idp_hint->empty()) {
        throw std::invalid_argument(std::string(operation) +
                                    ": idp_hint must not be empty (CONTRACT.md §12.1)");
    }
    if (idp_hint->size() > kIdpHintMaxBytes) {
        throw std::invalid_argument(std::string(operation) +
                                    ": idp_hint is longer than 256 bytes (CONTRACT.md §12.1)");
    }
}

}  // namespace

AuthorizationRequest Client::oidc_begin(const OidcConfiguration& config,
                                        const std::string& redirect_uri,
                                        std::optional<std::string> scope) {
    return oidc_begin(config, redirect_uri, std::move(scope), std::nullopt);
}

AuthorizationRequest Client::oidc_begin(const OidcConfiguration& config,
                                        const std::string& redirect_uri,
                                        std::optional<std::string> scope,
                                        std::optional<std::string> idp_hint) {
    // §12.1 idp_hint rule 2: refuse before anything is built.
    check_idp_hint(idp_hint, "oidc_begin");
    // NO ensure_open() and no transport acquisition: §12.6 makes oidc_begin
    // synchronous and network-free in this SDK specifically, so it must keep
    // working on a client whose transport has been released.
    if (config.authorization_endpoint.empty() || redirect_uri.empty()) {
        throw NetworkError("oidc_begin requires a discovery document and a redirect_uri",
                           "invalid_argument");
    }
    const std::string& client_id = require_client_id(*p_, "oidc_begin");

    AuthorizationRequest req;
    req.state = random_b64url();
    req.nonce = random_b64url();
    const std::string verifier = random_b64url();
    const std::string challenge = s256_challenge(verifier);

    // §12.1 rule 4: the scope MUST contain `openid`; the helper adds it when the
    // caller omits it. WHOLE-TOKEN matching — a substring test would see
    // `openid` inside `openid_connect_admin` and skip the addition, producing an
    // authorization request the OP treats as plain OAuth2, with no ID token and
    // therefore no §12.4 validation at all. That failure is silent until
    // something downstream reads id_claims and finds nothing.
    std::string scopes = scope.value_or(std::string{});
    {
        bool has_openid = false;
        std::size_t at = 0;
        while (at <= scopes.size()) {
            const auto sp = scopes.find(' ', at);
            const auto len = (sp == std::string::npos ? scopes.size() : sp) - at;
            if (scopes.compare(at, len, "openid") == 0) { has_openid = true; break; }
            if (sp == std::string::npos) break;
            at = sp + 1;
        }
        if (!has_openid) scopes = scopes.empty() ? "openid" : ("openid " + scopes);
    }

    // §12.1 rule 5: exactly these eight parameters, and none of the SDK's own.
    // The endpoint comes from the discovery document, never hardcoded.
    Form q;
    q.add("response_type", "code");
    q.add("client_id", client_id);
    q.add("redirect_uri", redirect_uri);
    q.add("scope", scopes);
    q.add("state", req.state);
    q.add("nonce", req.nonce);
    q.add("code_challenge", challenge);
    q.add("code_challenge_method", "S256");
    // The ninth parameter, present only when set (contract 1.65, §12.1 rule 5's
    // exception). This operation takes no other caller-supplied query parameter, so
    // the name cannot be repeated: the option is the single source (rule 3). There is
    // no `kc_idp_hint` alias and none is emitted (rule 4).
    if (idp_hint) q.add("axiam_idp_hint", *idp_hint);

    req.url = config.authorization_endpoint;
    req.url += (req.url.find('?') == std::string::npos) ? '?' : '&';
    req.url += q.str();
    // From here the verifier lives only behind the wrapper (§12.5 — secret for
    // its whole lifetime, including while it sits in this result).
    req.code_verifier = Sensitive<std::string>(verifier);
    return req;
}

// ---------------------------------------------------------------------------
// §12.4 ID-token validation
// ---------------------------------------------------------------------------

namespace {

/// §12.4 rule 4. `aud` must contain the RP's client_id; when it holds MORE THAN
/// ONE audience, `azp` must be present and equal to that client_id.
bool audience_ok(const std::vector<std::string>& aud,
                 const std::optional<std::string>& azp, const std::string& client_id) {
    if (std::find(aud.begin(), aud.end(), client_id) == aud.end()) return false;
    if (aud.size() > 1) return azp && *azp == client_id;
    return true;
}

/// Rules 3 to 6 against an already-signature-verified claim set.
///
/// `expected_nonce` unset means rule 6 is skipped, which is correct for
/// `oidc_refresh`, `login_client_credentials` and `device_poll` — OIDC Core
/// §12.2 does not require a nonce in a refresh-issued ID token, and those flows
/// had no authorization request to carry one. It is NEVER unset for
/// `oidc_exchange`, where rule 6 is mandatory.
IdTokenClaims check_id_claims(const Client::Impl& impl, const json& j,
                              const OidcConfiguration& config,
                              const std::optional<std::string>& expected_nonce,
                              const std::string& raw_payload) {
    const std::string& client_id = require_client_id(impl, "oidc id_token validation");

    // Rule 3: EXACT string comparison against the discovery document's issuer.
    // No normalization, no trailing-slash tolerance, no prefix matching — each
    // of those has been an OP-confusion CVE somewhere.
    const auto iss = opt_string(j, "iss");
    if (!iss || *iss != config.issuer) {
        throw OidcValidationError("id_token iss does not equal the discovery document's issuer",
                                  OidcValidationReason::kInvalidIssuer);
    }

    // Rule 4.
    const auto aud = string_array(j, "aud");
    const auto azp = opt_string(j, "azp");
    if (!audience_ok(aud, azp, client_id)) {
        throw OidcValidationError(
            "id_token aud does not name this client (or azp is missing on a "
            "multi-audience token)",
            OidcValidationReason::kInvalidAudience);
    }

    // Rule 5. `exp` and `iat` are BOTH required (contract 1.5 clarified that an
    // ID token missing either is rejected), and EVERY failure of this rule —
    // past exp, absent exp, absent or future iat, future nbf — reports the
    // single code `token_expired`. The vocabulary is closed at seven; there is
    // no `missing_exp` and no `token_not_yet_valid` to reach for.
    const std::int64_t now = impl.wall_now_fn();
    const std::int64_t skew = clock_skew(impl);
    const auto exp = opt_time(j, "exp");
    const auto iat = opt_time(j, "iat");
    const auto nbf = opt_time(j, "nbf");
    // The form of every time claim is judged before any time is compared. An `nbf` the
    // SDK cannot read is not the same as no `nbf`: honouring it means honouring it.
    if (!exp) {
        throw OidcValidationError("id_token has no usable exp claim",
                                  OidcValidationReason::kTokenExpired);
    }
    if (!iat) {
        throw OidcValidationError("id_token has no usable iat claim",
                                  OidcValidationReason::kTokenExpired);
    }
    if (j.contains("nbf") && !nbf) {
        throw OidcValidationError("id_token nbf is not a usable time",
                                  OidcValidationReason::kTokenExpired);
    }
    if (now > *exp + skew) {
        throw OidcValidationError("id_token has expired", OidcValidationReason::kTokenExpired);
    }
    if (*iat > now + skew) {
        throw OidcValidationError("id_token was issued in the future",
                                  OidcValidationReason::kTokenExpired);
    }
    if (nbf && *nbf > now + skew) {
        throw OidcValidationError("id_token is not yet valid", OidcValidationReason::kTokenExpired);
    }

    // Rule 6.
    if (expected_nonce) {
        const auto nonce = opt_string(j, "nonce");
        if (!nonce || !ct_equal(*nonce, *expected_nonce)) {
            throw OidcValidationError(
                "id_token nonce is absent or does not match the one oidc_begin produced",
                OidcValidationReason::kNonceMismatch);
        }
    }

    // OIDC Core requires `sub`. The reason vocabulary is closed (§12.3 rule 3), so this
    // reports its catch-all.
    const auto subject = opt_string(j, "sub");
    if (!subject) {
        throw OidcValidationError("id_token has no non-empty string sub",
                                  OidcValidationReason::kInvalidSignature);
    }

    IdTokenClaims claims;
    claims.subject = *subject;
    claims.issuer = *iss;
    claims.audience = aud;
    claims.expires_at = *exp;
    claims.issued_at = *iat;
    claims.nonce = opt_string(j, "nonce");
    claims.authorized_party = azp;
    claims.email = opt_string(j, "email");
    claims.preferred_username = opt_string(j, "preferred_username");
    claims.tenant_id = opt_string(j, "tenant_id");
    claims.roles = string_array(j, "roles");
    // §12.1: preserve every further claim the server sent. `openapi.json` types
    // the ID token as an opaque string, so the claim set is not enumerable and
    // an SDK MUST NOT reject what it does not recognise.
    claims.raw_claims_json = raw_payload;
    return claims;
}

}  // namespace

// ---------------------------------------------------------------------------
// The token-endpoint grants
// ---------------------------------------------------------------------------

namespace {

/// One `POST /oauth2/token?tenant_id=<uuid>`, form-encoded.
///
/// `retryable` is false for every grant §16.2 names ineligible. It is a
/// parameter rather than a constant so `device_poll` — the one token-endpoint
/// call that section DOES allow to retry, on a 5xx or transport failure — can
/// share this body instead of forking it.
std::string token_grant(Client::Impl& impl, const OidcConfiguration& config,
                        const std::string& tenant, const Form& form, bool retryable,
                        const std::string& context,
                        std::optional<std::int64_t> deadline = std::nullopt) {
    const std::string url = with_tenant(
        preferred_token_endpoint(impl, config, alias_of::token), tenant);

    // §12.1 rule 1: form-encoded, not JSON. An SDK that posts JSON here is
    // non-conformant. §12.1 note 8: /oauth2 is unauthenticated, so no
    // `axiam_csrf` cookie exists yet — §3 step 3 says omit the header rather
    // than invent a value, so none is added. §12.1 rule 3: client_secret_post,
    // so no Authorization header either.
    HttpRequest req = oauth_form_request(impl, url, form);

    const int budget = (retryable && impl.retry_enabled) ? detail::kRetryMaxAttempts : 1;
    req.replayable = budget > 1;  // §34.2 P11: a request this SDK sends twice may keep the pool
    const auto polled_under = impl.mark();
    HttpResponse resp;
    for (int attempt = 1; attempt <= budget; ++attempt) {
        // send_direct(), not send_raw(): send_raw throws on a transport failure, which would end
        // the attempt at once; here a transport failure is a retryable outcome (§16.2: the device
        // poll on "a 5xx or transport failure"), and the failure is raised below once the budget
        // is spent. A /oauth2/* request is sessionless, so there is no CSRF to capture.
        resp = impl.send_direct(req);
        if (attempt == budget) break;
        const std::optional<long> status =
            resp.transport_error.empty() ? std::optional<long>(resp.status) : std::nullopt;
        if (!detail::retry_should_retry(status)) break;
        // §14.2 rule 9 (contract 1.64): on the poll, the STATUS decides -- any `429` is the
        // rate-limit answer, whatever its body names (a `slow_down` from a server before 1.1.2
        // or an intermediary included). The polling loop waits it out against the grant's
        // deadline, so it is raised below and not retried inside the poll.
        if (retryable && status && *status == 429) break;
        const auto hint = resp.headers.find("Retry-After");
        const auto delay = detail::retry_delay(
            attempt,
            hint == resp.headers.end() ? std::nullopt
                                       : detail::retry_after_from_header(hint->second),
            impl.jitter());
        // §14.2 rule 4 (C164-36): a retry inside a poll that `device_login` makes never waits
        // past the grant's deadline, `Retry-After` included -- the extra requests are pure load.
        // Nothing more is sent: raise the typed `expired_token` at once (P10 allows that or
        // serving the capped wait first). A bare device_poll passes no deadline and keeps the
        // §16 budget.
        if (deadline && impl.now_ms_fn() + delay.count() >= *deadline) {
            throw OAuthProtocolError(
                "expired_token: the device grant expired before the user approved it",
                "expired_token", std::nullopt);
        }
        impl.sleeper(delay);
        impl.ensure_same_session(polled_under);  // §9 rule 10
        // C164-54: the check above runs BEFORE the sleep, and an OS oversleep can carry the clock
        // past the deadline; look again before the request is built and send nothing if it has.
        if (deadline && impl.now_ms_fn() >= *deadline) {
            throw OAuthProtocolError(
                "expired_token: the device grant expired before the user approved it",
                "expired_token", std::nullopt);
        }
    }

    if (!resp.transport_error.empty()) {
        throw NetworkError(context + ": " + resp.transport_error, resp.transport_error);
    }
    if (resp.status < 200 || resp.status >= 300) {
        if (retryable) {
            // §14.2 rule 6 (contract 1.64, amended): a `5xx` on the device poll is a transport
            // failure WHATEVER its body -- the status is read before the `error` member, as
            // §34.2 P8 says for `ciba_poll`. AXIAM answers a datastore fault
            // `500 {"error":"server_error"}`, which must not end the flow.
            if (resp.status >= 500) {
                throw NetworkError(context + " (HTTP " + std::to_string(resp.status) + ")",
                                   "http_" + std::to_string(resp.status));
            }
            // Rule 9: a `429` is `rate_limit_exceeded` whatever the body says, so the loop
            // waits it out and never reads it as the `400` polling signal.
            if (resp.status == 429) {
                std::optional<std::chrono::milliseconds> retry_after;
                if (const auto hint = resp.headers.find("Retry-After"); hint != resp.headers.end()) {
                    retry_after = detail::retry_after_from_header(hint->second);
                }
                throw OAuthProtocolError("rate_limit_exceeded (" + context + ")",
                                         "rate_limit_exceeded", std::nullopt, retry_after, 429);
            }
        }
        raise_grant_error(resp, context);
    }
    return resp.body;
}

/// Parse a `TokenResponse` and, when it carries an `id_token`, validate it
/// against every §12.4 rule before returning.
///
/// **All-or-nothing (§12.4 rule 7)**, and the reason the validation runs before
/// anything is assembled: the access and refresh tokens in this same response
/// are discarded with the ID token. There is no partial success, and "the access
/// token was probably fine" is exactly the reasoning that turns a failed
/// audience check into a live session for the wrong relying party.
OidcTokenSet parse_token_set(Client::Impl& impl, const std::string& body,
                             const OidcConfiguration& config,
                             const std::optional<std::string>& expected_nonce,
                             bool require_id_token = false) {
    const json j = parse_or_object(body);
    const auto access = opt_string(j, "access_token");
    if (!access) {
        throw NetworkError("malformed TokenResponse (missing access_token)", "malformed_body");
    }

    OidcTokenSet set;
    const auto id_token = opt_string(j, "id_token");
    // Where a nonce is expected, an answer without an ID token would skip every check that
    // binds it to the request.
    if (!id_token && require_id_token) {
        throw OidcValidationError("the token response has no id_token",
                                  OidcValidationReason::kIdTokenMissing);
    }
    if (id_token) {
        const JwtVerification v = impl.jwks_verifier->verify_with_reason(*id_token);
        if (!v.ok) {
            // Rules 1 and 2, from the verifier the §10 authenticator already
            // uses — §12.4 says to extend it, never fork it.
            throw OidcValidationError("id_token signature verification failed", v.reason);
        }
        const json claims_json = parse_or_object(v.payload_json);
        if (!claims_json.is_object()) {
            throw OidcValidationError("id_token payload is not a JSON object",
                                      OidcValidationReason::kInvalidSignature);
        }
        set.id_claims = check_id_claims(impl, claims_json, config, expected_nonce, v.payload_json);
        set.id_token = Sensitive<std::string>(*id_token);
    }

    set.access_token = Sensitive<std::string>(*access);
    set.token_type = opt_string(j, "token_type").value_or("Bearer");
    set.expires_in = opt_int(j, "expires_in").value_or(0);
    set.scope = opt_string(j, "scope");
    if (const auto refresh = opt_string(j, "refresh_token")) {
        set.refresh_token = Sensitive<std::string>(*refresh);
    }
    return set;
}

/// Add `client_id` plus, when the client is confidential, `client_secret`
/// (client_secret_post — §12.1 rule 3 forbids HTTP Basic on the /oauth2 paths).
/// A public client sends no secret field at all.
void add_client_auth(const Client::Impl& impl, Form& form, const std::string& client_id) {
    form.add("client_id", client_id);
    if (impl.oidc_client_secret) {
        form.add("client_secret", detail::reveal(*impl.oidc_client_secret));
    }
}

}  // namespace

OidcTokenSet Client::oidc_exchange(const OidcExchangeParams& params) {
    p_->ensure_open();
    if (params.code.empty() || params.redirect_uri.empty() ||
        detail::reveal(params.code_verifier).empty()) {
        throw AuthError(
            "oidc_exchange requires code, code_verifier and the same redirect_uri the "
            "authorization request carried");
    }
    if (params.nonce.empty()) {
        // §12.4 rule 6 is MANDATORY for this operation: the helper always
        // requests `openid`, so the server always issues a nonce, and a caller
        // with nothing to compare against has silently lost replay protection.
        // Refusing here is louder than skipping the check.
        throw AuthError(
            "oidc_exchange requires the nonce oidc_begin produced "
            "(CONTRACT.md §12.4 rule 6 is mandatory here)");
    }
    const std::string& client_id = require_client_id(*p_, "oidc_exchange");
    const std::string tenant = require_tenant_uuid(*p_, params.tenant_id, "oidc_exchange");
    const OidcConfiguration config = oidc_discover();

    Form form;
    form.add("grant_type", "authorization_code");
    form.add("code", params.code);
    form.add("code_verifier", detail::reveal(params.code_verifier));
    form.add("redirect_uri", params.redirect_uri);
    add_client_auth(*p_, form, client_id);

    // NOT retryable (§16.2): the authorization code is consumed by the attempt.
    const std::string body =
        token_grant(*p_, config, tenant, form, /*retryable=*/false, "oidc exchange failed");
    return parse_token_set(*p_, body, config, params.nonce, /*require_id_token=*/true);
}

OidcTokenSet Client::login_client_credentials(std::optional<std::string> scope,
                                              std::optional<std::string> tenant_id) {
    p_->ensure_open();
    const std::string& client_id = require_client_id(*p_, "login_client_credentials");
    const std::string& secret = require_client_secret(*p_, "login_client_credentials");
    const std::string tenant = require_tenant_uuid(*p_, tenant_id, "login_client_credentials");
    const OidcConfiguration config = oidc_discover();

    Form form;
    form.add("grant_type", "client_credentials");
    form.add("client_id", client_id);
    form.add("client_secret", secret);
    // Optional — and omitted rather than sent empty. A SERVICE ACCOUNT registers
    // no scopes at all, so asking for one answers `invalid_scope` (§12.1).
    form.add("scope", scope);

    const std::string body = token_grant(*p_, config, tenant, form, /*retryable=*/false,
                                         "client credentials login failed");
    // §12.4 rule 6 is skipped: this grant requests no `openid` scope and had no
    // authorization request to carry a nonce. Rules 1-5 and 7 still apply to any
    // id_token that arrives anyway.
    //
    // Nothing below touches client state — §12.1's adoption MAY, declined.
    return parse_token_set(*p_, body, config, std::nullopt);
}

// ---------------------------------------------------------------------------
// §37 native sign-in with a provider ID token (contract 1.65)
// ---------------------------------------------------------------------------

ProviderNonce native_nonce() {
    // §37.4 rule 1: 32 CSPRNG bytes (the §12.1 rule 1 size), base64url without padding.
    // The same generator oidc_begin draws `state` and `nonce` from -- there is one.
    ProviderNonce out;
    std::string raw = random_b64url();
    // Rule 2: SHA-256 of the bytes of `raw` AS SENT (its ASCII bytes), lower-case hex,
    // 64 characters. digest_hex is the lower-case form. Rule 4: nothing is stored.
    out.hashed = digest_hex(raw);
    out.raw = Sensitive<std::string>(std::move(raw));
    return out;
}

OidcTokenSet Client::login_with_provider_id_token(const std::string& provider,
                                                  const Sensitive<std::string>& id_token,
                                                  const Sensitive<std::string>& nonce,
                                                  const std::vector<std::string>& scopes,
                                                  std::optional<std::string> resource,
                                                  std::optional<std::string> tenant_id) {
    p_->ensure_open();
    // §37.2 rule 4: empty inputs are refused locally, with no request. The messages name
    // the PARAMETER, never a value -- an error message is the one most often logged.
    // Nothing else is checked: the token's format, issuer and audience are the server's.
    if (provider.empty()) {
        throw std::invalid_argument(
            "login_with_provider_id_token: provider must not be empty (CONTRACT.md §37.2 rule 4)");
    }
    if (detail::reveal(id_token).empty()) {
        throw std::invalid_argument(
            "login_with_provider_id_token: id_token must not be empty (CONTRACT.md §37.2 rule 4)");
    }
    if (detail::reveal(nonce).empty()) {
        throw std::invalid_argument(
            "login_with_provider_id_token: nonce must not be empty (CONTRACT.md §37.2 rule 4)");
    }
    const std::string& client_id = require_client_id(*p_, "login_with_provider_id_token");
    // §12.3 rule 4: a slug-only client refuses here, with no wire call.
    const std::string tenant = require_tenant_uuid(*p_, tenant_id, "login_with_provider_id_token");
    const OidcConfiguration config = oidc_discover();

    // §37.1: exactly this field set. `provider` and `nonce` are sent byte for byte (rules
    // 2 and 3); the nonce is NOT hashed, NOT generated here and NOT read from the token.
    Form form;
    form.add("grant_type", kProviderIdTokenGrantType);
    // `client_id`, and `client_secret` only when this client holds one: a public client
    // (the mobile-app persona) sends no credential and is not refused for lacking one
    // (rule 5). Never an Authorization header.
    add_client_auth(*p_, form, client_id);
    form.add("provider", provider);
    form.add("id_token", detail::reveal(id_token));
    form.add("nonce", detail::reveal(nonce));
    // Rule 7: only the scopes the caller named, space-joined, and NONE added -- in
    // particular not `openid`, which oidc_begin adds and this must not copy. An empty
    // list sends no `scope` key (Form::add drops an empty value); never `scope=`.
    std::string joined;
    for (const auto& s : scopes) {
        if (!joined.empty()) joined += ' ';
        joined += s;
    }
    form.add("scope", joined);
    form.add("resource", resource);

    // NOT retryable (rule 10, §16.2): the provider's token is single use across the whole
    // deployment, so a retry presents a spent credential, and a transport failure after the
    // request left is indeterminate. The failure is raised from here without a second send.
    const std::string body = token_grant(*p_, config, tenant, form, /*retryable=*/false,
                                         "provider id token sign-in failed");
    // §37.2 rule 8: an `id_token` in the response is validated under §12.4 with the RAW
    // nonce as the expected nonce -- it is AXIAM's token and carries the raw value, not
    // the hash. All-or-nothing (rule 7), as for oidc_exchange.
    //
    // Nothing below touches client state: the adoption posture of
    // login_client_credentials() and device_login() (rule 9), which is none.
    return parse_token_set(*p_, body, config, detail::reveal(nonce));
}

OidcTokenSet Client::oidc_refresh(const Sensitive<std::string>& refresh_token,
                                  std::optional<std::string> scope,
                                  std::optional<std::string> tenant_id) {
    p_->ensure_open();
    const std::string& raw = detail::reveal(refresh_token);
    if (raw.empty()) throw AuthError("oidc_refresh requires a refresh token");
    const std::string& client_id = require_client_id(*p_, "oidc_refresh");
    // Resolved ONCE, here, before the flight lookup, and canonicalised to the
    // lower-case hyphenated form. That one value is both the key's tenant and the
    // wire request's `tenant_id`, so a caller spelling it in upper case, passing
    // the client's default explicitly, or omitting it all land in one flight and
    // one wire call — a second call with the same rotating token is a replay
    // (contract 1.65). An invalid tenant fails here: no slot, no request.
    std::string tenant = require_tenant_uuid(*p_, tenant_id, "oidc_refresh");
    for (char& ch : tenant) {
        if (ch >= 'A' && ch <= 'F') ch = static_cast<char>(ch - 'A' + 'a');
    }
    // §9 rule 7: digest of tenant + separator + token. A UUID is fixed-length and
    // contains no newline, so the pair cannot be confused. `scope` is not part of
    // the key: a caller asking for another scope joins the one flight.
    const std::string key = digest_hex(tenant + "\n" + raw);

    std::shared_ptr<Client::Impl::OidcRefreshFlight> flight;
    bool leader = false;
    {
        std::unique_lock<std::mutex> lock(p_->oidc_refresh_mtx);
        auto it = p_->oidc_refresh_flights.find(key);
        if (it != p_->oidc_refresh_flights.end()) {
            // A FOLLOWER. It issues no request of its own and shares the
            // leader's one outcome — the observable §9 rule 2 requires, and the
            // reason the assertion for this is a wire-call COUNT rather than a
            // check that the helper exists.
            flight = it->second;
            p_->oidc_refresh_cv.wait(lock, [&] { return flight->done; });
            if (flight->error) std::rethrow_exception(flight->error);
            return *flight->result;
        }
        flight = std::make_shared<Client::Impl::OidcRefreshFlight>();
        p_->oidc_refresh_flights.emplace(key, flight);
        leader = true;
    }
    (void)leader;

    const auto publish = [&](std::exception_ptr err, std::optional<OidcTokenSet> result) {
        // PUBLISH BEFORE VACATE (§9 rule 6a). The outcome is made visible first;
        // the slot is vacated after. A same-token caller landing between the two
        // finds the published flight and joins it rather than starting a second
        // wire call — which, once a rotated token is a replay (contract 1.65), is
        // what ends the session.
        {
            std::lock_guard<std::mutex> lock(p_->oidc_refresh_mtx);
            flight->error = std::move(err);
            flight->result = std::move(result);
            flight->done = true;
            p_->oidc_refresh_count.fetch_add(1);
            p_->oidc_refresh_cv.notify_all();
        }
        // Test seam only (never installed in production): holds the window open.
        if (const auto& hook = detail::oidc_refresh_published_hook()) {
            try {
                hook();
            } catch (...) {
            }
        }
        {
            std::lock_guard<std::mutex> lock(p_->oidc_refresh_mtx);
            // IDENTITY-CHECKED (§9 rule 6c): erase only the entry this attempt
            // installed. A lagging attempt must never remove a newer leader's
            // live flight that has since taken the same key. A caller arriving
            // after this point starts a fresh flight (rule 6d): the token this
            // flight redeemed is spent, and serving its outcome to a later caller
            // would be a cache, not a coalesce.
            detail::vacate_oidc_refresh_flight(p_->oidc_refresh_flights, key, flight);
        }
    };

    try {
        const OidcConfiguration config = oidc_discover();
        Form form;
        form.add("grant_type", "refresh_token");
        form.add("refresh_token", raw);
        add_client_auth(*p_, form, client_id);
        form.add("scope", scope);

        // NOT retryable. §16.2 disqualifies it twice over — a rotating refresh
        // token is single-use — and §9 rule 3 already forbids a retry loop here
        // by name. §16 does not amend §9.
        const std::string body =
            token_grant(*p_, config, tenant, form, /*retryable=*/false, "oidc refresh failed");
        OidcTokenSet set = parse_token_set(*p_, body, config, std::nullopt);
        publish(nullptr, set);
        return set;
    } catch (...) {
        // The other half of §9 rule 2: "that ONE OUTCOME shared with every
        // concurrent caller" — outcome, not success. A guard that only shared
        // successes would leave the followers to make their own requests and
        // collect a second, differently-worded refusal each.
        publish(std::current_exception(), std::nullopt);
        throw;
    }
}

// ---------------------------------------------------------------------------
// §12.1 introspect / revoke
// ---------------------------------------------------------------------------

namespace {

/// Both are `POST` + form + `?tenant_id=`, both confidential-only, and both map
/// a 401 straight to an auth error WITHOUT entering the §9 refresh guard
/// (§12.3 rule 3: a wrong client secret is not a session expiry, and refreshing
/// cannot help). One shared body keeps that property from drifting.
std::string token_admin_call(Client::Impl& impl, const OidcConfiguration& config,
                             const std::optional<std::string>& discovered,
                             const char* fallback_path, const Sensitive<std::string>& token,
                             const std::optional<std::string>& token_type_hint,
                             const std::string& tenant, const char* operation, bool retryable) {
    if (detail::reveal(token).empty()) {
        throw AuthError(std::string(operation) + " requires a token");
    }
    const std::string& client_id = require_client_id(impl, operation);
    // §12.1 rule 4: a public client may revoke, naming itself alone.
    std::optional<std::string> secret;
    if (std::string(operation) != "revoke" ||
        (impl.oidc_client_secret && !detail::reveal(*impl.oidc_client_secret).empty())) {
        secret = require_client_secret(impl, operation);
    }

    // The document advertises both endpoints; the fallback exists only for a
    // deployment whose discovery omits one, and is joined onto the CLIENT'S BASE
    // URL rather than onto the issuer — §12.7.2 rule 1 makes the same point
    // about `end_session_endpoint`, and the reasoning is identical: the issuer
    // may legitimately be some other origin behind a proxy.
    const std::string endpoint =
        (discovered && !discovered->empty()) ? *discovered : (impl.base_url + fallback_path);

    Form form;
    form.add("token", detail::reveal(token));
    form.add("token_type_hint", token_type_hint);
    form.add("client_id", client_id);
    form.add("client_secret", secret);

    HttpRequest req = oauth_form_request(impl, with_tenant(endpoint, tenant), form);

    const int budget = (retryable && impl.retry_enabled) ? detail::kRetryMaxAttempts : 1;
    req.replayable = budget > 1;  // §34.2 P11: a request this SDK sends twice may keep the pool
    HttpResponse resp;
    for (int attempt = 1; attempt <= budget; ++attempt) {
        resp = impl.send_direct(req);  // not send_raw(): a transport failure is retried, then raised below
        if (attempt == budget) break;
        const std::optional<long> status =
            resp.transport_error.empty() ? std::optional<long>(resp.status) : std::nullopt;
        if (!detail::retry_should_retry(status)) break;
        const auto hint = resp.headers.find("Retry-After");
        impl.sleeper(detail::retry_delay(
            attempt,
            hint == resp.headers.end() ? std::nullopt
                                       : detail::retry_after_from_header(hint->second),
            impl.jitter()));
    }

    if (!resp.transport_error.empty()) {
        throw NetworkError(std::string(operation) + " failed: " + resp.transport_error,
                           resp.transport_error);
    }
    if (resp.status < 200 || resp.status >= 300) {
        raise_grant_error(resp, std::string(operation) + " failed");
    }
    (void)config;
    return resp.body;
}

}  // namespace

IntrospectionResult Client::introspect(const Sensitive<std::string>& token,
                                       std::optional<std::string> token_type_hint,
                                       std::optional<std::string> tenant_id) {
    p_->ensure_open();
    const std::string tenant = require_tenant_uuid(*p_, tenant_id, "introspect");
    const OidcConfiguration config = oidc_discover();
    // §16.2 lists introspection as eligible — it is a read ABOUT a token and
    // mints nothing.
    const std::string body =
        token_admin_call(*p_, config,
                         preferred_endpoint(*p_, config, alias_of::introspection,
                                            config.introspection_endpoint,
                                            "introspection_endpoint"),
                         "/oauth2/introspect", token,
                         token_type_hint, tenant, "introspect", /*retryable=*/true);

    const json j = parse_or_object(body);
    IntrospectionResult r;
    // `active` is the only guaranteed field: an inactive token answers
    // {"active":false} and nothing else, which is the point of RFC 7662.
    r.active = j.contains("active") && j["active"].is_boolean() && j["active"].get<bool>();
    r.scope = opt_string(j, "scope");
    r.client_id = opt_string(j, "client_id");
    r.username = opt_string(j, "username");
    r.token_type = opt_string(j, "token_type");
    r.subject = opt_string(j, "sub");
    r.audience = opt_string(j, "aud");
    r.issuer = opt_string(j, "iss");
    r.jwt_id = opt_string(j, "jti");
    r.expires_at = opt_time(j, "exp");
    r.issued_at = opt_time(j, "iat");
    // Present and not null engages the member, whatever it holds: a `cnf` that cannot be
    // read still means "not a bearer token", and an empty list is not "no permissions".
    if (const auto cnf = j.find("cnf"); cnf != j.end() && !cnf->is_null()) {
        r.cnf.emplace();
        r.cnf->x5t_s256 = opt_string(*cnf, "x5t#S256");
        r.cnf->jkt = opt_string(*cnf, "jkt");
    }
    if (const auto list = j.find("permissions"); list != j.end() && !list->is_null()) {
        r.permissions.emplace();
        for (const auto& entry : *list) {
            const auto exp = opt_time(entry, "exp");
            if (!entry.is_object() || !exp) continue;
            UmaRptPermission permission;
            permission.resource_id = detail::str_or(entry, "resource_id");
            permission.resource_scopes = string_array(entry, "resource_scopes");
            permission.exp = static_cast<long>(*exp);
            r.permissions->push_back(std::move(permission));
        }
    }
    return r;
}

void Client::revoke(const Sensitive<std::string>& token,
                    std::optional<std::string> token_type_hint,
                    std::optional<std::string> tenant_id) {
    p_->ensure_open();
    const std::string tenant = require_tenant_uuid(*p_, tenant_id, "revoke");
    const OidcConfiguration config = oidc_discover();
    // retryable=false: revocation is a mutation, and §16.2 names `oidc_revoke`
    // explicitly among the ineligible operations.
    //
    // §12.1 rule 5: any 2xx is success, INCLUDING for a token the server has
    // never issued — RFC 7009 answers 200 for unknown, expired and
    // already-revoked tokens, and that idempotence is the point of the endpoint.
    // A 5xx is still a failure: returning void does not turn a server error into
    // a success (the correction contract 1.5 made to 1.4), and token_admin_call
    // throws on one.
    (void)token_admin_call(*p_, config,
                           preferred_endpoint(*p_, config, alias_of::revocation,
                                              config.revocation_endpoint,
                                              "revocation_endpoint"),
                           "/oauth2/revoke", token,
                           token_type_hint, tenant, "revoke", /*retryable=*/false);
}

// ---------------------------------------------------------------------------
// §12.1 sso_start / sso_complete
// ---------------------------------------------------------------------------

namespace {

/// The two starts (sso_start, sso_start_oauth2) differ only in their path and their
/// malformed-response message. §5.1: one tenant form and one org form, whichever this
/// client carries. Slugs are valid here — unlike the five /oauth2 operations, this pair
/// carries context in the JSON body rather than a UUID query parameter. And NO PKCE
/// field anywhere: on the OAuth2 path the verifier is generated and held server-side
/// (§12.1 note 11), so there is nothing for this SDK to compute and nothing it may send.
SsoStartResult federation_start(Client::Impl& impl, const char* path,
                                const std::string& federation_config_id,
                                const std::string& redirect_uri, const char* malformed) {
    json body;
    body["federation_config_id"] = federation_config_id;
    body["redirect_uri"] = redirect_uri;
    if (impl.tenant_id) body["tenant_id"] = *impl.tenant_id;
    else if (impl.tenant_slug) body["tenant_slug"] = *impl.tenant_slug;
    if (impl.org_id) body["org_id"] = *impl.org_id;
    else if (impl.org_slug) body["org_slug"] = *impl.org_slug;

    // Rule 12a: on the OAuth2 path a 400 means the deployment does not accept this
    // redirect_uri's ORIGIN. execute() puts that on §2's NetworkError row — the
    // configuration error — as distinct from the AuthError a 401 gets, and with
    // allow_refresh false it is issued exactly once.
    const HttpResponse resp = impl.execute("POST", path, detail::to_body(body), /*allow_refresh=*/false);
    const json j = parse_or_object(resp.body);
    SsoStartResult r;
    const auto url = opt_string(j, "authorize_url");
    const auto state = opt_string(j, "state");
    if (!url || !state) {
        throw NetworkError(malformed, "malformed_body");
    }
    r.authorize_url = *url;
    r.state = *state;
    r.expires_in_secs = opt_int(j, "expires_in_secs").value_or(0);
    // §12.1 note 7: there is no nonce here and the SDK must not synthesise one —
    // the federation nonce never leaves the server. `state` round-trips
    // unmodified into the completion.
    return r;
}

}  // namespace

SsoStartResult Client::sso_start(const std::string& federation_config_id,
                                 const std::string& redirect_uri) {
    p_->ensure_open();
    return federation_start(*p_, "/api/v1/auth/federation/oidc/start", federation_config_id,
                            redirect_uri, "sso start: malformed OidcStartResponse");
}

namespace {

/// A completed SSO sign-in is a session (§12.1 note 6). It has no `user` object, so what a
/// later refresh or management call names comes from the access token.
void adopt_federation_session(Client::Impl& impl, const Client::Impl::SignIn& sign_in,
                              const HttpResponse& resp) {
    impl.adopt(sign_in, [&] {
        impl.session = true;
        // C-12 N4.4: it replaces any device credential this client had adopted.
        impl.release_device_credential_locked();
        impl.record_identity_locked(std::nullopt, detail::access_claim(resp, "tenant_id"),
                                    detail::access_claim(resp, "org_id"));
    });
}

}  // namespace

SsoCompleteResult Client::sso_complete(const std::string& code, const std::string& state,
                                       const std::optional<std::string>& callback_config_id,
                                       const std::optional<std::string>& iss) {
    p_->ensure_open();
    const Impl::SignIn sign_in = p_->begin_sign_in();
    // §5.2 rule 1 / §17.1 rule 9: this call completes a NEW session on success --
    // a different principal may now be signed in -- so both the acting-tenant gate
    // and the decision memo are reset on the caller's INTENT, before the wire,
    // exactly as login() does it. Restored below only on an actual success; a
    // refused completion (state mismatch, a 401, a malformed body) leaves
    // whatever this client held before untouched, because nothing changed.
    if (p_->memo) p_->memo->clear();
    json body;
    body["code"] = code;
    body["state"] = state;
    // §12.1 rule 12e: passed through as given, omitted when not given.
    if (callback_config_id) body["callback_config_id"] = *callback_config_id;
    if (iss) body["iss"] = *iss;

    const HttpResponse resp = p_->send_in(sign_in.session, "POST",
                                          "/api/v1/auth/federation/oidc/callback", detail::to_body(body));
    p_->ensure_still_wanted(sign_in);
    if (resp.status < 200 || resp.status >= 300) Client::Impl::raise_for_status(resp);
    const json j = parse_or_object(resp.body);
    SsoCompleteResult r;
    const auto user_id = opt_string(j, "user_id");
    const auto session_id = opt_string(j, "session_id");
    if (!user_id || !session_id) {
        throw NetworkError("sso complete: malformed SsoLoginSuccessResponse", "malformed_body");
    }
    r.user_id = *user_id;
    r.session_id = *session_id;
    r.expires_in = opt_int(j, "expires_in").value_or(0);
    r.redirect_uri = opt_string(j, "redirect_uri");
    // §12.1 note 6: no token material comes back — the session is a Set-Cookie
    // the §4 cookie jar keeps. A transport without cookie support loses it
    // silently, which is why §4 is a requirement rather than a suggestion.
    //
    // §5.2 rule 1: SsoLoginSuccessResponse carries no LoginUserInfo (no
    // organization_level, no reachable_tenant_ids) -- this is one of the
    // "which sessions count as holding a login result" carve-outs (C-1's "For
    // C-12" question 5): SSO/federation completes a session while leaving the
    // gate at UNKNOWN, never at "not organization-level". A later
    // acting_tenant() call therefore sends the header and lets the server's 403
    // decide, rather than refusing on a stale report from before this call.
    adopt_federation_session(*p_, sign_in, resp);
    return r;
}

// ---------------------------------------------------------------------------
// §12.1 login providers (contract 1.37; rule 12a added at 1.38)
// ---------------------------------------------------------------------------

namespace {

/// The shared body of the two session-establishing federation POSTs.
///
/// §12.1 note 6 applies to both: the response carries NO token material — the
/// session is the `Set-Cookie` the §4 jar keeps. Neither is retried, so note
/// 12's terminal `401` and rule 12a's `400` each cost exactly one request.
SsoCompleteResult complete_federation(Client::Impl& impl, const Client::Impl::SignIn& sign_in,
                                      const char* path, const std::string& body,
                                      const char* context) {
    const HttpResponse resp = impl.send_in(sign_in.session, "POST", path, body);
    impl.ensure_still_wanted(sign_in);
    if (resp.status < 200 || resp.status >= 300) Client::Impl::raise_for_status(resp);
    const json j = parse_or_object(resp.body);
    SsoCompleteResult r;
    const auto user_id = opt_string(j, "user_id");
    const auto session_id = opt_string(j, "session_id");
    if (!user_id || !session_id) {
        throw NetworkError(std::string(context) + ": malformed SsoLoginSuccessResponse",
                           "malformed_body");
    }
    r.user_id = *user_id;
    r.session_id = *session_id;
    r.expires_in = opt_int(j, "expires_in").value_or(0);
    r.redirect_uri = opt_string(j, "redirect_uri");
    adopt_federation_session(impl, sign_in, resp);
    return r;
}

}  // namespace

std::vector<FederationProvider> Client::sso_providers(std::optional<std::string> org_id,
                                                      std::optional<std::string> org_slug,
                                                      std::optional<std::string> tenant_id,
                                                      std::optional<std::string> tenant_slug) {
    p_->ensure_open();

    // §12.1 note 9: NOTHING here is required and nothing is refused client-side.
    // A request naming no workspace at all is still a request and still answers
    // 200 with an empty list — a client-side 400 would restore exactly the
    // two-valued organization-slug oracle the empty list removes.
    const auto eff_org_id = org_id ? org_id : p_->org_id;
    const auto eff_org_slug = org_slug ? org_slug : p_->org_slug;
    const auto eff_tenant_id = tenant_id ? tenant_id : p_->tenant_id;
    const auto eff_tenant_slug = tenant_slug ? tenant_slug : p_->tenant_slug;

    std::string path = "/api/v1/auth/federation/providers";
    char sep = '?';
    // §5.1: the UUID form replaces the matching slug form, as everywhere else.
    const auto add = [&](const char* name, const std::string& value) {
        path += sep;
        sep = '&';
        path += name;
        path += '=';
        path += percent_encode(value);
    };
    if (eff_org_id && !eff_org_id->empty()) add("org_id", *eff_org_id);
    else if (eff_org_slug && !eff_org_slug->empty()) add("org_slug", *eff_org_slug);
    if (eff_tenant_id && !eff_tenant_id->empty()) add("tenant_id", *eff_tenant_id);
    else if (eff_tenant_slug && !eff_tenant_slug->empty()) add("tenant_slug", *eff_tenant_slug);

    const HttpResponse resp = p_->execute("GET", path, "", /*allow_refresh=*/false);
    const json j = parse_or_object(resp.body);
    if (!j.contains("providers") || !j["providers"].is_array()) {
        throw NetworkError("sso providers: malformed PublicFederationProvidersResponse",
                           "malformed_body");
    }

    std::vector<FederationProvider> out;
    for (const auto& entry : j["providers"]) {
        if (!entry.is_object()) continue;
        FederationProvider p;
        const auto id = opt_string(entry, "id");
        // The wire string, never an enum: a protocol the server adds later must
        // not fail the parse of the whole list (§12.1 note 10).
        const auto protocol = opt_string(entry, "protocol");
        if (!id || !protocol) {
            // An entry with no id or no protocol cannot start a login. Drop it
            // rather than failing the listing: the buttons that ARE usable must
            // still render.
            continue;
        }
        p.id = *id;
        p.protocol = *protocol;
        p.provider_kind = opt_string(entry, "provider_kind").value_or("");
        p.display_name = opt_string(entry, "display_name").value_or("");
        p.button_icon = opt_string(entry, "button_icon");  // absent for most
        p.has_bundled_mark =
            entry.contains("has_bundled_mark") && entry["has_bundled_mark"].is_boolean() &&
            entry["has_bundled_mark"].get<bool>();
        p.inherited = entry.contains("inherited") && entry["inherited"].is_boolean() &&
                      entry["inherited"].get<bool>();
        out.push_back(std::move(p));
    }
    return out;
}

SsoStartResult Client::sso_start_oauth2(const std::string& federation_config_id,
                                        const std::string& redirect_uri) {
    p_->ensure_open();
    return federation_start(*p_, "/api/v1/auth/federation/oauth2/start", federation_config_id,
                            redirect_uri, "sso start oauth2: malformed OAuth2StartResponse");
}

SsoCompleteResult Client::sso_complete_oauth2(const std::string& code, const std::string& state) {
    p_->ensure_open();
    const Impl::SignIn sign_in = p_->begin_sign_in();
    // §17.1 rule 9: a credential change, on the caller's intent, before the
    // wire -- same discipline sso_complete() applies.
    if (p_->memo) p_->memo->clear();
    json body;
    body["state"] = state;
    body["code"] = code;

    return complete_federation(*p_, sign_in, "/api/v1/auth/federation/oauth2/callback", detail::to_body(body),
                               "sso complete oauth2");
}

SsoCompleteResult Client::sso_complete_handoff(const std::string& code) {
    p_->ensure_open();
    const Impl::SignIn sign_in = p_->begin_sign_in();
    // §17.1 rule 9: a credential change, on the caller's intent, before the
    // wire -- same discipline sso_complete() applies.
    if (p_->memo) p_->memo->clear();
    // The code is the whole request: no state, no workspace.
    json body;
    body["code"] = code;

    // §12.1 note 12: a 401 is TERMINAL — unknown, expired and already-redeemed
    // answer alike and the code is spent either way — so this is issued exactly
    // once and never retried.
    return complete_federation(*p_, sign_in, "/api/v1/auth/federation/handoff", detail::to_body(body),
                               "sso complete handoff");
}

// ---------------------------------------------------------------------------
// §12.7.3 verify_logout_token
// ---------------------------------------------------------------------------

VerifiedLogoutToken Client::verify_logout_token(const std::string& logout_token) {
    p_->ensure_open();
    if (logout_token.empty()) throw AuthError("verify_logout_token requires a token");
    const std::string& client_id = require_client_id(*p_, "verify_logout_token");

    // Rule 1: the signature goes through the SAME §12.4 verifier the RP already
    // uses. No second key-fetching path, so key rotation, the EdDSA pin and the
    // unknown-`kid` cooldown all behave identically here.
    const JwtVerification v = p_->jwks_verifier->verify_with_reason(logout_token);
    if (!v.ok) {
        // Rule 8: the error names the failure, never the token.
        throw OidcValidationError("logout token signature verification failed", v.reason);
    }
    const json j = parse_or_object(v.payload_json);
    if (!j.is_object()) {
        throw AuthError("logout token payload is not a JSON object");
    }

    const OidcConfiguration config = oidc_discover();
    const auto iss = opt_string(j, "iss");
    if (!iss || *iss != config.issuer) {
        throw AuthError("logout token iss does not match the discovered issuer");
    }
    // Rule 2: a token minted for another RP must not be accepted here.
    const auto aud = string_array(j, "aud");
    if (std::find(aud.begin(), aud.end(), client_id) == aud.end()) {
        throw AuthError("logout token aud does not name this client");
    }

    // Rule 3. Without this an SDK accepts a replayed ID token as a logout
    // instruction: an ID token has every other property this function checks.
    if (!j.contains("events") || !j["events"].is_object() ||
        !j["events"].contains(kBackchannelLogoutEvent) ||
        !j["events"][kBackchannelLogoutEvent].is_object()) {
        throw AuthError(
            "logout token has no backchannel-logout events member "
            "(CONTRACT.md §12.7.3 rule 3)");
    }

    // Rule 4. REJECT, do not ignore — Back-Channel Logout 1.0 §2.4 forbids a
    // nonce, and its presence is the documented signature of the replay above.
    if (j.contains("nonce")) {
        throw AuthError(
            "logout token carries a nonce, which Back-Channel Logout 1.0 §2.4 forbids "
            "(CONTRACT.md §12.7.3 rule 4)");
    }

    // Rule 6. AXIAM issues a 120 s lifetime; the same tolerance the ID-token
    // path uses applies.
    const auto exp = opt_time(j, "exp");
    const auto iat = opt_time(j, "iat");
    const auto nbf = opt_time(j, "nbf");
    if (j.contains("iat") && !iat) {
        throw AuthError("logout token iat is not a usable time");
    }
    if (j.contains("nbf") && !nbf) {
        throw AuthError("logout token nbf is not a usable time");
    }
    if (!exp || p_->wall_now_fn() > *exp + clock_skew(*p_)) {
        throw AuthError("logout token has expired or carries no usable exp");
    }
    if (nbf && *nbf > p_->wall_now_fn() + clock_skew(*p_)) {
        throw AuthError("logout token is not yet valid");
    }

    // Rule 5: each identifier that is PRESENT is a non-empty string, whatever the
    // other one is. Judged on the raw payload: opt_string() reads "" and a number
    // as absent.
    for (const char* name : {"sid", "sub"}) {
        const auto member = j.find(name);
        if (member != j.end() &&
            (!member->is_string() || member->get_ref<const std::string&>().empty())) {
            throw AuthError(std::string("logout token ") + name + " is not a non-empty string");
        }
    }

    VerifiedLogoutToken out;
    out.sid = opt_string(j, "sid");
    out.subject = opt_string(j, "sub");
    if (!out.sid && !out.subject) {
        // Rule 5: a token naming neither identifies nothing.
        throw AuthError("logout token names neither sid nor sub");
    }
    // Rule 7: surfaced so the RP can dedup. This SDK deliberately does NOT dedup
    // internally — delivery is at-least-once, so a valid token legitimately
    // arrives twice, and a library with no durable store would silently drop a
    // real second logout after a restart. Verifying the same token twice
    // therefore succeeds both times, on purpose.
    out.jwt_id = opt_string(j, "jti");
    out.issuer = *iss;
    out.issued_at = iat.value_or(0);
    return out;
}

// ---------------------------------------------------------------------------
// §14 device authorization grant
// ---------------------------------------------------------------------------

DeviceAuthorization Client::device_authorize(std::optional<std::string> scope,
                                             std::optional<std::string> tenant_id) {
    p_->ensure_open();
    const std::string& client_id = require_client_id(*p_, "device_authorize");
    const std::string tenant = require_tenant_uuid(*p_, tenant_id, "device_authorize");
    const OidcConfiguration config = oidc_discover();
    // §21.3 rule 2: prefer the mTLS alias when this call presents a client
    // certificate. Disengaged at BOTH levels still means "unsupported" — never a
    // cue to build the URL by concatenation (§14.1).
    const std::optional<std::string> device_endpoint = preferred_endpoint(
        *p_, config, alias_of::device_authorization, config.device_authorization_endpoint,
        "device_authorization_endpoint");
    if (!device_endpoint) {
        throw NetworkError("the discovery document advertises no device_authorization_endpoint",
                           "missing_endpoint");
    }

    Form form;
    // §14.1 rule 2 (contract 1.62): the endpoint authenticates the client by the method it
    // is REGISTERED for, as /token does. A client configured with a secret sends it, in the
    // form body (`client_secret`; §12.1 rule 3 -- never `Authorization: Basic`, whichever of
    // client_secret_post and client_secret_basic it is registered for), exactly as at its
    // other token requests. A PUBLIC client -- the usual device, which cannot hold a secret
    // -- sends `client_id` and no credential at all, and is not refused here for having none
    // (rule 1). A credential is sent only when the caller configured one: this never borrows
    // a secret from another configuration and never invents one.
    //
    // This SDK implements neither `private_key_jwt` client assertions nor DPoP proofs, so
    // there is no assertion to add; an mTLS client certificate is presented on the
    // connection itself (Builder::with_client_cert), here and at the poll.
    add_client_auth(*p_, form, client_id);
    form.add("scope", scope);

    HttpRequest req = oauth_form_request(*p_, with_tenant(*device_endpoint, tenant), form);

    // §16.2 names `device_authorize` ineligible: it mints a device code, and a
    // silent retry would strand a first one the user might already be typing.
    const HttpResponse resp = p_->send_raw(req);
    if (!resp.transport_error.empty()) {
        throw NetworkError("device authorization failed: " + resp.transport_error,
                           resp.transport_error);
    }
    if (resp.status < 200 || resp.status >= 300) {
        raise_grant_error(resp, "device authorization failed");
    }

    const json j = parse_or_object(resp.body);
    const auto device_code = opt_string(j, "device_code");
    const auto user_code = opt_string(j, "user_code");
    const auto verification_uri = opt_string(j, "verification_uri");
    if (!device_code || !user_code || !verification_uri) {
        throw NetworkError("malformed DeviceAuthorizationResponse", "malformed_body");
    }

    DeviceAuthorization out;
    // §14.5: the device code is a bearer credential for the life of the grant
    // and is wrapped; the user code is NOT, because it exists to be read aloud
    // and typed, and wrapping it would defeat that.
    out.device_code = Sensitive<std::string>(*device_code);
    out.user_code = *user_code;
    out.verification_uri = *verification_uri;
    // §14.3: surfaced when present, and NEVER synthesised by concatenation when
    // absent — its format is the server's to choose.
    out.verification_uri_complete = opt_string(j, "verification_uri_complete");
    out.expires_in = opt_int(j, "expires_in").value_or(0);
    // §14.2 rule 2: from the RESPONSE, with RFC 8628 §3.2's 5 s as the only
    // fallback. No faster floor.
    const auto interval = opt_int(j, "interval");
    out.interval = (interval && *interval > 0) ? *interval : kDeviceDefaultIntervalSeconds;
    return out;
}

namespace {

OidcTokenSet device_poll_with(Client::Impl& impl, const OidcConfiguration& config,
                              const std::string& device_code, const std::string& client_id,
                              const std::string& tenant,
                              std::optional<std::int64_t> deadline = std::nullopt) {
    Form form;
    form.add("grant_type", kDeviceCodeGrantType);
    form.add("device_code", device_code);
    // §14.1 rule 3: `client_id` on EVERY poll (the server reads the client before it looks
    // at the device code), and, by rule 2, the same credential as at device_authorize --
    // the secret in the form body when one is configured, nothing for a public client.
    add_client_auth(impl, form, client_id);

    // retryable=true, and this is the ONE token-endpoint call §16.2 allows it
    // for: a 5xx or transport failure mid-poll is not terminal, because a server
    // restart must not lose a grant the user has already approved. That budget
    // is per poll ATTEMPT and does not consume the grant's own `expires_in`
    // loop.
    const std::string body =
        token_grant(impl, config, tenant, form, /*retryable=*/true, "device poll failed", deadline);
    // §12.4 rules 1-5 and 7 apply to any id_token; rule 6 is skipped — there was
    // no authorization request in this flow to carry a nonce.
    return parse_token_set(impl, body, config, std::nullopt);
}

}  // namespace

OidcTokenSet Client::device_poll(const Sensitive<std::string>& device_code,
                                 std::optional<std::string> tenant_id) {
    p_->ensure_open();
    const std::string& raw = detail::reveal(device_code);
    if (raw.empty()) throw AuthError("device_poll requires a device code");
    const std::string& client_id = require_client_id(*p_, "device_poll");
    const std::string tenant = require_tenant_uuid(*p_, tenant_id, "device_poll");
    const OidcConfiguration config = oidc_discover();
    return device_poll_with(*p_, config, raw, client_id, tenant);
}

OidcTokenSet Client::device_login(DeviceCodeDisplay display, std::optional<std::string> scope,
                                  std::optional<std::string> tenant_id) {
    p_->ensure_open();
    // A login, logout or close() ends the polling (§9 rule 10).
    const auto polled_under = p_->mark();
    const DeviceAuthorization authorization = device_authorize(scope, tenant_id);

    // §14.3 rule 2: the caller gets the codes BEFORE the first poll, always. An
    // SDK must not print them to stdout on the caller's behalf — a device shows
    // them however it can, and only the application knows how.
    if (display) display(authorization);

    const std::string& client_id = require_client_id(*p_, "device_login");
    const std::string tenant = require_tenant_uuid(*p_, tenant_id, "device_login");
    const OidcConfiguration config = oidc_discover();
    const std::string device_code = detail::reveal(authorization.device_code);

    std::int64_t interval = authorization.interval;
    // milliseconds; a hostile `expires_in` is clamped to [0, about 31 years] so the product cannot
    // overflow in either direction (a value <= 0 expires at once, as before)
    const auto deadline =
        p_->now_ms_fn() + std::clamp<std::int64_t>(authorization.expires_in, 0, 1'000'000'000) * 1000;
    // §14.2 rule 9 (contract 1.64): the wait a `429 rate_limit_exceeded` asked for. It is a
    // minimum, replaces the next interval wait (so it counts as one interval) and leaves
    // `interval` itself alone.
    std::int64_t retry_floor_ms = 0;

    for (;;) {
        const std::int64_t wait_ms = std::max(interval * 1000, retry_floor_ms);
        retry_floor_ms = 0;
        // §14.2 rule 4, and the subtlety that makes it worth a comment: it is
        // the NEXT ATTEMPT that must fall inside the deadline, not the current
        // moment. Checking `now < deadline` before sleeping looks equivalent and
        // is not — after a `slow_down` takes the interval past the time
        // remaining, that check passes, the loop sleeps through the deadline,
        // and polls anyway. That request is exactly the "pure load" this rule
        // exists to prevent.
        if (p_->now_ms_fn() + wait_ms >= deadline) {
            throw OAuthProtocolError(
                "expired_token: the device grant expired before the user approved it",
                "expired_token", std::nullopt);
        }
        p_->sleeper(std::chrono::milliseconds(wait_ms));
        p_->ensure_same_session(polled_under);
        // C164-54: re-check after the sleep (an oversleep must not carry the poll past the deadline).
        if (p_->now_ms_fn() >= deadline) {
            throw OAuthProtocolError(
                "expired_token: the device grant expired before the user approved it",
                "expired_token", std::nullopt);
        }

        try {
            OidcTokenSet tokens =
                device_poll_with(*p_, config, device_code, client_id, tenant, deadline);
            // Asked for by a session that is gone by now: not handed out.
            p_->ensure_same_session(polled_under);
            return tokens;
        } catch (const OAuthProtocolError& e) {
            const std::string& code = e.error_code();
            if (code == "rate_limit_exceeded" || e.http_status() == 429L) {
                // Rule 9: not terminal, and not the polling signal -- the interval is
                // unchanged; the wait is Retry-After when it is longer than the interval.
                if (e.retry_after()) {
                    retry_floor_ms = static_cast<std::int64_t>(e.retry_after()->count());
                }
                continue;
            }
            if (code == "authorization_pending") continue;
            if (code == "slow_down") {
                // Rule 1: permanent, cumulative, never reset. An SDK that backed
                // off for one round and returned to the original rate would be
                // told to slow down again, forever.
                interval += kDeviceSlowDownIncrementSeconds;
                continue;
            }
            // access_denied, expired_token, invalid_grant — and anything else
            // the server names. All terminal, each surfacing with its own code
            // intact (rule 3: the two refusals stay distinguishable).
            throw;
        } catch (const NetworkError&) {
            // §14.2 rule 6: a 5xx or transport failure is not terminal — it has
            // already been through the §16 bounded retry inside the poll, and a
            // server restart mid-flow must not lose a grant the user already
            // approved.
            continue;
        }
    }
    // §14.3 rule 4: the token set is RETURNED, not adopted — the same posture
    // login_client_credentials() takes, which that rule requires an SDK to match
    // rather than inventing a second one.
}

// ---------------------------------------------------------------------------
// §15 token exchange
// ---------------------------------------------------------------------------

ExchangedToken Client::token_exchange(const TokenExchangeParams& params) {
    p_->ensure_open();
    const std::string& subject = detail::reveal(params.subject_token);
    if (subject.empty()) throw AuthError("token_exchange requires a subject_token");
    // §15.1: subject_token_type is required and has no default. C++ cannot make
    // an aggregate member mandatory, so the demand lands here — client-side,
    // with no wire call, rather than sending …:access_token on the caller's
    // behalf and letting the server refuse a token they never described.
    if (params.subject_token_type.empty()) {
        throw AuthError(
            "token_exchange requires subject_token_type (§15.1): pass "
            "kAccessTokenType for an AXIAM access token, or kJwtTokenType for a "
            "trusted external issuer's JWT");
    }
    const std::string& client_id = require_client_id(*p_, "token_exchange");
    // §15.1: the exchanging client authenticates — unlike §14's device, this is
    // a confidential service.
    const std::string& secret = require_client_secret(*p_, "token_exchange");
    const std::string tenant = require_tenant_uuid(*p_, params.tenant_id, "token_exchange");
    const OidcConfiguration config = oidc_discover();

    Form form;
    form.add("grant_type", kTokenExchangeGrantType);
    form.add("subject_token", subject);
    // Whatever the caller named, verbatim. The subject token is NEVER decoded to
    // pick this (§15.7): which kind of token the caller holds is the caller's to
    // know, and a guess here is the difference between a request that is refused
    // and one that is silently reinterpreted.
    form.add("subject_token_type", params.subject_token_type);
    // §15.2 rule 1. The presence of an actor token selects DELEGATION; its
    // absence selects IMPERSONATION. Two different operations with different
    // risk, and this SDK supplies no default and never substitutes the client's
    // own session — passing nothing here asks for impersonation, and the server
    // refuses unless this client holds that grant. An EMPTY actor token is not
    // an actor token and must not flip the request.
    if (params.actor_token && !detail::reveal(*params.actor_token).empty()) {
        form.add("actor_token", detail::reveal(*params.actor_token));
        form.add("actor_token_type", kAccessTokenType);
    }
    if (!params.scopes.empty()) {
        std::string joined;
        for (const auto& s : params.scopes) {
            if (s.empty()) continue;
            if (!joined.empty()) joined.push_back(' ');
            joined += s;
        }
        form.add("scope", joined);
    }
    form.add("audience", params.audience);
    form.add("resource", params.resource);
    form.add("axiam_client_ip", params.client_ip);
    form.add("client_id", client_id);
    form.add("client_secret", secret);

    // retryable=false: §16.2 names `token_exchange` ineligible outright.
    // Combined with §15.2 rule 2 that means a refusal is surfaced verbatim — no
    // retry, no downgrade, no rewriting the request into a delegation the caller
    // never wrote. §15.3: a cross-tenant subject token answers `invalid_grant`
    // and this SDK does not try to refine it; the server collapses "wrong
    // tenant" into "bad token" because telling them apart is a
    // tenant-enumeration signal.
    const std::string body =
        token_grant(*p_, config, tenant, form, /*retryable=*/false, "token exchange failed");

    const json j = parse_or_object(body);
    const auto access = opt_string(j, "access_token");
    if (!access) {
        throw NetworkError("token exchange: malformed TokenExchangeResponse", "malformed_body");
    }
    ExchangedToken out;
    out.access_token = Sensitive<std::string>(*access);
    // §15.2 rule 6: surfaced, never dropped.
    out.issued_token_type = opt_string(j, "issued_token_type").value_or(kAccessTokenType);
    out.token_type = opt_string(j, "token_type").value_or("Bearer");
    out.expires_in = opt_int(j, "expires_in").value_or(0);
    // §15.2 rule 7: the GRANTED set, which may be narrower than the requested
    // one even on success.
    out.scope = opt_string(j, "scope");
    // §15.2 rule 4: any refresh_token the server sent is ignored — there is no
    // member for it, this result never enters the §9 guard, and re-running the
    // exchange is how a caller gets a fresh token.
    //
    // §15.2 rule 5: NOT adopted. This is a MUST NOT where adoption elsewhere is
    // a MAY — nothing above touches client state.
    return out;
}

// ---------------------------------------------------------------------------
// §26 Pushed Authorization Requests (RFC 9126)
// ---------------------------------------------------------------------------

namespace {

/// §12.1 rule 4, applied to the push exactly as oidc_begin applies it: the scope
/// MUST contain `openid`, whole-token matched so "openid_extra" does not
/// accidentally satisfy the rule. Otherwise the two halves of one authorization
/// request ask for different scopes.
std::string normalize_scope(const std::optional<std::string>& scope) {
    const std::string requested = scope.value_or(std::string{});
    std::size_t at = 0;
    while (at <= requested.size()) {
        const std::size_t sp = requested.find(' ', at);
        const std::size_t end = (sp == std::string::npos) ? requested.size() : sp;
        if (requested.compare(at, end - at, "openid") == 0) return requested;
        if (sp == std::string::npos) break;
        at = sp + 1;
    }
    return requested.empty() ? std::string("openid") : ("openid " + requested);
}

/// §26.2 rule 2: the redirect URL carries EXACTLY `client_id` and `request_uri`
/// — plus the routing-only `tenant_id`, when the server published one.
///
/// The server REFUSES a request carrying both a request_uri and any inline
/// AUTHORIZATION parameter rather than merging them: an attacker supplies the
/// inline value they want and lets the pushed copy satisfy whichever check reads
/// the other one. Re-adding them "for compatibility" restores the attack — which
/// is why every other query the discovered endpoint carried is DROPPED here
/// rather than merged, the one place in this file where with_tenant()'s
/// preserve-the-query behaviour would be wrong.
///
/// **`tenant_id` is the one exception, and it is new in contract 1.42.**
/// Discovery began publishing the tenant inside the advertised endpoint URLs,
/// `authorization_endpoint` among them. It is not an RFC 6749 §4.1.1
/// authorization parameter — it does not describe the request, it selects which
/// tenant's authorization server answers at all — so it is not a parameter the
/// pushed copy has a counterpart for and cannot take part in the confusion
/// §26.2 rule 2 exists to prevent. Dropping it sends the browser, which has no
/// session yet and therefore no tenant of its own, to an unrouted endpoint: a
/// 401 on a request that was correctly pushed.
///
/// It is the tenant this push was RESOLVED against, not the one the document
/// happened to carry. `oidc_discover` fetches
/// `/.well-known/openid-configuration` with no tenant of its own, so a
/// multi-tenant deployment that sets no `oauth2_default_tenant_id` serves a
/// document whose `authorization_endpoint` names no tenant at all — and
/// copying only what the document published would fix the scoped deployment
/// while leaving that one at the same 401. The resolved value is also the only
/// correct one where the two differ: the `request_uri` is valid solely for the
/// tenant that minted it, which is the tenant of the push.
std::string par_redirect_url(const std::string& authorization_endpoint,
                             const std::string& client_id, const std::string& request_uri,
                             const std::string& tenant) {
    const SplitUrl split = split_url(authorization_endpoint);
    std::string url = split.before_query;
    url += "?client_id=" + percent_encode(client_id) + "&request_uri=" + percent_encode(request_uri);
    url += "&tenant_id=" + percent_encode(tenant);
    return url;
}

}  // namespace

PushedAuthorizationRequest Client::oidc_par(const OidcConfiguration& config,
                                            const AuthorizationRequest& request,
                                            const std::string& redirect_uri,
                                            std::optional<std::string> scope,
                                            std::optional<std::string> tenant_id,
                                            std::optional<std::string> dpop_jkt) {
    return oidc_par(config, request, redirect_uri, std::move(scope), std::move(tenant_id),
                    std::move(dpop_jkt), std::nullopt);
}

PushedAuthorizationRequest Client::oidc_par(const OidcConfiguration& config,
                                            const AuthorizationRequest& request,
                                            const std::string& redirect_uri,
                                            std::optional<std::string> scope,
                                            std::optional<std::string> tenant_id,
                                            std::optional<std::string> dpop_jkt,
                                            std::optional<std::string> idp_hint) {
    // §26.2 rule 8 (D-N36): when the argument is unset, the hint the begin URL carries is
    // pushed; the argument wins when both are set.
    if (!idp_hint) idp_hint = begin_url_idp_hint(request.url);
    check_idp_hint(idp_hint, "oidc_par");
    p_->ensure_open();
    if (redirect_uri.empty()) throw AuthError("oidc_par needs a redirect_uri");
    // §21.3 rule 2: prefer the mTLS alias when this call presents a client
    // certificate. Disengaged at BOTH levels still means "unsupported".
    const std::optional<std::string> par_endpoint =
        preferred_endpoint(*p_, config, alias_of::pushed_authorization_request,
                           config.pushed_authorization_request_endpoint,
                           "pushed_authorization_request_endpoint");
    if (!par_endpoint || par_endpoint->empty()) {
        // §12.7.2 rule 1's discipline: never synthesise the URL from the issuer.
        // Client-side, with no wire call — a server that does not advertise the
        // endpoint does not have it, and guessing `/oauth2/par` produces a 404
        // that reads like a broken request.
        throw AuthError(
            "the authorization server's discovery document advertises no "
            "pushed_authorization_request_endpoint: this server does not support RFC 9126 "
            "(CONTRACT.md §26.1)");
    }

    const std::string& client_id = require_client_id(*p_, "oidc_par");
    const std::string tenant = require_tenant_uuid(*p_, tenant_id, "oidc_par");
    const std::string scopes = normalize_scope(scope);
    const std::string verifier = detail::reveal(request.code_verifier);
    if (verifier.empty()) {
        throw AuthError("oidc_par: the authorization request carries no code_verifier");
    }

    // §26.2 rule 1: everything below was computed by oidc_begin. There is no
    // second generator here, and there must not be — two sources for `state` or
    // the PKCE pair are two things that can disagree, and when they do the
    // failure surfaces at the exchange as an opaque `invalid_grant` a long way
    // from the code that caused it.
    Form form;
    form.add("response_type", "code");
    form.add("redirect_uri", redirect_uri);
    form.add("scope", scopes);
    form.add("state", request.state);
    form.add("nonce", request.nonce);
    form.add("code_challenge", s256_challenge(verifier));
    form.add("code_challenge_method", "S256");
    // RFC 9449 §10.1 / §10 (contract 1.42). Omitted entirely when the caller did
    // not supply one — Form::add() drops an empty or disengaged value, which is
    // §12.1's "MUST omit rather than send empty/null".
    //
    // Caller-supplied, and only ever caller-supplied: CONTRACT §21.9 records
    // this SDK as generating no proofs, so there is no thumbprint here to
    // derive. The other ten members contract 1.42 added to
    // `PushedAuthorizationRequest` are NOT sent, and `request_uri` in
    // particular is not reachable at all: RFC 9126 §2.1 makes it the one
    // authorization parameter a client MUST NOT push, and the server models it
    // so it can refuse it. A client able to send it is a client able to chain
    // one pushed request into another.
    form.add("dpop_jkt", dpop_jkt);
    // Contract 1.65, §26.2 rule 8: the hint rides the PUSHED body, exactly once, and
    // never the redirect (par_redirect_url below stays `client_id` + `request_uri`).
    // Absent when unset; the server trims and bounds it on its side.
    form.add("axiam_idp_hint", idp_hint);
    add_client_auth(*p_, form, client_id);

    HttpRequest req = oauth_form_request(*p_, with_tenant(*par_endpoint, tenant), form);

    // Exactly one attempt (§26.2 rule 4). A POST that creates server state falls
    // outside §16.2's read-only eligibility exactly as oidc_exchange does, and
    // the safe recovery is a fresh push — one round trip, and it cannot
    // double-consume anything.
    const HttpResponse resp = p_->send_raw(req);
    // The 2xx RANGE, not `== 200`: RFC 9126 §2.2 answers 201 Created, and a
    // success predicate written `== 200` treats every successful push as a
    // failure while passing every other assertion.
    if (resp.status < 200 || resp.status >= 300) {
        raise_grant_error(resp, "pushed authorization request failed");
    }

    const json j = parse_or_object(resp.body);
    const auto request_uri = opt_string(j, "request_uri");
    if (!request_uri) {
        // A 201 with no handle is not a successful push with a missing field;
        // there is nothing to redirect with, and returning normally would hand
        // the caller a URL naming an empty request_uri.
        throw NetworkError("pushed authorization response carried no request_uri",
                           "malformed_body");
    }

    PushedAuthorizationRequest out;
    out.url = par_redirect_url(config.authorization_endpoint, client_id, *request_uri, tenant);
    out.request_uri = Sensitive<std::string>(*request_uri);
    out.expires_in = opt_int(j, "expires_in").value_or(0);
    out.state = request.state;
    out.nonce = request.nonce;
    out.code_verifier = request.code_verifier;
    return out;
}


// ---------------------------------------------------------------------------
// §28.12 RFC 7592 client configuration
// ---------------------------------------------------------------------------

namespace {

/// The members update_client_registration() never sends (§28.12.2 rule 4): the
/// first four the server refuses with `400 invalid_request`, `client_secret` it
/// never accepts back.
constexpr const char* kServerStatedMembers[] = {
    "registration_access_token", "registration_client_uri", "client_secret_expires_at",
    "client_id_issued_at", "client_secret",
};

/// §28.12.2 rule 1: the URI is used verbatim, and only at the configured AXIAM.
///
/// The refusal is std::invalid_argument — C++'s local ValidationError mapping
/// (CONTRACT.md §28.7) — raised before any request, and names no part of the
/// URI: it is caller input, and an error message is the one most often logged.
void check_registration_uri(const std::string& base_url, const std::string& uri,
                            const char* operation) {
    const auto base = detail::origin_of(base_url);
    const auto target = detail::origin_of(uri);
    const bool scheme_ok = target && (target->scheme == "https" || target->scheme == "http");
    if (!base || !scheme_ok || !(*target == *base) ||
        (target->scheme == "http" && !detail::is_loopback_host(base->host))) {
        throw std::invalid_argument(
            std::string(operation) +
            ": registration_client_uri must be an https URL at the configured AXIAM origin "
            "(scheme, host and port of the client's base URL; http only for a loopback base "
            "URL) — refused before any request (CONTRACT.md §28.12.2 rule 1)");
    }
}

/// One RFC 7592 request: the registration bearer and nothing of the SDK's.
///
/// §28.12.2 rule 3: no access token, no cookie (the request is `sessionless`, so
/// CurlTransport neither reads nor writes the jar), no CSRF header, no tenant
/// header, no redirect followed — and it goes to the transport directly rather
/// than through send_raw(), so nothing in the response is adopted either. A 401
/// therefore cannot reach the §9 guard: nothing here calls it.
HttpResponse registration_request(Client::Impl& impl, const char* method,
                                  const std::string& uri,
                                  const Sensitive<std::string>& token, std::string body,
                                  bool retryable, const char* operation) {
    HttpRequest req;
    req.method = method;
    req.url = uri;
    req.headers["Accept"] = "application/json";
    req.headers["Authorization"] = "Bearer " + detail::reveal(token);
    if (!body.empty()) req.headers["Content-Type"] = "application/json";
    req.body = std::move(body);
    req.sessionless = true;

    // Rule 5: only the read may be repeated, and only per §16 — never on a 4xx
    // other than 408/429, which retry_should_retry() already excludes.
    const int budget = (retryable && impl.retry_enabled) ? detail::kRetryMaxAttempts : 1;
    req.replayable = budget > 1;  // §34.2 P11: a request this SDK sends twice may keep the pool
    for (int attempt = 1;; ++attempt) {
        HttpResponse resp = impl.send_direct(req);
        const std::optional<long> status =
            resp.transport_error.empty() ? std::optional<long>(resp.status) : std::nullopt;
        const bool ok = status && *status >= 200 && *status < 300;
        if (ok || attempt >= budget || !detail::retry_should_retry(status)) {
            if (!status) {
                throw NetworkError(std::string(operation) + " failed: " + resp.transport_error,
                                   resp.transport_error);
            }
            // §28.12.3: an `error` body is an OAuthProtocolError at any status,
            // a 401 included; otherwise §2 by status.
            if (!ok) raise_grant_error(resp, std::string(operation) + " failed");
            return resp;
        }
        const auto hint = resp.headers.find("Retry-After");
        impl.sleeper(detail::retry_delay(
            attempt,
            hint == resp.headers.end() ? std::nullopt
                                       : detail::retry_after_from_header(hint->second),
            impl.jitter()));
    }
}

ClientRegistration decode_registration(const HttpResponse& resp, const char* operation) {
    try {
        return ClientRegistration::from_json(resp.body);
    } catch (const NetworkError& e) {
        throw NetworkError(std::string(operation) + ": " + e.what(), "malformed_body");
    }
}

}  // namespace

ClientRegistration ClientRegistration::from_json(const std::string& json_text) {
    json j = json::parse(json_text, nullptr, false);
    if (!j.is_object()) {
        throw NetworkError("a client registration response is not a JSON object",
                           "malformed_body");
    }
    // Every member this type names is TAKEN out of `j`; what is left is kept
    // verbatim in extra_json. A member of an unexpected type is left in place
    // rather than dropped: an update is a full replacement, and a member a read
    // returned and an update left out is a member the server deletes.
    const auto take_string = [&j](const char* key) -> std::optional<std::string> {
        const auto it = j.find(key);
        if (it == j.end() || !(it->is_string() || it->is_null())) return std::nullopt;
        std::optional<std::string> out;
        if (it->is_string()) out = it->get<std::string>();
        j.erase(it);
        return out;
    };
    const auto take_int = [&j](const char* key) -> std::optional<std::int64_t> {
        const auto it = j.find(key);
        if (it == j.end() || !(it->is_number_integer() || it->is_null())) return std::nullopt;
        std::optional<std::int64_t> out;
        if (it->is_number_integer()) out = it->get<std::int64_t>();
        j.erase(it);
        return out;
    };
    // §34.2 P12.4: a list is taken only when it is an array of strings. Absent
    // stays absent (never `[]`), and any other shape — not an array, or an
    // array holding a non-string — is left in `j` whole, kept as read.
    const auto take_list = [&j](const char* key) -> std::optional<std::vector<std::string>> {
        const auto it = j.find(key);
        if (it == j.end() || !it->is_array()) return std::nullopt;
        std::vector<std::string> out;
        for (const auto& item : *it) {
            if (!item.is_string()) return std::nullopt;
            out.push_back(item.get<std::string>());
        }
        j.erase(it);
        return out;
    };

    ClientRegistration r;
    const auto client_id = take_string("client_id");
    if (!client_id || client_id->empty()) {
        throw NetworkError("a client registration response carries no client_id",
                           "malformed_body");
    }
    r.client_id = *client_id;
    r.client_id_issued_at = take_int("client_id_issued_at");
    r.client_name = take_string("client_name");
    r.redirect_uris = take_list("redirect_uris");
    r.grant_types = take_list("grant_types");
    r.response_types = take_list("response_types");
    r.token_endpoint_auth_method = take_string("token_endpoint_auth_method");
    r.scope = take_string("scope");
    r.registration_client_uri = take_string("registration_client_uri");
    r.client_secret_expires_at = take_int("client_secret_expires_at");
    if (const auto jwks = j.find("jwks"); jwks != j.end()) {
        if (!jwks->is_null()) r.jwks_json = jwks->dump();
        j.erase(jwks);
    }
    r.jwks_uri = take_string("jwks_uri");
    if (auto secret = take_string("client_secret")) {
        r.client_secret = Sensitive<std::string>(std::move(*secret));
    }
    if (auto token = take_string("registration_access_token")) {
        r.registration_access_token = Sensitive<std::string>(std::move(*token));
    }
    r.extra_json = j.dump();
    return r;
}

std::string ClientRegistration::update_body() const {
    // Rule 4: start from every member (the extras included), drop the five the
    // server states, and set client_id to this registration's own.
    json body = json::parse(extra_json, nullptr, false);
    if (!body.is_object()) body = json::object();
    for (const char* key : kServerStatedMembers) body.erase(key);
    body["client_id"] = client_id;
    if (client_name) body["client_name"] = *client_name;
    // §34.2 P12.4: only a list the read carried (or the caller set) is sent.
    if (redirect_uris) body["redirect_uris"] = *redirect_uris;
    if (grant_types) body["grant_types"] = *grant_types;
    if (response_types) body["response_types"] = *response_types;
    if (token_endpoint_auth_method) body["token_endpoint_auth_method"] = *token_endpoint_auth_method;
    if (scope) body["scope"] = *scope;
    if (jwks_json) {
        auto jwks = json::parse(*jwks_json, nullptr, false);
        if (!jwks.is_discarded()) body["jwks"] = std::move(jwks);
    }
    if (jwks_uri) body["jwks_uri"] = *jwks_uri;
    return detail::to_body(body);
}

ClientRegistration Client::read_client_registration(
    const std::string& registration_client_uri,
    const Sensitive<std::string>& registration_access_token) {
    p_->ensure_open();
    check_registration_uri(p_->base_url, registration_client_uri, "read_client_registration");
    const HttpResponse resp =
        registration_request(*p_, "GET", registration_client_uri, registration_access_token, {},
                             /*retryable=*/true, "read_client_registration");
    return decode_registration(resp, "read_client_registration");
}

ClientRegistration Client::update_client_registration(
    const std::string& registration_client_uri,
    const Sensitive<std::string>& registration_access_token,
    const ClientRegistration& metadata) {
    p_->ensure_open();
    check_registration_uri(p_->base_url, registration_client_uri, "update_client_registration");
    const HttpResponse resp = registration_request(
        *p_, "PUT", registration_client_uri, registration_access_token, metadata.update_body(),
        /*retryable=*/false, "update_client_registration");
    return decode_registration(resp, "update_client_registration");
}

void Client::delete_client_registration(const std::string& registration_client_uri,
                                        const Sensitive<std::string>& registration_access_token) {
    p_->ensure_open();
    check_registration_uri(p_->base_url, registration_client_uri, "delete_client_registration");
    registration_request(*p_, "DELETE", registration_client_uri, registration_access_token, {},
                         /*retryable=*/false, "delete_client_registration");
}


// ---------------------------------------------------------------------------
// §33 CIBA — client-initiated backchannel authentication
// ---------------------------------------------------------------------------

CibaRequestSigner CibaRequestSigner::from_pem(CibaSigningAlg alg,
                                              const Sensitive<std::string>& private_key_pem,
                                              std::optional<std::string> kid) {
    auto key = detail::jose::SigningKey::from_pem(alg, detail::reveal(private_key_pem));
    if (!key) {
        throw std::invalid_argument(
            "CibaRequestSigner: the PEM is not a private key that signs under the given "
            "algorithm (an Ed25519 key for EdDSA, a P-256 key for ES256, an RSA key of at "
            "least 2048 bits for PS256; CONTRACT.md §33.2)");
    }
    CibaRequestSigner signer;
    signer.key_ = std::move(key);
    signer.kid_ = std::move(kid);
    return signer;
}

CibaSigningAlg CibaRequestSigner::alg() const noexcept { return key_->alg(); }

CibaClock CibaClock::system() {
    CibaClock clock;
    clock.now = [] { return std::chrono::steady_clock::now(); };
    clock.sleep = [](std::chrono::seconds d) { std::this_thread::sleep_for(d); };
    return clock;
}

namespace {

/// The client's credential for both CIBA calls (§33.1): client_secret_post, or
/// — for a `tls_client_auth` client — the §6.1 certificate the transport
/// presents, with `client_id` alone in the form. A CIBA client is never public,
/// so a client built with neither is refused before any request.
void add_ciba_client_auth(const Client::Impl& impl, Form& form, const char* operation) {
    const std::string& client_id = require_client_id(impl, operation);
    const bool has_secret =
        impl.oidc_client_secret && !detail::reveal(*impl.oidc_client_secret).empty();
    if (!has_secret && !impl.presents_client_certificate) {
        throw AuthError(std::string(operation) +
                        " requires client authentication: a CIBA client is never public — build "
                        "the client with oidc_client_secret() or a §6.1 client certificate "
                        "(CONTRACT.md §33.1)");
    }
    form.add("client_id", client_id);
    if (has_secret) form.add("client_secret", detail::reveal(*impl.oidc_client_secret));
}

/// The §33.2 authentication-request members the caller set, in wire spelling.
/// `requested_expiry` is the one that differs by form: a string on the plain
/// form, a JSON number inside the signed request.
json ciba_members(const CibaInitiateParams& params) {
    json m = json::object();
    m["scope"] = params.scope;
    m[params.hint.kind() == CibaUserHint::Kind::kLoginHint ? "login_hint" : "id_token_hint"] =
        params.hint.value();
    if (params.binding_message) m["binding_message"] = *params.binding_message;
    if (params.requested_expiry) m["requested_expiry"] = *params.requested_expiry;
    if (params.acr_values) m["acr_values"] = *params.acr_values;
    if (params.resource) m["resource"] = *params.resource;
    if (params.delivery.is_ping()) {
        m["client_notification_token"] = detail::reveal(params.delivery.client_notification_token());
    }
    return m;
}

/// The CIBA Core §7.1.1 signed request: every member inside the JWT, plus `iss`
/// (the client), `aud` (the issuer), `iat` = `nbf` = now, `exp` = now + 300 s
/// and a fresh 128-bit `jti`. Returned wrapped: its members include the
/// notification token (§33.5).
Sensitive<std::string> signed_ciba_request(const CibaInitiateParams& params,
                                           const CibaRequestSigner& signer,
                                           const detail::jose::SigningKey& key,
                                           const std::string& client_id,
                                           const std::string& issuer) {
    json claims = ciba_members(params);
    const std::int64_t now = now_seconds();
    claims["iss"] = client_id;
    claims["aud"] = issuer;
    claims["iat"] = now;
    claims["nbf"] = now;
    claims["exp"] = now + kCibaSignedRequestLifetimeSeconds;
    claims["jti"] = detail::jose::random_hex(16);
    json header{{"alg", detail::jose::alg_name(key.alg())}};
    if (signer.kid()) header["kid"] = *signer.kid();

    std::string jws = detail::jose::b64url_encode(detail::to_body(header)) + "." +
                      detail::jose::b64url_encode(detail::to_body(claims));
    const auto signature = key.sign(jws);
    if (!signature) {
        throw NetworkError("ciba_initiate: the signed request could not be signed", "sign_failure");
    }
    jws += "." + detail::jose::b64url_encode(*signature);
    return Sensitive<std::string>(std::move(jws));
}

/// One CIBA token request (§33.1 `ciba_poll`), and whether a failure is the
/// transient kind §33.7 rule 5 says the await loop survives.
///
/// §16 applies within the call: a transport failure, a 5xx (with or without an
/// `error` member, §34.2 P8), a 408 and a BODILESS 429 are retried; a protocol
/// answer (`authorization_pending`, `slow_down`, `access_denied`, …) never is,
/// and neither is any other 4xx.
struct CibaPollOutcome {
    std::optional<OidcTokenSet> tokens;
    std::exception_ptr error;
    bool transient = false;
};

CibaPollOutcome ciba_poll_once(Client::Impl& impl, const OidcConfiguration& config,
                               const std::string& auth_req_id, const std::string& tenant,
                               const CibaClock* clock = nullptr,
                               std::optional<std::chrono::steady_clock::time_point> deadline =
                                   std::nullopt) {
    Form form;
    form.add("grant_type", kCibaGrantType);
    form.add("auth_req_id", auth_req_id);
    add_ciba_client_auth(impl, form, "ciba_poll");

    HttpRequest req = oauth_form_request(
        impl,
        with_tenant(preferred_token_endpoint(impl, config, alias_of::token),
                    tenant),
        form);

    CibaPollOutcome out;
    const int budget = impl.retry_enabled ? detail::kRetryMaxAttempts : 1;
    req.replayable = budget > 1;  // §34.2 P11
    const auto polled_under = impl.mark();
    for (int attempt = 1;; ++attempt) {
        HttpResponse resp = impl.send_direct(req);
        const std::optional<long> status =
            resp.transport_error.empty() ? std::optional<long>(resp.status) : std::nullopt;
        if (status && *status >= 200 && *status < 300) {
            // §33.7 rule 7: a request is redeemed once. The 200 is consumed here
            // and never re-requested, even if it does not parse.
            out.tokens = parse_token_set(impl, resp.body, config, std::nullopt);
            return out;
        }
        const json j = parse_or_object(resp.body);
        // §33.4 / §33.7 rule 5 (contract 1.59, §34.2 P8): on ciba_poll a 5xx is
        // transient WHATEVER its body — AXIAM's token endpoint answers an internal
        // failure 500 {"error":"server_error"} — so only a sub-500 answer with an
        // `error` member is a protocol answer. That rule prevails over §2's
        // "dispatch on `error` at any status" for this operation only.
        const bool server_error = status && *status >= 500;
        const bool protocol_answer =
            status && !server_error && j.contains("error") && j["error"].is_string() &&
            !j["error"].get<std::string>().empty();
        out.transient = !protocol_answer && detail::retry_should_retry(status);
        if (attempt >= budget || !out.transient) {
            try {
                if (!status) {
                    throw NetworkError("ciba poll failed: " + resp.transport_error,
                                       resp.transport_error);
                }
                if (server_error) {
                    // §2 by status, the body's `error` notwithstanding (§34.2 P3, P8).
                    throw NetworkError(
                        "ciba poll failed (HTTP " + std::to_string(*status) + ")",
                        "http_" + std::to_string(*status));
                }
                raise_grant_error(resp, "ciba poll failed");
            } catch (...) {
                out.error = std::current_exception();
            }
            return out;
        }
        const auto hint = resp.headers.find("Retry-After");
        const auto delay = detail::retry_delay(
            attempt,
            hint == resp.headers.end() ? std::nullopt
                                       : detail::retry_after_from_header(hint->second),
            impl.jitter());
        // §34.2 P10 (C164-36): a retry inside a poll that `ciba_await` makes never waits past
        // the request's deadline, `Retry-After` included. Nothing more is sent: the typed
        // `expired_token` is raised at once. A bare ciba_poll passes no deadline.
        if (clock != nullptr && deadline && clock->now() + delay >= *deadline) {
            out.transient = false;
            out.error = std::make_exception_ptr(OAuthProtocolError(
                "expired_token: the CIBA request expired before it was decided (client-side "
                "deadline from expires_in; CONTRACT.md §34.2 P10)",
                "expired_token", std::nullopt));
            return out;
        }
        impl.sleeper(delay);
        impl.ensure_same_session(polled_under);  // §9 rule 10
        // C164-54: re-check after the sleep (an oversleep must not carry the retry past the deadline).
        if (clock != nullptr && deadline && clock->now() >= *deadline) {
            out.transient = false;
            out.error = std::make_exception_ptr(OAuthProtocolError(
                "expired_token: the CIBA request expired before it was decided (client-side "
                "deadline from expires_in; CONTRACT.md §34.2 P10)",
                "expired_token", std::nullopt));
            return out;
        }
    }
}

/// §33.1 rule 1: `Bearer`, one space, the token — compared in constant time.
/// CRYPTO_memcmp is the comparison; a length mismatch is refused before it,
/// which reveals only the length of a value the caller supplied.
bool ping_token_matches(const std::string& token, const std::string& expected) {
    return !expected.empty() && token.size() == expected.size() &&
           CRYPTO_memcmp(token.data(), expected.data(), expected.size()) == 0;
}

}  // namespace

CibaInitiateResponse Client::ciba_initiate(const CibaInitiateParams& params) {
    p_->ensure_open();
    if (params.delivery.is_ping() && params.delivery.client_notification_token().empty()) {
        throw std::invalid_argument(
            "ciba_initiate: a ping-mode request needs a client_notification_token — without "
            "one AXIAM has nothing to ping with (CONTRACT.md §33.2)");
    }
    Form form;
    add_ciba_client_auth(*p_, form, "ciba_initiate");
    const std::string tenant = require_tenant_uuid(*p_, params.tenant_id, "ciba_initiate");
    const OidcConfiguration config = oidc_discover();
    // §21.3 rule 2: the seventh alias on an mTLS call. Absent at both levels is
    // "this server does not support CIBA" — never a path built by concatenation.
    const std::optional<std::string> endpoint =
        preferred_endpoint(*p_, config, alias_of::backchannel_authentication,
                           config.backchannel_authentication_endpoint,
                           "backchannel_authentication_endpoint");
    if (!endpoint) {
        throw AuthError(
            "the discovery document advertises no backchannel_authentication_endpoint: this "
            "server does not support CIBA (CONTRACT.md §33.1)");
    }

    if (params.signer) {
        // §33.2 signed: client authentication and `request`, nothing else beside it.
        const auto request = signed_ciba_request(params, *params.signer, *params.signer->key_,
                                                 require_client_id(*p_, "ciba_initiate"),
                                                 config.issuer);
        form.add("request", detail::reveal(request));
    } else {
        const json members = ciba_members(params);
        for (auto it = members.begin(); it != members.end(); ++it) {
            form.add(it.key(), it.value().is_string() ? it.value().get<std::string>()
                                                      : it.value().dump());
        }
    }

    HttpRequest req = oauth_form_request(*p_, with_tenant(*endpoint, tenant), form);

    // §33.7 rule 1: NEVER retried — not on a transport error, a 5xx or a 429.
    // Every accepted call stores a request and may notify a person.
    const HttpResponse resp = p_->send_raw(req);
    if (resp.status < 200 || resp.status >= 300) raise_grant_error(resp, "ciba_initiate failed");
    const auto received_at = std::chrono::steady_clock::now();

    const json j = parse_or_object(resp.body);
    const auto auth_req_id = opt_string(j, "auth_req_id");
    const auto expires_in = opt_int(j, "expires_in");
    if (!auth_req_id || !expires_in) {
        throw NetworkError("malformed CibaInitiateResponse", "malformed_body");
    }
    CibaInitiateResponse out;
    out.auth_req_id = Sensitive<std::string>(*auth_req_id);
    out.expires_in = *expires_in;
    const auto interval = opt_int(j, "interval");
    out.interval = (interval && *interval > 0) ? *interval : kCibaDefaultIntervalSeconds;
    out.received_at = received_at;
    return out;
}

OidcTokenSet Client::ciba_poll(const Sensitive<std::string>& auth_req_id,
                               std::optional<std::string> tenant_id) {
    p_->ensure_open();
    if (detail::reveal(auth_req_id).empty()) throw AuthError("ciba_poll requires an auth_req_id");
    Form probe;
    add_ciba_client_auth(*p_, probe, "ciba_poll");
    const std::string tenant = require_tenant_uuid(*p_, tenant_id, "ciba_poll");
    const OidcConfiguration config = oidc_discover();
    CibaPollOutcome outcome = ciba_poll_once(*p_, config, detail::reveal(auth_req_id), tenant);
    if (outcome.error) std::rethrow_exception(outcome.error);
    return std::move(*outcome.tokens);
}

OidcTokenSet Client::ciba_await(const CibaInitiateResponse& initiated,
                                const CibaAwaitOptions& options) {
    p_->ensure_open();
    // A login, logout or close() ends the polling (§9 rule 10).
    const auto polled_under = p_->mark();
    if (detail::reveal(initiated.auth_req_id).empty()) {
        throw AuthError("ciba_await requires an auth_req_id");
    }
    Form probe;
    add_ciba_client_auth(*p_, probe, "ciba_await");
    const std::string tenant = require_tenant_uuid(*p_, options.tenant_id, "ciba_await");
    const OidcConfiguration config = oidc_discover();
    const CibaClock clock = options.clock ? *options.clock : CibaClock::system();

    // `expires_in` is clamped to [0, about 31 years] so the conversion to nanoseconds cannot overflow
    // in either direction (a value <= 0 expires at once, as before)
    const auto deadline = initiated.received_at +
                          std::chrono::seconds(std::clamp<std::int64_t>(initiated.expires_in, 0, 1'000'000'000));
    std::int64_t interval =
        initiated.interval > 0 ? initiated.interval : kCibaDefaultIntervalSeconds;
    for (;;) {
        // §33.7 rule 4, checked BEFORE sleeping: it is the next attempt that must
        // fall inside the deadline (the subtlety device_login() documents).
        if (clock.now() + std::chrono::seconds(interval) >= deadline) {
            throw OAuthProtocolError(
                "expired_token: the CIBA request expired before it was decided (client-side "
                "deadline from expires_in; CONTRACT.md §33.7 rule 4)",
                "expired_token", std::nullopt);
        }
        // Rule 2: the first poll waits too — polling earlier only earns slow_down.
        clock.sleep(std::chrono::seconds(interval));
        p_->ensure_same_session(polled_under);
        // C164-54: re-check after the sleep (an oversleep must not carry the poll past the deadline).
        if (clock.now() >= deadline) {
            throw OAuthProtocolError(
                "expired_token: the CIBA request expired before it was decided (client-side "
                "deadline from expires_in; CONTRACT.md §33.7 rule 4)",
                "expired_token", std::nullopt);
        }
        CibaPollOutcome outcome =
            ciba_poll_once(*p_, config, detail::reveal(initiated.auth_req_id), tenant, &clock,
                           deadline);
        if (outcome.tokens) {
            p_->ensure_same_session(polled_under);
            return std::move(*outcome.tokens);
        }
        // Rule 5: a transport failure, 5xx or bodiless 429 that outlived §16 waits
        // one interval and polls again.
        if (outcome.transient) continue;
        try {
            std::rethrow_exception(outcome.error);
        } catch (const OAuthProtocolError& e) {
            const std::string& code = e.error_code();
            if (code == "authorization_pending" || code == "rate_limit_exceeded") continue;
            // Rule 3: +5 s per slow_down, cumulative, never reset.
            if (code == "slow_down") {
                interval += kCibaSlowDownIncrementSeconds;
                continue;
            }
            // access_denied, expired_token, invalid_grant and anything else the
            // server names: terminal, each with its own code (§33.4).
            throw;
        }
    }
    // Returned, never adopted — the posture of device_login() and
    // login_client_credentials() (§33.1, §14.3 rule 4).
}

Sensitive<std::string> Client::ciba_handle_ping(
    const std::vector<std::pair<std::string, std::string>>& headers, const std::string& body,
    const Sensitive<std::string>& expected_token) const {
    const auto refused = [] {
        return AuthError(
            "ciba ping refused: the Authorization header is not the expected bearer "
            "(CONTRACT.md §33.1)");
    };
    const std::string* authorization = nullptr;
    for (const auto& [name, value] : headers) {
        if (CaseInsensitiveLess::lower(name) != "authorization") continue;
        if (authorization != nullptr) throw refused();  // a second Authorization header
        authorization = &value;
    }
    if (authorization == nullptr) throw refused();
    const auto space = authorization->find(' ');
    if (space == std::string::npos ||
        CaseInsensitiveLess::lower(authorization->substr(0, space)) != "bearer" ||
        !ping_token_matches(authorization->substr(space + 1), detail::reveal(expected_token))) {
        throw refused();
    }

    const json j = json::parse(body, nullptr, false);
    const auto id = j.is_object() ? opt_string(j, "auth_req_id") : std::nullopt;
    if (!id) {
        throw std::invalid_argument(
            "ciba_handle_ping: the ping body is not a JSON object carrying a non-empty "
            "auth_req_id string (CONTRACT.md §33.1)");
    }
    // Any other member is ignored — and never acted on.
    return Sensitive<std::string>(*id);
}

}  // namespace axiam
