#include <openssl/crypto.h>

#include "axiam/client.hpp"
#include "json_safe.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <random>
#include <thread>

#include <nlohmann/json.hpp>

#include "axiam/http_curl.hpp"
#include "axiam/jwks.hpp"
#include "client_impl.hpp"
#include "url_origin.hpp"
#include "jose.hpp"
#include "decision_memo.hpp"
#include "refresh_guard.hpp"
#include "retry.hpp"
#include "uri_text.hpp"
#include "numeric_date.hpp"

namespace axiam {

using json = nlohmann::json;

namespace {

/// Looks like a UUID: 8-4-4-4-12 hex (uri_text.hpp). Builder::with_acting_tenant()
/// and Client::acting_tenant() validate with it before build() constructs anything.
using detail::looks_like_uuid;

/// Case-insensitive UUID equality (CONTRACT 1.52 N5.6 (C-12)). Defined further
/// down, next to looks_like_uuid(); forward-declared for the same reason --
/// Client::acting_tenant() (above the definition) compares a caller's tenant id
/// against reachable_tenant_ids with this, not a bare string ==.
bool same_uuid(const std::string& a, const std::string& b);

/// Extract a cookie's value from a `Set-Cookie` header value list (each entry
/// is "name=value; attr; attr"). Returns nullopt if the cookie is absent.
std::optional<std::string> cookie_value(const std::vector<std::string>& set_cookies,
                                        const std::string& name) {
    const std::string prefix = name + "=";
    for (const auto& sc : set_cookies) {
        if (sc.rfind(prefix, 0) == 0) {
            std::string rest = sc.substr(prefix.size());
            const auto semi = rest.find(';');
            return semi == std::string::npos ? rest : rest.substr(0, semi);
        }
    }
    return std::nullopt;
}

/// Decode a claim string out of a compact JWT WITHOUT verifying its signature.
/// Used only to recover the tenant_id/org_id the client must echo in the
/// refresh body (the server re-derives and re-validates the authoritative
/// org_id, so this carries no trust weight). Returns nullopt when the token is
/// malformed or the claim is absent/not a string.
std::optional<std::string> jwt_claim(const std::string& jwt, const std::string& claim) {
    const auto dot1 = jwt.find('.');
    if (dot1 == std::string::npos) return std::nullopt;
    const auto dot2 = jwt.find('.', dot1 + 1);
    if (dot2 == std::string::npos) return std::nullopt;
    const auto payload = detail::jose::decode_b64url(jwt.substr(dot1 + 1, dot2 - dot1 - 1));
    if (!payload) return std::nullopt;
    auto j = json::parse(*payload, nullptr, false);
    if (j.is_discarded() || !j.contains(claim) || !j[claim].is_string()) return std::nullopt;
    return j[claim].get<std::string>();
}

/// A UMA resource id goes into the path: refused before discovery, so nothing is sent.
void require_resource_id(const char* operation, const std::string& id) {
    if (!detail::is_uuid(id)) {
        throw std::invalid_argument(std::string(operation) + ": the resource id must be a UUID");
    }
}

/// §11.2 rule 15: the server evaluates nothing above these, so neither is sent.
constexpr std::size_t kMaxBatchItems = 100;
constexpr std::size_t kMaxNameBytes = 256;

void require_name_limit(const std::string& action, const std::optional<std::string>& scope) {
    if (action.size() > kMaxNameBytes || (scope && scope->size() > kMaxNameBytes)) {
        throw NetworkError("validation: an action or scope is longer than 256 bytes",
                           "validation_error");
    }
}

}  // namespace


namespace detail {
std::optional<std::string> access_claim(const HttpResponse& resp, const char* claim) {
    const auto access = cookie_value(resp.set_cookies, "axiam_access");
    if (!access) return std::nullopt;
    return jwt_claim(*access, claim);
}
}  // namespace detail

std::shared_ptr<detail::Session> Client::Impl::make_session(
    const std::shared_ptr<detail::Session>& from) {
    auto made = std::make_shared<detail::Session>();
    if (auto transport_of_cookies = curl.lock()) {
        made->jar = transport_of_cookies->make_cookie_jar(from ? from->jar : nullptr);
    }
    return made;
}

// ------------------------- Builder -------------------------

Client::Builder Client::builder() { return Builder{}; }

Client::Builder& Client::Builder::base_url(std::string url) {
    while (!url.empty() && url.back() == '/') url.pop_back();
    base_url_ = std::move(url);
    return *this;
}
Client::Builder& Client::Builder::tenant_slug(std::string slug) {
    tenant_slug_ = std::move(slug);
    return *this;
}
Client::Builder& Client::Builder::tenant_id(std::string id) {
    tenant_id_ = std::move(id);
    return *this;
}
Client::Builder& Client::Builder::oidc_client_id(std::string id) {
    oidc_client_id_ = std::move(id);
    return *this;
}
Client::Builder& Client::Builder::oidc_client_secret(std::string secret) {
    // An empty secret is UNSET, not a secret whose value is "": a public client
    // must send no `client_secret` field at all (§12.1's absent-optional rule),
    // and an empty one would authenticate as a confidential client with a blank
    // password.
    if (!secret.empty()) oidc_client_secret_ = std::move(secret);
    return *this;
}
Client::Builder& Client::Builder::oidc_discovery_ttl(std::chrono::seconds ttl) {
    oidc_discovery_ttl_ = ttl;
    return *this;
}
Client::Builder& Client::Builder::prefer_strongest_kex(bool enabled) {
    prefer_strongest_kex_ = enabled;
    return *this;
}

Client::Builder& Client::Builder::oidc_clock_skew(std::chrono::seconds skew) {
    oidc_clock_skew_ = skew;
    return *this;
}

Client::Builder& Client::Builder::retry_enabled(bool enabled) {
    retry_enabled_ = enabled;
    return *this;
}
Client::Builder& Client::Builder::decision_memo_ttl(std::chrono::milliseconds ttl) {
    decision_memo_ttl_ = ttl;
    return *this;
}
Client::Builder& Client::Builder::telemetry_hook(TelemetryHook hook) {
    telemetry_hook_ = std::move(hook);
    return *this;
}
Client::Builder& Client::Builder::org_slug(std::string slug) {
    org_slug_ = std::move(slug);
    return *this;
}
Client::Builder& Client::Builder::org_id(std::string id) {
    org_id_ = std::move(id);
    return *this;
}
Client::Builder& Client::Builder::with_custom_ca(std::string ca_pem) {
    if (ca_pem.find("-----BEGIN") == std::string::npos) {
        throw std::invalid_argument("with_custom_ca: expected PEM-encoded certificate");
    }
    custom_ca_pem_ = std::move(ca_pem);
    return *this;
}
Client::Builder& Client::Builder::with_client_cert(std::string cert_pem, std::string key_pem) {
    if (cert_pem.find("-----BEGIN") == std::string::npos ||
        key_pem.find("-----BEGIN") == std::string::npos) {
        throw std::invalid_argument("with_client_cert: expected PEM cert chain and PEM private key");
    }
    client_cert_pem_ = std::move(cert_pem);
    client_key_pem_ = std::move(key_pem);
    return *this;
}
Client::Builder& Client::Builder::with_acting_tenant(std::string tenant_id) {
    // §5.2 rule 1: the server parses X-Axiam-Tenant as a UUID and silently
    // ignores a value that does not, acting on the caller's own tenant instead
    // -- a slug here would report success about the wrong tenant. Refused here
    // rather than deferred to build(), so the mistake surfaces at the call
    // site that made it.
    if (!looks_like_uuid(tenant_id)) {
        throw std::invalid_argument(
            "with_acting_tenant: \"" + tenant_id +
            "\" is not a UUID (CONTRACT.md §5.2 rule 1) — the server silently ignores a "
            "value that does not parse and acts on the caller's own tenant instead");
    }
    acting_tenant_id_ = std::move(tenant_id);
    return *this;
}
Client::Builder& Client::Builder::connect_timeout(std::chrono::milliseconds ms) {
    connect_timeout_ = ms;
    return *this;
}
Client::Builder& Client::Builder::request_timeout(std::chrono::milliseconds ms) {
    request_timeout_ = ms;
    return *this;
}
Client::Builder& Client::Builder::max_concurrent_requests(unsigned n) {
    max_concurrent_requests_ = n == 0 ? 1u : n;
    return *this;
}
Client::Builder& Client::Builder::transport(Transport t) {
    transport_ = std::move(t);
    return *this;
}

namespace {
/// An engaged optional holding only whitespace is not an identifier (§5.2.1
/// rule 2). Disengaged is fine — that is what "not named" looks like, and the
/// server reads it as the organization's own scope.
bool is_blank(const std::optional<std::string>& v) {
    if (!v.has_value()) return false;
    return v->find_first_not_of(" \t\r\n") == std::string::npos;
}
}  // namespace

Client Client::Builder::build() {
    if (base_url_.empty()) {
        throw std::invalid_argument("AxiamClient: base_url is required");
    }
    // §6 / SEC-073: no plaintext transport (loopback dev exception).
    detail::require_https(base_url_, "AxiamClient: base_url");
    // §5: tenant context is non-optional. No default tenant.
    if (!tenant_slug_.has_value() && !tenant_id_.has_value()) {
        throw AuthError("AxiamClient: tenant_slug or tenant_id is required (no default tenant)");
    }
    // §5.2.1 rule 2: an engaged optional holding "" satisfies has_value() and is
    // not a tenant. Nothing can carry an empty slug, so `tenant_slug: ""` on the
    // wire resolves nothing — and on /auth/opaque/login/start it fails on the
    // workspace *before* the tenant's OPAQUE mode is read, so the 404 that means
    // "OPAQUE is not offered here" never arrives and this SDK has no fallback to
    // take. Sign-in then fails even against a tenant with OPAQUE disabled, and
    // the server answers "invalid credentials", which sends a user off to reset
    // a password that works.
    //
    // An organization-level principal names the organization's reserved tenant
    // instead; its slug is "organization" in every deployment (§5.2.1).
    if (is_blank(tenant_slug_)) {
        throw AuthError(
            "AxiamClient: tenant_slug must not be blank — there is no default tenant; to sign in "
            "an organization-level principal, name the organization's reserved tenant, whose slug "
            "is \"organization\" (§5, §5.2.1)");
    }
    if (is_blank(tenant_id_)) {
        throw AuthError("AxiamClient: tenant_id must not be blank (§5, §5.2.1)");
    }
    if (is_blank(org_slug_)) {
        throw AuthError(
            "AxiamClient: org_slug must not be blank — omit it entirely, or name the organization "
            "(§5.1, §5.2.1)");
    }

    auto impl = std::make_shared<Client::Impl>();
    impl->base_url = base_url_;
    impl->tenant_slug = tenant_slug_;
    impl->tenant_id = tenant_id_;
    impl->org_slug = org_slug_;
    impl->org_id = org_id_;
    impl->tenant_header = tenant_id_.value_or(tenant_slug_.value_or(""));
    impl->acting_tenant_id = acting_tenant_id_;  // §5.2 rule 1, already UUID-validated

    if (transport_) {
        impl->transport = transport_;
    } else {
        TlsConfig tls;
        tls.custom_ca_pem = custom_ca_pem_;
        tls.client_cert_pem = client_cert_pem_;
        tls.client_key_pem = Sensitive<std::string>(client_key_pem_);
        tls.connect_timeout_ms = static_cast<long>(connect_timeout_.count());
        tls.request_timeout_ms = static_cast<long>(request_timeout_.count());
        tls.max_concurrent_requests = max_concurrent_requests_;
        tls.prefer_strongest_kex = prefer_strongest_kex_;
        // make_transport()'s shape, kept open here so the client holds a weak
        // reference for the §6.2 diagnostics (see Client::Impl::curl).
        auto curl = std::make_shared<CurlTransport>(std::move(tls));
        impl->curl = curl;
        impl->current->jar = curl->make_cookie_jar();
        impl->bundled_transport = true;
        impl->transport = [curl](const HttpRequest& req) -> HttpResponse {
            return curl->perform(req);
        };
    }
    // §6.1 is all-or-nothing: with_client_cert refuses a half-configured pair,
    // so either half implies both. Recorded independently of the transport so a
    // test that injects a fake transport still exercises §21.3 rule 2.
    impl->presents_client_certificate = !client_cert_pem_.empty();

    impl->jwks_verifier = std::make_unique<JwksVerifier>(impl->transport, impl->base_url);

    impl->oidc_client_id = oidc_client_id_;                                 // §12
    if (oidc_client_secret_) {
        impl->oidc_client_secret = Sensitive<std::string>(*oidc_client_secret_);
    }
    // §12.3 rule 6: 5 minutes is a FLOOR — a smaller request is raised, not
    // refused. §12.4 rule 5: 60 seconds is a CEILING — a larger request is
    // clamped DOWN rather than rejected, because an operator who asked for five
    // minutes should get a working client with a conformant window, not a
    // construction failure they will route around by disabling something.
    impl->oidc_discovery_ttl =
        std::max(oidc_discovery_ttl_, std::chrono::seconds(kOidcDiscoveryTtlFloorSeconds));
    impl->oidc_clock_skew =
        std::clamp(oidc_clock_skew_, std::chrono::seconds(0),
                   std::chrono::seconds(kOidcMaxClockSkewSeconds));

    impl->retry_enabled = retry_enabled_;                                   // §16
    impl->memo = std::make_unique<detail::DecisionMemo>(decision_memo_ttl_);  // §17
    impl->telemetry = telemetry_hook_;                                      // §19

    // §19.2 rule 6: a setting we lowered is reported, not swallowed. An operator
    // who set a 60-second memo TTL believes their staleness bound is 60 seconds;
    // it is five, and without this nothing anywhere says so. Nothing is emitted
    // when the request was already inside the limit — an event that fires when
    // nothing happened trains its reader to ignore it. The memo TTL is the only
    // clamped setting here: §16.1's table is not configurable, only switchable.
    if (decision_memo_ttl_ > std::chrono::milliseconds{0} &&
        decision_memo_ttl_ != impl->memo->effective_ttl()) {
        impl->emit(ConfigClampedEvent{
            "decision_memo_ttl", std::to_string(decision_memo_ttl_.count()) + "ms",
            std::to_string(impl->memo->effective_ttl().count()) + "ms", "\u00a717.1 rule 2"});
    }

    return Client(std::move(impl));
}

// ------------------------- Client -------------------------

Client::Client(std::shared_ptr<Impl> impl) : p_(std::move(impl)) {}

namespace detail {
/// A string member, or `std::nullopt` when absent or not a string.
std::optional<std::string> opt_str(const json& u, const char* key) {
    if (u.contains(key) && u[key].is_string()) return u[key].get<std::string>();
    return std::nullopt;
}

/// CONTRACT.md §5.2.2 / §5.2.3: where this principal LIVES and how far it reaches.
///
/// Two rules are applied here rather than left to the caller, because both are easy to
/// lose and each is the whole point of its field:
///
/// - An absent `principal_tenant_id` means EQUAL to the acting tenant, not unknown. A
///   server older than contract 1.34 omits it and cannot switch the acting tenant
///   either, so `tenant_id` is not a guess there — it is the only value the field could
///   have had.
/// - An empty `reachable_tenant_ids` stays disengaged. A zero-length list would read as
///   "reaches nothing", the exact opposite of what an omitted field means.
///
/// Shared by the login path and by mfa_setup_confirm, which §25.2 rule 2 makes the
/// completion of a login: a principal established there carries the same scope.
void read_principal_scope(const json& u, UserInfo& info) {
    info.principal_tenant_id =
        opt_str(u, "principal_tenant_id").value_or(info.tenant_id);
    info.principal_tenant_slug = opt_str(u, "principal_tenant_slug");
    info.org_id = opt_str(u, "org_id");
    if (u.contains("reachable_tenant_ids") && u["reachable_tenant_ids"].is_array()) {
        std::vector<std::string> ids;
        for (const auto& entry : u["reachable_tenant_ids"]) {
            if (entry.is_string()) ids.push_back(entry.get<std::string>());
        }
        if (!ids.empty()) info.reachable_tenant_ids = std::move(ids);
    }
}

UserInfo parse_user(const json& u) {
    UserInfo info;
    info.id = detail::str_or(u, "id");
    info.username = detail::str_or(u, "username");
    info.email = detail::str_or(u, "email");
    info.tenant_id = detail::str_or(u, "tenant_id");
    if (u.contains("org_slug") && u["org_slug"].is_string())
        info.org_slug = u["org_slug"].get<std::string>();
    if (u.contains("tenant_slug") && u["tenant_slug"].is_string())
        info.tenant_slug = u["tenant_slug"].get<std::string>();
    // §5.2: derived from the server's own answer, never asserted by the caller and never
    // sent. Anything but the JSON literal `true` -- absent included -- means false, which
    // is what a server older than contract 1.31 answers and the safe direction in both
    // cases: the application then offers no cross-tenant action.
    info.organization_level = u.contains("organization_level") &&
                              u["organization_level"].is_boolean() &&
                              u["organization_level"].get<bool>();
    read_principal_scope(u, info);
    return info;
}
}  // namespace detail

namespace {
using detail::parse_user;

AccessDecision parse_decision(const json& d) {
    AccessDecision dec;
    dec.allowed = detail::bool_or(d, "allowed");  // anything else denies
    if (d.contains("reason") && d["reason"].is_string()) dec.reason = d["reason"].get<std::string>();
    // §11 rule 9. Copied verbatim, with no validation against the three known
    // codes: an unrecognised code must reach the caller, and a server that omits
    // the field (or sends null) must read as absent rather than as an error.
    if (d.contains("reason_code") && d["reason_code"].is_string())
        dec.reason_code = d["reason_code"].get<std::string>();
    return dec;
}

// The §1 MFA branch shared by login() and login_opaque(): a 202, or a body saying
// `mfa_required`, stops short of a session and carries the challenge instead.
// Returns false, leaving `result` untouched, when the answer is not that branch.
bool read_mfa_challenge(const HttpResponse& resp, const json& j, LoginResult& result) {
    if (resp.status != 202 && (j.is_discarded() || !detail::bool_or(j, "mfa_required"))) return false;
    result.mfa_required = true;
    if (!j.is_discarded()) {
        result.challenge_token = Sensitive<std::string>(detail::str_or(j, "challenge_token"));
        if (j.contains("available_methods") && j["available_methods"].is_array()) {
            for (const auto& m : j["available_methods"]) {
                if (m.is_string()) result.available_methods.push_back(m.get<std::string>());
            }
        }
    }
    return true;
}

/// §25.2 rule 1: the tenant requires MFA and this account has none, so the sign-in
/// stopped short of a session. The setup token IS the credential for mfa_setup_enroll /
/// mfa_setup_confirm.
bool read_mfa_setup(const HttpResponse& resp, const json& j, LoginResult& result) {
    if (resp.status != 403 || j.is_discarded() || !j.is_object() ||
        !detail::bool_or(j, "mfa_setup_required")) {
        return false;
    }
    result.mfa_setup_required = true;
    result.setup_token = Sensitive<std::string>(detail::str_or(j, "setup_token"));
    return true;
}

}  // namespace

namespace {

/// login(), and login_opaque()'s fallback, under the sign-in that has already started: a
/// logout during the OPAQUE exchange also overtakes the fallback.
LoginResult password_login(Client::Impl& impl, const Client::Impl::SignIn& sign_in,
                           const std::string& username_or_email, const std::string& password) {
    json body;
    body["username_or_email"] = username_or_email;
    body["password"] = password;
    if (impl.tenant_slug) body["tenant_slug"] = *impl.tenant_slug;
    if (impl.tenant_id) body["tenant_id"] = *impl.tenant_id;
    if (impl.org_slug) body["org_slug"] = *impl.org_slug;
    if (impl.org_id) body["org_id"] = *impl.org_id;

    // send_raw rather than execute(): §25.2 rule 1 gives the 403 from this
    // endpoint a specific, non-error meaning when its body says
    // `mfa_setup_required`, and execute()'s raise_for_status would collapse it
    // into an AuthzError with the body discarded — leaving the caller with a
    // generic denial and no setup token to act on. Every other status still goes
    // through the same mapping, below.
    HttpResponse resp = impl.send_sign_in(sign_in, "/api/v1/auth/login", detail::to_body(body));
    impl.ensure_still_wanted(sign_in);
    auto j = json::parse(resp.body, nullptr, false);

    LoginResult result;
    if (read_mfa_setup(resp, j, result)) return result;
    if (resp.status < 200 || resp.status >= 300) Client::Impl::raise_for_status(resp);

    if (read_mfa_challenge(resp, j, result)) return result;

    detail::adopt_completed_session(impl, sign_in, resp, result);
    return result;
}

}  // namespace

LoginResult Client::login(const std::string& username_or_email, const std::string& password) {
    p_->ensure_open();
    // §17.1 rule 9: cleared on the CALLER'S INTENT to change credentials, not on
    // the server's answer. Entries are keyed by subject rather than session, so a
    // login that failed still means this caller is done with the principal whose
    // decisions are cached.
    if (p_->memo) p_->memo->clear();
    return password_login(*p_, p_->begin_sign_in(), username_or_email, password);
}

// ---------------------------------------------------------------------------
// §23 Secure Remote Password
// ---------------------------------------------------------------------------

namespace {

std::string json_str(const json& j, const char* name) {
    return (!j.is_discarded() && j.contains(name) && j[name].is_string())
               ? j[name].get<std::string>()
               : std::string{};
}

/// Reads an optional unsigned cost.
///
/// The `optional` is the point: a field that does not apply to the named
/// function is ABSENT, not zero (§23.4 rule 5), and reading a missing
/// `memory_kib` as `0` would stretch at the wrong cost and fail against a
/// record that is perfectly good.
std::optional<unsigned> json_cost(const json& j, const char* name) {
    if (j.is_discarded() || !j.contains(name) || !j[name].is_number_unsigned()) {
        return std::nullopt;
    }
    return j[name].get<unsigned>();
}

/// The key-stretching function and cost the server named for THIS exchange.
///
/// Never cached across exchanges and never defaulted locally (§23.4 rule 2): a
/// credential enrolled under one cost keeps working after a tenant raises its
/// policy, so a client that guessed would derive a different randomized
/// password and report "invalid password" for one that is entirely correct.
OpaqueKsfParams read_ksf(const json& j) {
    OpaqueKsfParams ksf;
    ksf.ksf = json_str(j, "ksf");
    ksf.memory_kib = json_cost(j, "memory_kib");
    ksf.iterations = json_cost(j, "iterations");
    ksf.parallelism = json_cost(j, "parallelism");
    ksf.log_n = json_cost(j, "log_n");
    ksf.r = json_cost(j, "r");
    ksf.p = json_cost(j, "p");
    return ksf;
}

/// The wire value of `opaque_mode` that makes a failed exchange non-final
/// (§23.6). Every other value, and no value at all, is final.
constexpr const char* kOpaqueModeOptional = "optional";

/// The `POST /api/v1/auth/opaque/login/start` response (§23.5), in the terms the
/// login path needs it.
///
/// `mode` carries the tenant's `opaque_mode` — `"optional"` or `"required"`,
/// never `"disabled"` (that path answers 404). It is a `std::optional` because
/// a server older than contract 1.29 does not send the field at all, and
/// absence is not the same as any value it could send: §23.4 rule 7 treats
/// absence as `required`, so an old server never draws a plaintext retry out of
/// this SDK.
///
/// It is **not** downgrade protection, and this SDK must not present it as
/// such: a hostile server that wanted the plaintext could answer `404` and get
/// the fallback whatever it puts here. What closes that is `required` itself,
/// server-side, by refusing `/auth/login` before examining any credential.
struct OpaqueLoginStart {
    std::string opaque_session;  ///< The handle to echo back verbatim.
    std::string ke2;             ///< The hex `KE2`.
    OpaqueKsfParams ksf;         ///< The cost named for THIS exchange.
    std::optional<std::string> mode;  ///< The tenant's `opaque_mode`, if reported.
};

/// Takes the string member `name` out of `body` and wipes it.
void wipe_member(json& body, const char* name) {
    const Sensitive<std::string> spent(std::move(body[name].get_ref<std::string&>()));
}

/// One `*/start` round trip, shared by both OPAQUE paths so the meaning of a
/// failure cannot drift between them.
///
/// `what` names the endpoint in the malformed-response message only. The protocol message in
/// `body` is derived from the password: it is taken out of `body` and wiped, as is the
/// serialized request (§23.4 rule 8). The transport's own copy is not reached.
/// With `own_id`, `body` names an id of `session` and is sent under that session only.
json opaque_start(Client::Impl& impl, const std::shared_ptr<detail::Session>& session,
                  const char* path, json& body, const char* what, bool own_id = false) {
    // send_raw rather than execute(): §23.5 gives 404 a specific, non-error
    // meaning on these endpoints ("this tenant has OPAQUE disabled"), and
    // execute()'s raise_for_status would collapse it into the same NetworkError
    // every other 4xx produces.
    const Sensitive<std::string> wire(detail::to_body(body));
    for (const char* name : {"ke1", "registration_request"}) {
        if (body.contains(name)) wipe_member(body, name);
    }
    HttpResponse resp = own_id ? impl.send_of_session(session, path, wire.expose())
                               : impl.send_in(session, "POST", path, wire.expose());
    if (resp.status == 404) {
        // A property of the tenant, not of the user, and not a credential
        // failure — so a caller can fall back to login() without mistaking it
        // for a bad password.
        throw NetworkError(
            "OPAQUE: this tenant does not offer OPAQUE (opaque_mode is disabled); "
            "use login() instead",
            "opaque_disabled");
    }
    if (resp.status < 200 || resp.status >= 300) Client::Impl::raise_for_status(resp);

    json parsed = json::parse(resp.body, nullptr, false);
    if (parsed.is_discarded()) {
        throw NetworkError(std::string("OPAQUE: the ") + what +
                               " response was not the shape §23 defines",
                           "opaque_malformed");
    }
    return parsed;
}

/// Parses a `login/start` body. A field the server omitted stays absent rather
/// than becoming an empty string — `mode` in particular, where "" and "absent"
/// would both read as "not optional" today but only one of them stays correct
/// if a later contract gives the field another value.
OpaqueLoginStart read_login_start(const json& j) {
    OpaqueLoginStart out;
    out.opaque_session = json_str(j, "opaque_session");
    out.ke2 = json_str(j, "ke2");
    out.ksf = read_ksf(j);
    if (!j.is_discarded() && j.contains("mode") && j["mode"].is_string()) {
        out.mode = j["mode"].get<std::string>();
    }
    return out;
}

/// The tenant/org resolution every login-shaped body shares, so the OPAQUE and
/// password paths cannot drift.
void add_scope_fields(const Client::Impl& impl, json& body) {
    if (impl.tenant_slug) body["tenant_slug"] = *impl.tenant_slug;
    if (impl.tenant_id) body["tenant_id"] = *impl.tenant_id;
    if (impl.org_slug) body["org_slug"] = *impl.org_slug;
    if (impl.org_id) body["org_id"] = *impl.org_id;
}

}  // namespace

LoginResult Client::login_opaque(const std::string& username_or_email,
                                 const std::string& password) {
    p_->ensure_open();
    if (p_->memo) p_->memo->clear();  // §17.1 rule 9
    const Impl::SignIn sign_in = p_->begin_sign_in();

    // The exchange's destructor releases the native handle on every path where
    // finish() did not spend it -- a refused KSF, a malformed response, a
    // non-200 start. Without that a misconfigured tenant leaks once per login
    // attempt.
    opaque::LoginExchange exchange = opaque::start_login(password);

    json body;
    body["username_or_email"] = username_or_email;
    // Note what is absent: `password`. Not sending it is the entire point of
    // the exchange, and a field that does not exist cannot be added back by
    // accident.
    body["ke1"] = exchange.ke1();
    add_scope_fields(*p_, body);

    const OpaqueLoginStart started = read_login_start(
        opaque_start(*p_, sign_in.session, "/api/v1/auth/opaque/login/start", body,
                     "login/start"));

    if (started.ke2.empty()) {
        throw NetworkError("OPAQUE: login/start returned no `ke2`", "opaque_malformed");
    }

    // §23.4 rule 7. A KE2 that does not open ends the exchange: nothing goes to
    // login/finish, and the exchange's own destructor clears what it holds. What
    // happens next depends on the tenant's mode and ONLY on that.
    std::string ke3;
    bool retry_over_password_login = false;
    try {
        ke3 = exchange.finish(password, started.ke2, started.ksf);
    } catch (const AuthError&) {
        // `optional` is the mid-migration state: every account has no record the
        // moment an operator enables OPAQUE and acquires one only as it next
        // sets a password, so a failed exchange there is the ordinary case and
        // treating it as final would lock out the whole tenant. Anything else —
        // `required`, an unrecognised value, or no `mode` at all from a server
        // older than the field — is final, and retrying would put a plaintext
        // password on the wire for an endpoint that answers 403 to everyone.
        if (!(started.mode && *started.mode == kOpaqueModeOptional)) throw;
        retry_over_password_login = true;
    }
    // Outside the handler, so the fallback does not run with an in-flight
    // exception and its own failure reaches the caller as itself.
    if (retry_over_password_login) {
        // login() rather than a second hand-rolled request: the fallback must be
        // the SAME login, MFA branches, session adoption and error mapping the
        // caller would have got from login() directly.
        return password_login(*p_, sign_in, username_or_email, password);
    }

    json finish_body;
    finish_body["opaque_session"] = started.opaque_session;
    finish_body["ke3"] = std::move(ke3);
    const Sensitive<std::string> wire(detail::to_body(finish_body));
    wipe_member(finish_body, "ke3");

    HttpResponse resp = p_->send_sign_in(sign_in, "/api/v1/auth/opaque/login/finish", wire.expose());
    p_->ensure_still_wanted(sign_in);
    auto j = json::parse(resp.body, nullptr, false);
    // §23.2: the same 200/202/403 result as login().
    LoginResult result;
    if (read_mfa_setup(resp, j, result)) return result;
    if (resp.status < 200 || resp.status >= 300) Client::Impl::raise_for_status(resp);

    // Identical adoption to login(): the union is the same, so the session
    // state, the cached user and the MFA branches are too. An application must
    // be able to keep one result handler when a tenant moves to OPAQUE, which
    // it cannot if a branch is missing here.
    if (read_mfa_challenge(resp, j, result)) return result;

    detail::adopt_completed_session(*p_, sign_in, resp, result);
    return result;
}

namespace {
/// The shared body of the two enrolments. `own_tenant_id` is the principal's tenant of `session`;
/// both are empty for the ordinary case.
OpaqueEnrollment enroll(Client::Impl& impl, const std::string& password,
                        const std::shared_ptr<detail::Session>& session = nullptr,
                        const std::optional<std::string>& own_tenant_id = std::nullopt) {
    impl.ensure_open();

    opaque::RegistrationExchange exchange = opaque::start_registration(password);

    json body;
    // This one names no account at all — not even a username. A record binds to
    // a credential identifier the SERVER chooses, which is why a later rename
    // cannot invalidate a credential, and why the SRP enrolment's `identity`
    // argument has no successor.
    body["registration_request"] = exchange.request();
    if (own_tenant_id) {
        // §5.2.2 rule 2: name the principal tenant by id and send NO tenant_slug. A
        // slug naming the acting tenant would out-vote the id server-side, which is
        // the exact confusion this overload exists to avoid. The organization fields
        // still apply — they identify the organization, not the tenant.
        body["tenant_id"] = *own_tenant_id;
        if (impl.org_slug) body["org_slug"] = *impl.org_slug;
        if (impl.org_id) body["org_id"] = *impl.org_id;
    } else {
        add_scope_fields(impl, body);
    }

    const json started =
        opaque_start(impl, session ? session : impl.current_session(),
                     "/api/v1/auth/opaque/register/start", body, "register/start",
                     session != nullptr);

    const std::string response = json_str(started, "registration_response");
    if (response.empty()) {
        throw NetworkError("OPAQUE: register/start returned no `registration_response`",
                           "opaque_malformed");
    }

    OpaqueEnrollment out;
    out.registration_record = exchange.finish(password, response, read_ksf(started));
    out.opaque_session = json_str(started, "opaque_session");
    return out;
}
}  // namespace

OpaqueEnrollment Client::opaque_enrollment(const std::string& password) {
    return enroll(*p_, password);
}

OpaqueEnrollment Client::opaque_enrollment_for_self(const std::string& password) {
    std::optional<std::string> principal;
    std::shared_ptr<detail::Session> session;
    {
        std::lock_guard<std::mutex> lock(p_->state_mtx);
        principal = p_->principal_tenant_id;
        session = p_->current;
    }
    if (detail::scope_id_hook()) detail::scope_id_hook()();
    if (!principal) {
        // §5.2.2 rule 2: there is nothing to seal against before a login, and falling
        // back to the acting tenant is exactly the bug this overload exists to prevent.
        throw NetworkError(
            "OPAQUE: no principal tenant is known yet — sign in before building a "
            "registration record for your own password",
            "opaque_no_principal_tenant");
    }
    return enroll(*p_, password, session, principal);
}

bool Client::opaque_available() const { return opaque::available(); }

LoginResult Client::verify_mfa(const Sensitive<std::string>& challenge_token,
                               const std::string& totp_code) {
    return verify_mfa(detail::reveal(challenge_token), totp_code);
}

LoginResult Client::verify_mfa(const std::string& challenge_token, const std::string& totp_code) {
    p_->ensure_open();
    if (p_->memo) p_->memo->clear();  // §17.1 rule 9
    const Impl::SignIn sign_in = p_->begin_sign_in();
    json body;
    body["challenge_token"] = challenge_token;
    body["totp_code"] = totp_code;
    HttpResponse resp = p_->send_in(sign_in.session, "POST", "/api/v1/auth/mfa/verify",
                                    detail::to_body(body));
    p_->ensure_still_wanted(sign_in);
    if (resp.status < 200 || resp.status >= 300) Client::Impl::raise_for_status(resp);
    LoginResult result;
    detail::adopt_completed_session(*p_, sign_in, resp, result);
    return result;
}

TokenPair Client::refresh() {
    p_->ensure_open();
    p_->ensure_not_logged_out();
    return p_->do_single_flight_refresh(p_->current_session());
}

void Client::logout() {
    p_->ensure_open();
    if (p_->memo) p_->memo->clear();  // §17.1 rule 9, before the wire

    // §9 rule 9: the local credentials are detached and gone before anything is sent. The
    // new jar is empty: nothing is carried over, the federation binding cookie included.
    const std::shared_ptr<detail::Session> fresh = p_->make_session(nullptr);
    std::shared_ptr<detail::Session> old;
    std::optional<std::string> tenant;
    std::optional<std::string> org;
    bool refreshable = false;
    bool in_flight = false;
    std::uint64_t signed_in_at = 0;
    {
        std::lock_guard<std::mutex> lock(p_->state_mtx);
        old = p_->current;
        signed_in_at = p_->adopted;
        in_flight = old->refreshing;
        // A client that held no session keeps whatever else it authenticates with.
        const bool held = p_->signed_in || p_->session || p_->device_session;
        refreshable = held && old->device_access_token.empty();
        tenant = p_->resolved_tenant_id;
        org = p_->resolved_org_id;
        p_->current = fresh;
        ++p_->ends;
        p_->session = false;
        // C-12 N4.4: "logout clears it" — the device credential goes too.
        p_->release_device_credential_locked();
        p_->signed_in = false;
        p_->logged_out = held;
        // §5.2 rule 1: this client no longer holds a login result to gate
        // acting_tenant() on -- reset to "unknown", not to "not organization-level".
        // A later acting_tenant() call sends the header and lets the server decide,
        // same as a client that never logged in at all.
        p_->record_identity_locked(std::nullopt, std::nullopt, std::nullopt);
        if (p_->memo) p_->memo->clear();
    }
    if (detail::session_detached_hook()) detail::session_detached_hook()();

    // §6.1 rule 11: a device token names no session, and the server refuses it here.
    // Discarding it is all there is to do.
    if (!old->device_access_token.empty()) return;

    // A refresh of this session on the wire is waited for: what it rotated is what the
    // logout sends, and its single-use token is not presented a second time.
    const std::lock_guard<std::mutex> wire(old->wire);
    using Refresh = detail::Session::Refresh;
    // A refused refresh in flight is a failed one like any other: it does not prove that the
    // session is over.
    const bool failed = in_flight && (old->last_refresh == Refresh::kRefused ||
                                      old->last_refresh == Refresh::kFailed);

    // A transport of the application's own holds one cookie store for every session, so
    // once a newer sign-in is in place a request of this logout would carry that one's
    // cookies: nothing further is sent.
    const auto ensure_not_replaced_locked = [&] {
        if (!old->jar && p_->adopted != signed_in_at) {
            throw AuthError(
                "logout: a newer sign-in replaced the cookies in the application's transport; "
                "the server was not asked to end the earlier session");
        }
    };
    const auto send_logout = [&] {
        {
            std::lock_guard<std::mutex> lock(p_->state_mtx);
            ensure_not_replaced_locked();
        }
        return p_->send_in(old, "POST", "/api/v1/auth/logout", "{}");
    };
    // One refresh with the detached credentials, for this logout only. Throws when it is
    // refused (401 too).
    const auto refresh_once = [&] {
        HttpRequest req;
        {
            std::lock_guard<std::mutex> lock(p_->state_mtx);
            ensure_not_replaced_locked();
            req = p_->build_refresh_locked(*old, tenant, org);
        }
        p_->refresh_count.fetch_add(1);
        const HttpResponse resp = p_->send_raw(req, old.get());
        if (resp.status < 200 || resp.status >= 300) Client::Impl::raise_for_status(resp);
    };

    bool refreshed = false;
    const auto jar_of = p_->curl.lock();
    const auto holds = [&](const char* name) {
        return jar_of && old->jar && jar_of->has_cookie(old->jar, name);
    };
    // Only the bundled jar can say that the access cookie has expired; with a transport of
    // the application's own the 401 below says it.
    if (refreshable && !failed && !holds("axiam_access") && holds("axiam_refresh")) {
        refresh_once();
        refreshed = true;
    }
    // §9 rule 9: after a failed refresh the logout goes out once with the access token
    // that is held, and not at all when none is.
    if (failed && refreshable && old->jar && !holds("axiam_access")) {
        const char* why =
            "logout: the session's refresh failed and no access token is held, so the server "
            "was not asked to end it";
        if (old->last_refresh == Refresh::kRefused) throw AuthError(why);
        throw NetworkError(why);
    }
    HttpResponse resp = send_logout();
    if (resp.status == 401 && refreshable && !refreshed && !failed &&
        (!old->jar || holds("axiam_refresh"))) {
        refresh_once();
        resp = send_logout();
    }
    // Only a 204 is success (§9 rule 9).
    if (resp.status >= 200 && resp.status < 300 && resp.status != 204) {
        throw NetworkError("logout failed: answered " + std::to_string(resp.status) +
                           " instead of 204");
    }
    if (resp.status != 204) Client::Impl::raise_for_status(resp);
}

Client& Client::acting_tenant(const std::string& tenant_id) {
    p_->ensure_open();
    if (!looks_like_uuid(tenant_id)) {
        throw NetworkError(
            "acting_tenant: \"" + tenant_id +
            "\" is not a UUID (CONTRACT.md §5.2 rule 1) — the server silently ignores a "
            "value that does not parse and acts on the caller's own tenant instead",
            "sdk_programming_error");
    }
    {
        std::lock_guard<std::mutex> lock(p_->state_mtx);
        // Gate on what THIS client currently knows (§5.2 rule 1's "gate it on
        // what the SDK knows" clause). Disengaged login_user_info -- never
        // logged in, or the last session-establishing call reported none
        // (OPAQUE/SSO/WebAuthn/the MFA setup, or authenticate_device(), or
        // logout()) -- has nothing to gate on: send the header and let the
        // server's 403 answer.
        if (p_->login_user_info) {
            if (!p_->login_user_info->organization_level) {
                throw AuthzError(
                    "acting_tenant: this client's principal is not organization-level "
                    "(CONTRACT.md §5.2 rule 1) — only an organization-level principal can "
                    "act on a tenant other than its own");
            }
            if (p_->login_user_info->reachable_tenant_ids) {
                const auto& reach = *p_->login_user_info->reachable_tenant_ids;
                // C-12 N5.6: compared as UUIDs, not as strings -- same_uuid()
                // case-folds, so an upper-case tenant_id matches the server's
                // (lower-case) spelling in reach.
                const bool found =
                    std::find_if(reach.begin(), reach.end(), [&tenant_id](const std::string& r) {
                        return same_uuid(r, tenant_id);
                    }) != reach.end();
                if (!found) {
                    throw AuthzError(
                        "acting_tenant: \"" + tenant_id +
                        "\" is outside this principal's reachable_tenant_ids "
                        "(CONTRACT.md §5.2.3 rule 4)");
                }
            }
        }
        p_->acting_tenant_id = tenant_id;
        ++p_->switches;
    }
    return *this;
}

Client& Client::clear_acting_tenant() {
    p_->ensure_open();
    std::lock_guard<std::mutex> lock(p_->state_mtx);
    p_->acting_tenant_id = std::nullopt;
    ++p_->switches;
    return *this;
}

std::optional<std::string> Client::acting_tenant_id() const {
    std::lock_guard<std::mutex> lock(p_->state_mtx);
    return p_->acting_tenant_id;
}

void Client::close() {
    // §18.1 rule 3 / §9 rule 9: the local credentials go. A call in progress writes into
    // the session it was sent under, which nothing reads any more.
    Transport dropped;
    {
        std::lock_guard<std::mutex> lock(p_->state_mtx);
        if (p_->closed) return;  // §18.1 rule 1: idempotent
        p_->closed = true;
        p_->current = std::make_shared<detail::Session>();
        ++p_->ends;
        p_->session = false;
        p_->release_device_credential_locked();
        p_->record_identity_locked(std::nullopt, std::nullopt, std::nullopt);
        dropped = std::move(p_->transport);
        p_->transport = Transport{};
    }
    if (auto curl = p_->curl.lock()) curl->clear_cookies();
    // NO REQUEST IS ISSUED HERE (§18.1 rule 5). The server-side session
    // deliberately outlives the client object — that is what lets a process
    // restart and resume — so a close() that logged out would silently end every
    // user's session on each deploy.
    if (p_->memo) p_->memo->clear();
    // `dropped` releases the last reference this client holds to the transport, and with
    // it the libcurl handle pool, outside state_mtx: a transport destructor may block on
    // in-flight handles.
}

AccessDecision Client::check_access(const std::string& action, const std::string& resource_id,
                                    std::optional<std::string> scope,
                                    std::optional<std::string> subject_id) {
    p_->ensure_open();
    require_name_limit(action, scope);

    // §17: consulted before the wire, written only after a decision the server
    // actually returned.
    std::string key;
    const bool use_memo = p_->memo && p_->memo->enabled();
    // The mark and the tenant of the key are read in one step: a switch after it keeps the
    // decision out of the memo.
    Impl::Mark sent_under;
    std::optional<std::string> acting;
    {
        std::lock_guard<std::mutex> lock(p_->state_mtx);
        sent_under = Impl::Mark{p_->current, p_->switches};
        acting = p_->acting_tenant_id;
    }
    if (use_memo) {
        key = detail::DecisionMemo::key(subject_id, resource_id, action, scope, acting);
        if (detail::memo_key_hook()) detail::memo_key_hook()();
        if (auto cached = p_->memo->get(key)) return *cached;
    }

    json body;
    body["action"] = action;
    body["resource_id"] = resource_id;
    if (scope) body["scope"] = *scope;
    if (subject_id) body["subject_id"] = *subject_id;
    HttpResponse resp = p_->execute_retrying("check_access", "/api/v1/authz/check", detail::to_body(body));
    auto j = json::parse(resp.body, nullptr, false);
    if (j.is_discarded()) return AccessDecision{};
    AccessDecision decision = parse_decision(j);

    // §17.1 rule 7: only a decision the server actually returned — a thrown
    // NetworkError never reaches here. Rule 4: allows and denies are stored
    // identically, because asymmetric caching changes the timing of the two
    // outcomes and so leaks which one occurred to anyone who can observe latency.
    if (use_memo) {
        // Only into the session that asked (§17.1 rule 9, §9 rule 10).
        std::lock_guard<std::mutex> lock(p_->state_mtx);
        if (sent_under.session == p_->current && sent_under.switches == p_->switches) {
            p_->memo->put(key, decision);
        }
    }
    return decision;
}

AccessDecision Client::can(const std::string& action, const std::string& resource_id,
                           std::optional<std::string> scope, std::optional<std::string> subject_id) {
    return check_access(action, resource_id, std::move(scope), std::move(subject_id));
}

std::vector<AccessDecision> Client::batch_check(const std::vector<AccessCheck>& checks) {
    p_->ensure_open();
    if (checks.size() > kMaxBatchItems) {
        throw NetworkError("validation: batch_check takes at most 100 checks", "validation_error");
    }
    for (const auto& c : checks) require_name_limit(c.action, c.scope);
    json body;
    json arr = json::array();
    for (const auto& c : checks) {
        json item;
        item["action"] = c.action;
        item["resource_id"] = c.resource_id;
        if (c.scope) item["scope"] = *c.scope;
        if (c.subject_id) item["subject_id"] = *c.subject_id;
        arr.push_back(item);
    }
    body["checks"] = arr;
    // Deliberately not memoized: the §17 key is per-check, so a batch would have
    // to be split into n entries with n keys — the right design, but it changes
    // what a partial hit means (some rows from the wire, some from the memo, one
    // composite result). §17 says nothing about batch, so this SDK does the
    // conservative thing rather than inventing semantics.
    HttpResponse resp =
        p_->execute_retrying("batch_check", "/api/v1/authz/check/batch", detail::to_body(body));
    const auto j = json::parse(resp.body, nullptr, false);
    const auto results = j.find("results");
    // One decision per check, or none at all: a caller reads them by position.
    if (results == j.end() || !results->is_array() || results->size() != checks.size()) {
        throw NetworkError("batch_check: the answer does not hold one result per check",
                           "malformed_body");
    }
    std::vector<AccessDecision> out;
    for (const auto& r : *results) out.push_back(parse_decision(r));
    return out;
}

void Client::Impl::drop_account_token(const std::string& account_id) {
    // A new session, as logout() puts in place: a late answer writes into the old one only.
    const std::shared_ptr<detail::Session> fresh = make_session(nullptr);
    std::lock_guard<std::mutex> lock(state_mtx);
    if (current->device_access_token.empty()) return;
    const auto sub = jwt_claim(detail::reveal(current->device_access_token), "sub");
    const auto lower = [](std::string s) {
        for (char& c : s) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        }
        return s;
    };
    if (!sub || lower(*sub) != lower(account_id)) return;
    current = fresh;
    ++ends;
    release_device_credential_locked();
    signed_in = false;
    logged_out = true;
    record_identity_locked(std::nullopt, std::nullopt, std::nullopt);
    if (memo) memo->clear();
}

DeviceAuth Client::authenticate_device() {
    p_->ensure_open();
    // Rule 7: reachable only on a client built with a certificate identity
    // (with_client_cert). Checked BEFORE any wire call -- the server would
    // answer 401 regardless of the certificate's absence, so sending the
    // request anyway would only turn a configuration mistake into an
    // authentication failure over the network.
    if (!p_->presents_client_certificate) {
        throw AuthError(
            "authenticate_device: this client was not built with with_client_cert() "
            "(CONTRACT.md §6.1 rule 7) — there is no certificate for the server to "
            "authenticate, so this call is refused client-side rather than sent");
    }
    // §17.1 rule 9: a credential change, on the caller's INTENT, before the wire --
    // the same discipline login() applies.
    if (p_->memo) p_->memo->clear();
    const Impl::SignIn sign_in = p_->begin_sign_in();

    HttpRequest req;
    req.method = "POST";
    req.url = p_->base_url + "/api/v1/auth/device";
    req.cookie_jar = sign_in.session->jar;
    req.headers["X-Tenant-ID"] = p_->tenant_header;  // §5: every request
    req.headers["Accept"] = "application/json";
    // §6.1 rule 6: "issues POST /api/v1/auth/device with no request body" -- so
    // neither a body nor a Content-Type describing one. req.body stays default-
    // constructed (empty); http_curl.cpp's transfer() suppresses libcurl's own
    // default Content-Type for a body-less non-GET request that, like this one,
    // states none of its own.
    {
        std::lock_guard<std::mutex> lock(p_->state_mtx);
        if (p_->acting_tenant_id) req.headers[kActingTenantHeader] = *p_->acting_tenant_id;
    }
    // Rule 6: withhold any cookie a PRIOR session on this client left in the jar,
    // on THIS call and (via build_request() once device_access_token is set below)
    // every one after it. The server reads the axiam_access cookie BEFORE the
    // Authorization header, so a re-authentication -- rule 6: "a device
    // re-authenticates by calling this operation again" -- that still carried a
    // stale cookie would run as the earlier session's principal, not the device's.
    req.no_stored_cookies = true;

    // No §9 refresh guard for this call: authenticate_device() IS the login
    // (rule 8), and there is no refresh token to spend even if a stale session
    // were somehow still usable.
    HttpResponse resp = p_->send_raw(req, sign_in.session.get());
    p_->ensure_still_wanted(sign_in);
    if (resp.status < 200 || resp.status >= 300) {
        // Rule 8: every refusal is a 401 -> AuthError. A 429 (the per-client-IP
        // rate limit) maps to NetworkError here, same as any other route, and is
        // not retried -- this is a POST, and POSTs are not §16-retry-eligible.
        Client::Impl::raise_for_status(resp);
    }

    auto j = json::parse(resp.body, nullptr, false);
    // C-12 N4.2: "a refused OR MALFORMED device login changes no client
    // state" -- the previous credential, the cookie jar and the
    // acting-tenant gate are left exactly as they were. Before this fix, a
    // 200 with an unparseable or object-less body, or an object with no
    // (or an empty) `access_token`, still ADOPTED: it overwrote
    // device_access_token with an EMPTY Sensitive, set device_session =
    // true anyway, and reset login_user_info to unknown -- a caller then
    // held has_session() == true and a credential that could never
    // authenticate anything. Checked BEFORE the state_mtx block below, so
    // a refusal here touches nothing that block would otherwise write.
    const bool well_formed =
        !j.is_discarded() && j.is_object() && j.contains("access_token") &&
        j["access_token"].is_string() && !j["access_token"].get<std::string>().empty();
    if (!well_formed) {
        throw NetworkError(
            "authenticate_device: the server's 200 body is not a well-formed "
            "DeviceAuth (CONTRACT.md §6.1 rule 6 / CONTRACT 1.52 N4.2 (C-12)) -- "
            "no access_token, or an empty one; this client's state is unchanged",
            "malformed_body");
    }
    DeviceAuth da;
    da.access_token = Sensitive<std::string>(detail::str_or(j, "access_token"));
    da.token_type = detail::str_or(j, "token_type");
    da.expires_in = detail::wire_int_or(j, "expires_in", 0);
    // Rule 6: adopted as this client's credential, exactly as login() adopts
    // a session -- subsequent calls present it as `Authorization: Bearer`
    // (build_request()) and withhold the cookie jar for as long as it is set.
    sign_in.session->device_access_token = da.access_token;
    p_->adopt(sign_in, [&] {
        p_->session = false;
        p_->device_session = true;
        p_->signed_in = true;
        p_->logged_out = false;
        // §5.2 rule 1: a device token carries no LoginUserInfo -- the
        // acting-tenant gate resets to unknown, same as logout() and every other
        // session-completing call with no `user` object.
        p_->record_identity_locked(std::nullopt, std::nullopt, std::nullopt);
    });
    return da;
}

std::future<LoginResult> Client::login_async(std::string username_or_email, std::string password) {
    auto self = p_;
    return std::async(std::launch::async, [self, username_or_email, password] {
        Client c(self);
        return c.login(username_or_email, password);
    });
}

std::future<TokenPair> Client::refresh_async() {
    auto self = p_;
    const auto session = self->current_session();
    return std::async(std::launch::async, [self, session] {
        self->ensure_not_logged_out();
        return self->do_single_flight_refresh(session);
    });
}

std::future<AccessDecision> Client::check_access_async(std::string action, std::string resource_id,
                                                       std::optional<std::string> scope,
                                                       std::optional<std::string> subject_id) {
    auto self = p_;
    return std::async(std::launch::async, [self, action, resource_id, scope, subject_id] {
        Client c(self);
        return c.check_access(action, resource_id, scope, subject_id);
    });
}

std::future<std::vector<AccessDecision>> Client::batch_check_async(std::vector<AccessCheck> checks) {
    auto self = p_;
    return std::async(std::launch::async, [self, checks] {
        Client c(self);
        return c.batch_check(checks);
    });
}

void Client::_set_retry_test_seams(std::function<double()> jitter,
                                   std::function<void(std::chrono::milliseconds)> sleeper) {
    p_->jitter = std::move(jitter);
    p_->sleeper = std::move(sleeper);
}

void Client::_set_wall_clock_test_seam(std::function<std::int64_t()> now_seconds) {
    p_->wall_now_fn = std::move(now_seconds);
}

void Client::_set_clock_test_seam(std::function<std::int64_t()> now_milliseconds) {
    p_->now_ms_fn = std::move(now_milliseconds);
}

int Client::refresh_call_count() const { return p_->refresh_count.load(); }

std::optional<std::string> Client::csrf_token() const {
    std::lock_guard<std::mutex> lock(p_->state_mtx);
    if (p_->current->csrf.empty()) return std::nullopt;
    return p_->current->csrf;
}

bool Client::has_session() const {
    std::lock_guard<std::mutex> lock(p_->state_mtx);
    // §6.1 rule 6: a client that adopted a device token holds a usable
    // credential from a caller's point of view, even though `device_session`
    // (not `session`) is what excludes it from the §9 refresh guard.
    return p_->session || p_->device_session;
}

JwksVerifier& Client::jwks() { return *p_->jwks_verifier; }

const std::string& Client::tenant_header() const { return p_->tenant_header; }

PostQuantumKexAvailability Client::post_quantum_kex_available() const {
    PostQuantumKexAvailability out;
    // §6.2 rule 3/4: a transport the caller supplied is the caller's; the SDK did not
    // configure it and cannot tell what it offers, so it does not claim it does.
    out.rest = p_->bundled_transport && CurlTransport::offers_post_quantum_kex();
    return out;
}

std::optional<std::string> Client::negotiated_key_exchange_group() const {
    if (auto curl = p_->curl.lock()) {
        std::string group = curl->negotiated_key_exchange_group();
        if (!group.empty()) return group;
    }
    return std::nullopt;
}

// ---------------------------------------------------------------------------
// §20 UMA 2.0 — Protection API and ticket grant
// ---------------------------------------------------------------------------
//
// The one rule worth repeating where the code lives: uma_exchange_ticket()
// issues EXACTLY ONE request, on every outcome. It does not enter
// execute_retrying()'s budget, and it must not be made to.

namespace {

using detail::percent_encode;

std::string trim(const std::string& s) {
    const auto first = s.find_first_not_of(" \t");
    if (first == std::string::npos) return {};
    const auto last = s.find_last_not_of(" \t");
    return s.substr(first, last - first + 1);
}

/// Strip one layer of surrounding double quotes, if present.
std::string unquote(std::string s) {
    if (s.size() >= 2 && s.front() == '"' && s.back() == '"') {
        return s.substr(1, s.size() - 2);
    }
    return s;
}

json parse_or_object(const std::string& body) {
    auto j = json::parse(body, nullptr, false);
    return j.is_discarded() ? json::object() : j;
}

/// The string members of a JSON array, in order.
///
/// A non-string member is dropped rather than fataling the call: neither a scope
/// list nor an id list is a credential, and a server that grows a richer member
/// should not take an otherwise-usable response down with it.
std::vector<std::string> string_array(const json& j) {
    std::vector<std::string> out;
    if (!j.is_array()) return out;
    for (const auto& item : j) {
        if (item.is_string()) out.push_back(item.get<std::string>());
    }
    return out;
}

UmaResourceSet resource_set_from_wire(const json& j) {
    if (!j.contains("name") || !j["name"].is_string()) {
        throw NetworkError("uma: malformed ResourceSet (missing name)", "malformed_body");
    }
    UmaResourceSet rs;
    rs.name = j["name"].get<std::string>();
    if (j.contains("_id") && j["_id"].is_string() && !j["_id"].get<std::string>().empty()) {
        rs.id = j["_id"].get<std::string>();
    }
    if (j.contains("type") && j["type"].is_string() && !j["type"].get<std::string>().empty()) {
        rs.type = j["type"].get<std::string>();
    }
    if (j.contains("resource_scopes")) rs.resource_scopes = string_array(j["resource_scopes"]);
    return rs;
}

/// §12.1's absent-optional rule: `type` is omitted rather than sent empty, so
/// the server applies its own `uma_resource` default. `resource_scopes` is
/// always present, because it is the complete new list (§20.2 rule 8) and an
/// absent one would read as "no change".
json resource_set_to_wire(const std::string& name, const std::optional<std::string>& type,
                          const std::vector<std::string>& scopes) {
    json body;
    body["name"] = name;
    if (type && !type->empty()) body["type"] = *type;
    body["resource_scopes"] = scopes;
    return body;
}

/// Case-insensitive UUID equality (CONTRACT 1.52 N5.6 (C-12): "tenant ids compare
/// as UUIDs, never as strings. Case and formatting MUST NOT decide reach.").
///
/// Both callers of this function already ran their operands through
/// `looks_like_uuid()`, which fixes the 8-4-4-4-12 hex-and-dash SHAPE on both
/// sides -- the only thing left that can differ is hex-digit case (the server's
/// own ids are lower-case; a caller's own -- from a config file, a copy-paste, an
/// upstream API -- may not be). A case-folded byte compare is therefore a correct
/// UUID compare here, not a general one.
bool same_uuid(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

}  // namespace

UmaConfiguration Client::uma_discover() {
    p_->ensure_open();
    {
        std::lock_guard<std::mutex> lock(p_->state_mtx);
        if (p_->uma_config &&
            std::chrono::steady_clock::now() < p_->uma_config_expires_at) {
            return *p_->uma_config;
        }
    }

    HttpResponse resp = p_->send_current("GET", "/.well-known/uma2-configuration", "");
    if (resp.status < 200 || resp.status >= 300) Client::Impl::raise_for_status(resp);

    const json j = parse_or_object(resp.body);
    if (!j.contains("token_endpoint") || !j["token_endpoint"].is_string() ||
        !j.contains("permission_endpoint") || !j["permission_endpoint"].is_string() ||
        !j.contains("resource_registration_endpoint") ||
        !j["resource_registration_endpoint"].is_string()) {
        // A document missing an endpoint is not "mostly usable": the operation
        // that needed the missing one would otherwise build a request against
        // nothing.
        throw NetworkError(
            "uma discovery: missing token/permission/resource_registration endpoint",
            "malformed_body");
    }

    UmaConfiguration cfg;
    cfg.issuer = detail::str_or(j, "issuer");
    cfg.token_endpoint = j["token_endpoint"].get<std::string>();
    cfg.permission_endpoint = j["permission_endpoint"].get<std::string>();
    cfg.resource_registration_endpoint = j["resource_registration_endpoint"].get<std::string>();
    // §6: a discovered address is judged before the first request to it.
    const std::pair<const char*, const std::string*> endpoints[] = {
        {"token_endpoint", &cfg.token_endpoint},
        {"permission_endpoint", &cfg.permission_endpoint},
        {"resource_registration_endpoint", &cfg.resource_registration_endpoint}};
    for (const auto& [member, url] : endpoints) {
        if (!detail::is_secure_or_loopback(*url)) {
            throw AuthError(std::string("uma discovery: ") + member +
                            " is not an https URL (CONTRACT.md §6)");
        }
    }
    if (const auto lifetime = j.find("permission_ticket_lifetime"); lifetime != j.end()) {
        if (const auto seconds = detail::numeric_date(*lifetime, detail::Round::kDown)) {
            cfg.permission_ticket_lifetime = static_cast<long>(*seconds);
        }
    }

    {
        std::lock_guard<std::mutex> lock(p_->state_mtx);
        p_->uma_config = cfg;
        p_->uma_config_expires_at = std::chrono::steady_clock::now() + std::chrono::minutes(5);
    }
    return cfg;
}

UmaResourceSet Client::uma_register_resource(const Sensitive<std::string>& pat,
                                             const std::string& name,
                                             std::optional<std::string> type,
                                             std::vector<std::string> resource_scopes) {
    const UmaConfiguration cfg = uma_discover();
    HttpResponse resp = p_->uma_protection_request(
        "POST", cfg.resource_registration_endpoint, pat,
        detail::to_body(resource_set_to_wire(name, type, resource_scopes)));
    return resource_set_from_wire(parse_or_object(resp.body));
}

UmaResourceSet Client::uma_read_resource(const Sensitive<std::string>& pat,
                                         const std::string& id) {
    require_resource_id("uma_read_resource", id);
    const UmaConfiguration cfg = uma_discover();
    HttpResponse resp = p_->uma_protection_request(
        "GET", cfg.resource_registration_endpoint + "/" + percent_encode(id), pat, "");
    return resource_set_from_wire(parse_or_object(resp.body));
}

UmaResourceSet Client::uma_update_resource(const Sensitive<std::string>& pat,
                                           const std::string& id, const std::string& name,
                                           std::optional<std::string> type,
                                           std::vector<std::string> resource_scopes) {
    require_resource_id("uma_update_resource", id);
    const UmaConfiguration cfg = uma_discover();
    // §20.2 rule 8: exactly the scopes given, with no read first.
    HttpResponse resp = p_->uma_protection_request(
        "PUT", cfg.resource_registration_endpoint + "/" + percent_encode(id), pat,
        detail::to_body(resource_set_to_wire(name, type, resource_scopes)));
    return resource_set_from_wire(parse_or_object(resp.body));
}

void Client::uma_delete_resource(const Sensitive<std::string>& pat, const std::string& id) {
    require_resource_id("uma_delete_resource", id);
    const UmaConfiguration cfg = uma_discover();
    p_->uma_protection_request("DELETE",
                               cfg.resource_registration_endpoint + "/" + percent_encode(id),
                               pat, "");
}

std::vector<std::string> Client::uma_list_resources(const Sensitive<std::string>& pat) {
    const UmaConfiguration cfg = uma_discover();
    HttpResponse resp =
        p_->uma_protection_request("GET", cfg.resource_registration_endpoint, pat, "");
    const json j = parse_or_object(resp.body);
    if (!j.is_array()) {
        throw NetworkError("uma list resources: body is not a JSON array", "malformed_body");
    }
    return string_array(j);
}

Sensitive<std::string> Client::uma_request_ticket(
    const Sensitive<std::string>& pat,
    const std::vector<UmaRequestedPermission>& permissions) {
    const UmaConfiguration cfg = uma_discover();

    json body = json::array();
    for (const auto& permission : permissions) {
        json entry;
        entry["resource_id"] = permission.resource_id;
        entry["resource_scopes"] = permission.resource_scopes;
        body.push_back(std::move(entry));
    }

    HttpResponse resp =
        p_->uma_protection_request("POST", cfg.permission_endpoint, pat, detail::to_body(body));
    const json j = parse_or_object(resp.body);
    if (!j.contains("ticket") || !j["ticket"].is_string() ||
        j["ticket"].get<std::string>().empty()) {
        throw NetworkError("uma request ticket: malformed PermissionTicketResponse",
                           "malformed_body");
    }
    // §20.6: wrapped on the way out. For its 60-second life the ticket IS the
    // credential that converts into an RPT.
    return Sensitive<std::string>(j["ticket"].get<std::string>());
}

RequestingPartyToken Client::uma_exchange_ticket(const UmaExchangeTicketParams& params) {
    p_->ensure_open();

    // Everything that can be refused client-side is refused BEFORE the wire
    // call, so a request that could not have succeeded never spends a ticket
    // (§20.2 rules 2 and 6 together).
    if (detail::reveal(params.ticket).empty()) {
        throw AuthError("the UMA ticket grant requires a ticket (CONTRACT.md §20.1)");
    }
    if (detail::reveal(params.claim_token).empty()) {
        throw AuthError(
            "the UMA ticket grant requires a claim_token naming the requesting party; it is "
            "never defaulted (CONTRACT.md §20.2 rule 2)");
    }
    if (params.credentials.client_id.empty() ||
        detail::reveal(params.credentials.client_secret).empty()) {
        throw AuthError(
            "the UMA ticket grant is a token-endpoint grant and requires confidential-client "
            "credentials (CONTRACT.md §20.1)");
    }

    std::string tenant = params.tenant_id ? *params.tenant_id
                                          : p_->tenant_id.value_or(std::string{});
    if (!looks_like_uuid(tenant)) {
        throw AuthError(
            "the UMA ticket grant requires a tenant_id UUID for the /oauth2 query parameter; a "
            "tenant slug cannot be substituted (CONTRACT.md §12.3 rule 4)");
    }

    const UmaConfiguration cfg = uma_discover();

    // §12.1 note 2, which §20.1 applies to this grant unchanged. Existing query
    // parameters on the discovered endpoint are preserved.
    std::string url = cfg.token_endpoint;
    url += (url.find('?') == std::string::npos) ? '?' : '&';
    url += "tenant_id=" + percent_encode(tenant);

    std::string form;
    const std::pair<const char*, std::string> fields[] = {
        {"grant_type", kUmaTicketGrantType},
        {"ticket", detail::reveal(params.ticket)},
        {"claim_token", detail::reveal(params.claim_token)},
        {"claim_token_format", kUmaClaimTokenFormat},
        {"client_id", params.credentials.client_id},
        {"client_secret", detail::reveal(params.credentials.client_secret)},
    };
    for (const auto& [key, value] : fields) {
        if (!form.empty()) form.push_back('&');
        form += key;
        form.push_back('=');
        form += percent_encode(value);
    }

    // ONE REQUEST. No retry wrapper, on any outcome — see the rule 6 note on the
    // declaration. The client authenticates through the form body, so no
    // Authorization header goes with it, and no session cookie either: a second,
    // unasked-for identity on the same request is not a convenience.
    HttpRequest req;
    req.method = "POST";
    req.url = url;
    req.headers["X-Tenant-ID"] = p_->tenant_header;
    req.headers["Accept"] = "application/json";
    req.headers["Content-Type"] = "application/x-www-form-urlencoded";
    req.body = form;
    req.sessionless = true;  // §6.1 rule 11 / §12.1 rule 3: no session cookie, no X-CSRF-Token on /oauth2/*

    HttpResponse resp = p_->send_raw(req);
    if (resp.status < 200 || resp.status >= 300) {
        // §20.4: dispatch on the `error` field at ANY status before the §2
        // status mapping. access_denied answers 403 here where RFC 8628's is a
        // 400, and the field is what stays correct if either moves.
        // §12.1 rule 3 (C165-25): a `3xx` is a NetworkError whatever its body says.
        if (resp.status >= 300 && resp.status < 400) Client::Impl::raise_for_status(resp);
        const json j = parse_or_object(resp.body);
        if (j.contains("error") && j["error"].is_string() &&
            !j["error"].get<std::string>().empty()) {
            const auto code = j["error"].get<std::string>();
            std::optional<std::string> description;
            if (j.contains("error_description") && j["error_description"].is_string()) {
                description = j["error_description"].get<std::string>();
            }
            // The message carries the CODE, never the server's free text: a
            // failed exchange is exactly when a description echoing the ticket
            // would land in a caller's log.
            throw OAuthProtocolError("uma ticket exchange refused: " + code, code,
                                     std::move(description));
        }
        // Not an OAuth2ErrorResponse — a proxy's HTML 502, say. The ordinary §2
        // mapping still applies rather than a protocol error with no code.
        Client::Impl::raise_for_status(resp);
    }

    const json j = parse_or_object(resp.body);
    if (!j.contains("access_token") || !j["access_token"].is_string() ||
        j["access_token"].get<std::string>().empty()) {
        throw NetworkError("uma ticket exchange: malformed TokenResponse (missing access_token)",
                           "malformed_body");
    }
    RequestingPartyToken rpt;
    rpt.access_token = Sensitive<std::string>(j["access_token"].get<std::string>());
    rpt.token_type = detail::str_or(j, "token_type", "Bearer");
    rpt.expires_in = static_cast<long>(detail::wire_int_or(j, "expires_in", 0));
    // §20.2 rule 5: any refresh_token the server sent is ignored — there is no
    // member for it, and synthesising one would let an RPT outlive its ticket.
    return rpt;
}

// ---- §20.3 the challenge helpers ----

std::optional<UmaChallenge> uma_parse_challenge(const std::string& header) {
    const std::string trimmed = trim(header);
    if (trimmed.rfind("UMA", 0) != 0) return std::nullopt;
    const std::string rest = trimmed.substr(3);
    // "UMA" alone is a valid, if useless, challenge; anything else must be
    // separated by whitespace so `UMAX realm="…"` is not read as UMA.
    if (!rest.empty() && rest.front() != ' ' && rest.front() != '\t') return std::nullopt;

    UmaChallenge challenge;
    std::size_t at = 0;
    while (at <= rest.size()) {
        const std::size_t comma = rest.find(',', at);
        const std::string part =
            rest.substr(at, comma == std::string::npos ? std::string::npos : comma - at);
        const std::size_t equals = part.find('=');
        if (equals != std::string::npos) {
            const std::string key = trim(part.substr(0, equals));
            const std::string value = unquote(trim(part.substr(equals + 1)));
            if (key == "realm") {
                challenge.realm = value;
            } else if (key == "as_uri") {
                challenge.as_uri = value;
            } else if (key == "ticket") {
                challenge.ticket = Sensitive<std::string>(value);
            }
            // Unknown parameters are ignored rather than rejected: UMA 2.0
            // permits a server to add its own, and refusing the whole challenge
            // over one would lose the ticket with it.
        }
        if (comma == std::string::npos) break;
        at = comma + 1;
    }
    return challenge;
}

std::string uma_challenge_header(const std::string& realm, const std::string& as_uri,
                                 const Sensitive<std::string>& ticket) {
    return "UMA realm=\"" + realm + "\", as_uri=\"" + as_uri + "\", ticket=\"" +
           detail::reveal(ticket) + "\"";
}

}  // namespace axiam
