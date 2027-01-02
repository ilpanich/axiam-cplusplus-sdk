// axiam::Client — the SDK's REST surface. Built via a fluent builder that
// enforces the §5 tenant-context requirement, wires strict TLS (§6) and optional
// mTLS (§6.1), captures/echoes CSRF (§3), persists cookies (§4), injects the
// tenant header on every request (§5), and performs single-flight token
// refresh (§9). Method names are snake_case per §1.
#pragma once

#include <chrono>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "axiam/account.hpp"
#include "axiam/errors.hpp"
#include "axiam/second_factor.hpp"
#include "axiam/jwks.hpp"
#include "axiam/oidc.hpp"
#include "axiam/opaque.hpp"
#include "axiam/telemetry.hpp"
#include "axiam/transport.hpp"
#include "axiam/types.hpp"
#include "axiam/uma.hpp"
#include "axiam/webauthn.hpp"

namespace axiam::management {
// Forward declarations only: including <axiam/management.hpp> here would pull 3000 lines
// of generated models into every translation unit that merely wants a Client. The 24
// handle classes are named because §27.2/§27.3 put them directly on the client too, and a
// return type only needs to be complete where the accessor is DEFINED (the generated
// src/management_ops.cpp) or where a caller actually calls one — at which point they have
// included the header anyway.
class ManagementApi;
class OrganizationsApi;
class TenantsApi;
class UsersApi;
class GroupsApi;
class RolesApi;
class PermissionsApi;
class ResourcesApi;
class ScopesApi;
class ServiceAccountsApi;
class CertificatesApi;
class CaCertificatesApi;
class PgpKeysApi;
class WebhooksApi;
class Oauth2ClientsApi;
class FederationApi;
class NotificationRulesApi;
class EmailConfigApi;
class EmailTemplatesApi;
class DirectoryApi;
class SamlApi;
class SsfApi;
class ScimTargetsApi;
class NetworkApi;
class SettingsApi;
class ScimTokensApi;
class ReactorsApi;
class WebauthnPolicyApi;
class AuditApi;
class PrivacyApi;
class PlatformApi;
}  // namespace axiam::management

namespace axiam::ssf {
class SsfReceiver;
}  // namespace axiam::ssf

namespace axiam {

/// The CONTRACT.md §5.2 rule 1 (contract 1.51) acting-tenant header name.
/// Distinct from `X-Tenant-ID` (§5 rule 2) — see \ref Client::acting_tenant.
inline constexpr const char* kActingTenantHeader = "X-Axiam-Tenant";

class Client {
public:
    class Builder {
    public:
        /// Server base URL. MUST be `https://` (§6); a plaintext `http://` base
        /// is rejected by build() unless the host is a loopback development host
        /// (`localhost`, `127.0.0.1`, `::1`).
        Builder& base_url(std::string url);
        Builder& tenant_slug(std::string slug);
        Builder& tenant_id(std::string id);
        Builder& org_slug(std::string slug);
        Builder& org_id(std::string id);

        /// §6: add a custom CA (PEM) to the trust chain. The ONLY TLS-trust
        /// escape hatch; never disables verification.
        Builder& with_custom_ca(std::string ca_pem);

        /// §6.1: present a client identity certificate (PEM chain + PEM key) for
        /// mutual TLS. Strict server verification is unchanged.
        Builder& with_client_cert(std::string cert_pem, std::string key_pem);
        /// §6.2 rule 8: prefer the strongest key-exchange group on every connection of this
        /// client (see TlsConfig::prefer_strongest_kex). Off by default. Has no effect on a
        /// transport given with transport(), which is configured by its caller.
        Builder& prefer_strongest_kex(bool enabled);

        /// CONTRACT.md §5.2 rule 1 (contract 1.51): the ACTING tenant, sent as
        /// `X-Axiam-Tenant` on every `/api/v1` REST request this client makes.
        /// Meaningful only for an ORGANIZATION-LEVEL principal (§5.2) — such a
        /// principal's global grants apply in every tenant of its organization,
        /// and this is how it selects which one a request acts on. For an
        /// ordinary tenant principal the same header produces a `403`.
        ///
        /// Distinct from `tenant_id()`/`tenant_slug()`, which name the tenant
        /// this client LOGS IN AGAINST and which populate `X-Tenant-ID` (§5 rule
        /// 2) on every request regardless — the two headers are read by
        /// different server mechanisms and this SDK never couples them.
        ///
        /// `tenant_id` MUST be a UUID: the server parses `X-Axiam-Tenant` as one
        /// and silently ignores a value that does not parse, acting on the
        /// caller's own tenant instead — a slug here would report success about
        /// the wrong tenant. Refused client-side, with no wire call, when it is
        /// not (§27.4 rule 2's client-side error).
        ///
        /// The BUILDER form cannot gate on `organization_level` or
        /// `reachable_tenant_ids` (§5.2.3 rule 4) the way the on-client
        /// \ref Client::acting_tenant "acting_tenant()" does: it runs before any
        /// login has reported either. It sends the header as configured from
        /// the client's first request, and the server's `403` is the answer for
        /// a principal that turns out not to be organization-level.
        /// @throws std::invalid_argument if `tenant_id` is not a UUID.
        Builder& with_acting_tenant(std::string tenant_id);

        Builder& connect_timeout(std::chrono::milliseconds ms);
        Builder& request_timeout(std::chrono::milliseconds ms);

        /// How many requests this client may have in flight at once (default
        /// 16). The default transport keeps one libcurl handle — and one hot
        /// connection — per in-flight request; callers beyond the cap wait for
        /// a handle rather than opening unbounded connections to the server.
        ///
        /// Before this existed the transport served every caller through a
        /// single mutex-guarded handle, so a Client shared across threads had
        /// a p95 made of lock queueing rather than of server time. Set this to
        /// your application's real concurrency. Ignored when a custom
        /// transport() is supplied.
        Builder& max_concurrent_requests(unsigned n);

        /// Override the HTTP transport (test seam). When unset, build() creates
        /// the default libcurl transport from the configured TLS material.
        Builder& transport(Transport t);

        /// §16: enable or disable the bounded read-only retry policy. ON BY
        /// DEFAULT.
        ///
        /// There is deliberately no builder method for the attempt cap, the base
        /// delay or the delay cap: §16.1 permits *lowering* the budget or
        /// disabling it, never raising it, and a caller who can raise them turns
        /// one client into the herd a backoff exists to prevent. Pass `false` for
        /// exactly one attempt — the right choice for a caller who owns their own
        /// retry layer and knows their own deadline.
        Builder& retry_enabled(bool enabled);

        /// §17: enable the client-side decision memo with a TTL. DISABLED BY
        /// DEFAULT, and zero means disabled — not "cache for zero milliseconds".
        ///
        /// A TTL above 5 s is CLAMPED to 5 s rather than rejected (§17.1 rule 2),
        /// and the clamp is announced through the §19 `ConfigClampedEvent`.
        ///
        /// READ-YOUR-OWN-WRITES IS NOT GUARANTEED. The staleness bound is the TTL
        /// in both directions: a grant revoked on the server can still read as
        /// allowed for up to the TTL, and a grant just *added* can still read as
        /// denied for up to the TTL. An admin UI that grants a role and
        /// immediately re-checks is the case that breaks, and it breaks silently.
        /// Switch this on having read that, not because it looks like an easy win.
        Builder& decision_memo_ttl(std::chrono::milliseconds ttl);

        /// §12: the relying party's `client_id`. Required by every §12 / §14 /
        /// §15 operation that talks to an `/oauth2` endpoint.
        ///
        /// CONFIGURATION rather than a per-call argument, and §12.1 is explicit
        /// about why: §12.4 rule 4 compares an ID token's `aud` against the same
        /// value, and two sources could disagree. An operation called on a
        /// client with none throws with **no wire call** — a missing client
        /// registration is a deployment mistake, not an authentication outcome.
        Builder& oidc_client_id(std::string id);

        /// §12: the relying party's `client_secret`, sent as `client_secret_post`
        /// — never as HTTP Basic, which the server does not document (§12.1
        /// rule 3).
        ///
        /// OPTIONAL. A public client omits it, and `oidc_exchange` /
        /// `oidc_refresh` then send no `client_secret` field at all rather than
        /// an empty one, and `revoke` sends `client_id` alone. `introspect` and
        /// `token_exchange` are confidential-only (§12.1 rule 4, §15.1) and refuse
        /// client-side without it.
        Builder& oidc_client_secret(std::string secret);

        /// §12.3 rule 6: discovery-document cache TTL. Default and FLOOR 300 s —
        /// a smaller value is raised to it, not rejected, because an SDK that
        /// honoured 1 s would turn the cache into a per-request fetch.
        Builder& oidc_discovery_ttl(std::chrono::seconds ttl);

        /// §12.4 rule 5: permitted clock skew for the `exp` / `iat` / `nbf`
        /// checks. Default 60 s, which is also the CEILING: a larger value is
        /// clamped DOWN rather than rejected, and a negative one becomes zero.
        /// There is no way to widen it past the contract and no "skip the time
        /// checks" mode.
        Builder& oidc_clock_skew(std::chrono::seconds skew);

        /// §19: install a telemetry sink. Invoked on the calling thread, so it
        /// must not block; buffering is the caller's job (§19.2 rule 4). A hook
        /// that throws cannot fail the operation that fired it.
        Builder& telemetry_hook(TelemetryHook hook);

        /// Validates required fields and constructs the client.
        /// @throws std::invalid_argument if base_url is empty or is not an
        ///         https:// URL (loopback hosts excepted, §6).
        /// @throws AuthError if neither tenant_slug nor tenant_id was provided.
        Client build();

    private:
        friend class Client;
        std::string base_url_;
        std::optional<std::string> tenant_slug_;
        std::optional<std::string> tenant_id_;
        std::optional<std::string> org_slug_;
        std::optional<std::string> org_id_;
        unsigned max_concurrent_requests_ = 16;
        std::string custom_ca_pem_;
        std::string client_cert_pem_;
        std::string client_key_pem_;
        std::optional<std::string> acting_tenant_id_;  // §5.2 rule 1
        std::chrono::milliseconds connect_timeout_{10000};
        std::chrono::milliseconds request_timeout_{30000};
        Transport transport_;  // empty => default libcurl
        bool retry_enabled_ = true;  // §16.1: the switch MUST default to on
        // Stored UNCLAMPED, so the §19 config_clamped event can report what the
        // caller actually asked for rather than the value it was turned into.
        std::chrono::milliseconds decision_memo_ttl_{0};
        TelemetryHook telemetry_hook_;
        std::optional<std::string> oidc_client_id_;
        std::optional<std::string> oidc_client_secret_;
        std::chrono::seconds oidc_discovery_ttl_{kOidcDiscoveryTtlFloorSeconds};
        std::chrono::seconds oidc_clock_skew_{kOidcMaxClockSkewSeconds};
        bool prefer_strongest_kex_ = false;
    };

    static Builder builder();

    // ---- §1 canonical operations (snake_case) ----
    LoginResult login(const std::string& username_or_email, const std::string& password);
    /// Complete an MFA challenge. Takes the wrapped token straight from
    /// LoginResult::challenge_token (§7).
    LoginResult verify_mfa(const Sensitive<std::string>& challenge_token,
                           const std::string& totp_code);
    /// Overload for a challenge token obtained out of band (e.g. relayed by a
    /// front end). Prefer the Sensitive overload.
    LoginResult verify_mfa(const std::string& challenge_token, const std::string& totp_code);

    // ---- §23 OPAQUE, RFC 9807 ----

    /// `POST /api/v1/auth/opaque/login/start` then `/finish` — OPAQUE login
    /// (§23).
    ///
    /// A sibling of \ref login, not a replacement. It takes the same arguments
    /// and returns the same LoginResult, MFA branch included, so an application
    /// can switch a tenant to OPAQUE without touching its own code (§23.1).
    ///
    /// **What this does that \ref login does not.** The password never leaves
    /// this process. What crosses the wire is a blinded group element and a MAC,
    /// neither useful without the account's registration record **and** the
    /// tenant's OPRF seed — so a TLS-terminating proxy, an accidentally verbose
    /// request log, or a heap dump on the server cannot capture a plaintext
    /// password, because the server never has one. It also means a stolen record
    /// database is not offline-crackable on its own, which is the pre-computation
    /// resistance SRP could not offer. It does **not** protect against a
    /// compromised AXIAM server.
    ///
    /// **This SDK no longer needs OpenSSL 3.2.** The SRP client refused an
    /// `argon2id` tenant on an older libcrypto, because Argon2id arrives as an
    /// `EVP_KDF` only in 3.2 — so AXIAM's *default* KDF was unreachable and
    /// operators had to weaken the tenant to `pbkdf2_sha256`. Key stretching now
    /// happens inside `libaxiam_opaque_ffi`, so the only remaining condition is
    /// having that library, which \ref opaque_available reports.
    ///
    /// **One round trip, and no server-proof step.** SRP had to guess a group
    /// before the server named one and restart the exchange if it guessed wrong;
    /// `KE1` does not depend on the key-stretching function. And where the old
    /// §23.3 rule 6 had to mandate an `M2` check in capitals, RFC 9807's AKE
    /// authenticates the server during the handshake, so opening `KE2` *is* the
    /// proof that it holds the record.
    ///
    /// **Cost.** Runs the tenant's key-stretching function: Argon2id at 19 MiB
    /// and t=2 by default, tens to hundreds of milliseconds of CPU plus that
    /// memory, per attempt. That cost is the point — it is what makes a stolen
    /// record expensive to attack even by someone holding the OPRF seed. It is
    /// synchronous and blocking.
    ///
    /// **A failed exchange under `opaque_mode: optional` falls back to \ref
    /// login, here, once** (§23.4 rule 7, contract 1.29). `login/start` reports
    /// the tenant's mode, and under `optional` an account with no registration
    /// record is the ordinary case rather than an error: every account has none
    /// the moment an operator enables OPAQUE, and they acquire one only as they
    /// next set a password. So when the envelope does not open and the tenant
    /// said `optional`, this method retries the same credentials over
    /// `POST /api/v1/auth/login` and returns that call's outcome — its success
    /// on success, its error on failure. Without it, enabling `optional` would
    /// lock out every user of a tenant mid-migration, which is the state
    /// `optional` exists to serve. Under `required`, and against any server too
    /// old to report a mode at all, there is no retry: `required` answers
    /// `403 opaque_required` for every principal, so the attempt would put a
    /// plaintext password on the wire for nothing. An unrecognised mode is
    /// treated as `required` — fail closed.
    ///
    /// That reported mode is **not** downgrade protection and must not be
    /// presented as such: a hostile server that wanted the plaintext could
    /// simply answer `404` and get the fallback whatever mode it claims.
    /// `required` is what closes that, server-side, by refusing `/auth/login`
    /// before any credential is examined.
    ///
    /// \throws NetworkError if the tenant has OPAQUE disabled (the endpoint
    ///         answers 404 — a property of the tenant, not of any user), if
    ///         `libaxiam_opaque_ffi` is not installed, if the server names a
    ///         key-stretching function this SDK cannot ask for, or if the
    ///         response is not the shape §23 defines. Deliberately not
    ///         AuthError: reporting a configuration gap as a credential failure
    ///         would send a user off to reset a password that works, and would
    ///         stop a caller falling back to \ref login.
    /// \throws AuthError when the envelope does not open — a wrong password, an
    ///         account that does not exist, an account with no registration
    ///         record, and a server that does not hold one, indistinguishable by
    ///         design. **Nothing is sent to `login/finish` in that case**
    ///         (§23.4 rule 7). Under `opaque_mode: required`, and against a
    ///         server that reports no mode, that is the end of it and a caller
    ///         must **not** retry over \ref login by hand; under `optional` this
    ///         method has already retried, so an AuthError from it is
    ///         `/auth/login`'s own answer.
    LoginResult login_opaque(const std::string& username_or_email, const std::string& password);

    /// Builds a registration record for `password`, to send with any request
    /// that sets one: `POST /api/v1/users`, `/auth/password/change`,
    /// `/auth/reset/confirm` and `/admin/bootstrap`.
    ///
    /// The server cannot build this — it never sees the plaintext — so it has to
    /// arrive with the request or not at all.
    ///
    /// Unlike the `srp_enrollment` it replaces this performs I/O: one
    /// `register/start` round trip. OPAQUE's envelope is sealed under the
    /// server's oblivious PRF, so there is no offline computation that produces
    /// a valid record.
    ///
    /// Note the parameters that are gone. There is no `identity`: the SRP
    /// version required the account's **username**, and an email there produced
    /// a verifier no login could ever satisfy, whereas a record binds to a
    /// credential identifier the server chooses — so a later rename cannot
    /// invalidate a credential. And there is no `group` or `params`, because
    /// those come from the `register/start` response; a caller cannot pick a
    /// cost the server will not honour.
    ///
    /// \throws NetworkError in the same cases as \ref login_opaque.
    OpaqueEnrollment opaque_enrollment(const std::string& password);

    /// Builds a registration record for the CALLER'S OWN new password, sealed against
    /// the tenant the caller's account lives in.
    ///
    /// CONTRACT.md §5.2.2 rule 2. `POST /auth/password/change` and the record that
    /// accompanies it are about the ACCOUNT, not about whatever tenant the client is
    /// currently pointed at, and a record sealed against the acting tenant is refused
    /// with *"the OPAQUE session was issued for a different tenant"*.
    ///
    /// The distinction only bites for an organization-level principal that has selected
    /// another tenant to act on; for everyone else the two tenants are the same value
    /// and this behaves identically to `opaque_enrollment()`. It is still the method to
    /// call for a self-service password change, because which principal is signed in is
    /// not something the call site usually knows.
    ///
    /// @throws NetworkError when no login has completed on this client yet — the
    ///   principal tenant is reported by the login response, so there is nothing to seal
    ///   against before then — and on the same terms as `opaque_enrollment()` otherwise.
    OpaqueEnrollment opaque_enrollment_for_self(const std::string& password);

    /// Whether this installation can perform OPAQUE (§23.2).
    ///
    /// Genuinely able to answer `false`: the protocol comes from
    /// `libaxiam_opaque_ffi`, a per-platform release asset rather than a package
    /// dependency, resolved with `dlopen` at run time so a consumer who never
    /// uses OPAQUE is not made to link it.
    ///
    /// Unlike the `srp_available` it replaces, a `true` here **is** a promise
    /// that every tenant will work: `srp_available` was unconditional while an
    /// `argon2id` tenant still failed at login, because this SDK's OpenSSL might
    /// have no Argon2 to offer.
    bool opaque_available() const;

    TokenPair refresh();
    /// End the session (§9 rule 9). With the credential of authenticate_device() there
    /// is no session to end: it is discarded, nothing is sent and the call succeeds.
    void logout();

    // ---- §5.2 rule 1: the acting tenant, on an existing client ----

    /// Select the tenant this client ACTS ON from now on (CONTRACT.md §5.2 rule
    /// 1, contract 1.51). Sends `X-Axiam-Tenant: tenant_id` on every `/api/v1`
    /// REST request this client makes from here — management, `check_access` /
    /// `batch_check`, `refresh`, `logout`, and every self-service and WebAuthn
    /// POST alike (§5.2.2 rule 4: the header is never withheld from those). A
    /// client that never calls this, or that calls \ref clear_acting_tenant,
    /// sends no `X-Axiam-Tenant` at all — byte-for-byte what it sent before
    /// 1.51.
    ///
    /// Mutates THIS client's shared session state and returns `*this` for
    /// chaining; every `Client` copy built from the same \ref builder "build()"
    /// call shares one `X-Axiam-Tenant` value, exactly as every copy already
    /// shares one cookie jar, one CSRF token and one tenant header — this is
    /// not a new kind of sharing, it is the existing one applied to a new
    /// field. A caller running two tasks against two tenants over one session
    /// wants two `Client` VALUES from two \ref builder "build()" calls (or one
    /// `with_acting_tenant` each), not two copies of one that would fight over
    /// this field.
    ///
    /// Gated on what THIS client currently knows (§5.2 rule 1's "gate it on
    /// what the SDK knows" clause):
    /// - **Holding a login result** (the most recent session-establishing
    ///   response reported a `LoginUserInfo` — §5.2.3's OPAQUE/SSO/WebAuthn/MFA-
    ///   setup carve-out resets this to "unknown" rather than to `false`; see
    ///   the README): refused client-side, with **zero wire calls**, as
    ///   `AuthzError`, unless `organization_level` is `true`; and refused the
    ///   same way when `reachable_tenant_ids` is present and does not name
    ///   `tenant_id` (§5.2.3 rule 4).
    /// - **Holding no login result** — a device token (\ref authenticate_device),
    ///   an organization-level service account, or a client with an injected
    ///   token: nothing to gate on, so the header is sent as asked and the
    ///   server's `403` is the answer.
    ///
    /// `tenant_id` MUST be a UUID (refused client-side, zero wire calls,
    /// otherwise — the server silently ignores a slug and acts on the caller's
    /// own tenant, reporting success about the wrong one).
    ///
    /// Documented as meaningful only for an organization-level principal, never
    /// as a general "switch tenant" capability (§5.2 rule 1).
    /// @throws NetworkError if `tenant_id` is not a UUID.
    /// @throws AuthzError if a held login result says the server would refuse it.
    Client& acting_tenant(const std::string& tenant_id);

    /// Stop sending `X-Axiam-Tenant`. Idempotent; harmless on a client that
    /// never set one.
    Client& clear_acting_tenant();

    /// The value \ref acting_tenant "acting_tenant()" last set, or
    /// `std::nullopt` when none is configured (construction, or after \ref
    /// clear_acting_tenant). Test/introspection helper.
    std::optional<std::string> acting_tenant_id() const;

    AccessDecision check_access(const std::string& action, const std::string& resource_id,
                                std::optional<std::string> scope = std::nullopt,
                                std::optional<std::string> subject_id = std::nullopt);
    AccessDecision can(const std::string& action, const std::string& resource_id,
                       std::optional<std::string> scope = std::nullopt,
                       std::optional<std::string> subject_id = std::nullopt);
    /// At most 100 checks: a longer list is refused with NetworkError before any request, it is
    /// not split (§11.2 rule 15). So is an `action` or `scope` over 256 bytes, here and in
    /// check_access(). The result holds one decision per check, in order, or the call throws.
    std::vector<AccessDecision> batch_check(const std::vector<AccessCheck>& checks);

    /// `POST /api/v1/auth/device` — device / service-account authentication via
    /// the configured mTLS client certificate (CONTRACT.md §6.1 rules 6–10,
    /// contract 1.51).
    ///
    /// **One call, no body, three fields back** (rule 6): `{ access_token,
    /// token_type, expires_in }`, exactly \ref DeviceAuth. `token_type` is
    /// `"Bearer"`. There is **no refresh token** — a server decision (D-6 of the
    /// dogfooding remediation plan) — so this client's §9 single-flight refresh
    /// guard has nothing to spend on this credential: a later `401` on it,
    /// including from THIS call itself, is surfaced as `AuthError` with **no**
    /// refresh attempt. Re-authenticate by calling this again, which costs one
    /// TLS handshake.
    ///
    /// **Reachable only on a client built with \ref Builder::with_client_cert**
    /// (rule 7). On a client without one, this throws `AuthError` **client-side,
    /// with zero wire calls** — the server would answer `401` regardless, so
    /// going to the wire would turn a configuration mistake into an
    /// authentication failure for no reason.
    ///
    /// **Adopted as this client's credential** (rule 6's "exactly as it adopts a
    /// login result"), the same way `login()` is: subsequent calls on this
    /// client (`check_access`, `management()`, …) present `access_token` as
    /// `Authorization: Bearer <token>`. This request, and every one after it,
    /// withholds any cookie a PRIOR session on this client left in the jar
    /// (`Client::Impl::no_stored_cookies`) — the server reads the `axiam_access`
    /// cookie before the `Authorization` header, so a client that adopted a
    /// device token while still replaying a stale cookie would run as the
    /// previous session's principal instead.
    ///
    /// **Every refusal is a `401`** (rule 8, server T22.4): an unknown,
    /// untrusted, expired, revoked or unbound certificate, and a `Server`-type
    /// certificate (§27.13 S-7), all map to `AuthError`. This call does not
    /// enter the §9 refresh guard for it: this IS the login. A `429` (the
    /// per-client-IP rate limit) follows §16 and is not an authentication
    /// failure — surfaced as `NetworkError`, never retried by this call (a POST
    /// is not §16-retry-eligible).
    ///
    /// **The token is certificate-bound, and CONTRACT.md §10.1 rule 9 applies to
    /// it** (rule 9, server T22.3): when AXIAM itself terminated the TLS
    /// handshake, `access_token` carries `cnf: { "x5t#S256": <thumbprint> }` and
    /// is usable only on a connection presenting that certificate — this
    /// client's own subsequent calls qualify because \ref Builder::with_client_cert
    /// configures the SAME identity on every request. A resource server
    /// verifying this token itself MUST go through
    /// `TokenAuthenticator::authenticate_sender_constrained`, never the plain
    /// `authenticate()`, which has no certificate evidence to check `cnf`
    /// against and refuses a bound token outright (see `authenticator.hpp`).
    /// `token_type` stays `"Bearer"` either way and MUST NOT be read as
    /// evidence of boundness.
    ///
    /// **What the token can do** (rule 10): a service-account token
    /// (`aud: axiam:m2m`), accepted by `check_access`/`batch_check` and by the
    /// §27 management operations §27.13's S-9 note lists, on exactly the terms
    /// a user's token would be.
    ///
    /// @throws AuthError when this client was not built with a client
    ///         certificate (client-side, zero wire calls) or on any server
    ///         refusal (401).
    /// @throws NetworkError on a 429 or a transport failure.
    DeviceAuth authenticate_device();

    // ---- §20 UMA 2.0 — Protection API and ticket grant ----
    //
    // `pat` is a Protection API Token: a CLIENT-credentials token carrying the
    // `uma_protection` scope (§20.2 rule 1). This SDK never substitutes its own
    // session for it; an empty PAT throws AuthError with no wire call.

    /// `GET /.well-known/uma2-configuration` (§20.1).
    ///
    /// Cached for five minutes, the floor §12.3 rule 6 sets for the OIDC
    /// document: an endpoint map is not a credential, and re-fetching it on
    /// every guarded request is a self-inflicted round trip. Every operation
    /// below calls this itself, so a caller normally never needs to.
    UmaConfiguration uma_discover();

    /// `POST /uma2/rreg/resource_set` (§20.1) — register a resource set. The
    /// returned id is directly usable as a UmaRequestedPermission's resource_id.
    UmaResourceSet uma_register_resource(const Sensitive<std::string>& pat,
                                         const std::string& name,
                                         std::optional<std::string> type = std::nullopt,
                                         std::vector<std::string> resource_scopes = {});

    /// `GET /uma2/rreg/resource_set/{id}` (§20.1).
    UmaResourceSet uma_read_resource(const Sensitive<std::string>& pat, const std::string& id);

    /// `PUT /uma2/rreg/resource_set/{id}` (§20.1) — replace a resource set.
    ///
    /// `resource_scopes` REPLACES the declared list; it does not merge with it
    /// (§20.2 rule 8). No read-modify-write: folding the current scopes in as a
    /// convenience would make removing a scope impossible through this SDK.
    UmaResourceSet uma_update_resource(const Sensitive<std::string>& pat, const std::string& id,
                                       const std::string& name,
                                       std::optional<std::string> type = std::nullopt,
                                       std::vector<std::string> resource_scopes = {});

    /// `DELETE /uma2/rreg/resource_set/{id}` (§20.1) — deregister.
    void uma_delete_resource(const Sensitive<std::string>& pat, const std::string& id);

    /// `GET /uma2/rreg/resource_set` (§20.1) — the ids THIS client registered.
    ///
    /// Not the tenant's resource tree: the server scopes the listing to the
    /// registering client, so a PAT is not an enumeration handle.
    std::vector<std::string> uma_list_resources(const Sensitive<std::string>& pat);

    /// `POST /uma2/perm` (§20.1) — mint a permission ticket.
    ///
    /// The ticket comes back wrapped: for its 60-second life it is the
    /// credential that converts into an RPT, and a short lifetime is not the
    /// same as a harmless one (§20.6).
    Sensitive<std::string> uma_request_ticket(const Sensitive<std::string>& pat,
                                              const std::vector<UmaRequestedPermission>& permissions);

    /// `POST /oauth2/token` with the UMA ticket grant (§20.1) — redeem a
    /// permission ticket for a Requesting Party Token.
    ///
    /// What this method deliberately does NOT do:
    ///
    /// * **No retry, ever** (§20.2 rule 6) — not on `5xx`, not on a transport
    ///   failure, not on `invalid_grant`. This is the one documented exception
    ///   to §16, and a security rule rather than a performance one: the ticket
    ///   is consumed *before* the request is evaluated, so a failed exchange has
    ///   already spent it, and a retry is a second redemption — exactly the
    ///   concurrent redemption a server whose storage engine this SDK cannot
    ///   attest may admit twice (ilpanich/axiam#302). The property holds
    ///   structurally: this call never enters execute_retrying()'s budget.
    /// * **No defaulted claim_token** (rule 2). Defaulting it to the resource
    ///   server's own PAT would mint an RPT for the resource server rather than
    ///   for the user. An empty one throws with no wire call, so a request that
    ///   could not have succeeded never spends a ticket.
    /// * **No auto-narrowing on `access_denied`** (rule 3). A partial grant is
    ///   refused whole; whether two-of-three permissions is useful is the
    ///   calling application's judgement, not this SDK's.
    /// * **No adoption** (rule 4). The RPT is the *requesting party's* token; it
    ///   is returned to the caller and never becomes this client's credential.
    /// * **No refresh token** (rule 5) — RequestingPartyToken has no member for
    ///   one.
    ///
    /// The four ticket refusals — unknown, expired, already used, minted by
    /// another client — all arrive as one `invalid_grant`, and this SDK does not
    /// guess which (§20.4): the server collapses them because telling them apart
    /// lets a caller probe for live ticket handles.
    ///
    /// @throws OAuthProtocolError carrying the `error` code, for any refusal
    ///         whose body is an OAuth2ErrorResponse — at any status.
    RequestingPartyToken uma_exchange_ticket(const UmaExchangeTicketParams& params);

    // ---- §12 OIDC relying party, §12.7 logout, §14 device grant, §15 exchange ----
    //
    // See <axiam/oidc.hpp> for the four things this surface deliberately will
    // not do — chiefly: it stores no correlation values, it never skips
    // ID-token validation, it adopts nothing, and it does not retry a grant.

    /// `GET /.well-known/openid-configuration` (§12.1).
    ///
    /// Cached per client for oidc_discovery_ttl (default and floor 300 s).
    /// §12.3 rule 6 governs that cache: it is per-client-instance, which
    /// satisfies the origin rule by construction because a client is bound to
    /// one base URL for its lifetime, and it is NOT keyed on the tenant —
    /// the document is a per-origin protocol artifact with no tenant-specific
    /// content. Concurrent callers share a single in-flight fetch.
    OidcConfiguration oidc_discover();

    /// Build the authorization-request URL (§12.1). **No network I/O**, and it
    /// does not touch the transport (§12.6).
    ///
    /// Constructs a 32-byte CSPRNG `state` and `nonce` (base64url, unpadded), a
    /// 43-character `code_verifier` from the RFC 7636 §4.1 unreserved set,
    /// `code_challenge = BASE64URL(SHA256(ASCII(verifier)))` with
    /// `code_challenge_method=S256`, and a URL carrying exactly the eight
    /// permitted query parameters and no others. `openid` is added to the scope
    /// when the caller omits it (§12.1 rule 4).
    ///
    /// @param config       An already-fetched document; the
    ///                     `authorization_endpoint` comes from it, never
    ///                     hardcoded.
    /// @param redirect_uri Required, and the CALLER must remember it: §12.1
    ///                     keeps it off AuthorizationRequest, and oidc_exchange
    ///                     must replay it byte-identically.
    AuthorizationRequest oidc_begin(const OidcConfiguration& config,
                                    const std::string& redirect_uri,
                                    std::optional<std::string> scope = std::nullopt);

    /// `oidc_begin` with the optional `idp_hint` (contract 1.65, §12.1).
    ///
    /// When engaged, the URL carries one more query parameter, **`axiam_idp_hint`**, exactly
    /// once and RFC 3986 percent-encoded: a relying party that already knows which provider
    /// its user should use sends the browser straight to it instead of the provider chooser.
    /// The value is a provider's UUID, its `provider_slug` or a branded kind name
    /// (`google`, `apple`, ...) and is sent AS GIVEN -- not trimmed, case-folded, parsed as a
    /// UUID or looked up. An unresolvable hint is ignored by the server. There is no
    /// `kc_idp_hint` alias. This SDK accepts no other caller-supplied query parameter, so the
    /// hint is the single source of the name.
    ///
    /// A separate overload rather than a defaulted fourth parameter on the one above, so the
    /// mangled name of the established entry point (and with it the library's ABI) is
    /// unchanged.
    ///
    /// @throws std::invalid_argument (C++'s local ValidationError mapping), with NO URL
    ///         built, when `idp_hint` is engaged and empty or longer than 256 bytes.
    AuthorizationRequest oidc_begin(const OidcConfiguration& config,
                                    const std::string& redirect_uri,
                                    std::optional<std::string> scope,
                                    std::optional<std::string> idp_hint);

    /// `POST /oauth2/token` with `grant_type=authorization_code` (§12.1).
    ///
    /// Validates the returned `id_token` against every §12.4 rule before
    /// returning, and discards the ENTIRE token set on any failure (rule 7) —
    /// the access and refresh tokens from the same response are never handed
    /// back. The failing rule is named by OidcValidationError::reason().
    ///
    /// **Not retried, ever** (§16.2): the authorization code is consumed by the
    /// attempt, so a retry replays a spent credential and turns a transient blip
    /// into an `invalid_grant` the caller cannot interpret.
    OidcTokenSet oidc_exchange(const OidcExchangeParams& params);

    /// `POST /oauth2/token` with `grant_type=refresh_token` (§12.1).
    ///
    /// A **distinct operation** from refresh(), which drives the cookie/opaque
    /// session at `/api/v1/auth/refresh` (§5.1). §12.1 forbids merging,
    /// aliasing, or falling back between them.
    ///
    /// **Single-flight** (§12.1, §9 rule 2). Concurrent callers presenting the
    /// SAME refresh token share ONE wire call and its one outcome; callers with
    /// different tokens do not contend. That is not a performance tweak — AXIAM
    /// rotates refresh tokens, so two threads racing on one would spend it twice
    /// and the loser would get an `invalid_grant` for a token that was good a
    /// millisecond earlier. §9 rule 5 permits this dedicated guard rather than
    /// the §1 cookie guard, whose API compares an access token's freshness — a
    /// comparison with no meaning for a `refresh_token` grant.
    OidcTokenSet oidc_refresh(const Sensitive<std::string>& refresh_token,
                              std::optional<std::string> scope = std::nullopt,
                              std::optional<std::string> tenant_id = std::nullopt);

    /// `POST /oauth2/token` with `grant_type=client_credentials` (§12.1) — the
    /// machine-to-machine login.
    ///
    /// **Two kinds of principal use this and the token differs** (§12.1). The
    /// configured `client_id` names either an OAuth2 client (`oa_…`) or a
    /// service account (`sa_…`); the request is byte-identical, so nothing here
    /// changes. What changes is the token: a service account's `sub` is its UUID
    /// rather than the client id (check `sub_kind` before assuming either), and
    /// it carries NO `scope` claim at all — a service account registers no
    /// scopes, so requesting one answers `invalid_scope`, and its authorization
    /// comes from its assigned roles. Both kinds get `aud: axiam:m2m`, so a §10
    /// guard fronting a resource server that accepts machine callers must be
    /// configured to expect that (§10.1 rule 6).
    ///
    /// **Adoption is a MAY (§12.1) and this SDK does not.** The token is
    /// returned; nothing is installed on the client. §14.3 rule 4 requires
    /// device_login() to take the same posture, and it does.
    OidcTokenSet login_client_credentials(std::optional<std::string> scope = std::nullopt,
                                          std::optional<std::string> tenant_id = std::nullopt);

    /// `POST /oauth2/introspect` (§12.1) — RFC 7662.
    ///
    /// **Confidential clients only** (§12.1 rule 4): `token`, `client_id` and
    /// `client_secret` are all required, so a client built without a secret is
    /// refused client-side rather than sending a request that cannot succeed.
    ///
    /// A `401` carrying an `OAuth2ErrorResponse` is a CLIENT-AUTHENTICATION
    /// failure, not a session expiry: §12.3 rule 3 forbids it entering the §9
    /// refresh guard, because refreshing cannot fix a wrong client secret.
    IntrospectionResult introspect(const Sensitive<std::string>& token,
                                   std::optional<std::string> token_type_hint = std::nullopt,
                                   std::optional<std::string> tenant_id = std::nullopt);

    /// `POST /oauth2/revoke` (§12.1) — RFC 7009. Returns nothing.
    ///
    /// **Idempotent by design**: per RFC 7009 the server answers `200` for an
    /// unknown, expired or already-revoked token, and this MUST report that as
    /// success — that idempotence is the whole point of the endpoint. A `5xx` is
    /// still a failure (§12.1 rule 5, corrected in contract 1.5: returning void
    /// does not turn a server error into a success). A public client may revoke.
    void revoke(const Sensitive<std::string>& token,
                std::optional<std::string> token_type_hint = std::nullopt,
                std::optional<std::string> tenant_id = std::nullopt);

    /// `POST /api/v1/auth/federation/oidc/start` (§12.1) — begin SSO against an
    /// upstream IdP.
    ///
    /// Carries org/tenant context in the JSON body per §5.1: one tenant form and
    /// one org form, whichever this client was constructed with. Slug forms are
    /// valid here — unlike the five `/oauth2` operations, which need a UUID
    /// query parameter.
    ///
    /// §12.4 does NOT apply to this pair: no ID token reaches the SDK, and the
    /// federation nonce never leaves the server (§12.1 note 7). Round-trip
    /// `state` unmodified into sso_complete() and do not synthesise a nonce.
    SsoStartResult sso_start(const std::string& federation_config_id,
                             const std::string& redirect_uri);

    /// `POST /api/v1/auth/federation/oidc/callback` (§12.1) — complete SSO.
    ///
    /// The session arrives as `Set-Cookie` (§12.1 note 6), so the §4 cookie-jar
    /// requirement applies verbatim.
    ///
    /// Contract 1.77 (§12.1 rule 12e): an application with its own callback page passes
    /// `callback_config_id`, the id of the provider whose address the browser came back to, and
    /// the return's `iss` parameter as it came. Both are sent only when given; a return at
    /// another provider's address or with another issuer is refused with AuthError.
    SsoCompleteResult sso_complete(const std::string& code, const std::string& state,
                                   const std::optional<std::string>& callback_config_id =
                                       std::nullopt,
                                   const std::optional<std::string>& iss = std::nullopt);

    /// `GET /api/v1/auth/federation/providers` (§12.1) — which "Sign in with X"
    /// buttons to render for a workspace.
    ///
    /// The workspace travels as **query parameters**, not a body: this is the one
    /// §12 operation that is a `GET`. Each argument overrides what this client
    /// was constructed with; §5.1's precedence applies, so a UUID form replaces
    /// the matching slug form. Nothing is required.
    ///
    /// **An empty vector is a success, and the only success there is** (§12.1
    /// note 9). An unknown organization, a known one with no providers, and a
    /// request naming no organization at all all answer `200` with an empty
    /// array. This never becomes a not-found error and is never refused
    /// client-side: the endpoint is shaped so it cannot enumerate org or tenant
    /// slugs, and restoring the distinction would restore the oracle. A caller
    /// learns it named the workspace wrongly at the start operations, where every
    /// failure is a uniform `401`.
    ///
    /// Dispatch on each provider's `protocol` to choose the start operation
    /// (note 10) — never on `provider_kind`.
    std::vector<FederationProvider> sso_providers(
        std::optional<std::string> org_id = std::nullopt,
        std::optional<std::string> org_slug = std::nullopt,
        std::optional<std::string> tenant_id = std::nullopt,
        std::optional<std::string> tenant_slug = std::nullopt);

    /// `POST /api/v1/auth/federation/oauth2/start` (§12.1) — begin a login through
    /// a **plain-OAuth2** upstream (GitHub, Facebook, any `generic_oauth2`).
    ///
    /// Call this, and not sso_start(), exactly when the provider's `protocol` is
    /// `kFederationProtocolOAuth2` (note 10). The server refuses a mismatch with
    /// `400` rather than accepting it silently.
    ///
    /// **PKCE is mandatory here and entirely server-side** (note 11): the server
    /// generates and stores the verifier and never returns it, so this SDK
    /// computes none and sends none. The OAuth2 variant also carries reduced
    /// assurance — no ID token, so no signature, no `nonce` and no `aud`.
    ///
    /// A `400` can also mean the deployment does not accept `redirect_uri`'s
    /// **origin** (§12.1 rule 12a). §2 maps `400` to NetworkError — this
    /// taxonomy's configuration/programming-error member, as distinct from the
    /// AuthError a `401` gets — and it is not retried. Never build a
    /// `redirect_uri` from a value the identity provider supplied.
    SsoStartResult sso_start_oauth2(const std::string& federation_config_id,
                                    const std::string& redirect_uri);

    /// `POST /api/v1/auth/federation/oauth2/callback` (§12.1) — finish a
    /// plain-OAuth2 login.
    ///
    /// The SPA calls this same-origin, so the session arrives directly as
    /// `Set-Cookie` and the §4 cookie-jar requirement applies verbatim. The
    /// server recovers the whole context from the single-use `state`.
    SsoCompleteResult sso_complete_oauth2(const std::string& code, const std::string& state);

    /// `POST /api/v1/auth/federation/handoff` (§12.1) — redeem a handoff code.
    ///
    /// SAML and Apple's `response_mode=form_post` return **cross-site**, so the
    /// server cannot set `SameSite=Strict` cookies on that response. It redirects
    /// the browser to the SPA callback with the code in the `kHandoffQueryParam`
    /// query parameter; *this* same-origin POST is the one that carries
    /// `Set-Cookie` (note 12).
    ///
    /// The code is single-use and lives `kHandoffCodeTtlSeconds` seconds.
    /// Unknown, expired and already-redeemed all answer the same `401`,
    /// deliberately — so a `401` here is **terminal**: the code is gone either
    /// way, and this SDK issues the redemption exactly once and never retries it.
    SsoCompleteResult sso_complete_handoff(const std::string& code);

    /// Verify a back-channel logout token the OP POSTed to this RP (§12.7.1).
    ///
    /// No network I/O of its own: it verifies against the JWKS this client
    /// already caches, through the same §12.4 verifier — there is no second
    /// key-fetching path (§12.7.3 rule 1).
    ///
    /// **This is the half that carries security weight.** The input arrives
    /// unsolicited, from the network, and instructs the RP to terminate a
    /// session. Every §12.7.3 check is enforced, and the two easiest to skip are
    /// the two that matter most: `events` must carry the backchannel-logout key
    /// with an object value (it is what distinguishes a logout token from an ID
    /// token), and `nonce` MUST BE ABSENT (its presence is the documented
    /// signature of an ID token being replayed — this rejects rather than
    /// ignoring).
    ///
    /// Verifying the SAME token twice succeeds both times, deliberately:
    /// delivery is at-least-once, dedup is the RP's job through `jwt_id`, and an
    /// SDK that failed the second delivery would break a legitimate retry.
    ///
    /// @throws OidcValidationError on a signature-layer failure, AuthError on
    ///         any other rule. Neither message echoes the token (rule 8).
    VerifiedLogoutToken verify_logout_token(const std::string& logout_token);

    /// `POST /oauth2/device_authorization` (§14.1) — start the RFC 8628 grant.
    ///
    /// **Client authentication (contract 1.62, §14.1 rule 2).** The endpoint
    /// authenticates the client by the method it is registered for, as
    /// `/oauth2/token` does. A client built with `oidc_client_secret()` sends it
    /// here as `client_secret` in the form body, and at every poll
    /// (device_poll()) -- never as `Authorization: Basic`, whichever of
    /// `client_secret_post` and `client_secret_basic` it is registered for
    /// (§12.1 rule 3 stands). A **public** client, the usual device, sends
    /// `client_id` and no credential at either endpoint, is not refused here for
    /// having none, and is refused by the server if it does send one. A
    /// credential goes out only when you configured one. This SDK implements no
    /// `private_key_jwt` assertion and no DPoP proof; an mTLS client certificate
    /// (Builder::with_client_cert) is presented on the connection.
    ///
    /// A failed client authentication is `401 invalid_client`, raised as
    /// OAuthProtocolError with that `error`: terminal, sent once, never retried.
    /// A client that does not hold the grant is `400 unauthorized_client`.
    DeviceAuthorization device_authorize(std::optional<std::string> scope = std::nullopt,
                                         std::optional<std::string> tenant_id = std::nullopt);

    /// One `POST /oauth2/token` with the device-code grant (§14.1) — a SINGLE
    /// poll.
    ///
    /// It sends `client_id` on every poll (§14.1 rule 3) and the same credential
    /// as device_authorize() -- the client secret in the form body when one is
    /// configured, nothing for a public client (contract 1.62). A `401
    /// invalid_client` -- an unknown client, a failed or missing credential, a
    /// credential sent by a public client, or a bound client's missing proof --
    /// is an OAuthProtocolError with `error() == "invalid_client"` (§14.2 rule
    /// 5): terminal, never retried. `token_type` is read as the response says
    /// (`DPoP` for a bound client), never assumed `Bearer`.
    ///
    /// The five RFC 8628 §3.5 answers all arrive as `400`, which §2 would map to
    /// a generic error; §14.2 rule 5 overrides that and requires dispatching on
    /// the `error` field first. This throws OAuthProtocolError carrying that
    /// field, so a caller driving its own loop can tell `authorization_pending`
    /// and `slow_down` (keep going) from `access_denied`, `expired_token` and
    /// `invalid_grant` (stop) — §14.2 rule 3 keeps the first two of those
    /// terminal codes DISTINCT, because "a human said no" and "nobody answered"
    /// are the only thing a device can act on.
    ///
    /// A `429` is an OAuthProtocolError with `error() == "rate_limit_exceeded"` and the
    /// response's `Retry-After` on `retry_after()`, whatever its body names (§14.2 rule 9,
    /// contract 1.64); it is not retried within the call and is not terminal: wait at least
    /// `Retry-After` (or one interval) without raising the interval -- device_login() does. A
    /// `5xx` is a NetworkError whatever its body (rule 6).
    OidcTokenSet device_poll(const Sensitive<std::string>& device_code,
                             std::optional<std::string> tenant_id = std::nullopt);

    /// The composed helper (§14.3): authorize, hand the caller the codes, poll
    /// to completion.
    ///
    /// Polling follows §14.2 exactly. The interval starts at the SERVER's value
    /// (5 s when it sent none — no faster floor may be hard-coded); `slow_down`
    /// adds 5 s to the CURRENT interval permanently and never resets it, because
    /// an SDK that backs off for one round and returns to the original rate will
    /// be told to slow down again forever; and the loop stops at `expires_in`
    /// even if the server has not yet said `expired_token`, because the deadline
    /// is authoritative and the extra requests are pure load.
    ///
    /// A `429` is waited out (§14.2 rule 9, contract 1.64), whatever its body names: the loop
    /// waits `Retry-After` (a minimum, capped at `expires_in`), counts it as one interval and
    /// does NOT raise the interval -- only the `400 slow_down` does.
    ///
    /// A `5xx` (whatever its body) or transport failure mid-poll is NOT terminal (§14.2 rule 6): it
    /// has already been through the §16 bounded retry inside the poll, whose
    /// budget is per attempt and separate from this loop, and a server restart
    /// mid-flow must not lose a grant the user already approved.
    ///
    /// The token set is RETURNED, not adopted — the same posture
    /// login_client_credentials() takes, which §14.3 rule 4 requires an SDK to
    /// match rather than inventing a second one.
    ///
    /// @param display Called ONCE, before the first poll (§14.3 rule 2). The SDK
    ///        does not print the codes on the caller's behalf and does not begin
    ///        polling until this returns.
    OidcTokenSet device_login(DeviceCodeDisplay display,
                              std::optional<std::string> scope = std::nullopt,
                              std::optional<std::string> tenant_id = std::nullopt);

    /// `POST /oauth2/token` with the RFC 8693 grant (§15.1).
    ///
    /// The exchanging client AUTHENTICATES — unlike §14's device, this is a
    /// confidential service, and a client with no configured secret is refused
    /// client-side.
    ///
    /// What this deliberately does NOT do: no retry, downgrade or rewrite on
    /// `unauthorized_client` (§15.2 rule 2); no auto-narrowing on
    /// `invalid_scope` (rule 3); no refresh token, ever (rule 4 — ExchangedToken
    /// has nowhere to put one, and this result never enters the §9 guard); and
    /// **no adoption** (rule 5), which is a MUST NOT here where adoption
    /// elsewhere is a MAY.
    ///
    /// A cross-tenant subject token answers `invalid_grant`, and this SDK does
    /// not try to tell "wrong tenant" from "bad token" (§15.3): the server
    /// collapses them because distinguishing them is a tenant-enumeration
    /// signal.
    ExchangedToken token_exchange(const TokenExchangeParams& params);

    // ---- §28.12 RFC 7592 client configuration (contract 1.53) ----
    //
    // A client that registered itself through `POST /oauth2/register` received,
    // once, a `registration_client_uri` and a `registration_access_token`. With the
    // two it reads, replaces and deletes ITS OWN registration. The four rules
    // (§28.12.2) shape all three:
    //
    //  1. The URI is used verbatim — query included — and only at THIS client's
    //     base URL origin (scheme, host, port; http only for a loopback base). Any
    //     other is refused before any request with std::invalid_argument (C++'s
    //     local ValidationError mapping, §28.7), naming no part of the URI.
    //  2. The token travels in `Authorization: Bearer` only.
    //  3. It is not the SDK's session: no access token, no cookie (read or
    //     adopted), no CSRF or tenant header, no redirect followed, and a 401
    //     never reaches the §9 refresh guard.
    //  4. Neither write is retried, on any status or transport error.
    //
    // A body with an `error` member is an OAuthProtocolError at any status (401
    // `invalid_token`, 400 `invalid_client_metadata`, …); otherwise §2 by status.

    /// `GET registration_client_uri` (RFC 7592 §2.1) — read this client's
    /// registration. The result carries neither the token nor the secret (the
    /// server never returns them on a read), and every member an update needs.
    ///
    /// Retried per §16 on a transport failure, 408, 429 or 5xx — never on another
    /// 4xx: an answer the server has given is not repeated.
    ClientRegistration read_client_registration(
        const std::string& registration_client_uri,
        const Sensitive<std::string>& registration_access_token);

    /// `PUT registration_client_uri` (RFC 7592 §2.2) — REPLACE this client's
    /// registration, and receive a ROTATED token.
    ///
    /// `metadata` is the **whole** registration: a member it omits is a member the
    /// server deletes. Start from read_client_registration()'s result, which keeps
    /// every member (extras included), and change what you mean to change. The SDK
    /// sets `client_id` to `metadata.client_id` and never sends
    /// `registration_access_token`, `registration_client_uri`,
    /// `client_secret_expires_at`, `client_id_issued_at` or `client_secret`.
    ///
    /// **Persist the returned `registration_access_token` before doing anything
    /// else.** From the moment the server answers it is the only valid token: the
    /// one you presented is dead for every operation.
    ///
    /// **Never retried** — not on a transport error, not on a 5xx. An update that
    /// reached the server and lost its answer has already rotated the token; a
    /// retry with the old one is a 401 that locks you out of your own
    /// registration. On a lost answer, read with the token you hold: a 401 means
    /// the update landed.
    ClientRegistration update_client_registration(
        const std::string& registration_client_uri,
        const Sensitive<std::string>& registration_access_token,
        const ClientRegistration& metadata);

    /// `DELETE registration_client_uri` (RFC 7592 §2.3) — delete this client's
    /// registration; a 204 returns normally. **Never retried**: a retry after a
    /// lost 204 reads 401 and would report a successful deletion as a failure.
    void delete_client_registration(const std::string& registration_client_uri,
                                    const Sensitive<std::string>& registration_access_token);

    // ---- §33 CIBA — client-initiated backchannel authentication (contract 1.58) ----
    //
    // A client that already knows whom it wants to authenticate asks AXIAM to
    // authenticate that user ON ANOTHER DEVICE; AXIAM notifies the user, who
    // approves or refuses on the console. The client collects the tokens at the
    // token endpoint — by polling (ciba_await), or once after AXIAM pings it
    // (ciba_handle_ping, then ciba_poll).
    //
    // The client ALWAYS authenticates (§33.1): client_secret_post with the
    // configured oidc_client_secret(), or — a `tls_client_auth` client — the §6.1
    // certificate with `client_id` alone in the form. A client built with neither
    // is refused locally with AuthError, before any request. `tenant_id` goes in
    // the query, never the body; X-Tenant-ID as for every /oauth2 call.
    //
    // Two things a caller must not read into a success:
    //  * A successful ciba_initiate() proves NOTHING about the user (§33.3 rule 4):
    //    AXIAM answers a hint naming nobody, a locked user and a real one
    //    identically; the only sign a user did not answer is `expired_token`.
    //  * A ping says the request was decided, never how (§33.2): the outcome —
    //    tokens, `access_denied` or `expired_token` — comes from ciba_poll().
    //
    // Ping mode: answer the ping 204 as soon as ciba_handle_ping() returns, THEN
    // call ciba_poll() once (again at `interval` on `authorization_pending` /
    // `slow_down`); if no ping has arrived after half of `expires_in`, fall back
    // to ciba_await() (§33.7 rule 6) — a ping is at-least-once, never guaranteed.

    /// `POST /oauth2/bc-authorize` (CIBA Core §7) — ask AXIAM to authenticate a
    /// user on another device. The endpoint is discovery's
    /// `backchannel_authentication_endpoint` — its `mtls_endpoint_aliases` entry on
    /// an mTLS client (§21.3 rule 2) — and its absence is an AuthError ("this
    /// server does not support CIBA"), never a guessed path.
    ///
    /// Sends exactly the members `params` sets, form-encoded; with a `signer`,
    /// ONLY client authentication and one signed `request` JWT carrying them
    /// (§33.2 signed: `iss` = client_id, `aud` = the issuer, `iat` = `nbf` = now,
    /// `exp` = now + 300 s, a fresh 128-bit `jti`; `requested_expiry` a number).
    ///
    /// **Never retried** — not on a transport error, a 5xx or a 429 (§33.7 rule
    /// 1): each accepted call stores a request and may notify a person. On a lost
    /// answer, let it expire and ask again deliberately.
    ///
    /// @throws AuthError without a request when the client has no credential.
    /// @throws std::invalid_argument without a request for a ping-mode request
    ///         with an empty client_notification_token.
    /// @throws OAuthProtocolError for the server's refusals at any status — e.g.
    ///         `invalid_binding_message` with its `error_description`, or a 429's
    ///         `rate_limit_exceeded`; otherwise §2 by status.
    CibaInitiateResponse ciba_initiate(const CibaInitiateParams& params);

    /// One token request with `grant_type=urn:openid:params:grant-type:ciba`
    /// (CIBA Core §10.1) at the token endpoint (its mTLS alias as for every token
    /// call). The §33.3 rule 6 answers are OAuthProtocolErrors and are NOT
    /// retried: `authorization_pending`, `slow_down` (non-terminal),
    /// `access_denied` and `expired_token` (terminal and distinct —
    /// OAuthProtocolError::is_access_denied() / is_expired_token()),
    /// `invalid_grant`. A transport failure, 5xx, 408 or bodiless 429 is retried
    /// per §16 within the call. **A 5xx is transient whatever its body** — AXIAM's
    /// own `500 {"error":"server_error"}` included — and, once §16 is spent, is a
    /// NetworkError, never an OAuthProtocolError (contract 1.59, §34.2 P8).
    ///
    /// A 200 is the §12 token set, its ID token validated as for every grant (no
    /// nonce). **Store the tokens before anything else**: a request is redeemed
    /// once, and a second ciba_poll() for it is `invalid_grant` (§33.7 rule 7).
    OidcTokenSet ciba_poll(const Sensitive<std::string>& auth_req_id,
                           std::optional<std::string> tenant_id = std::nullopt);

    /// Poll `initiated` to a terminal outcome (§33.7), surfacing nothing to the
    /// user (AXIAM notified them):
    ///  * the first poll waits one `interval` (5 s when the response had none);
    ///  * `slow_down` adds 5 s to the interval, cumulatively and for good;
    ///    `authorization_pending` never lowers it;
    ///  * a transport failure, 5xx (with or without an `error` body, §34.2 P8)
    ///    or 429 that outlived §16 waits an interval and polls again;
    ///  * polling stops at `received_at + expires_in`: when the NEXT poll would
    ///    fall at or past it, `expired_token` is raised locally, without a request.
    ///
    /// Returns the token set WITHOUT adopting it as this client's credential —
    /// the posture of device_login() and login_client_credentials(). The clock is
    /// injectable (CibaAwaitOptions::clock) so the schedule is testable.
    OidcTokenSet ciba_await(const CibaInitiateResponse& initiated,
                            const CibaAwaitOptions& options = {});

    /// Check a ping AXIAM delivered to your notification endpoint and return the
    /// `auth_req_id` it names (CIBA Core §10.2). **No I/O, synchronous**, and it
    /// neither answers the HTTP request nor calls the token endpoint.
    ///
    /// `headers` are the request's headers as name/value pairs (duplicates
    /// kept); `body` its raw body; `expected_token` the client_notification_token
    /// you sent with the request.
    ///
    ///  1. Exactly one `Authorization` header (name matched case-insensitively),
    ///     `Bearer` in any case, ONE space, and the token — compared in constant
    ///     time (CRYPTO_memcmp). Otherwise AuthError, whose message names no value.
    ///  2. A JSON object with a non-empty string `auth_req_id`; any other member is
    ///     ignored, never acted on. Otherwise std::invalid_argument (C++'s local
    ///     ValidationError mapping).
    ///
    /// It does not check that the `auth_req_id` is one you issued: the token
    /// endpoint answers `invalid_grant` for any other.
    Sensitive<std::string> ciba_handle_ping(
        const std::vector<std::pair<std::string, std::string>>& headers,
        const std::string& body, const Sensitive<std::string>& expected_token) const;

    // ---- §24 WebAuthn / passkeys ----
    //
    // The six wire operations. See <axiam/webauthn.hpp> for what is deliberately
    // absent (§24.6b's ceremony helper — a C++ program has no authenticator) and
    // for the JSON bridge that stands in its place.
    //
    // THE SERVER OWNS THE OPTIONS AND VERIFIES THE RESPONSE (§24.0). Every
    // `response` argument below is the platform's own response JSON, forwarded
    // VERBATIM: it is spliced into the request body as text rather than parsed
    // into a model and printed back out, because re-encoding a signed buffer is
    // three chances to corrupt it in service of nothing. A string that is not a
    // JSON object is refused client-side, with no wire call.

    /// `POST /api/v1/auth/webauthn/register/start` (§24.1) — begin enrolling a
    /// passkey for the signed-in user.
    ///
    /// Requires a session, and refuses CLIENT-SIDE WITH NO WIRE CALL when there
    /// is none: a passkey is enrolled BY a signed-in user, for themselves.
    ///
    /// A `503` here means the tenant's attestation policy needs FIDO metadata
    /// the server cannot reach — a configuration state, not a transient one —
    /// and §24.4 rule 2 deliberately does not retry it.
    WebauthnChallenge webauthn_register_start();

    /// `POST /api/v1/auth/webauthn/register/finish` (§24.1) — hand the
    /// authenticator's answer back and store the credential.
    ///
    /// `current_password` (§5.2 rule 4, contract 1.74) is OPTIONAL and is sent as the
    /// body's `current_password` member only when given. The server requires it (400
    /// `validation_error`) once the account already has a confirmed factor, and answers a
    /// wrong one with 401, which counts toward lockout; this call makes exactly one
    /// attempt and never re-sends it. It is a Sensitive value and is never logged.
    ///
    /// A `403` here is the one error whose BODY matters (§24.4 rule 1): the
    /// tenant's attestation policy rejected THIS authenticator, and the server's
    /// message is the only place that says which one would be accepted, so it is
    /// surfaced in the thrown AuthzError.
    WebauthnCredential webauthn_register_finish(const Sensitive<std::string>& state_token,
                                                const std::string& credential_name,
                                                const std::string& response,
                                                const std::optional<Sensitive<std::string>>&
                                                    current_password = std::nullopt,
                                                const std::optional<Sensitive<std::string>>&
                                                    step_up_token = std::nullopt,
                                                const std::optional<SecondFactorProof>&
                                                    factor_proof = std::nullopt);

    /// `POST /api/v1/auth/webauthn/step-up/start` (§24.1, contract 1.77) — a challenge for a
    /// passkey or security key the signed-in account already has. It signs nobody in: pass its
    /// `state_token` and the ceremony's response to SecondFactorProof::webauthn().
    WebauthnChallenge webauthn_step_up_start();

    /// `POST /api/v1/auth/webauthn/authenticate/start` (§24.1) — begin the
    /// SECOND-FACTOR ceremony.
    ///
    /// Continues a login() that answered `mfa_required` with `"webauthn"` among
    /// its available methods; `challenge_token` is that login's token. A
    /// DIFFERENT FLOW from webauthn_discoverable_start(), not the same one with
    /// a flag (§24.2) — which is why the token is required here and absent
    /// there.
    WebauthnChallenge webauthn_authenticate_start(const Sensitive<std::string>& challenge_token);

    /// `POST /api/v1/auth/webauthn/authenticate/finish` (§24.1).
    ///
    /// On success this client is signed in: the server sets the same cookie
    /// triple `POST /api/v1/auth/login` sets, and the §17 decision memo is
    /// cleared because the subject changed (§24.3).
    WebauthnLoginResult webauthn_authenticate_finish(const Sensitive<std::string>& state_token,
                                                     const std::string& response);

    /// `POST /api/v1/auth/webauthn/authenticate/discoverable/start` (§24.1) —
    /// begin the usernameless ceremony.
    ///
    /// A PRIMARY FACTOR: nothing precedes it, `allowCredentials` comes back
    /// empty, and the assertion itself identifies the user. Pass no workspace to
    /// have it filled from this client's own configured identity.
    ///
    /// Unlike authenticate/finish, discoverable/finish fires the
    /// `login.post_auth` reactor hook (§22.5) — the former continues a login
    /// already gated at its password step, and this one has no such step.
    WebauthnChallenge webauthn_discoverable_start(
        std::optional<WebauthnWorkspace> workspace = std::nullopt);

    /// `POST /api/v1/auth/webauthn/authenticate/discoverable/finish` (§24.1).
    /// Adopts credentials exactly as webauthn_authenticate_finish() does.
    WebauthnLoginResult webauthn_discoverable_finish(const Sensitive<std::string>& state_token,
                                                     const std::string& response);

    /// `POST /api/v1/auth/webauthn/setup/register/start` (§24.1, contract
    /// 1.45) — the WebAuthn twin of mfa_setup_enroll(): enrol a passkey or
    /// security key as the FIRST factor a forced-enrolment login demanded.
    ///
    /// Reached exactly where mfa_setup_enroll() is: when
    /// LoginResult::mfa_setup_required is set. There is no session yet and
    /// this call needs none — the setup token is the only credential, and it
    /// travels in the request body. An account that already has a factor is
    /// refused with the same `400` mfa_setup_enroll() gives (a setup token
    /// adds a first factor, never a second).
    ///
    /// This call MUST NOT carry the client's session credential even when one
    /// is configured (§24.1) — see CONTRACT.md §24.8's transport-level test.
    WebauthnChallenge webauthn_setup_register_start(const Sensitive<std::string>& setup_token);

    /// `POST /api/v1/auth/webauthn/setup/register/finish` (§24.1, §25.2 rule
    /// 2, contract 1.45) — finish forced enrolment with a passkey or security
    /// key and, with it, the login that was interrupted.
    ///
    /// Adopts credentials EXACTLY as mfa_setup_confirm() does, because it IS
    /// the completion of a login (§25.2 rule 2) — including clearing the §17
    /// memo — and, like webauthn_setup_register_start(), carries no session
    /// credential outbound: the setup token is the only credential this call
    /// accepts, and attaching a second one is what §24.1 forbids.
    LoginResult webauthn_setup_register_finish(const Sensitive<std::string>& setup_token,
                                               const Sensitive<std::string>& state_token,
                                               const std::string& credential_name,
                                               const std::string& response);

    // ---- §25 account lifecycle and MFA enrolment ----
    //
    // See <axiam/account.hpp>. Six of the nine are unauthenticated by design.

    /// `POST /api/v1/auth/mfa/enroll` (§25.1) — start voluntary TOTP enrolment
    /// for the signed-in user.
    ///
    /// Changes nothing about the current session. In particular it does NOT
    /// clear the §17 decision memo: the subject has not changed, and discarding
    /// a warm memo on an unrelated profile action costs a round trip on every
    /// check that follows (§25.2 rule 3).
    ///
    /// ENROLMENT IS TWO CALLS AND THIS IS ONLY THE FIRST. The factor is not
    /// active until mfa_confirm() accepts a code derived from the returned
    /// secret, and §25.2 rule 4 forbids a composed one-call helper here — the
    /// human step in the middle is not something a helper can wait for.
    MfaEnrollment mfa_enroll();

    /// `POST /api/v1/auth/mfa/confirm` (§25.1) — activate the factor
    /// mfa_enroll() offered. Returns the server's own `mfa_enabled` answer.
    ///
    /// `current_password` (§5.2 rule 4, contract 1.74) is OPTIONAL and sent as the body's
    /// `current_password` member only when given; the server requires it (400) when the
    /// account already has a confirmed factor and answers a wrong one with 401, which counts
    /// toward lockout. One attempt, never re-sent. Sensitive: never logged.
    ///
    /// Contract 1.77: `step_up_token` replaces `current_password` for an account without one, and
    /// `factor_proof` proves the factor the account already has (`totp_code` is the new app's).
    bool mfa_confirm(const std::string& totp_code,
                     const std::optional<Sensitive<std::string>>& current_password = std::nullopt,
                     const std::optional<Sensitive<std::string>>& step_up_token = std::nullopt,
                     const std::optional<SecondFactorProof>& factor_proof = std::nullopt);

    /// `POST /api/v1/auth/mfa/setup/enroll` (§25.1) — start the enrolment a
    /// login() demanded.
    ///
    /// Reached when LoginResult::mfa_setup_required is set: the tenant requires
    /// MFA and this account has none. There is no session yet — the setup token
    /// IS the credential.
    MfaEnrollment mfa_setup_enroll(const Sensitive<std::string>& setup_token);

    /// `POST /api/v1/auth/mfa/setup/confirm` (§25.1) — finish forced enrolment
    /// and, with it, the login that was interrupted.
    ///
    /// Adopts credentials exactly as login() does, because it IS the completion
    /// of a login (§25.2 rule 2) — including clearing the §17 memo.
    LoginResult mfa_setup_confirm(const Sensitive<std::string>& setup_token,
                                  const std::string& totp_code);

    /// `POST /api/v1/auth/verify-email` (§25.1). Unauthenticated; the tenant is
    /// a BODY field.
    void verify_email(const Sensitive<std::string>& token, const std::string& tenant_id);

    /// `POST /api/v1/auth/resend-verification` (§25.1) — the UNAUTHENTICATED
    /// resend, for a caller with no session. The tenant is a BODY field.
    ///
    /// RETURNS NORMALLY WHATEVER THE OUTCOME. The address may not exist, may
    /// already be verified, or may be over the daily limit, and the server
    /// answers identically in every case because it takes an address from an
    /// anonymous caller: anything else is an oracle for which addresses have
    /// accounts (§25.4).
    ///
    /// A caller that IS signed in wants resend_own_verification(), which says
    /// what happened. §25.7 rule 2 forbids routing either of these to the
    /// other, and this SDK does not.
    void resend_verification(const std::string& email, const std::string& tenant_id);

    /// `POST /api/v1/users/me/resend-verification` (§25.1, §25.7) — resend the
    /// SIGNED-IN caller's own verification mail, and say what happened.
    ///
    /// Takes no address. The server reads it off the caller's own record, and
    /// this signature deliberately offers no way to name a different one: a
    /// parameter here would let an authenticated session mail an arbitrary
    /// address.
    ///
    /// Unlike resend_verification() this reports the outcome, because the
    /// caller is signed in to the account it is asking about and none of the
    /// outcomes tells it anything it did not already bring with it:
    ///
    ///  - returns      — a token was minted and the mail ENQUEUED. Delivery is
    ///                   asynchronous and can still fail at the provider; a
    ///                   queue that accepts everything in front of a provider
    ///                   that rejects it looks exactly like this succeeding
    ///                   (§25.7 rule 3).
    ///  - AuthzError   — from `409`: already verified, or an account state that
    ///                   must not be sent a live token.
    ///  - NetworkError — from `429`: the daily resend limit.
    ///  - AuthError    — there is no session. Raised client-side, with NO wire
    ///                   call.
    ///
    /// §25.7 rule 2 forbids falling back to the unauthenticated endpoint on
    /// either failure, and this SDK does not: that fallback turns both back
    /// into a silent success and restores the bug this operation exists to
    /// fix, with an extra round trip.
    void resend_own_verification();

    /// `POST /api/v1/auth/reset` (§25.1) — ask for a reset mail.
    ///
    /// RETURNS NORMALLY WHETHER OR NOT THE ADDRESS EXISTS, and this SDK exposes
    /// no way to tell the two apart. That is not an omission to improve on: a
    /// client that surfaced a "no such user" state — even one inferred from
    /// timing — would turn the endpoint into the account-enumeration oracle its
    /// uniform response exists to prevent (§25.4).
    void request_password_reset(const PasswordResetRequest& request);

    /// `GET /api/v1/auth/reset/context?token=…` (§25.1) — the OPAQUE policy for
    /// the account a reset token belongs to.
    ///
    /// Call this before confirm_password_reset() on any tenant that might have
    /// §23 enabled: the client has to build a registration record, and building
    /// one needs parameters it cannot know before it has a token to ask with.
    /// Sending a plaintext password to a tenant in `opaque_mode: required` is
    /// refused, and refused late (§25.4 rule 1).
    ///
    /// A `404` means unknown, expired OR already-consumed, deliberately without
    /// distinguishing them; this SDK does not distinguish them either (§25.4
    /// rule 3).
    PasswordResetContext password_reset_context(const Sensitive<std::string>& token);

    /// `POST /api/v1/auth/reset/confirm` (§25.1) — set the new password.
    void confirm_password_reset(const PasswordResetConfirmation& confirmation);

    // ---- §26 Pushed Authorization Requests (RFC 9126) ----

    /// `POST /oauth2/par?tenant_id=<uuid>` (§26.1) — push the authorization
    /// request over the back channel and get an opaque handle to redirect with.
    ///
    /// PAR moves the authorization request off the browser. Instead of putting
    /// `scope`, `redirect_uri`, `state` and the PKCE challenge into a URL the
    /// user agent carries, the client POSTs them straight to AXIAM over an
    /// authenticated channel and puts an opaque `request_uri` in the redirect.
    /// What travels through the browser is then a random string that cannot be
    /// edited into meaning something else.
    ///
    /// REQUIRED FOR A FAPI 2.0 CLIENT: `profile: "fapi2"` refuses a registration
    /// that does not set `require_par`, so such a client cannot authorize any
    /// other way (§21.1).
    ///
    /// NOT RETRIED on a 5xx or a transport failure — it is a POST that creates
    /// server state, so it falls outside §16.2's read-only eligibility exactly
    /// as oidc_exchange() does. The safe recovery is a fresh push, which costs
    /// one round trip and cannot double-consume anything (§26.2 rule 4).
    ///
    /// @param request what oidc_begin() returned. Its state, nonce and PKCE
    ///                verifier are pushed as-is (§26.2 rule 1) — there is no
    ///                second generator here, and there must not be.
    /// @throws AuthError, client-side with NO wire call, when the discovery
    ///         document advertises no PAR endpoint. §12.7.2 rule 1's discipline:
    ///         never synthesise the URL from the issuer.
    /// @param dpop_jkt RFC 9449 §10.1 — the base64url SHA-256 JWK thumbprint of
    ///         the key the caller will prove possession of at the token
    ///         endpoint. Sent on the push only when engaged and non-empty
    ///         (contract 1.42).
    ///
    ///         **The CALLER computes it.** CONTRACT §21.9 records this SDK as
    ///         generating no DPoP proofs and declining §21.7.2 verification, so
    ///         there is no thumbprint for it to derive and no proof for it to
    ///         sign; an application doing DPoP itself needs somewhere to put
    ///         the binding, and this is it. Passing it here does NOT make this
    ///         SDK a DPoP client — it makes it capable of pushing one's
    ///         authorization request. `dpop_jkt` is also the only one of the
    ///         eleven parameters contract 1.42 added to
    ///         `PushedAuthorizationRequest` that this SDK sends; in particular
    ///         `request_uri` is deliberately unreachable, because RFC 9126 §2.1
    ///         makes it the one authorization parameter a client MUST NOT push.
    PushedAuthorizationRequest oidc_par(const OidcConfiguration& config,
                                        const AuthorizationRequest& request,
                                        const std::string& redirect_uri,
                                        std::optional<std::string> scope = std::nullopt,
                                        std::optional<std::string> tenant_id = std::nullopt,
                                        std::optional<std::string> dpop_jkt = std::nullopt);

    /// `oidc_par` with the optional `idp_hint` (contract 1.65, §26.2 rule 8).
    ///
    /// When engaged, the PUSHED form body carries `axiam_idp_hint=<value>` exactly once; when
    /// not, the field is absent. The hint never appears on the returned redirect `url`, which
    /// stays exactly `client_id` and `request_uri` (plus the routing `tenant_id`): the server
    /// reads the pushed hint and ignores a copy beside a `request_uri`. Validation is
    /// oidc_begin's -- emptiness and length only.
    ///
    /// When `idp_hint` is unset, the `axiam_idp_hint` that `request.url` (from an
    /// `oidc_begin` that was given one) carries is pushed instead; the argument wins when both
    /// are set (§26.2 rule 8, D-N36). The same overload is reached by the six-argument form.
    ///
    /// A separate overload for the reason oidc_begin's is: the established signature, and
    /// the ABI, stay as they were.
    ///
    /// @throws std::invalid_argument, before any request, for an empty or over-256-byte hint.
    PushedAuthorizationRequest oidc_par(const OidcConfiguration& config,
                                        const AuthorizationRequest& request,
                                        const std::string& redirect_uri,
                                        std::optional<std::string> scope,
                                        std::optional<std::string> tenant_id,
                                        std::optional<std::string> dpop_jkt,
                                        std::optional<std::string> idp_hint);

    /// `login_with_provider_id_token` (contract 1.65, §37) -- native sign-in: exchange the
    /// ID token a provider's native SDK (Google, Apple, Facebook Limited Login) produced for
    /// this client's ordinary token set, with no browser redirect.
    ///
    /// One `POST /oauth2/token?tenant_id=<uuid>` with
    /// `grant_type=urn:axiam:params:oauth:grant-type:provider-id-token`. The form carries
    /// `client_id`, `provider`, `id_token`, `nonce`, the client's secret when it holds one
    /// (none for a public client, the normal registration of a mobile app), `scope` when
    /// `scopes` is non-empty and `resource` when given -- and nothing else.
    ///
    /// @param provider the provider's UUID or its `provider_slug`, sent VERBATIM (§37.2 rule 2):
    ///        not trimmed, case-folded, resolved or looked up. A provider *kind* name is not
    ///        accepted by the server here unless the operator also chose it as the slug.
    /// @param id_token the ID token the provider's SDK produced. Spent on first presentation
    ///        anywhere in the deployment.
    /// @param nonce the RAW nonce (native_nonce().raw), byte for byte. NOT its hash: the app
    ///        gave the provider's SDK the hash, and the server hashes this and compares. This
    ///        function never hashes it, never generates one and never reads the token's own
    ///        `nonce` claim.
    /// @param scopes sent only when non-empty and the SDK adds none: no `openid` is added
    ///        (unlike oidc_begin). The server treats an omitted scope as the EMPTY set, so
    ///        pass `openid` to receive an ID token.
    /// @param resource optional RFC 8707 resource indicator.
    /// @param tenant_id tenant UUID for the query parameter; falls back to the client's. A
    ///        slug is never a substitute (§12.3 rule 4).
    ///
    /// **Never retried, by this SDK or a wrapper it ships (§37.2 rule 10).** The provider's
    /// token is single use across the deployment, so every refusal of it is the one
    /// `OAuthProtocolError` `invalid_grant` ("the provider ID token is not acceptable") and
    /// is neither refined nor retried; a transport failure after the request left is
    /// indeterminate and surfaces as NetworkError. The recovery is a FRESH provider token with
    /// a FRESH nonce. `consent_required` has spent the token as well. A `429` spends nothing,
    /// but this SDK still does not retry it.
    ///
    /// Where the response carries an `id_token` it is validated under §12.4 with the raw
    /// `nonce` as the expected nonce, all-or-nothing as oidc_exchange's is. Nothing is
    /// adopted: the posture of login_client_credentials() and device_login().
    ///
    /// Neither `id_token` nor `nonce` is logged, stored or placed in an error or telemetry
    /// event, on success or on any failure path; hold the raw nonce only for the length of the
    /// attempt.
    ///
    /// @throws std::invalid_argument, before any request, when `provider`, `id_token` or
    ///         `nonce` is empty (§37.2 rule 4).
    /// @throws AuthError, before any request, for a client with no tenant UUID.
    OidcTokenSet login_with_provider_id_token(const std::string& provider,
                                              const Sensitive<std::string>& id_token,
                                              const Sensitive<std::string>& nonce,
                                              const std::vector<std::string>& scopes = {},
                                              std::optional<std::string> resource = std::nullopt,
                                              std::optional<std::string> tenant_id = std::nullopt);

    // ---- Accepted per-language async twins (§1, C++ row: std::future) ----
    std::future<LoginResult> login_async(std::string username_or_email, std::string password);
    std::future<TokenPair> refresh_async();
    std::future<AccessDecision> check_access_async(std::string action, std::string resource_id,
                                                   std::optional<std::string> scope = std::nullopt,
                                                   std::optional<std::string> subject_id = std::nullopt);
    std::future<std::vector<AccessDecision>> batch_check_async(std::vector<AccessCheck> checks);

    // ---- Introspection (used by tests / middleware) ----
    /// Number of times a network refresh call was actually issued (§9 assertion).
    int refresh_call_count() const;

    /// Test seam: replace the §16 jitter source and the sleep.
    ///
    /// §16.7 requires backoff and jitter to be tested with an injected clock and
    /// an injected PRNG, never by sleeping — a test that really waits 200 ms is a
    /// test nobody runs. This is the only way to reach those from outside, since
    /// the policy is otherwise sealed inside the impl. NEVER called in
    /// production; nothing in src/ writes it.
    void _set_retry_test_seams(std::function<double()> jitter,
                               std::function<void(std::chrono::milliseconds)> sleeper);
    /// Test seam for the clock the device grant's `expires_in` deadline reads (milliseconds on any
    /// monotonic origin), so a recorded sleeper can advance it (§14.2 rule 4). NEVER called in
    /// production; nothing in src/ writes it.
    void _set_clock_test_seam(std::function<std::int64_t()> now_milliseconds);
    /// Test seam for the wall clock ID and logout tokens are judged against (Unix seconds).
    /// NEVER called in production; nothing in src/ writes it.
    void _set_wall_clock_test_seam(std::function<std::int64_t()> now_seconds);
    /// Currently-stored CSRF token, if any (§3).
    std::optional<std::string> csrf_token() const;
    /// Whether a session has been established (login/verify_mfa succeeded).
    bool has_session() const;
    /// Shared JWKS verifier bound to this client's transport + base URL.
    JwksVerifier& jwks();
    /// Tenant identifier injected as X-Tenant-ID on every request (§5).
    const std::string& tenant_header() const;

    /// CONTRACT.md §6.2 rule 4 (contract 1.70): whether this client's REST
    /// transport -- the only TLS transport this SDK ships -- offers the hybrid
    /// post-quantum group `X25519MLKEM768` (first, with X25519 as fallback).
    ///
    /// `rest` is true when the client built its own libcurl transport and the
    /// loaded libcurl runs on OpenSSL 3.5 or later (see
    /// `CurlTransport::offers_post_quantum_kex`). It is false for a client given
    /// its own `Builder::transport()`: that transport is the caller's, the SDK did
    /// not configure it and does not claim to know what it offers. Below the
    /// floor the handshake uses classical key exchange and nothing fails. No I/O.
    PostQuantumKexAvailability post_quantum_kex_available() const;

    /// CONTRACT.md §6.2 rule 5: the key-exchange group the most recent TLS
    /// handshake of this client's bundled transport negotiated, by its
    /// `NamedGroup` name (`"X25519MLKEM768"`, `"x25519"`, ...). `"unknown"` where
    /// the TLS library cannot name the group (a libcurl backend other than
    /// OpenSSL 3.0+ included). `nullopt` only while there was no TLS connection:
    /// before the first request, after close(), and for a caller-supplied
    /// transport, which the SDK does not inspect. Diagnostics only; not a secret.
    std::optional<std::string> negotiated_key_exchange_group() const;

    /// Deterministic shutdown (CONTRACT.md §18).
    ///
    /// Releases the transport and its connection pool, and clears the cookie
    /// jar, the CSRF token and the §17 memo.
    ///
    /// * IDEMPOTENT (§18.1 rule 2): calling it twice is a no-op the second time,
    ///   never a double release. Cleanup runs from error paths, and an error path
    ///   that itself throws hides the original failure.
    /// * DOES NOT LOG OUT (§18.1 rule 5): it issues no request. The server-side
    ///   session deliberately outlives the client object — that is what lets a
    ///   process restart and resume — so a close() that logged out would silently
    ///   end every user's session on each deploy.
    /// * USE AFTER CLOSE IS AN ERROR, NOT UNDEFINED (§18.1 rule 4): every
    ///   operation afterwards throws NetworkError naming the cause rather than
    ///   silently reconnecting.
    ///
    /// The destructor releases whatever close() has not, so a Client that goes
    /// out of scope without an explicit close() still frees its transport —
    /// §18.1 rule 1's "a destructor plus close()" for C++.
    void close();

    /// The shared private state behind every method.
    ///
    /// Declared (never defined) in the public header so that the §12 / §12.7 /
    /// §14 / §15 translation unit can reach the same transport, tenant header
    /// and §16 seams the other operations use. It is DEFINED only in
    /// src/client_impl.hpp, which is not installed, so no application can
    /// construct or inspect one — the alternative was a second copy of the
    /// request plumbing living beside the first, which is exactly the "second,
    /// parallel stack" the §12.6 deferral warned about.
    /// The CONTRACT.md §27 management surface: 207 operations across 29 namespaces.
    ///
    /// `client.management().users().list()`. §27.3's C++ row is
    /// `client.service_accounts().rotate_secret(id)` — a method returning a handle,
    /// snake_case — and that is what the accessors on the returned object are.
    ///
    /// Built on the same request path every other operation uses, so §3 CSRF, the §4
    /// cookie jar, the §5 tenant header, §6 TLS, §16 retry and §19 telemetry apply to all
    /// 206 by construction rather than by 206 opportunities to forget one (§27.8).
    ///
    /// Returned by value: it holds a shared_ptr to the transport and a scope, and
    /// building one per call is what keeps `in_org()` from having anything shared to
    /// re-point. That is not a §27.4 rule 10 violation — that rule forbids caching
    /// RESPONSES, and nothing here caches one.
    management::ManagementApi management();

    // ---- §27.2/§27.3: the namespace handles, directly on the client ----
    //
    // `client.roles().list()`, `client.service_accounts().rotate_secret(id)` — the
    // form §27.3's C++ row shows. `management()` above reaches the same handles behind
    // one accessor (§27.2 rule 4), and these forward to it, so the two are equivalent
    // by construction rather than by two code paths agreeing to stay that way.
    //
    // Acquiring one performs no I/O beyond the open-client check every accessor makes
    // (§27.2 rule 1), and none is constructible without a client (rule 3) — the handle
    // constructors take a transport nothing outside this library can build.
    //
    // Declared, not defined, here: the definitions live in the generated
    // src/management_ops.cpp, so client.cpp still knows nothing about the 202
    // operations and a caller who never touches §27 never compiles its models.

    /// Organizations an SDK client may read and configure. Creation and deletion are outside
    /// the SDK boundary (§27.0).
    management::OrganizationsApi organizations();

    /// Tenants within an organization -- the isolation boundary every other namespace is
    /// scoped to.
    management::TenantsApi tenants();

    /// Users within the client's tenant, and the administrative side of their second factor
    /// and lockout state.
    management::UsersApi users();

    /// Named collections of users. Roles assigned to a group are inherited by every member.
    management::GroupsApi groups();

    /// Roles, their permission sets, and their assignment to users and groups.
    management::RolesApi roles();

    /// Permissions -- an action on a resource, optionally narrowed by a scope.
    management::PermissionsApi permissions();

    /// The resource hierarchy role assignments cascade down.
    management::ResourcesApi resources();

    /// Sub-resource granularity, always addressed under their resource.
    management::ScopesApi scopes();

    /// Machine identities, their secrets, and the certificate a device-bound one
    /// authenticates with.
    management::ServiceAccountsApi service_accounts();

    /// End-entity X.509 certificates -- the ones issued to users, services and IoT devices.
    management::CertificatesApi certificates();

    /// Organization CAs and the per-tenant signing CAs chained beneath them.
    management::CaCertificatesApi ca_certificates();

    /// OpenPGP keys used for audit signing and encrypted data export.
    management::PgpKeysApi pgp_keys();

    /// Outbound event notifications. Delivery signatures are verified with the §13 helper,
    /// which this namespace configures.
    management::WebhooksApi webhooks();

    /// Registered OAuth2/OIDC clients -- the registration half of what §12, §21 and §26 then
    /// speak to.
    management::Oauth2ClientsApi oauth2_clients();

    /// Upstream IdP configuration and the per-user links it produces.
    management::FederationApi federation();

    /// Which events raise a notification, and to whom.
    management::NotificationRulesApi notification_rules();

    /// Transactional-mail transport, configurable at organization level and overridable per
    /// tenant.
    management::EmailConfigApi email_config();

    /// The transactional mail templates of an organization and of a tenant (CONTRACT §27,
    /// contract 1.76; AXIAM 1.9.0).
    management::EmailTemplatesApi email_templates();

    /// A tenant's LDAP / Active Directory identity source (CONTRACT §30): the one
    /// configuration, the explicit act that links an existing local account to its
    /// directory entry, and a read-only view of the sync job.
    management::DirectoryApi directory();

    /// A tenant's SAML 2.0 identity provider (CONTRACT §29): the registry of service
    /// providers, the import of an SP's metadata into a *draft* registration (never a
    /// write), and the lifecycle of the IdP signing credential.
    management::SamlApi saml();

    /// A tenant's Shared Signals Framework streams (CONTRACT §32): which receiver
    /// receives which CAEP and RISC security events. The receiver side is
    /// axiam::ssf::SsfReceiver (§32.7).
    management::SsfApi ssf();

    /// A tenant's outbound SCIM targets (CONTRACT §31): the downstream SCIM 2.0 service
    /// providers AXIAM pushes the tenant's users and groups to. The credential is
    /// write-only; deleting a target deprovisions nothing downstream.
    management::ScimTargetsApi scim_targets();

    /// A tenant's network segments and the RADIUS reply profile each owns, and the tenant's
    /// `Session-Timeout` cap (CONTRACT §36, contract 1.62): twelve operations, every write
    /// conditional on the `version` the caller read. Human-only: a service-account token is
    /// refused `401`. The placement decision FreeRADIUS asks for is not here (§36.11).
    management::NetworkApi network();

    /// Effective settings, and the organization/tenant layers they resolve from.
    management::SettingsApi settings();

    /// Bearer tokens for the SCIM 2.0 provisioning endpoint.
    management::ScimTokensApi scim_tokens();

    /// Registration of §22 AMQP extension actors -- the admin surface §22.9 describes, which
    /// no SDK could previously reach.
    management::ReactorsApi reactors();

    /// Per-tenant attestation policy governing the §24 ceremonies, and the compliance report
    /// over it.
    management::WebauthnPolicyApi webauthn_policy();

    /// Append-only audit log, read-only by construction.
    management::AuditApi audit();

    /// GDPR self-service: the authenticated account's own export and erasure. Scoped to the
    /// caller, never to another user.
    management::PrivacyApi privacy();

    /// Deployment-level probes and FIDO metadata state. Unauthenticated where the server
    /// leaves them so.
    management::PlatformApi platform();

    struct Impl;

private:
    // §32.7: the receiver helper shares this client's transport (§6 TLS policy),
    // base URL and §16 seams — never its session.
    friend class ssf::SsfReceiver;
    std::shared_ptr<Impl> p_;
    explicit Client(std::shared_ptr<Impl> impl);

    /// The shared body of the two enrolment methods; they differ only in the tenant the
    /// record is sealed against. `std::nullopt` is the ordinary case.
    OpaqueEnrollment enroll(const std::string& password,
                            const std::optional<std::string>& principal_tenant_id);
};

}  // namespace axiam
