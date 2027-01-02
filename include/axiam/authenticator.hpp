// §10 safe-by-default request authenticator.
//
// This is THE entry point for turning an inbound credential into an AxiamUser.
//
// <axiam/jwks.hpp> ships a deliberately minimal primitive
// (JwksVerifier::verify_signature_only_unchecked) that proves a token was signed
// by the org's Ed25519 key and stops there. A valid signature is not an
// authentication decision: the JWKS endpoint is org-wide, so a signature alone
// says nothing about whether the token has expired, has started being valid, or
// was minted for THIS tenant. Wiring the raw primitive into a route guard
// therefore accepts expired and cross-tenant tokens.
//
// TokenAuthenticator closes that gap. Every successful authenticate() has
// established, in order:
//
//   1. the compact JWS is well formed and `alg` is EdDSA or ES384;
//   2. the signature verifies against the cached JWKS;
//   3. `exp` is present, is an integer, and has not passed (allowing a small,
//      named clock skew);
//   4. `nbf`, when present, is an integer and has arrived (same skew);
//   5. `tenant_id` is present, is a non-empty string, and equals the tenant this
//      authenticator was configured with, and `sub` is a non-empty string;
//   6. `aud` contains an expected audience (or the application accepted any
//      audience of the tenant, by name), and `iss` matches when configured;
//   7. it is not a UMA permission token (an RPT), unless the application asked to
//      accept those.
//
// Anything missing, malformed or mismatched is a failure — the authenticator
// fails closed and never returns a partially-checked identity.
#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "axiam/client.hpp"
#include "axiam/errors.hpp"
#include "axiam/guard.hpp"
#include "axiam/jwks.hpp"
#include "axiam/mcp.hpp"
#include "axiam/revocation.hpp"

namespace axiam {

/// Clock seam: returns the current time as unix seconds. Injected in tests.
using NowFn = std::function<std::int64_t()>;

/// CONTRACT §10.1 rule 7 — the leeway applied to `exp` and `nbf` must be a
/// *named*, documented, bounded constant, never an inline literal and never
/// operator-configurable to an unbounded value.
///
/// `kMaxClockSkew` is the hard ceiling the constructor enforces; it is the
/// value §10.1 recommends (60 s). `kDefaultClockSkew` is deliberately stricter
/// than the ceiling: every second of leeway is a second in which an already
/// expired access token is still admitted, so the default takes only what a
/// well-synchronised deployment actually needs. Anything above the ceiling is
/// rejected at construction rather than silently honoured.
inline constexpr std::chrono::seconds kDefaultClockSkew{30};
inline constexpr std::chrono::seconds kMaxClockSkew{60};

/// Tuning for TokenAuthenticator. The defaults are the safe ones.
struct AuthenticatorOptions {
    /// Tolerance applied to `exp` and `nbf` for small clock differences between
    /// this resource server and the AXIAM issuer. Deliberately small: it widens
    /// the window in which an expired access token is still accepted. Must be
    /// in [0, kMaxClockSkew]; anything else throws from the constructor.
    std::chrono::seconds clock_skew{kDefaultClockSkew};

    /// When set, the `iss` claim must be present and equal to this value.
    std::optional<std::string> expected_issuer;

    /// The audience this resource server serves: the `aud` claim must contain it
    /// (`aud` may be a string or an array of strings). Use `axiam:user` for a
    /// server that serves people, `axiam:m2m` for one that serves machines. The
    /// one-element form of `expected_audiences`.
    ///
    /// CONTRACT.md §10.1 "Rule 6 at start-up" (contract 1.75): the constructor
    /// refuses options with neither an audience nor accept_any_tenant_audience.
    /// A blank value counts as unset.
    std::optional<std::string> expected_audience;

    /// Time source. Empty => the system clock.
    NowFn now;

    /// CONTRACT.md §10.4 (contract 1.44) — the optional session-revocation
    /// feed. **Null by default**, and left null this authenticator behaves
    /// exactly as it did before 1.44: a revoked session's access token verifies
    /// locally until it expires, which is the §10.2 posture the feed narrows
    /// rather than replaces.
    ///
    /// Non-owning. The feed must outlive every authenticator that names it, and
    /// is meant to be shared: several authenticators built from one feed poll
    /// once between them rather than once each.
    ///
    /// It is never a control — it can only ever turn an accept into a reject,
    /// it is never consulted for a token that names no session, and a feed that
    /// cannot be read denies nothing.
    RevocationFeed* revocation_feed = nullptr;

    /// CONTRACT.md §28.5 — the URL this resource server's RFC 9728
    /// protected-resource metadata document is served at, normally
    /// `protected_resource_metadata(...).metadata_url`. **Unset by default**,
    /// and unset this authenticator and every guard built from it behave
    /// byte-for-byte as they did before §28 existed: no `WWW-Authenticate` on
    /// any response, no status changed (§28.5 rule 1).
    ///
    /// Setting it turns §28 on and makes `expected_audience` above mandatory
    /// (§28.5 rule 2) — the constructor refuses the pair otherwise, naming
    /// both options. §28 adds no *second* audience option: this authenticator's
    /// own `expected_audience` is the one §28.2 rule 9 and §28.5 rule 2 both
    /// mean.
    std::optional<std::string> resource_metadata_url;

    /// Several expected audiences: the token passes when its `aud` contains at
    /// least one. A blank member is refused by the constructor, and so is setting
    /// this together with an `expected_audience` that names a different set.
    std::vector<std::string> expected_audiences;

    /// Skip the audience rule: the guard then admits an access token minted for
    /// ANY audience of this tenant, another resource server's and a machine's
    /// (`axiam:m2m`) included. Every other rule still applies. Refused together
    /// with an expected audience or with `resource_metadata_url`.
    bool accept_any_tenant_audience = false;

    /// CONTRACT.md §10.1 rule 14 (contract 1.75): admit UMA permission tokens
    /// (RPTs). Only for a service that is itself a UMA resource server: an RPT
    /// stands for the `(resource, scopes)` pairs of one ticket, not for its user.
    /// The identity then carries AxiamUser::permissions, and a handler behind the
    /// bare guard must read it: reaching the handler proves only that the token is
    /// genuine. Such a server still configures its audience (`axiam:user`).
    bool accept_permission_tokens = false;
};

/// Safe-by-default local verification of an AXIAM access token.
///
/// Holds a non-owning pointer to the JwksVerifier it was built from; that
/// verifier (usually `client.jwks()`) must outlive the authenticator.
class TokenAuthenticator {
public:
    /// @param jwks               key source, typically `client.jwks()`.
    /// @param expected_tenant_id the tenant this resource server serves. Every
    ///        token's `tenant_id` claim must equal it exactly.
    /// @throws std::invalid_argument when expected_tenant_id is empty — an
    ///         empty expectation would silently disable the tenant check — when
    ///         options.clock_skew is negative or exceeds kMaxClockSkew, when no
    ///         expected audience is configured and accept_any_tenant_audience is
    ///         not set, or when the audience options contradict each other.
    TokenAuthenticator(JwksVerifier& jwks, std::string expected_tenant_id,
                       AuthenticatorOptions options = {});

    /// Verify `token` and build the authenticated identity.
    /// @throws AuthError on any verification failure. The message never contains
    ///         token material.
    AxiamUser authenticate(const std::string& token) const;

    /// Non-throwing twin, for wiring into AxiamGuard / framework adapters.
    std::optional<AxiamUser> try_authenticate(const std::string& token) const;

    /// authenticate() plus CONTRACT.md §10.1 **rule 9** — the sender constraint
    /// (RFC 8705 §3 / RFC 7800, contract 1.15).
    ///
    /// This is the entry point for a resource server that accepts
    /// **certificate-bound** access tokens. `presented_thumbprint` is the
    /// RFC 8705 §3.1 `x5t#S256` of the peer certificate on the current
    /// connection, or `std::nullopt` when there is none;
    /// axiam::certificate_thumbprint_s256() computes it from DER bytes.
    ///
    /// A separate method rather than a parameter on authenticate() because the
    /// two have different *inputs*: most integrations have no transport-level
    /// certificate to offer, and folding the thumbprint in would force every
    /// caller to thread a `nullopt` they do not have — which reads as "no
    /// certificate" and rejects every bound token.
    ///
    /// **An unbound token is still accepted** here, with or without a
    /// certificate. Rule 9 constrains tokens that claim a constraint; it does
    /// not make certificates mandatory.
    ///
    /// @throws AuthError on any rule violation, rules 1-8 and 9 alike.
    AxiamUser authenticate_sender_constrained(
        const std::string& token,
        const std::optional<std::string>& presented_thumbprint) const;

    /// The tenant every token is bound to.
    const std::string& expected_tenant_id() const noexcept { return tenant_id_; }

    /// CONTRACT.md §28.5 — this authenticator's own §28 challenges, precomputed
    /// at construction from `AuthenticatorOptions::resource_metadata_url` and
    /// one expected audience (the constructor refuses several). `std::nullopt` when `resource_metadata_url` was not
    /// set: §28 is off, and every guard built from this authenticator emits no
    /// `WWW-Authenticate` header (§28.5 rule 1).
    ///
    /// Feed this straight into `AxiamGuard`'s §28 constructor overload so the
    /// guard's challenge is always this authenticator's own audience
    /// configuration — never a value retyped into a second place.
    const std::optional<McpChallenges>& mcp_challenges() const noexcept { return mcp_challenges_; }

    /// Extract a bearer token from an `Authorization` header value.
    /// Returns nullopt when the scheme is absent or is not `Bearer`.
    static std::optional<std::string> bearer_from_authorization(const std::string& header_value);

    /// Always `std::nullopt`: a cookie credential cannot be admitted without
    /// knowing the request method (CONTRACT.md §3a), which this form is not
    /// given. Kept so that existing callers fail closed; use the overload below.
    [[deprecated(
        "always returns std::nullopt: CONTRACT.md section 3a needs the request method and "
        "X-CSRF-Token; use token_from_cookie_header(cookie_header, method, csrf_header)")]]
    static std::optional<std::string> token_from_cookie_header(const std::string& cookie_header);

    /// Extract the `axiam_access` token from a `Cookie` request header value,
    /// applying the CONTRACT.md §3a double-submit check.
    ///
    /// @param method      the request method, exactly as received. On anything
    ///        other than `GET`, `HEAD` or `OPTIONS` (an empty string included)
    ///        `csrf_header` must equal the `axiam_csrf` cookie.
    /// @param csrf_header the `X-CSRF-Token` request header, or empty.
    /// @return the token, or `std::nullopt` when there is no `axiam_access`
    ///         cookie.
    /// @throws AuthzError (HTTP 403) when the check fails. A request carrying
    ///         `Authorization: Bearer` is exempt: try bearer_from_authorization()
    ///         first.
    static std::optional<std::string> token_from_cookie_header(const std::string& cookie_header,
                                                               const std::string& method,
                                                               const std::string& csrf_header);

    /// Build a §10 guard authenticator: given a way to pull the raw credential
    /// out of a framework request, returns the functor AxiamGuard expects. The
    /// resulting functor borrows this authenticator, so keep it alive.
    template <typename Request>
    typename AxiamGuard<Request>::Authenticator guard_authenticator(
        std::function<std::optional<std::string>(const Request&)> extract_token) const {
        const TokenAuthenticator* self = this;
        return [self, extract_token](const Request& req) -> std::optional<AxiamUser> {
            auto token = extract_token(req);
            if (!token.has_value()) return std::nullopt;
            return self->try_authenticate(*token);
        };
    }

private:
    /// Shared body of authenticate() and authenticate_sender_constrained():
    /// rules 1-8, then CONTRACT.md §10.1 rule 9 against `presented_thumbprint`
    /// (`std::nullopt` from the no-evidence entry point). Kept as one
    /// implementation, per the doc note on JwksVerifier::verify_certificate_binding
    /// ("this is the shared status mapping" pattern applied to verification):
    /// two copies of rules 1-8 is two places for a future fix to land in only
    /// one.
    AxiamUser authenticate_checked(const std::string& token,
                                   const std::optional<std::string>& presented_thumbprint) const;

    JwksVerifier* jwks_;
    std::string tenant_id_;
    AuthenticatorOptions options_;
    std::vector<std::string> audiences_;  // empty only with accept_any_tenant_audience
    std::optional<McpChallenges> mcp_challenges_;
};

/// Convenience factory: an authenticator bound to a client's JWKS verifier.
/// The client must outlive the returned authenticator. The options must name an
/// expected audience (or accept any), so the default argument is refused.
inline TokenAuthenticator make_authenticator(Client& client, std::string expected_tenant_id,
                                             AuthenticatorOptions options = {}) {
    return TokenAuthenticator(client.jwks(), std::move(expected_tenant_id), std::move(options));
}

}  // namespace axiam
