// §12 OIDC relying party, §12.7 logout, §14 device grant, §15 token exchange.
//
// WHY THIS FILE EXISTS AT ALL. Contract 1.10 and earlier deferred §12 in the
// Swift, C and C++ SDKs: these are device- and IoT-oriented, and the
// browser-redirect relying-party flow has no natural home in any of them.
// Contract 1.11 (§12.6) reverses that, and the reason is worth keeping next to
// the code. The persona argument only ever covered two of the thirteen
// operations —
// `oidc_begin` and `oidc_exchange`, the pair that genuinely assumes a browser.
// The other seven are exactly what an embedded consumer wants:
// `login_client_credentials` is machine-to-machine login, `introspect` and
// `revoke` are ordinary questions a device asks about its own credentials, and
// `oidc_refresh` is the grant the §9 single-flight guard was built for.
// Meanwhile §14 (device grant) exists *because* a device cannot show a browser,
// and §20 (UMA) already gave this SDK a `/oauth2/token` call — so by 1.10 it was
// speaking OAuth2 at the token endpoint anyway, without the shared discovery
// cache and ID-token validation §12 specifies. This removes a divergence rather
// than adding one.
//
// THE FOUR THINGS THIS SURFACE WILL NOT DO FOR YOU:
//
//  1. It stores no `state`, `nonce` or `code_verifier` (§12.3 rule 1). They come
//     back out of Client::oidc_begin and the caller hands them to
//     Client::oidc_exchange. There is no implicit cache, and the caller must
//     also remember its own `redirect_uri` — RFC 6749 §4.1.3 requires it
//     replayed byte-identically and AuthorizationRequest deliberately does not
//     carry it (§12.1).
//  2. It never skips ID-token validation. There is no flag, no "insecure" entry
//     point, and no partial result: §12.4 rule 7 is all-or-nothing, so a token
//     set whose `id_token` fails any check is discarded whole — the access and
//     refresh tokens from the same response never reach the caller.
//  3. It adopts nothing. Every operation here returns tokens; none of them
//     become this client's own credential. §15.2 rule 5 makes that a MUST NOT
//     for the exchanged token specifically, and this SDK takes the same posture
//     everywhere rather than having two.
//  4. It does not retry a grant. §16.2 lists `oidc_exchange`, `device_authorize`,
//     `device_login` and `token_exchange` as ineligible, because their
//     credentials are single-use: retrying replays a spent authorization code or
//     device code and turns a blip into a hard `invalid_grant`. Only the
//     read-only calls here — discovery, introspection, a `device_poll` that hit
//     a 5xx — go through §16.
#pragma once

#include <cstddef>
#include <cstdint>
#include <chrono>
#include <functional>
#include <memory>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "axiam/errors.hpp"
#include "axiam/sensitive.hpp"
#include "axiam/uma.hpp"

namespace axiam {

/// §12.3 rule 6: the discovery cache TTL floor. A smaller configured value is
/// raised to this, never honoured.
inline constexpr int kOidcDiscoveryTtlFloorSeconds = 300;

/// §12.4 rule 5: the clock-skew ceiling. A larger configured value is clamped
/// DOWN to this, not rejected.
inline constexpr int kOidcMaxClockSkewSeconds = 60;

/// §12.4 rule 2: the unknown-`kid` re-fetch cooldown.
///
/// "One re-fetch then fail" taken literally is unimplementable against a warm
/// cache without handing an attacker one JWKS fetch per forged `kid`. The rule
/// is per WINDOW: the first unknown `kid` triggers exactly one re-fetch and
/// opens the window; another unknown `kid` inside it re-consults the cached set
/// with no network call and fails immediately.
inline constexpr int kOidcJwksRefetchCooldownSeconds = 60;

/// RFC 8628 §3.2 default poll interval when the response omits one (§14.2 rule 2).
inline constexpr int kDeviceDefaultIntervalSeconds = 5;
/// §14.2 rule 1: seconds added to the CURRENT interval on every `slow_down`.
inline constexpr int kDeviceSlowDownIncrementSeconds = 5;

inline constexpr const char* kDeviceCodeGrantType =
    "urn:ietf:params:oauth:grant-type:device_code";
inline constexpr const char* kTokenExchangeGrantType =
    "urn:ietf:params:oauth:grant-type:token-exchange";
/// The `actor_token_type` this SDK sends, and the `subject_token_type` a caller
/// names for the same-domain exchange of §15.1. There is no default: the type
/// is a required member of `TokenExchangeParams`.
inline constexpr const char* kAccessTokenType =
    "urn:ietf:params:oauth:token-type:access_token";
/// A JWT from a trusted external issuer — the cross-domain exchange of §15.7.
///
/// Pass it as `TokenExchangeParams::subject_token_type` to exchange a partner
/// IdP's token. AXIAM also accepts `kAccessTokenType` for an external issuer,
/// and refuses refresh and ID token types **by name**.
inline constexpr const char* kJwtTokenType =
    "urn:ietf:params:oauth:token-type:jwt";
/// The Back-Channel Logout 1.0 §2.4 event key §12.7.3 rule 3 requires.
inline constexpr const char* kBackchannelLogoutEvent =
    "http://schemas.openid.net/event/backchannel-logout";

/// The §12.3 rule 3 ID-token validation reason codes.
///
/// A CLOSED vocabulary of exactly seven. No SDK may add an eighth, so several
/// distinct failures deliberately share one code and the sharing is normative,
/// not incidental:
///
/// * `token_expired` covers EVERY §12.4 rule 5 time failure — a past `exp`, an
///   ABSENT `exp`, an absent or future `iat`, and a future `nbf`. There is no
///   `token_not_yet_valid` and no `missing_exp`.
/// * `unknown_kid` covers "the JOSE header carries no `kid` at all" as well as
///   "no key matches it", and a JWKS transport failure during the rule-2
///   re-fetch surfaces here rather than as `invalid_signature`.
/// * `invalid_alg` covers a JOSE header that cannot be parsed at all, since the
///   algorithm cannot then be established.
/// * `invalid_signature` is the catch-all, so no unclassified case needs a code
///   of its own.
///
/// (A struct rather than a namespace, matching ReasonCode in types.hpp.)
struct OidcValidationReason {
    static constexpr const char* kInvalidAlg = "invalid_alg";
    static constexpr const char* kUnknownKid = "unknown_kid";
    static constexpr const char* kInvalidSignature = "invalid_signature";
    static constexpr const char* kInvalidIssuer = "invalid_issuer";
    static constexpr const char* kInvalidAudience = "invalid_audience";
    static constexpr const char* kTokenExpired = "token_expired";
    static constexpr const char* kNonceMismatch = "nonce_mismatch";
    /// A code exchange, which expects a nonce, was answered without an `id_token`.
    static constexpr const char* kIdTokenMissing = "id_token_missing";
};

/// An ID-token (or logout-token) validation failure (§12.3 rule 3).
///
/// Derives from AuthError rather than being a fourth top-level type, exactly as
/// the contract models it — a caller that only knows about AuthError still
/// catches this. It is a SIBLING of OAuthProtocolError, not a subtype: the two
/// carry different closed vocabularies, and one of each pair is nearly a
/// homograph of the other (§14.2's terminal `expired_token` against §12.4
/// rule 5's `token_expired`). Keeping them distinct types makes "which
/// vocabulary am I catching?" unavoidable.
///
/// **The message never contains the token** (§2 construction rules, §12.7.3
/// rule 8).
class OidcValidationError : public AuthError {
public:
    OidcValidationError(const std::string& message, std::string reason)
        : AuthError(message), reason_(std::move(reason)) {}

    /// One of the OidcValidationReason:: constants.
    const std::string& reason() const noexcept { return reason_; }

private:
    std::string reason_;
};

/// RFC 8705 §5 `mtls_endpoint_aliases` — the seven endpoints re-based on the host
/// that performs the mutual-TLS handshake (wire schema `MtlsEndpointAliases`,
/// contract 1.40).
///
/// A TLS listener decides whether to request a client certificate during the
/// handshake, before it has seen any HTTP, so "ask for a certificate on
/// `/oauth2/token` but not on `/oauth2/authorize`" is not something one listener
/// can do. A deployment wanting both runs two, and this object names the second.
///
/// Only these seven are ever aliased. `authorization_endpoint` and
/// `end_session_endpoint` are front-channel and `jwks_uri` is public key
/// material, so CONTRACT.md §21.3 rule 2 forbids synthesising an alias for any
/// of them — sending a browser to an mTLS host raises a native
/// certificate-chooser dialog most users cannot answer. `issuer` is not an
/// endpoint and does not move either: §12.4 rule 3 still compares `iss` against
/// it by exact string.
///
/// **Every member is optional**, though the server's schema marks them
/// required. AXIAM builds them from one path through a shared macro and so
/// always publishes the complete set, but RFC 8705 §5 permits an OP to alias
/// fewer, and the shape of this member must never be why a client stops
/// working — the same principle rule 2 point 1 states for the object as a whole,
/// one level in. A disengaged entry falls back to the top-level endpoint of the
/// same name, exactly as an absent object does.
struct MtlsEndpointAliases {
    /// RFC 8705 §2 client authentication, and §3 the mint of a bound token.
    std::optional<std::string> token_endpoint;
    /// OIDC Core §5.3, reached with an access token that may carry `cnf`.
    std::optional<std::string> userinfo_endpoint;
    /// RFC 7009 §2.1 — authenticates the client.
    std::optional<std::string> revocation_endpoint;
    /// RFC 7662 §2.1 — authenticates the caller.
    std::optional<std::string> introspection_endpoint;
    /// RFC 8628 §3.1 — authenticates the client.
    std::optional<std::string> device_authorization_endpoint;
    /// RFC 9126 §2 — authenticates the client.
    std::optional<std::string> pushed_authorization_request_endpoint;
    /// CIBA Core §7 — a `tls_client_auth` CIBA client authenticates at
    /// `bc-authorize` exactly as at the token endpoint (§33, the seventh alias
    /// §21.3.1 gained in contract 1.58).
    std::optional<std::string> backchannel_authentication_endpoint;
};

/// The OIDC discovery document (§12.1), read from
/// `/.well-known/openid-configuration`.
///
/// `issuer` is the AUTHORITATIVE issuer for the §12.4 rule 3 check. The server
/// derives it from its own configuration, so behind a proxy it may legitimately
/// differ from the base URL this document was fetched from — §12.3 rule 6
/// forbids rejecting a document over that mismatch. Endpoints are likewise read
/// from here rather than concatenated onto the issuer, including `jwks_uri`.
struct OidcConfiguration {
    std::string issuer;
    std::string authorization_endpoint;
    std::string token_endpoint;
    std::string jwks_uri;
    std::optional<std::string> userinfo_endpoint;
    std::optional<std::string> introspection_endpoint;
    std::optional<std::string> revocation_endpoint;
    /// §12.7.2 rule 1: where logout_url() sends the user agent.
    std::optional<std::string> end_session_endpoint;
    /// §14.1: where device_authorize() starts the grant.
    std::optional<std::string> device_authorization_endpoint;
    /// §26.1: where oidc_par() pushes the authorization request. ABSENT means
    /// this server does not support RFC 9126 — oidc_par() then refuses
    /// client-side rather than synthesising `/oauth2/par` from the issuer, which
    /// would produce a 404 that reads like a broken request.
    std::optional<std::string> pushed_authorization_request_endpoint;
    /// §33.1: where ciba_initiate() asks AXIAM to authenticate a user on another
    /// device. ABSENT means this server does not support CIBA — ciba_initiate()
    /// then refuses rather than building a path.
    std::optional<std::string> backchannel_authentication_endpoint;
    /// §21.5: `poll` and/or `ping` (AXIAM offers no push). Empty means absent.
    std::vector<std::string> backchannel_token_delivery_modes_supported;
    /// §21.5: the algorithms a signed CIBA request may use. Empty means absent.
    std::vector<std::string> backchannel_authentication_request_signing_alg_values_supported;
    /// §21.5: whether a `user_code` is accepted — `false` from AXIAM (§33.3 rule 3).
    std::optional<bool> backchannel_user_code_parameter_supported;
    std::vector<std::string> scopes_supported;
    std::vector<std::string> response_types_supported;
    /// Advertised ID-token algorithms. INFORMATIONAL ONLY: §12.4 rule 1 pins
    /// verification to `EdDSA` and `ES384` regardless of what this list says, so a server
    /// that additionally advertised `RS256` could not talk this SDK into it.
    std::vector<std::string> id_token_signing_alg_values_supported;
    /// RFC 7636 §4.2 / RFC 8414: the PKCE challenge methods the AS advertises
    /// (contract 1.42). INFORMATIONAL ONLY, exactly like the list above: §12.5
    /// pins this SDK to `S256` and nothing read here can talk it down to
    /// `plain`.
    ///
    /// **EMPTY MEANS THE MEMBER WAS ABSENT, NOT `["S256"]`.** `openapi.json`
    /// marks it required, and this SDK still models it as an absent-able list,
    /// because §21.5 says why: *RFC 8414 defines no default for this member, so
    /// its absence does not mean `S256`*. This struct has to keep parsing the
    /// discovery document of a non-AXIAM OP, and rejecting one that omits the
    /// member would reject documents this SDK accepts today.
    std::vector<std::string> code_challenge_methods_supported;
    /// RFC 8414: the signing algorithms the token endpoint accepts for
    /// `private_key_jwt` / `client_secret_jwt` assertions (contract 1.42).
    /// INFORMATIONAL ONLY — §12.1 rule 3 keeps this SDK on
    /// `client_secret_post`, which signs nothing. Empty means absent, as above.
    std::vector<std::string> token_endpoint_auth_signing_alg_values_supported;
    /// §21.5 (contract 1.60) / RFC 8414 §2: how the revocation and the
    /// introspection endpoints authenticate a client, and the JWS algorithms
    /// each accepts on a `private_key_jwt` assertion. INFORMATIONAL ONLY: they
    /// describe the deployment and never change the method this SDK
    /// authenticates with (§12.1 rules 3 and 4). Each is optional and **empty
    /// means absent** — a server before 1.0.0 sends none of the four.
    std::vector<std::string> revocation_endpoint_auth_methods_supported;
    /// See revocation_endpoint_auth_methods_supported. Empty means absent.
    std::vector<std::string> revocation_endpoint_auth_signing_alg_values_supported;
    /// See revocation_endpoint_auth_methods_supported. Empty means absent.
    std::vector<std::string> introspection_endpoint_auth_methods_supported;
    /// See revocation_endpoint_auth_methods_supported. Empty means absent.
    std::vector<std::string> introspection_endpoint_auth_signing_alg_values_supported;
    /// §21.3 rule 2 / RFC 8705 §5: the endpoint aliases for a deployment that
    /// terminates mutual TLS on a host other than the issuer's own
    /// (contract 1.40).
    ///
    /// DISENGAGED MEANS "no separate host", NOT "mTLS unsupported": a deployment
    /// running `client_auth = optional` on one listener serves both populations
    /// at the conventional endpoints and correctly publishes nothing here. A
    /// client treating absence as an error would refuse the most common mTLS
    /// topology AXIAM ships.
    std::optional<MtlsEndpointAliases> mtls_endpoint_aliases;
};

/// What Client::oidc_begin returns (§12.1).
///
/// **The caller owns all three correlation values** (§12.3 rule 1). This SDK
/// stores none of them — not on the client, not in a global, not in an implicit
/// cache — so they must be persisted by the application (typically in its own
/// session) and handed back to oidc_exchange.
///
/// **There is no `redirect_uri` member**, and that is the contract's shape
/// rather than an omission (§12.1). `oidc_exchange` must replay it
/// byte-identically, so the caller has to remember it alongside the three
/// below. §12.1 calls that footgun out deliberately, and so does this comment.
struct AuthorizationRequest {
    /// The URL to send the user agent to.
    std::string url;
    /// CSRF correlation value. NOT a secret (§12.3 rule 2) — the caller compares
    /// it on return, so it has to be readable.
    std::string state;
    /// Replay-protection value, checked into the ID token by the server and
    /// asserted by §12.4 rule 6. Not a secret, for the same reason.
    std::string nonce;
    /// The PKCE verifier whose S256 challenge went out in the URL. Secret for
    /// its WHOLE lifetime, including while it sits here (§12.5).
    Sensitive<std::string> code_verifier;
};

/// What Client::oidc_par returns (§26.1).
///
/// Carries the correlation values back out alongside the handle, so the caller
/// has ONE object to persist across the redirect rather than two to keep in
/// step. §12.3 rule 1 still applies: this SDK stores none of them, and the
/// caller must also remember its own `redirect_uri`.
struct PushedAuthorizationRequest {
    /// Where to send the user agent. Carries EXACTLY `client_id` and
    /// `request_uri` — the server refuses a request that mixes a `request_uri`
    /// with inline authorization parameters rather than merging them, because
    /// merging is where parameter confusion lives (§26.2 rule 2). Any other
    /// query the discovered authorization endpoint already carried is DROPPED
    /// for the same reason.
    ///
    /// The one exception is `tenant_id`, carried through verbatim when the
    /// discovery document published one on `authorization_endpoint`
    /// (contract 1.42). It is routing, not an RFC 6749 §4.1.1 authorization
    /// parameter, so the pushed request has no counterpart for it to be
    /// confused with — and a browser arriving with no session has no tenant of
    /// its own, so dropping it turns a correctly pushed request into a 401.
    std::string url;
    /// The opaque, single-use handle. Wrapped per §26.5: between the push and
    /// the redirect it is a bearer handle to a fully-formed authorization
    /// request, and a log line is the wrong place for it to sit for the length
    /// of that window.
    Sensitive<std::string> request_uri;
    /// The handle's lifetime in seconds; not advisory (§26.2 rule 3).
    std::int64_t expires_in = 0;
    /// Compare against the `state` the IdP returns. Not a secret (§12.3 rule 2).
    std::string state;
    /// Must equal the ID token's `nonce` claim. Not a secret, for the same
    /// reason.
    std::string nonce;
    /// The PKCE verifier to pass into oidc_exchange().
    Sensitive<std::string> code_verifier;
};

// --- §37 native sign-in with a provider ID token (contract 1.65) -----------

/// `grant_type` of the native sign-in token request (§37.1). **Not** token exchange:
/// `kTokenExchangeGrantType` refuses ID tokens by name and shape, and nothing here
/// routes one grant through the other (§37 preamble).
inline constexpr const char* kProviderIdTokenGrantType =
    "urn:axiam:params:oauth:grant-type:provider-id-token";

/// The longest `idp_hint`, in UTF-8 bytes (§12.1 `idp_hint` rule 2). A longer value is
/// refused client-side, because the server would drop it silently.
inline constexpr std::size_t kIdpHintMaxBytes = 256;

/// What native_nonce() returns (§37.4): the pair a native sign-in needs.
///
/// Give the provider's SDK `hashed` as ITS nonce; keep `raw` only for the length of
/// the attempt and pass it to Client::login_with_provider_id_token(). `raw` is the
/// preimage of the value inside the provider's token — what makes holding the token
/// insufficient to spend it — so it is wrapped (§37.6) and prints as `[SENSITIVE]`.
/// `hashed` travels to the provider and into the token and is a plain string.
struct ProviderNonce {
    /// At least 32 CSPRNG bytes, base64url without padding (43 ASCII characters).
    Sensitive<std::string> raw;
    /// `SHA-256` of the bytes of `raw`, as 64 lower-case hexadecimal characters.
    std::string hashed;
};

/// `native_nonce` (§37.4, SHOULD) — a fresh nonce pair for a native sign-in.
///
/// **Pure local computation: no network I/O, no client, nothing stored.** Each call
/// returns a different pair.
///
/// @throws NetworkError (`rand_failure`) when the system cannot supply randomness.
ProviderNonce native_nonce();

/// The validated claims of an ID token (§12.4). Present on a token set only when
/// the response carried an `id_token` AND every §12.4 rule passed.
struct IdTokenClaims {
    std::string subject;
    std::string issuer;
    std::vector<std::string> audience;
    std::int64_t expires_at = 0;
    std::int64_t issued_at = 0;
    std::optional<std::string> nonce;
    /// `azp`; required by §12.4 rule 4 when `aud` holds more than one audience.
    std::optional<std::string> authorized_party;
    /// **AXIAM NO LONGER EMITS THIS CLAIM** (contract 1.42). Expect
    /// `std::nullopt` from every AXIAM login.
    ///
    /// OIDC Core §5.4 places scope-requested claims at the UserInfo endpoint
    /// for the authorization-code flow, and an ID token is routinely forwarded
    /// as proof of an authentication event — so an address put in it travels
    /// further than the relying party that asked for it. The server stopped
    /// emitting it rather than keep failing
    /// `EnsureIdTokenDoesNotContainEmailForScopeEmail`.
    ///
    /// The field and its parsing survive on purpose: this SDK is pointed at
    /// non-AXIAM OPs too, and plenty of them still send `email` here.
    ///
    /// **Where the address actually lives now:** `UserInfo::email` on the
    /// `LoginResult` Client::login() returns, or the OP's UserInfo endpoint.
    std::optional<std::string> email;
    std::optional<std::string> preferred_username;
    /// **AXIAM NO LONGER EMITS THIS CLAIM** (contract 1.42), nor `org_id`,
    /// which this struct never modelled. Expect `std::nullopt` from every AXIAM
    /// login. Same OIDC Core §5.4 reasoning as `email`, and the OIDF suite
    /// names it directly: `id_token contains non-requested claim 'tenant_id'`.
    /// Parsed still, because another OP may send it.
    ///
    /// **Where the tenant actually lives now** — neither place moved, and the
    /// ID token was only ever a third copy of them:
    ///
    /// * the **access-token claims** returned by login — `UserInfo::tenant_id`
    ///   and `UserInfo::org_id` on the `LoginResult` Client::login() returns,
    ///   which is what §5.2 has always specified an SDK read;
    /// * **UserInfo**, which carries `tenant_id` and `org_id` as always-present
    ///   members.
    ///
    /// On the resource-server side TokenAuthenticator reads `tenant_id` from
    /// the ACCESS token and is unaffected — it never looked at an ID token.
    std::optional<std::string> tenant_id;
    std::vector<std::string> roles;
    /// Every claim the server sent, as raw JSON text.
    ///
    /// §12.1 requires SDKs to PRESERVE claims beyond the named ones and forbids
    /// rejecting unknown ones — the ID token's full claim set is not enumerated
    /// by `openapi.json`. This is the language-idiomatic open map's stand-in for
    /// a header that does not want a JSON type in its public surface.
    std::string raw_claims_json;
};

/// The result of every §12 token-endpoint grant (§12.1).
///
/// `id_claims` is engaged exactly when `id_token` is, because there is no path
/// that returns an unvalidated ID token: §12.4 rule 7 discards the whole set on
/// any validation failure.
struct OidcTokenSet {
    Sensitive<std::string> access_token;
    std::string token_type;
    std::int64_t expires_in = 0;
    std::optional<std::string> scope;
    std::optional<Sensitive<std::string>> refresh_token;
    std::optional<Sensitive<std::string>> id_token;
    std::optional<IdTokenClaims> id_claims;
};

/// The `cnf` member of an introspection answer (RFC 8705 §3.3, RFC 9449 §6.1): the token is
/// sender-constrained. Present with neither member set means a constraint this SDK cannot
/// name: refuse the token.
struct IntrospectionConfirmation {
    std::optional<std::string> x5t_s256;  ///< `x5t#S256`
    std::optional<std::string> jkt;
};

/// RFC 7662 introspection result (§12.1).
///
/// `active` is the only field guaranteed present — an inactive token answers
/// `{"active":false}` and nothing else, which is the whole point of the endpoint.
struct IntrospectionResult {
    bool active = false;
    std::optional<std::string> scope;
    std::optional<std::string> client_id;
    std::optional<std::string> username;
    std::optional<std::string> token_type;
    std::optional<std::string> subject;
    std::optional<std::string> audience;
    std::optional<std::string> issuer;
    std::optional<std::string> jwt_id;
    std::optional<std::int64_t> expires_at;
    std::optional<std::int64_t> issued_at;
    /// Contract 1.77. Engaged when the token is bound, and then it is **not** a bearer token:
    /// apply §10.1 rule 9 before you accept it (require `x5t_s256` to equal the thumbprint of
    /// the certificate presented to you, and refuse any other shape).
    std::optional<IntrospectionConfirmation> cnf;
    /// Contract 1.77. The entries of a permission token. Empty is not absent.
    std::optional<std::vector<UmaRptPermission>> permissions;
};

/// `POST /api/v1/auth/federation/oidc/start` (§12.1) — where to send the user
/// agent for upstream-IdP federation, and the single-use `state` tying the
/// callback to it.
///
/// There is no nonce here, and that is the server's design: it keeps the
/// federation nonce server-side (§12.1 note 7), so an SDK has nothing to store
/// and nothing to check.
struct SsoStartResult {
    std::string authorize_url;
    std::string state;
    std::int64_t expires_in_secs = 0;
};

/// `POST /api/v1/auth/federation/oidc/callback` (§12.1) — the completed
/// federation login.
///
/// **Carries no token material.** The session arrives as `Set-Cookie` and lands
/// in the §4 cookie jar (§12.1 note 6); a client without a persistent cookie
/// store silently loses it.
struct SsoCompleteResult {
    std::string user_id;
    std::string session_id;
    std::int64_t expires_in = 0;
    std::optional<std::string> redirect_uri;
};

// --- §12.1 login providers (contract 1.37; rule 12a added at 1.38) ---------

/// `protocol` value selecting Client::sso_start() (§12.1 note 10).
inline constexpr const char* kFederationProtocolOidcConnect = "OidcConnect";
/// `protocol` value selecting Client::sso_start_oauth2() (§12.1 note 10).
inline constexpr const char* kFederationProtocolOAuth2 = "OAuth2";
/// `protocol` value selecting the SAML login endpoint, which is **not** a §12
/// vocabulary operation and therefore has no method on Client.
inline constexpr const char* kFederationProtocolSaml = "Saml";

/// The query parameter a handoff code arrives in on the SPA callback route
/// (§12.1 note 12).
inline constexpr const char* kHandoffQueryParam = "axiam_handoff";
/// How long a handoff code stays redeemable, in seconds (§12.1 note 12).
inline constexpr int kHandoffCodeTtlSeconds = 60;

/// One sign-in button, from `GET /api/v1/auth/federation/providers` (§12.1).
///
/// Carries what a button needs and nothing else: there is no `client_id`, no
/// `metadata_url`, no endpoint URL and no secret in this shape. The server
/// builds it as a dedicated unauthenticated response rather than narrowing the
/// admin one, so a field added to the admin response cannot reach here by
/// inheritance.
struct FederationProvider {
    /// Config id, echoed back to whichever start operation `protocol` selects.
    std::string id;
    /// Branding only. **Never** what selects the start operation: a SAML config
    /// can carry `provider_kind` "google" (§12.1 note 10).
    std::string provider_kind;
    /// The operator's display name for the provider.
    std::string display_name;
    /// `OidcConnect`, `Saml` or `OAuth2` — selects the start operation.
    ///
    /// Deliberately the wire string and not an enum: the server may add a
    /// protocol, and a closed enum would fail the parse of the whole list over
    /// one provider this build predates. Compare against
    /// `kFederationProtocolOidcConnect`, `kFederationProtocolOAuth2` and
    /// `kFederationProtocolSaml`, and treat anything else as "cannot start this
    /// one here".
    std::string protocol;
    /// The operator's uploaded button icon, as a bounded raster `data:` URL.
    /// Absent for most providers.
    std::optional<std::string> button_icon;
    /// `true` when AXIAM ships this provider's own sign-in mark.
    bool has_bundled_mark = false;
    /// `true` when the provider is inherited from the organization (note 13).
    /// Resolution is entirely server-side; nothing is computed here.
    bool inherited = false;
};

/// A verified back-channel logout token (§12.7.3).
///
/// **Never collapsed to a bool**, per §12.7.3: the relying party has to know
/// WHICH session to end, and a verifier that only says "valid" forces the caller
/// to re-parse the token themselves with none of the checks applied.
///
/// `jwt_id` is surfaced so the RP can deduplicate. This SDK deliberately does
/// NOT dedup internally: delivery is at-least-once, so a valid token
/// legitimately arrives twice, and a library with no durable store would
/// silently drop a real second logout after a restart.
///
/// **When `sid` is present, end THAT session only.** Falling back to "every
/// session for `sub`" is an over-reach the server itself refuses to make.
struct VerifiedLogoutToken {
    std::optional<std::string> sid;
    std::optional<std::string> subject;
    std::optional<std::string> jwt_id;
    std::string issuer;
    std::int64_t issued_at = 0;
};

/// `POST /oauth2/device_authorization` (§14.1) — the codes a device shows its
/// user.
struct DeviceAuthorization {
    /// A bearer credential for the life of the grant (§14.5), hence wrapped.
    Sensitive<std::string> device_code;
    /// The code the USER types. Not wrapped — §14.5 is explicit that wrapping it
    /// would defeat the one thing it exists for. It still must not be logged;
    /// displaying it is the caller's job.
    std::string user_code;
    std::string verification_uri;
    /// Embeds the user code so a device that can render a QR code does not make
    /// the user type anything. Surfaced when the server sends it and **never
    /// synthesised by concatenation** when it does not (§14.3): its format is
    /// the server's to choose.
    std::optional<std::string> verification_uri_complete;
    /// Seconds until the whole grant expires. Polling stops here (§14.2 rule 4).
    std::int64_t expires_in = 0;
    /// Seconds between polls, from the RESPONSE (§14.2 rule 2). 5 when omitted.
    std::int64_t interval = kDeviceDefaultIntervalSeconds;
};

/// Called once, BEFORE the first poll, with the codes the device must display
/// (§14.3 rule 2).
///
/// The SDK does not print them on the caller's behalf and does not begin polling
/// until this returns: a device shows them however it can — a screen, a QR code,
/// an e-ink panel — and only the application knows which.
using DeviceCodeDisplay = std::function<void(const DeviceAuthorization&)>;

/// `POST /oauth2/token` with the RFC 8693 grant (§15.1) — a NARROWER token.
///
/// There is no refresh-token member, and §15.2 rule 4 makes that structural
/// rather than incidental: an exchange only ever narrows, and a refresh token
/// would let the holder re-widen later. Re-run the exchange for a fresh one.
struct ExchangedToken {
    Sensitive<std::string> access_token;
    /// §15.2 rule 6: surfaced, never dropped — a client that asked for one type
    /// and received another has to be able to tell.
    std::string issued_token_type;
    std::string token_type;
    std::int64_t expires_in = 0;
    /// The scopes actually GRANTED, which §15.2 rule 7 permits to be narrower
    /// than the ones requested even on success. Read it.
    std::optional<std::string> scope;
};

/// Arguments to Client::oidc_exchange.
struct OidcExchangeParams {
    /// The authorization code from the redirect. Single-use — hence no retry.
    std::string code;
    /// The verifier oidc_begin produced, kept by the caller (§12.3 rule 1).
    Sensitive<std::string> code_verifier;
    /// Replayed BYTE-IDENTICALLY from the authorization request (RFC 6749
    /// §4.1.3).
    std::string redirect_uri;
    /// The nonce oidc_begin produced. REQUIRED: §12.4 rule 6 makes the check
    /// mandatory for this operation — the helper always requests `openid`, so
    /// the server always issues a nonce, and a caller with nothing to compare
    /// against has lost replay protection without noticing.
    std::string nonce;
    /// Tenant UUID for the mandatory `?tenant_id=` query parameter. Falls back
    /// to the client's configured tenant id; a SLUG is never a substitute
    /// (§12.3 rule 4) and is refused client-side, with no wire call.
    std::optional<std::string> tenant_id;
};

/// Arguments to Client::token_exchange.
struct TokenExchangeParams {
    /// The token being exchanged. Required.
    Sensitive<std::string> subject_token;
    /// What kind of token `subject_token` is. **Required** (§15.1).
    ///
    /// There is no default. A defaulted type would be this SDK choosing which
    /// kind of credential you are holding, which is exactly what §15.7 forbids
    /// — so an empty value fails **client-side, with no wire call**, the same
    /// way a missing client secret does.
    ///
    /// Pass `kAccessTokenType` for the same-domain exchange of §15.1, or
    /// `kJwtTokenType` for a trusted external issuer's JWT (§15.7).
    ///
    /// This SDK never reads `subject_token` to decide the value: which kind of
    /// token the caller holds is only the caller's to know, AXIAM refuses
    /// refresh and ID token types by name, and a refusal is never retried as a
    /// different type.
    std::string subject_token_type;
    /// **Its presence selects delegation; its absence selects impersonation.**
    ///
    /// Two different operations with different risk, and §15.2 rule 1 forbids
    /// papering over the difference: this SDK supplies no default and never
    /// substitutes the client's own session. Leaving this empty asks for
    /// impersonation, and the server refuses unless this client holds that
    /// grant.
    ///
    /// **It must have been issued to the exchanging client** (§15.2 rule 9,
    /// contract 1.60): the client authenticating the exchange is the one the actor
    /// token names (its `client_id` claim, or for a client-credentials token its
    /// `sub`). Any other token -- another client's, a console sign-in, a service
    /// account's -- is answered `400 invalid_request` ("actor_token was not issued
    /// to the exchanging client"), which is surfaced unchanged as an
    /// OAuthProtocolError: not retried, not rewritten into an impersonation, not
    /// repaired by substituting a token of the SDK's own. The usual actor is this
    /// same client's `client_credentials` token --
    /// `client.login_client_credentials().access_token` -- whose `sub`, and so the
    /// issued token's `act.sub`, is its `client_id`. You obtain and pass it; the
    /// SDK supplies no default.
    std::optional<Sensitive<std::string>> actor_token;
    /// Omit to inherit the subject's, bounded by this client's registration —
    /// and read the RESULT's `scope` for what was actually granted.
    std::vector<std::string> scopes;
    std::optional<std::string> audience;
    std::optional<std::string> resource;
    std::optional<std::string> tenant_id;
    /// Optional. The end user's IP address as the calling service observed it, sent as
    /// `axiam_client_ip` only when set and not empty (§15.2 rule 11). It is the caller's
    /// statement, not evidence: the server records it as such. This SDK never fills it from a
    /// request header or anything else, and does not log it.
    std::optional<std::string> client_ip;
};

// --- §33 CIBA (contract 1.58) ----------------------------------------------

/// `grant_type` of the CIBA token request (CIBA Core §10.1).
inline constexpr const char* kCibaGrantType = "urn:openid:params:grant-type:ciba";
/// The interval used when the initiate response carries none, or 0 (§33.7 rule 2).
inline constexpr int kCibaDefaultIntervalSeconds = 5;
/// Seconds added to the interval per `slow_down`, permanently (§33.7 rule 3).
inline constexpr int kCibaSlowDownIncrementSeconds = 5;
/// The lifetime of a signed request this SDK mints: five minutes, inside the
/// server's sixty-minute bound on `exp - nbf` (§33.2).
inline constexpr int kCibaSignedRequestLifetimeSeconds = 300;

/// Whom to authenticate: **exactly one** hint (§33.2). Built only through the
/// two factories, so "both" and "neither" cannot be written. There is no
/// `login_hint_token` (§33.3 rule 3).
class CibaUserHint {
public:
    enum class Kind { kLoginHint, kIdTokenHint };

    /// A username, then an e-mail address, within the tenant.
    static CibaUserHint login_hint(std::string value) {
        return CibaUserHint(Kind::kLoginHint, std::move(value));
    }
    /// An ID token this deployment issued to this client.
    static CibaUserHint id_token_hint(std::string value) {
        return CibaUserHint(Kind::kIdTokenHint, std::move(value));
    }

    Kind kind() const noexcept { return kind_; }
    const std::string& value() const noexcept { return value_; }

private:
    CibaUserHint(Kind kind, std::string value) : kind_(kind), value_(std::move(value)) {}
    Kind kind_;
    std::string value_;
};

/// How the client receives the outcome, as it registered (§33.3 rule 1).
/// Default-constructed is poll mode.
class CibaDelivery {
public:
    /// The client polls the token endpoint.
    static CibaDelivery poll() { return CibaDelivery(); }
    /// AXIAM pings the client's registered notification endpoint presenting
    /// `client_notification_token` as a bearer; the client then polls once.
    /// Keep the token to check the ping with Client::ciba_handle_ping().
    static CibaDelivery ping(Sensitive<std::string> client_notification_token) {
        CibaDelivery d;
        d.ping_ = true;
        d.token_ = std::move(client_notification_token);
        return d;
    }

    bool is_ping() const noexcept { return ping_; }
    const Sensitive<std::string>& client_notification_token() const noexcept { return token_; }

private:
    bool ping_ = false;
    Sensitive<std::string> token_;
};

/// The algorithms a signed request may use (§33.2).
enum class CibaSigningAlg {
    kPS256,  ///< RSASSA-PSS with SHA-256
    kES256,  ///< ECDSA on P-256 with SHA-256
    kEdDSA,  ///< Ed25519
};

namespace detail::jose {
class SigningKey;
}

/// The key and algorithm for the signed request form (§33.2, CIBA Core §7.1.1).
/// Both are the caller's: there is no default for either, and the SDK signs
/// under exactly the algorithm given — the one the client registered as
/// `backchannel_authentication_request_signing_alg`.
///
/// The key is held only as an OpenSSL key object, freed with the last copy;
/// this type has no accessor for it and no stringification.
class CibaRequestSigner {
public:
    /// A signer from a PEM private key (PKCS#8; PKCS#1 also for PS256) and the
    /// algorithm it signs under. The key is probe-signed here.
    ///
    /// @throws std::invalid_argument (C++'s local ValidationError mapping) when the
    ///         PEM is empty, encrypted, not a private key, or not a key that signs
    ///         under `alg` — before any request.
    static CibaRequestSigner from_pem(CibaSigningAlg alg,
                                      const Sensitive<std::string>& private_key_pem,
                                      std::optional<std::string> kid = std::nullopt);

    CibaSigningAlg alg() const noexcept;
    /// The JOSE `kid` the request's header carries, if any.
    const std::optional<std::string>& kid() const noexcept { return kid_; }

private:
    friend class Client;
    CibaRequestSigner() = default;
    std::shared_ptr<const detail::jose::SigningKey> key_;
    std::optional<std::string> kid_;
};

/// Arguments to Client::ciba_initiate() (§33.2 `CibaInitiateRequest`).
///
/// `binding_message` and `login_hint` can be personal data: this SDK never logs
/// them. `user_code`, `login_hint_token` and `request_uri` are not members —
/// AXIAM refuses each (§33.3 rule 3).
struct CibaInitiateParams {
    /// Space-separated; must include `openid`.
    std::string scope;
    /// Whom to authenticate.
    CibaUserHint hint;
    /// Shown to the user on the approval page — what lets them tell the request
    /// they started from one an attacker did. Required of a `fapi2` client.
    std::optional<std::string> binding_message = std::nullopt;
    /// The requested lifetime in seconds, 30–600 (absent: 300). Not pre-checked
    /// (§33.3 rule 5): the server's bounds are the authority.
    std::optional<std::int64_t> requested_expiry = std::nullopt;
    /// Space-separated authentication context classes.
    std::optional<std::string> acr_values = std::nullopt;
    /// RFC 8707 resource indicator.
    std::optional<std::string> resource = std::nullopt;
    /// Poll (the default) or ping, as registered.
    CibaDelivery delivery = CibaDelivery::poll();
    /// Engaged: the request is sent as ONE signed JWT (`request`) carrying every
    /// member above — required of a client that registered a signing algorithm,
    /// refused from one that did not.
    std::optional<CibaRequestSigner> signer = std::nullopt;
    /// Tenant UUID for the `tenant_id` query parameter; falls back to the
    /// client's configured one. A slug is never a substitute (§12.3 rule 4).
    std::optional<std::string> tenant_id = std::nullopt;
};

/// `CibaInitiateResponse` (§33.2), plus when it arrived.
struct CibaInitiateResponse {
    /// The request's id at the token endpoint — a bearer credential for the
    /// grant (§33.5). Never parse or length-check it.
    Sensitive<std::string> auth_req_id;
    /// The request's lifetime in seconds — authoritative (§33.7 rule 4).
    std::int64_t expires_in = 0;
    /// The minimum seconds between token requests: the response's, or 5 when it
    /// was absent or zero.
    std::int64_t interval = kCibaDefaultIntervalSeconds;
    /// When the response was received; ciba_await()'s deadline is this plus
    /// `expires_in`.
    std::chrono::steady_clock::time_point received_at{};
};

/// The clock ciba_await() waits on — injectable so its schedule is testable
/// without sleeping. Both members must be set.
struct CibaClock {
    std::function<std::chrono::steady_clock::time_point()> now;
    std::function<void(std::chrono::seconds)> sleep;

    /// `steady_clock::now()` and `std::this_thread::sleep_for`.
    static CibaClock system();
};

/// Arguments to Client::ciba_await().
struct CibaAwaitOptions {
    /// Tenant UUID for the `tenant_id` query parameter; as CibaInitiateParams.
    std::optional<std::string> tenant_id = std::nullopt;
    /// Disengaged: CibaClock::system().
    ///
    /// It governs the INTERVAL waits and the deadline. The §16 wait inside a poll (§34.2 P10) is
    /// checked against `clock.now()` but slept on the client's own sleeper, so a virtual clock
    /// must be advanced by that sleeper too (Client::_set_retry_test_seams); with the system
    /// clock the two agree.
    std::optional<CibaClock> clock = std::nullopt;
};

/// An RFC 7591 §3.2.1 / RFC 7592 §3 client information response (§28.12).
///
/// `registration_access_token` and `client_secret` are Sensitive (§28.12.4):
/// they print as `[SENSITIVE]`, and nothing in this type renders them.
///
/// **Every member the server sent that this type does not name is kept** in
/// `extra_json` — RFC 7591 §3.2.1 lets a server add members, and an update is a
/// FULL REPLACEMENT: a member a read returned and an update left out is a member
/// the server deletes. Passing a read's result straight to
/// Client::update_client_registration() therefore sends it back intact,
/// including the CIBA `backchannel_*` members.
struct ClientRegistration {
    std::string client_id;
    /// Never sent on an update.
    std::optional<std::int64_t> client_id_issued_at;
    std::optional<std::string> client_name;
    /// The three lists are present exactly when the read carried them as arrays
    /// of strings (contract 1.59, §34.2 P12.4). Absent is NOT `[]`: an update
    /// does not send a list the read lacked — RFC 7591 gives an omitted
    /// `grant_types` a default — and a list of an unexpected shape (not an
    /// array, or holding a non-string) stays absent here and is kept, as read,
    /// in `extra_json`, so the update sends it back unchanged. Set one to send it.
    std::optional<std::vector<std::string>> redirect_uris;
    std::optional<std::vector<std::string>> grant_types;
    std::optional<std::vector<std::string>> response_types;
    /// The server refuses an update that changes it.
    std::optional<std::string> token_endpoint_auth_method;
    /// Space-separated.
    std::optional<std::string> scope;
    /// Where this registration is read, replaced and deleted. Never sent on an update.
    std::optional<std::string> registration_client_uri;
    /// `0` means never. Never sent on an update.
    std::optional<std::int64_t> client_secret_expires_at;
    /// The client's JWK Set (for `private_key_jwt`), as raw JSON text.
    std::optional<std::string> jwks_json;
    std::optional<std::string> jwks_uri;
    /// Present only on the registration response itself; never sent back.
    std::optional<Sensitive<std::string>> client_secret;
    /// Present on the registration response and — ROTATED — on every update
    /// response; absent on a read. Never sent in a body.
    std::optional<Sensitive<std::string>> registration_access_token;
    /// Every other member, as a JSON object's text (`{}` when there is none).
    /// A member of an unexpected type is kept here too, rather than dropped.
    std::string extra_json = "{}";

    /// Decode a client information response, tolerating unknown members.
    /// @throws NetworkError when `json_text` is not an object with a `client_id`.
    static ClientRegistration from_json(const std::string& json_text);

    /// The RFC 7592 §2.2 replacement body update_client_registration() sends:
    /// every member but the five the server states (§28.12.2 rule 4), with
    /// `client_id` set to this registration's own. Carries no secret. A member
    /// the read did not carry is not sent, and one of an unexpected shape is
    /// sent as read (§34.2 P12.4).
    std::string update_body() const;
};

/// Build the RP-Initiated Logout 1.0 URL (§12.7.1). **Pure local computation.**
///
/// @param config   An already-fetched document. `end_session_endpoint` comes
///                 from it — §12.7.2 rule 1 forbids concatenating it onto the
///                 issuer, which works against AXIAM and breaks against every
///                 other OP the same code is pointed at. `std::nullopt` when the
///                 document advertises none: a guess is not an answer.
/// @param id_token Placed in `id_token_hint`. A plain string because §12.7.5 is
///                 explicit: it is about to be embedded in a URL handed to a
///                 browser, and a wrapper whose purpose is to resist
///                 stringification is the wrong type for a value that must be
///                 stringified. It still must never be logged. There is
///                 deliberately NO hint-less mode that names the user some other
///                 way — no such parameter exists on the wire.
/// @param post_logout_redirect_uri Optional, and **not pre-validated against a
///                 local list** (§12.7.2 rule 3): the allow-list lives in the
///                 client's server-side registration, and a client-side copy
///                 would drift and reject a URI an operator had just registered.
/// @param state    Optional, and the CALLER's to generate and check (§12.7.2
///                 rule 2) — the SDK passes it through and never invents one.
///
/// This does NOT end the SDK client's own session (§12.7.2 rule 4). Whether the
/// local session ends is the application's call — a backend holding a
/// service-account session must not lose it because a *user* logged out.
std::optional<std::string> logout_url(
    const OidcConfiguration& config, const std::string& id_token,
    std::optional<std::string> post_logout_redirect_uri = std::nullopt,
    std::optional<std::string> state = std::nullopt);

}  // namespace axiam
