// SEC-074 — the safe-by-default §10 authenticator.
//
// The raw JWKS primitive is signature-only by design. These tests pin the
// difference: every case below feeds a token whose SIGNATURE IS VALID and asserts
// that TokenAuthenticator still rejects it on a claim the primitive does not look
// at, and that the guard path goes through the authenticator rather than the
// primitive.
#include <cstdlib>
#include <memory>
#include <optional>
#include <string>
#include <type_traits>
#include <vector>

#include "assert.hpp"
#include "axiam/authenticator.hpp"
#include "fake_transport.hpp"
#include "test_key.hpp"

using namespace axiam;
using axtest::FakeState;
using axtest::jwks_transport;
using axtest::TestKey;

namespace {

constexpr std::int64_t kNow = 1785700000;
const char* kTenant = "11111111-1111-1111-1111-111111111111";
const char* kOtherTenant = "22222222-2222-2222-2222-222222222222";

AuthenticatorOptions fixed_clock(std::int64_t now = kNow) {
    AuthenticatorOptions opts;
    opts.now = [now] { return now; };
    // These tokens carry no `aud`; the audience rule has its own tests.
    opts.accept_any_tenant_audience = true;
    return opts;
}

std::string claims(const std::string& extra) {
    return std::string("{\"sub\":\"user-1\",\"tenant_id\":\"") + kTenant + "\"," + extra + "}";
}

}  // namespace

AXIAM_TEST("authenticator accepts a valid, fresh, same-tenant token") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    TokenAuthenticator auth(v, kTenant, fixed_clock());

    const std::string jwt = key.make_jwt(
        "EdDSA", claims("\"exp\":" + std::to_string(kNow + 900) + ",\"roles\":[\"admin\",\"ops\"]"));

    AxiamUser user = auth.authenticate(jwt);
    AXIAM_CHECK(user.user_id == "user-1");
    AXIAM_CHECK(user.tenant_id == kTenant);
    AXIAM_CHECK(user.has_role("admin"));
    AXIAM_CHECK(user.has_role("ops"));
    AXIAM_CHECK_FALSE(user.has_role("nope"));
}

AXIAM_TEST("authenticator rejects an expired token the raw primitive accepts") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    TokenAuthenticator auth(v, kTenant, fixed_clock());

    // exp is an hour in the past; the signature is perfectly good.
    const std::string jwt =
        key.make_jwt("EdDSA", claims("\"exp\":" + std::to_string(kNow - 3600)));

    // The expert primitive is happy — that is precisely why it must not be the
    // guard's entry point.
    AXIAM_REQUIRE(v.verify_signature_only_unchecked(jwt).has_value());
    // The safe authenticator is not.
    AXIAM_REQUIRE_THROWS_AS(auth.authenticate(jwt), AuthError);
    AXIAM_CHECK_FALSE(auth.try_authenticate(jwt).has_value());
}

AXIAM_TEST("authenticator honours the clock skew at the expiry boundary") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");

    AuthenticatorOptions opts = fixed_clock();
    opts.clock_skew = std::chrono::seconds(30);
    TokenAuthenticator auth(v, kTenant, opts);

    // 20s past exp — inside the 30s skew, accepted.
    const std::string just_expired =
        key.make_jwt("EdDSA", claims("\"exp\":" + std::to_string(kNow - 20)));
    AXIAM_CHECK(auth.try_authenticate(just_expired).has_value());

    // 31s past exp — outside the skew, rejected.
    const std::string too_old =
        key.make_jwt("EdDSA", claims("\"exp\":" + std::to_string(kNow - 31)));
    AXIAM_CHECK_FALSE(auth.try_authenticate(too_old).has_value());
}

AXIAM_TEST("authenticator rejects a foreign-tenant token the raw primitive accepts") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    TokenAuthenticator auth(v, kTenant, fixed_clock());

    // Signed by the same org-wide key, but minted for another tenant.
    const std::string jwt =
        key.make_jwt("EdDSA", std::string("{\"sub\":\"user-9\",\"tenant_id\":\"") + kOtherTenant +
                                  "\",\"exp\":" + std::to_string(kNow + 900) + "}");

    AXIAM_REQUIRE(v.verify_signature_only_unchecked(jwt).has_value());
    AXIAM_REQUIRE_THROWS_AS(auth.authenticate(jwt), AuthError);
}

AXIAM_TEST("authenticator rejects an nbf-in-the-future token") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    TokenAuthenticator auth(v, kTenant, fixed_clock());

    const std::string jwt = key.make_jwt(
        "EdDSA", claims("\"exp\":" + std::to_string(kNow + 900) + ",\"nbf\":" +
                        std::to_string(kNow + 600)));
    AXIAM_REQUIRE(v.verify_signature_only_unchecked(jwt).has_value());
    AXIAM_REQUIRE_THROWS_AS(auth.authenticate(jwt), AuthError);

    // An nbf already reached is fine.
    const std::string ok = key.make_jwt(
        "EdDSA", claims("\"exp\":" + std::to_string(kNow + 900) + ",\"nbf\":" +
                        std::to_string(kNow - 10)));
    AXIAM_CHECK(auth.try_authenticate(ok).has_value());
}

AXIAM_TEST("authenticator fails closed on missing / unusable exp and tenant_id") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    TokenAuthenticator auth(v, kTenant, fixed_clock());

    // No exp at all — a token that never expires.
    AXIAM_REQUIRE_THROWS_AS(auth.authenticate(key.make_jwt("EdDSA", claims("\"iat\":1"))), AuthError);
    // exp present but not a number.
    AXIAM_REQUIRE_THROWS_AS(auth.authenticate(key.make_jwt("EdDSA", claims("\"exp\":\"soon\""))),
                            AuthError);
    // nbf present but not a number.
    AXIAM_REQUIRE_THROWS_AS(
        auth.authenticate(key.make_jwt(
            "EdDSA", claims("\"exp\":" + std::to_string(kNow + 60) + ",\"nbf\":\"later\""))),
        AuthError);
    // No tenant_id claim.
    AXIAM_REQUIRE_THROWS_AS(
        auth.authenticate(key.make_jwt(
            "EdDSA", "{\"sub\":\"u\",\"exp\":" + std::to_string(kNow + 60) + "}")),
        AuthError);
    // tenant_id present but empty.
    AXIAM_REQUIRE_THROWS_AS(
        auth.authenticate(key.make_jwt(
            "EdDSA", "{\"sub\":\"u\",\"tenant_id\":\"\",\"exp\":" + std::to_string(kNow + 60) + "}")),
        AuthError);
    // tenant_id present but not a string.
    AXIAM_REQUIRE_THROWS_AS(
        auth.authenticate(key.make_jwt(
            "EdDSA", "{\"sub\":\"u\",\"tenant_id\":7,\"exp\":" + std::to_string(kNow + 60) + "}")),
        AuthError);
    // Payload is not a JSON object.
    AXIAM_REQUIRE_THROWS_AS(auth.authenticate(key.make_jwt("EdDSA", "[1,2,3]")), AuthError);
    // Empty token, and a token whose signature does not verify.
    AXIAM_REQUIRE_THROWS_AS(auth.authenticate(""), AuthError);
    AXIAM_REQUIRE_THROWS_AS(auth.authenticate("not.a.jwt"), AuthError);
}

AXIAM_TEST("authenticator enforces optional issuer and audience pinning") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");

    AuthenticatorOptions opts = fixed_clock();
    opts.expected_issuer = "https://api.example.test";
    opts.expected_audience = "axiam:user";
    opts.accept_any_tenant_audience = false;
    TokenAuthenticator auth(v, kTenant, opts);

    const std::string exp = std::to_string(kNow + 900);
    // aud as an array containing the expected value.
    AXIAM_CHECK(auth.try_authenticate(
                        key.make_jwt("EdDSA",
                                     claims("\"exp\":" + exp +
                                            ",\"iss\":\"https://api.example.test\","
                                            "\"aud\":[\"axiam:user\",\"other\"]")))
                    .has_value());
    // aud as a bare string.
    AXIAM_CHECK(auth.try_authenticate(
                        key.make_jwt("EdDSA", claims("\"exp\":" + exp +
                                                     ",\"iss\":\"https://api.example.test\","
                                                     "\"aud\":\"axiam:user\"")))
                    .has_value());
    // Wrong issuer.
    AXIAM_CHECK_FALSE(auth.try_authenticate(
                              key.make_jwt("EdDSA", claims("\"exp\":" + exp +
                                                           ",\"iss\":\"https://evil.example\","
                                                           "\"aud\":\"axiam:user\"")))
                          .has_value());
    // Missing audience.
    AXIAM_CHECK_FALSE(auth.try_authenticate(
                              key.make_jwt("EdDSA", claims("\"exp\":" + exp +
                                                           ",\"iss\":\"https://api.example.test\"")))
                          .has_value());
    // Audience present but not the expected one.
    AXIAM_CHECK_FALSE(auth.try_authenticate(
                              key.make_jwt("EdDSA", claims("\"exp\":" + exp +
                                                           ",\"iss\":\"https://api.example.test\","
                                                           "\"aud\":[\"axiam:m2m\"]")))
                          .has_value());
}

AXIAM_TEST("authenticator accepts an integer-valued NumericDate written as a float, and no fraction") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    TokenAuthenticator auth(v, kTenant, fixed_clock());

    // Contract 1.75: a time claim is a whole number of seconds, 5.0 included.
    AXIAM_CHECK(auth.try_authenticate(key.make_jwt("EdDSA", claims("\"exp\":1785700900.0")))
                    .has_value());
    AXIAM_CHECK_FALSE(auth.try_authenticate(key.make_jwt("EdDSA", claims("\"exp\":1785600000.0")))
                          .has_value());
    AXIAM_CHECK_FALSE(auth.try_authenticate(key.make_jwt("EdDSA", claims("\"exp\":1785700900.5")))
                          .has_value());
}

AXIAM_TEST("authenticator falls back to the system clock when no now() is injected") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    AuthenticatorOptions real_clock;
    real_clock.accept_any_tenant_audience = true;
    TokenAuthenticator auth(v, kTenant, real_clock);  // no now(): real clock

    const std::int64_t real_now = static_cast<std::int64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());

    AXIAM_CHECK(auth.try_authenticate(
                        key.make_jwt("EdDSA", claims("\"exp\":" + std::to_string(real_now + 900))))
                    .has_value());
    AXIAM_CHECK_FALSE(auth.try_authenticate(
                              key.make_jwt("EdDSA", claims("\"exp\":" + std::to_string(real_now - 900))))
                          .has_value());
}

AXIAM_TEST("authenticator refuses an empty tenant expectation and a negative skew") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    AXIAM_REQUIRE_THROWS_AS(TokenAuthenticator(v, ""), std::invalid_argument);

    AuthenticatorOptions bad;
    bad.accept_any_tenant_audience = true;
    bad.clock_skew = std::chrono::seconds(-1);
    AXIAM_REQUIRE_THROWS_AS(TokenAuthenticator(v, kTenant, bad), std::invalid_argument);
}

// §10.1 rule 7: the leeway is a NAMED constant and is BOUNDED — an operator
// cannot widen it to something that keeps expired tokens alive indefinitely.
AXIAM_TEST("clock skew is a named constant and cannot be widened past the ceiling") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");

    AXIAM_CHECK(AuthenticatorOptions{}.clock_skew == kDefaultClockSkew);
    AXIAM_CHECK(kDefaultClockSkew <= kMaxClockSkew);

    // Exactly at the ceiling is fine.
    AuthenticatorOptions at_max = fixed_clock();
    at_max.clock_skew = kMaxClockSkew;
    TokenAuthenticator ok(v, kTenant, at_max);
    AXIAM_CHECK(ok.expected_tenant_id() == kTenant);

    // One second beyond it, and anything wildly beyond it, is refused.
    AuthenticatorOptions over = fixed_clock();
    over.clock_skew = kMaxClockSkew + std::chrono::seconds(1);
    AXIAM_REQUIRE_THROWS_AS(TokenAuthenticator(v, kTenant, over), std::invalid_argument);
    over.clock_skew = std::chrono::hours(24);
    AXIAM_REQUIRE_THROWS_AS(TokenAuthenticator(v, kTenant, over), std::invalid_argument);
}

// §10.1 rule 1: `alg` is pinned to EdDSA BEFORE a key is looked up, so neither
// confusion shape ever reaches the signature machinery — at the guard entry
// point, not only on the raw primitive.
AXIAM_TEST("authenticator rejects alg:none and an HS-signed token bearing the EdDSA kid") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    TokenAuthenticator auth(v, kTenant, fixed_clock());

    const std::string payload = claims("\"exp\":" + std::to_string(kNow + 900));

    // alg:none, canonical shape (empty third part).
    const std::string none_tok = key.make_alg_none_jwt(payload);
    AXIAM_CHECK_FALSE(v.verify_signature_only_unchecked(none_tok).has_value());
    AXIAM_REQUIRE_THROWS_AS(auth.authenticate(none_tok), AuthError);

    // alg:none carrying a real Ed25519 signature, so only the header lies: the
    // token would verify if the key were consulted, and must still be refused.
    const std::string none_signed = key.make_jwt("none", payload);
    AXIAM_CHECK_FALSE(v.verify_signature_only_unchecked(none_signed).has_value());
    AXIAM_REQUIRE_THROWS_AS(auth.authenticate(none_signed), AuthError);

    // HS256 MAC keyed with the published Ed25519 public key, same kid.
    const std::string hs_tok = key.make_hs256_confused_jwt(payload);
    AXIAM_CHECK_FALSE(v.verify_signature_only_unchecked(hs_tok).has_value());
    AXIAM_REQUIRE_THROWS_AS(auth.authenticate(hs_tok), AuthError);

    // And the same three through the §10 guard wiring.
    struct Req {
        std::string authorization;
    };
    auto guard = AxiamGuard<Req>(auth.guard_authenticator<Req>([](const Req& r) {
        return TokenAuthenticator::bearer_from_authorization(r.authorization);
    }));
    AXIAM_REQUIRE_THROWS_AS(guard(Req{"Bearer " + none_tok}), AuthError);
    AXIAM_REQUIRE_THROWS_AS(guard(Req{"Bearer " + none_signed}), AuthError);
    AXIAM_REQUIRE_THROWS_AS(guard(Req{"Bearer " + hs_tok}), AuthError);
}

// §10.1 rules 5/6 are CONDITIONAL: with no expectation configured the claims
// are not checked, and the SDK never assumes an issuer or audience.
AXIAM_TEST("unconfigured issuer/audience are not checked") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    AuthenticatorOptions opts = fixed_clock();
    AXIAM_REQUIRE_FALSE(opts.expected_issuer.has_value());
    AXIAM_REQUIRE_FALSE(opts.expected_audience.has_value());
    TokenAuthenticator auth(v, kTenant, opts);

    // A foreign issuer and audience are irrelevant when nothing is expected.
    AXIAM_CHECK(auth.try_authenticate(
                        key.make_jwt("EdDSA", claims("\"exp\":" + std::to_string(kNow + 900) +
                                                     ",\"iss\":\"https://other.example\","
                                                     "\"aud\":[\"axiam:m2m\"]")))
                    .has_value());
}

// A configured expectation makes the claim REQUIRED: absent or wrong-typed
// fails closed, not "nothing to check, so pass".
AXIAM_TEST("configured issuer/audience fail closed when the claim is absent or mistyped") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    const std::string exp = std::to_string(kNow + 900);

    AuthenticatorOptions iss_only = fixed_clock();
    iss_only.expected_issuer = "https://api.example.test";
    TokenAuthenticator by_iss(v, kTenant, iss_only);
    // No `iss` claim at all.
    AXIAM_CHECK_FALSE(
        by_iss.try_authenticate(key.make_jwt("EdDSA", claims("\"exp\":" + exp))).has_value());
    // `iss` present but not a string.
    AXIAM_CHECK_FALSE(
        by_iss.try_authenticate(key.make_jwt("EdDSA", claims("\"exp\":" + exp + ",\"iss\":42")))
            .has_value());

    AuthenticatorOptions aud_only = fixed_clock();
    aud_only.expected_audience = "axiam:user";
    aud_only.accept_any_tenant_audience = false;
    TokenAuthenticator by_aud(v, kTenant, aud_only);
    // `aud` present but neither a string nor an array of strings.
    AXIAM_CHECK_FALSE(
        by_aud.try_authenticate(key.make_jwt("EdDSA", claims("\"exp\":" + exp + ",\"aud\":7")))
            .has_value());
    AXIAM_CHECK_FALSE(by_aud
                          .try_authenticate(key.make_jwt(
                              "EdDSA", claims("\"exp\":" + exp + ",\"aud\":[1,2]")))
                          .has_value());
}

AXIAM_TEST("credential extraction helpers") {
    AXIAM_CHECK(*TokenAuthenticator::bearer_from_authorization("Bearer abc.def.ghi") ==
                "abc.def.ghi");
    AXIAM_CHECK(*TokenAuthenticator::bearer_from_authorization("  bearer   tok  ") == "tok");
    AXIAM_CHECK_FALSE(TokenAuthenticator::bearer_from_authorization("Basic abc").has_value());
    AXIAM_CHECK_FALSE(TokenAuthenticator::bearer_from_authorization("Bearer ").has_value());
    AXIAM_CHECK_FALSE(TokenAuthenticator::bearer_from_authorization("").has_value());

    const auto read = [](const std::string& header) {
        return TokenAuthenticator::token_from_cookie_header(header, "GET", "");
    };
    AXIAM_CHECK(*read("axiam_csrf=c; axiam_access=tok; axiam_refresh=r") == "tok");
    AXIAM_CHECK(*read("axiam_access=tok") == "tok");
    AXIAM_CHECK_FALSE(read("axiam_csrf=c; other=x").has_value());
    AXIAM_CHECK_FALSE(read("x_axiam_access=tok").has_value());
    AXIAM_CHECK_FALSE(read("axiam_access=").has_value());
    AXIAM_CHECK_FALSE(read("").has_value());
    // §3a: the form that is not told the method hands out nothing.
#pragma GCC diagnostic push  // the deprecated form is what is under test
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
    AXIAM_CHECK_FALSE(
        TokenAuthenticator::token_from_cookie_header("axiam_access=tok").has_value());
#pragma GCC diagnostic pop
}

// ---------------------------------------------------------------------------
// The guard path must run through the safe authenticator.
// ---------------------------------------------------------------------------

namespace {

/// Stand-in for a framework request object.
struct FakeRequest {
    std::string authorization;
};

}  // namespace

AXIAM_TEST("AxiamGuard wired to the safe authenticator rejects expired/foreign tokens") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    TokenAuthenticator auth(v, kTenant, fixed_clock());

    AxiamGuard<FakeRequest> guard(auth.guard_authenticator<FakeRequest>(
        [](const FakeRequest& r) { return TokenAuthenticator::bearer_from_authorization(r.authorization); }));

    const std::string good =
        key.make_jwt("EdDSA", claims("\"exp\":" + std::to_string(kNow + 900) + ",\"roles\":[\"admin\"]"));
    const std::string expired =
        key.make_jwt("EdDSA", claims("\"exp\":" + std::to_string(kNow - 3600)));
    const std::string foreign =
        key.make_jwt("EdDSA", std::string("{\"sub\":\"u\",\"tenant_id\":\"") + kOtherTenant +
                                  "\",\"exp\":" + std::to_string(kNow + 900) + "}");

    // Happy path: the guard yields the identity the token carries.
    AxiamUser user = guard(FakeRequest{"Bearer " + good});
    AXIAM_CHECK(user.user_id == "user-1");
    AXIAM_CHECK(user.tenant_id == kTenant);
    AXIAM_CHECK(user.has_role("admin"));

    // Both of these have a VALID SIGNATURE, so a guard built on the raw
    // primitive would have admitted them. Through the safe authenticator they
    // are 401s.
    AXIAM_REQUIRE(v.verify_signature_only_unchecked(expired).has_value());
    AXIAM_REQUIRE(v.verify_signature_only_unchecked(foreign).has_value());
    AXIAM_REQUIRE_THROWS_AS(guard(FakeRequest{"Bearer " + expired}), AuthError);
    AXIAM_REQUIRE_THROWS_AS(guard(FakeRequest{"Bearer " + foreign}), AuthError);

    // No credential at all is a 401, not a crash.
    AXIAM_REQUIRE_THROWS_AS(guard(FakeRequest{""}), AuthError);
}

AXIAM_TEST("make_authenticator binds a client's JWKS verifier") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    Client c = Client::builder()
                   .base_url("https://api.example.test")
                   .tenant_id(kTenant)
                   .transport(jwks_transport(st, key.jwks_json()))
                   .build();

    TokenAuthenticator auth = make_authenticator(c, c.tenant_header(), fixed_clock());
    AXIAM_CHECK(auth.expected_tenant_id() == kTenant);

    const std::string jwt =
        key.make_jwt("EdDSA", claims("\"exp\":" + std::to_string(kNow + 900)));
    AXIAM_CHECK(auth.try_authenticate(jwt).has_value());
    AXIAM_CHECK_FALSE(
        auth.try_authenticate(key.make_jwt("EdDSA", claims("\"exp\":" + std::to_string(kNow - 3600))))
            .has_value());
}

// ---------------------------------------------------------------------------
// CONTRACT.md §10.1 rule 8 — "subject of the decision" (SEC-085, §15.3.1).
//
// Rules 1-7 ask whether the token is good. Rule 8 asks whether it is the token
// the decision is even ABOUT. SEC-085 satisfied all seven and was still an
// authentication bypass: the PHP guard routed a failed verification into a
// second, successful one against the *application's own* session, so the caller
// was admitted as the app's service account — in an IAM integration typically
// far more privileged than the user whose request it replaced.
//
// This SDK is structurally safe from that shape: TokenAuthenticator holds a
// JwksVerifier and a tenant id, never a Client with a session, so there is no
// second credential in scope to substitute. These tests pin the property rather
// than assume it — the guardrail §15.3.1 asks for.
// ---------------------------------------------------------------------------

AXIAM_TEST("rule 8 — a failed caller token is rejected while another valid token exists") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    TokenAuthenticator auth(v, kTenant, fixed_clock());

    // The application's own credential: same key, same tenant, genuinely fresh.
    // If any fallback existed this is what it would substitute — and it would
    // succeed, which is what makes the assertion below meaningful.
    const std::string app_token =
        key.make_jwt("EdDSA", std::string("{\"sub\":\"app-service-account\",\"tenant_id\":\"") +
                                  kTenant + "\",\"exp\":" + std::to_string(kNow + 900) +
                                  ",\"roles\":[\"admin\"]}");

    // Precondition: prove the substitute really would verify. Without this the
    // test could pass for an incidental reason — a fallback that fails because
    // there was nothing valid to fall back to proves nothing.
    AXIAM_REQUIRE(auth.try_authenticate(app_token).has_value());

    // The caller's credential: valid signature, right tenant, expired. It fails
    // rule 2 and nothing else, so the only way to admit it is substitution.
    const std::string expired =
        key.make_jwt("EdDSA", claims("\"exp\":" + std::to_string(kNow - 900)));

    AXIAM_REQUIRE_THROWS_AS(auth.authenticate(expired), AuthError);

    auto maybe = auth.try_authenticate(expired);
    AXIAM_CHECK_FALSE(maybe.has_value());
    // Stated directly: the app's principal must never be the answer to a
    // question asked about someone else's credential.
    if (maybe.has_value()) {
        AXIAM_CHECK(maybe->user_id != "app-service-account");
    }
}

AXIAM_TEST("rule 8 — the guard authenticator decides on the request's own credential") {
    // The guard path, not just the authenticator: AxiamGuard receives whatever
    // the extractor pulled off the request. A guard that consulted anything
    // else would show up here as an admitted caller.
    struct FakeRequest {
        std::string bearer;
    };

    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    TokenAuthenticator auth(v, kTenant, fixed_clock());

    const std::string app_token =
        key.make_jwt("EdDSA", std::string("{\"sub\":\"app-service-account\",\"tenant_id\":\"") +
                                  kTenant + "\",\"exp\":" + std::to_string(kNow + 900) + "}");
    const std::string expired =
        key.make_jwt("EdDSA", claims("\"exp\":" + std::to_string(kNow - 900)));
    AXIAM_REQUIRE(auth.try_authenticate(app_token).has_value());

    // The extractor records what it was asked for, so we can assert the guard
    // consulted exactly one credential — the caller's.
    auto seen = std::make_shared<std::vector<std::string>>();
    auto authenticator = auth.guard_authenticator<FakeRequest>(
        [seen](const FakeRequest& req) -> std::optional<std::string> {
            seen->push_back(req.bearer);
            return req.bearer;
        });

    FakeRequest req{expired};
    auto result = authenticator(req);

    AXIAM_CHECK_FALSE(result.has_value());
    AXIAM_CHECK(seen->size() == 1);
    AXIAM_CHECK((*seen)[0] == expired);
    for (const auto& s : *seen) {
        AXIAM_CHECK(s != app_token);
    }
}

AXIAM_TEST("rule 8 — the authenticator holds no client and therefore no session") {
    // The shape of the bug: PHP's guard reached a stateful session through the
    // client it held. TokenAuthenticator is constructible from a JwksVerifier
    // alone — no Client, no session, nothing carrying a credential of its own.
    //
    // A compile-time assertion, so that making a Client the only way to build
    // one would have to be a deliberate act rather than a silent drift.
    static_assert(std::is_constructible<TokenAuthenticator, JwksVerifier&, std::string>::value,
                  "TokenAuthenticator must remain constructible from a verifier and a tenant "
                  "alone — requiring a Client would put a second credential in the guard's "
                  "reach and make rule 8 violable");

    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    TokenAuthenticator auth(v, kTenant, fixed_clock());
    AXIAM_CHECK(auth.expected_tenant_id() == kTenant);
}

// ---------------------------------------------------------------------------
// §10.1 rule 9 — authenticate_sender_constrained()
//
// tests/test_rule9_binding.cpp pins the PRIMITIVE (verify_certificate_binding).
// What was untested is the authenticator entry point built on top of it, and
// the two are not the same guarantee: this wrapper is where rule 9 is composed
// with rules 1-8, in that ORDER. An implementation that checked the binding
// first would answer "your certificate does not match" for a token that was
// expired, forged, or minted for another tenant — telling an attacker which
// half of a rejected request to fix.
// ---------------------------------------------------------------------------

namespace {

// A 43-character base64url x5t#S256 and a different one, as RFC 8705 §3.1.
const char* kThumb = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const char* kOtherThumb = "bWluZS1ub3QteW91cnMtdGhpcy1pcy00My1jaGFyc18";

std::string bound_claims(const char* thumbprint, std::int64_t exp = kNow + 900) {
    return claims("\"exp\":" + std::to_string(exp) + ",\"cnf\":{\"x5t#S256\":\"" +
                  thumbprint + "\"}");
}

}  // namespace

AXIAM_TEST("rule 9 via the authenticator: a bound token is accepted with its certificate") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    TokenAuthenticator auth(v, kTenant, fixed_clock());

    const std::string jwt = key.make_jwt("EdDSA", bound_claims(kThumb));
    AxiamUser user = auth.authenticate_sender_constrained(jwt, kThumb);
    AXIAM_CHECK(user.user_id == "user-1");
    AXIAM_CHECK(user.tenant_id == kTenant);
}

AXIAM_TEST("rule 9 via the authenticator: an UNBOUND token still passes without a certificate") {
    // The regression that matters most: rule 9 must not turn this entry point
    // into a certificate mandate. A deployment that does not use mTLS at all
    // must keep working through the sender-constrained call.
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    TokenAuthenticator auth(v, kTenant, fixed_clock());

    const std::string jwt =
        key.make_jwt("EdDSA", claims("\"exp\":" + std::to_string(kNow + 900)));
    AxiamUser user = auth.authenticate_sender_constrained(jwt, std::nullopt);
    AXIAM_CHECK(user.user_id == "user-1");
}

AXIAM_TEST("rule 9 via the authenticator: a bound token is refused with no certificate") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    TokenAuthenticator auth(v, kTenant, fixed_clock());

    const std::string jwt = key.make_jwt("EdDSA", bound_claims(kThumb));
    AXIAM_REQUIRE_THROWS_AS(auth.authenticate_sender_constrained(jwt, std::nullopt), AuthError);
}

AXIAM_TEST("rule 9 via the authenticator: a bound token is refused with the WRONG certificate") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    TokenAuthenticator auth(v, kTenant, fixed_clock());

    const std::string jwt = key.make_jwt("EdDSA", bound_claims(kThumb));
    AXIAM_REQUIRE_THROWS_AS(auth.authenticate_sender_constrained(jwt, kOtherThumb), AuthError);
}

AXIAM_TEST("rule 9 via the authenticator: rules 1-8 are applied BEFORE the binding") {
    // Each token below would ALSO fail the binding check, so a wrapper that
    // ran rule 9 first would still throw and the test would still pass on
    // outcome alone. What is asserted instead is WHICH failure surfaces: the
    // claim failure, identifiable by its message, rather than the binding one.
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    TokenAuthenticator auth(v, kTenant, fixed_clock());

    // Expired, and bound to a certificate the caller does not present.
    const std::string expired = key.make_jwt("EdDSA", bound_claims(kThumb, kNow - 3600));
    bool saw_claim_failure = false;
    try {
        auth.authenticate_sender_constrained(expired, std::nullopt);
    } catch (const AuthError& e) {
        saw_claim_failure = std::string(e.what()).find("sender constraint") == std::string::npos;
    }
    AXIAM_CHECK(saw_claim_failure);

    // Minted for another tenant, same shape.
    const std::string other_tenant = key.make_jwt(
        "EdDSA",
        std::string("{\"sub\":\"user-1\",\"tenant_id\":\"") + kOtherTenant + "\",\"exp\":" +
            std::to_string(kNow + 900) + ",\"cnf\":{\"x5t#S256\":\"" + kThumb + "\"}}");
    saw_claim_failure = false;
    try {
        auth.authenticate_sender_constrained(other_tenant, std::nullopt);
    } catch (const AuthError& e) {
        saw_claim_failure = std::string(e.what()).find("sender constraint") == std::string::npos;
    }
    AXIAM_CHECK(saw_claim_failure);
}

// ---------------------------------------------------------------------------
// CONTRACT.md §10.1 rule 9 (contract 1.51 fix): the DEFAULT entry point,
// authenticate() — no transport evidence, ever — must not accept a
// sender-constrained token as an ordinary bearer token. Before this fix
// authenticate() never inspected `cnf` at all: every case below passed
// silently, which is exactly the SEC-071/SEC-080 shape this section exists to
// close, found again here for the mTLS device-token path specifically
// (§6.1 rule 9 — a token authenticate_device() mints). No prior test in this
// file pinned the old (wrong) behaviour, so there is nothing to invert; this
// is the pin.
// ---------------------------------------------------------------------------

AXIAM_TEST("§10.1 rule 9: authenticate() — the default, no-evidence entry point — "
          "REFUSES a certificate-bound token rather than accepting it as a bearer "
          "token") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    TokenAuthenticator auth(v, kTenant, fixed_clock());

    // A device token, exactly the shape authenticate_device() mints
    // (§6.1 rule 9): otherwise perfectly valid, signature good, right tenant,
    // not expired -- carrying only `cnf.x5t#S256`.
    const std::string jwt = key.make_jwt("EdDSA", bound_claims(kThumb));

    bool threw = false;
    try {
        auth.authenticate(jwt);
    } catch (const AuthError&) {
        threw = true;
    }
    AXIAM_CHECK(threw);

    // try_authenticate() and guard_authenticator() route through authenticate()
    // internally (see authenticator.cpp / guard_authenticator()'s functor) —
    // the non-throwing surfaces must refuse too, as nullopt rather than a
    // caught exception.
    AXIAM_CHECK(!auth.try_authenticate(jwt).has_value());
}

// The positive regression that matters more than the negative one: an UNBOUND
// token — the overwhelming majority of tokens in any deployment that has not
// turned on mTLS or DPoP — must still be accepted through authenticate(),
// with or without a certificate ever being in the picture. Rule 9 constrains
// tokens that CLAIM a constraint; it must not become "every token needs proof
// of possession".
AXIAM_TEST("§10.1 rule 9: authenticate() still accepts an UNBOUND token (no cnf at all)") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    TokenAuthenticator auth(v, kTenant, fixed_clock());

    const std::string jwt =
        key.make_jwt("EdDSA", claims("\"exp\":" + std::to_string(kNow + 900)));
    AxiamUser user = auth.authenticate(jwt);
    AXIAM_CHECK(user.user_id == "user-1");
}

// The documented escape hatch works on the SAME token authenticate() refuses:
// a resource server that has the certificate calls
// authenticate_sender_constrained() and is accepted.
AXIAM_TEST("§10.1 rule 9: the same bound token authenticate() refuses is accepted "
          "through authenticate_sender_constrained() with the matching certificate") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    TokenAuthenticator auth(v, kTenant, fixed_clock());

    const std::string jwt = key.make_jwt("EdDSA", bound_claims(kThumb));

    bool default_entry_threw = false;
    try {
        auth.authenticate(jwt);
    } catch (const AuthError&) {
        default_entry_threw = true;
    }
    AXIAM_CHECK(default_entry_threw);

    AxiamUser user = auth.authenticate_sender_constrained(jwt, kThumb);
    AXIAM_CHECK(user.user_id == "user-1");
}

// ---------------------------------------------------------------------------
// C4 -- try_authenticate is documented non-throwing.
// ---------------------------------------------------------------------------

AXIAM_TEST("C4: try_authenticate returns nullopt, and never throws, for a hostile JOSE header") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    TokenAuthenticator auth(v, kTenant, fixed_clock());

    const char* hostile[] = {R"({"alg":1})", R"({"alg":"EdDSA","kid":7})", "[1]", "\"x\""};
    for (const char* h : hostile) {
        const std::string jwt = axtest::b64url_encode(std::string(h)) + "." +
                                axtest::b64url_encode(std::string("{}")) + "." +
                                axtest::b64url_encode(std::string("sig"));
        bool threw = false;
        std::optional<AxiamUser> u;
        try {
            u = auth.try_authenticate(jwt);
        } catch (...) {
            threw = true;
        }
        AXIAM_CHECK_FALSE(threw);
        AXIAM_CHECK_FALSE(u.has_value());
    }
}

// ---------------------------------------------------------------------------
// N14 -- CONTRACT §10.1 rules 10-12: the token must be an ACCESS token.
// ---------------------------------------------------------------------------

namespace {

std::string valid_claims() { return claims("\"exp\":" + std::to_string(kNow + 900)); }

/// Verifier configured with NO expected audience -- rule 6's default, which is the
/// configuration the purpose tokens slipped through.
struct N14Fixture {
    TestKey key;
    std::shared_ptr<FakeState> st = std::make_shared<FakeState>();
    JwksVerifier v{jwks_transport(st, key.jwks_json()), "https://api.example.test"};
    TokenAuthenticator auth{v, kTenant, fixed_clock()};

    std::string header(const std::string& typ_member, bool with_kid = true) const {
        return std::string("{\"alg\":\"EdDSA\"") + typ_member +
               (with_kid ? ",\"kid\":\"" + key.kid + "\"" : "") + "}";
    }
};

}  // namespace

AXIAM_TEST("N14 rule 10: a token whose typ is not at+jwt is refused") {
    N14Fixture f;
    for (const char* typ : {"JWT", "axiam-mfa-challenge+jwt", "axiam-webauthn-state+jwt",
                            "logout+jwt", "secevent+jwt"}) {
        const std::string jwt = f.key.make_jwt_with_header(
            f.header(std::string(",\"typ\":\"") + typ + "\""), valid_claims());
        AXIAM_REQUIRE_THROWS_AS(f.auth.authenticate(jwt), AuthError);
        AXIAM_CHECK_FALSE(f.auth.try_authenticate(jwt).has_value());
    }
}

AXIAM_TEST("N14 rule 10: at+jwt in any RFC 7515 spelling, or no typ at all, passes") {
    N14Fixture f;
    for (const char* typ : {",\"typ\":\"at+jwt\"", ",\"typ\":\"AT+JWT\"",
                            ",\"typ\":\"application/at+jwt\"", ""}) {
        const std::string jwt = f.key.make_jwt_with_header(f.header(typ), valid_claims());
        AXIAM_CHECK(f.auth.try_authenticate(jwt).has_value());
    }
    // A non-string typ is not "absent": fail closed.
    const std::string numeric =
        f.key.make_jwt_with_header(f.header(",\"typ\":5"), valid_claims());
    AXIAM_CHECK_FALSE(f.auth.try_authenticate(numeric).has_value());
}

AXIAM_TEST("N14 rule 11: a token carrying a purpose claim is refused, whatever typ says") {
    N14Fixture f;
    const std::string hdr = f.header(",\"typ\":\"at+jwt\"");
    for (const char* purpose : {"\"mfa_challenge\"", "\"webauthn_authenticate_discoverable\"", "null"}) {
        const std::string jwt = f.key.make_jwt_with_header(
            hdr, claims("\"exp\":" + std::to_string(kNow + 900) + ",\"purpose\":" + purpose));
        AXIAM_REQUIRE_THROWS_AS(f.auth.authenticate(jwt), AuthError);
        AXIAM_CHECK_FALSE(f.auth.try_authenticate(jwt).has_value());
    }
    // The WebAuthn shape: nil-UUID subject.
    const std::string nil = std::string("{\"sub\":\"00000000-0000-0000-0000-000000000000\","
                                        "\"tenant_id\":\"") + kTenant +
                            "\",\"exp\":" + std::to_string(kNow + 300) +
                            ",\"purpose\":\"webauthn_authenticate_discoverable\"}";
    AXIAM_CHECK_FALSE(
        f.auth.try_authenticate(f.key.make_jwt_with_header(hdr, nil)).has_value());
}

AXIAM_TEST("N14 rule 12: a kid-less token is refused even against a one-key JWKS") {
    N14Fixture f;
    const std::string jwt = f.key.make_jwt_with_header(
        f.header(",\"typ\":\"at+jwt\"", /*with_kid=*/false), valid_claims());
    AXIAM_REQUIRE_THROWS_AS(f.auth.authenticate(jwt), AuthError);
    AXIAM_CHECK_FALSE(f.auth.try_authenticate(jwt).has_value());
    // ... and the same holds when the lone JWKS entry itself has no kid.
    const std::string kidless_jwks =
        std::string("{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"") +
        axtest::b64url_encode(f.key.raw_public()) + "\"}]}";
    auto st2 = std::make_shared<FakeState>();
    JwksVerifier v2(jwks_transport(st2, kidless_jwks), "https://api.example.test");
    TokenAuthenticator auth2(v2, kTenant, fixed_clock());
    AXIAM_CHECK_FALSE(auth2.try_authenticate(jwt).has_value());
}

AXIAM_TEST("N14 rule 12: a JWKS entry whose kid is the empty string never matches a kid-less token") {
    // `load_from_json` loads a member whose `kid` is "" (it is a string), so only the
    // header-side rule 12 guard stands between a kid-less MFA-challenge token and it.
    N14Fixture f;
    const std::string empty_kid_jwks =
        std::string("{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"kid\":\"\",\"x\":\"") +
        axtest::b64url_encode(f.key.raw_public()) + "\"}]}";
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, empty_kid_jwks), "https://api.example.test");
    TokenAuthenticator auth(v, kTenant, fixed_clock());
    const std::string no_kid = f.key.make_jwt_with_header(
        f.header(",\"typ\":\"at+jwt\"", /*with_kid=*/false), valid_claims());
    const std::string blank_kid = f.key.make_jwt_with_header(
        std::string("{\"alg\":\"EdDSA\",\"typ\":\"at+jwt\",\"kid\":\"\"}"), valid_claims());
    for (const std::string* jwt : {&no_kid, &blank_kid}) {
        AXIAM_REQUIRE_THROWS_AS(auth.authenticate(*jwt), AuthError);
        AXIAM_CHECK_FALSE(auth.try_authenticate(*jwt).has_value());
        const auto jv = v.verify_access_token_signature_unchecked(*jwt);
        AXIAM_CHECK_FALSE(jv.ok);
        AXIAM_CHECK(jv.reason == OidcValidationReason::kUnknownKid);
    }
}

AXIAM_TEST("N14: rule 10 and rule 12 refusals carry their own diagnosable message") {
    N14Fixture f;
    const auto message = [&](const std::string& jwt) {
        try {
            (void)f.auth.authenticate(jwt);
        } catch (const AuthError& e) {
            return std::string(e.what());
        }
        return std::string();
    };
    const std::string typ_jwt =
        f.key.make_jwt_with_header(f.header(",\"typ\":\"JWT\""), valid_claims());
    const std::string no_kid = f.key.make_jwt_with_header(
        f.header(",\"typ\":\"at+jwt\"", /*with_kid=*/false), valid_claims());
    AXIAM_CHECK(message(typ_jwt).find("token typ is not at+jwt") != std::string::npos);
    AXIAM_CHECK(message(no_kid).find("token has no kid") != std::string::npos);
    // A genuinely bad signature keeps the signature message.
    std::string bad = f.key.make_jwt_with_header(f.header(",\"typ\":\"at+jwt\""), valid_claims());
    // Flip the FIRST character of the signature segment: it carries 6 significant bits. The last
    // character of an unpadded 64-byte signature carries only 2 (the other 4 are padding that the
    // decoder ignores), so flipping it is a no-op about a quarter of the time.
    const std::size_t sig_at = bad.rfind('.') + 1;
    bad[sig_at] = bad[sig_at] == 'A' ? 'B' : 'A';
    AXIAM_CHECK(message(bad).find("signature is not valid") != std::string::npos);
}

AXIAM_TEST("N14: a normal access token still passes") {
    N14Fixture f;
    const auto u = f.auth.try_authenticate(f.key.make_jwt("EdDSA", valid_claims()));
    AXIAM_REQUIRE(u.has_value());
    AXIAM_CHECK(u->user_id == "user-1");
}

// ---------------------------------------------------------------------------
// CONTRACT §11.2 rule 11 (b), (g): require_role reads only a well-formed `roles`
// claim, and an absent claim stays distinguishable from `[]`.
// ---------------------------------------------------------------------------

namespace {

// Authenticate a token whose claims carry `extra`, then run `require_role` for "admin".
// Returns true when the guard let the caller through.
bool role_guard_passes(const std::string& extra) {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    TokenAuthenticator auth(v, kTenant, fixed_clock());
    const std::string jwt =
        key.make_jwt("EdDSA", claims("\"exp\":" + std::to_string(kNow + 900) + extra));
    std::optional<AxiamUser> user = auth.try_authenticate(jwt);
    AXIAM_REQUIRE(user.has_value());  // authentication itself succeeds in every case
    try {
        require_role(user, {"admin"});
        return true;
    } catch (const AuthzError&) {
        return false;
    }
}

}  // namespace

AXIAM_TEST("§11.2 rule 11(b): a roles claim that is not an array of strings fails require_role") {
    AXIAM_CHECK(role_guard_passes(",\"roles\":[\"admin\"]"));
    // One non-string member spoils the whole claim: the well-formed "admin" beside it
    // must not pass.
    AXIAM_CHECK_FALSE(role_guard_passes(",\"roles\":[\"admin\",7]"));
    AXIAM_CHECK_FALSE(role_guard_passes(",\"roles\":[\"admin\",null]"));
    AXIAM_CHECK_FALSE(role_guard_passes(",\"roles\":[7,\"admin\"]"));
    AXIAM_CHECK_FALSE(role_guard_passes(",\"roles\":\"admin\""));
    AXIAM_CHECK_FALSE(role_guard_passes(",\"roles\":{\"admin\":true}"));
    AXIAM_CHECK_FALSE(role_guard_passes(",\"roles\":null"));
}

AXIAM_TEST("§11.2 rule 11(a)/(b): absent roles, [] and a scope named admin all fail; case is exact") {
    // The N15 bypass: no `roles`, a scope that spells the role.
    AXIAM_CHECK_FALSE(role_guard_passes(",\"scope\":\"openid admin\""));
    AXIAM_CHECK_FALSE(role_guard_passes(",\"roles\":[]"));
    AXIAM_CHECK_FALSE(role_guard_passes(",\"roles\":[\"Admin\"]"));
    // roles passes without any scope claim; scope plays no part.
    AXIAM_CHECK(role_guard_passes(",\"roles\":[\"admin\"],\"scope\":\"openid\""));
}

AXIAM_TEST("§11.2 rule 11(b): the identity keeps an absent roles claim apart from []") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    TokenAuthenticator auth(v, kTenant, fixed_clock());
    const auto user_for = [&](const std::string& extra) {
        return auth.authenticate(
            key.make_jwt("EdDSA", claims("\"exp\":" + std::to_string(kNow + 900) + extra)));
    };

    const AxiamUser absent = user_for("");
    AXIAM_CHECK_FALSE(absent.roles_claim_present);
    AXIAM_CHECK(absent.roles.empty());

    const AxiamUser empty = user_for(",\"roles\":[]");
    AXIAM_CHECK(empty.roles_claim_present);
    AXIAM_CHECK(empty.roles.empty());

    // A malformed claim is "says nothing about roles", and keeps no partial list.
    const AxiamUser malformed = user_for(",\"roles\":[\"admin\",7]");
    AXIAM_CHECK_FALSE(malformed.roles_claim_present);
    AXIAM_CHECK(malformed.roles.empty());

    const AxiamUser good = user_for(",\"roles\":[\"admin\",\"ops\"]");
    AXIAM_CHECK(good.roles_claim_present);
    AXIAM_CHECK(good.roles.size() == 2);
}

namespace {

// Authenticate a token with the claim members `extra`, then run `require_scope` for `wanted`.
bool scope_guard_passes(const std::string& extra, const char* wanted = "admin") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    TokenAuthenticator auth(v, kTenant, fixed_clock());
    const std::string jwt =
        key.make_jwt("EdDSA", claims("\"exp\":" + std::to_string(kNow + 900) + extra));
    std::optional<AxiamUser> user = auth.try_authenticate(jwt);
    AXIAM_REQUIRE(user.has_value());
    try {
        require_scope(user, {wanted});
        return true;
    } catch (const AuthzError&) {
        return false;
    }
}

}  // namespace

AXIAM_TEST("§11.2 rule 11(d), (g): require_scope reads only the scope claim, whole entries") {
    AXIAM_CHECK(scope_guard_passes(",\"scope\":\"openid admin\""));
    AXIAM_CHECK(scope_guard_passes(",\"scope\":\"admin\""));
    AXIAM_CHECK(scope_guard_passes(",\"scope\":\"openid admin profile\""));
    // The two claims never stand in for each other.
    AXIAM_CHECK_FALSE(scope_guard_passes(",\"roles\":[\"admin\"],\"scope\":\"openid\""));
    // No scope claim, or one that is not a string.
    AXIAM_CHECK_FALSE(scope_guard_passes(""));
    AXIAM_CHECK_FALSE(scope_guard_passes(",\"scope\":[\"admin\"]"));
    AXIAM_CHECK_FALSE(scope_guard_passes(",\"scope\":null"));
    // Whole entries, not substrings; exact case.
    AXIAM_CHECK_FALSE(scope_guard_passes(",\"scope\":\"administrator\""));
    AXIAM_CHECK_FALSE(scope_guard_passes(",\"scope\":\"superadmin admins\""));
    AXIAM_CHECK_FALSE(scope_guard_passes(",\"scope\":\"Admin\""));
    // Single-space split: other whitespace does not separate entries.
    AXIAM_CHECK_FALSE(scope_guard_passes(",\"scope\":\"openid\\tadmin\""));
    // An empty required scope never matches, even an empty scope string.
    AXIAM_CHECK_FALSE(scope_guard_passes(",\"scope\":\"\"", ""));
    AXIAM_CHECK_FALSE(scope_guard_passes(",\"scope\":\"openid  admin\"", ""));
    // Any-of semantics.
    AXIAM_CHECK(scope_guard_passes(",\"scope\":\"read\"", "read"));
}

// H-045: a token that names no subject authenticates nobody.
AXIAM_TEST("authenticator rejects a token with no subject") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    TokenAuthenticator auth(v, kTenant, fixed_clock());

    const std::string rest = std::string("\"tenant_id\":\"") + kTenant +
                             "\",\"exp\":" + std::to_string(kNow + 900) + "}";
    for (const std::string& sub : {std::string(""), std::string("\"sub\":\"\","),
                                   std::string("\"sub\":null,"), std::string("\"sub\":7,")}) {
        const std::string jwt = key.make_jwt("EdDSA", "{" + sub + rest);
        AXIAM_REQUIRE_THROWS_AS(auth.authenticate(jwt), AuthError);
        AXIAM_CHECK_FALSE(auth.try_authenticate(jwt).has_value());
    }
}

// H-043 (CONTRACT.md §3a): an extractor that is not told the method cannot know
// whether a cookie-borne request changes state, so it must not admit one.
AXIAM_TEST("a cookie credential read without the method is not admitted") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    TokenAuthenticator auth(v, kTenant, fixed_clock());
    const std::string jwt =
        key.make_jwt("EdDSA", claims("\"exp\":" + std::to_string(kNow + 900)));

#pragma GCC diagnostic push  // the deprecated form is what is under test
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
    AxiamGuard<std::string> guard(auth.guard_authenticator<std::string>(
        [](const std::string& cookie) {
            return TokenAuthenticator::token_from_cookie_header(cookie);
        }));
#pragma GCC diagnostic pop
    AXIAM_REQUIRE_THROWS_AS(guard("axiam_access=" + jwt + "; axiam_csrf=x"), AuthError);
}

// CONTRACT.md §3a rule 4: the four cases, through the guard.
AXIAM_TEST("guard applies the double-submit check to a cookie credential") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    JwksVerifier v(jwks_transport(st, key.jwks_json()), "https://api.example.test");
    TokenAuthenticator auth(v, kTenant, fixed_clock());
    const std::string jwt =
        key.make_jwt("EdDSA", claims("\"exp\":" + std::to_string(kNow + 900)));

    struct Request {
        std::string method, authorization, cookie, csrf;
    };
    AxiamGuard<Request> guard(auth.guard_authenticator<Request>(
        [](const Request& r) -> std::optional<std::string> {
            if (auto bearer = TokenAuthenticator::bearer_from_authorization(r.authorization)) {
                return bearer;
            }
            return TokenAuthenticator::token_from_cookie_header(r.cookie, r.method, r.csrf);
        }));
    const std::string cookie = "axiam_access=" + jwt + "; axiam_csrf=x";

    AXIAM_REQUIRE_THROWS_AS(guard({"POST", "", cookie, ""}), AuthzError);
    AXIAM_REQUIRE_THROWS_AS(guard({"POST", "", cookie, "y"}), AuthzError);
    AXIAM_REQUIRE_THROWS_AS(guard({"DELETE", "", cookie, "xx"}), AuthzError);
    AXIAM_REQUIRE_THROWS_AS(guard({"get", "", cookie, ""}), AuthzError);
    AXIAM_REQUIRE_THROWS_AS(guard({"", "", cookie, ""}), AuthzError);
    AXIAM_REQUIRE_THROWS_AS(guard({"POST", "", "axiam_access=" + jwt, "x"}), AuthzError);
    AXIAM_CHECK(guard({"POST", "", cookie, "x"}).user_id == "user-1");
    AXIAM_CHECK(guard({"POST", "Bearer " + jwt, "", ""}).user_id == "user-1");
    AXIAM_CHECK(guard({"GET", "", cookie, ""}).user_id == "user-1");
    AXIAM_CHECK(guard({"HEAD", "", cookie, ""}).user_id == "user-1");
    AXIAM_CHECK(guard({"OPTIONS", "", cookie, ""}).user_id == "user-1");
}
