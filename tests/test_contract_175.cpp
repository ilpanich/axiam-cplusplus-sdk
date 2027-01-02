// Contract 1.75, groups A to D: the guard states its audience and refuses a UMA
// permission token (§10.1 rules 6 and 14, §11.2 rule 12), the JWK decides the algorithm
// (§12.4 rule 1), signed time claims are range checked, and the small guards of §8 / §13.3.
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "assert.hpp"
#include "axiam/authenticator.hpp"
#include "axiam/guard.hpp"
#include "fake_transport.hpp"
#include "management_json.hpp"
#include "test_key.hpp"

using namespace axiam;
using axtest::FakeState;
using axtest::jwks_transport;
using axtest::TestKey;

namespace {

constexpr std::int64_t kNow = 1785700000;
const char* kTenant = "11111111-1111-1111-1111-111111111111";

struct Rig {
    TestKey key;
    std::shared_ptr<FakeState> st = std::make_shared<FakeState>();
    JwksVerifier jwks{jwks_transport(st, key.jwks_json()), "https://api.example.test"};

    std::string token(const std::string& extra = "") const {
        return key.make_jwt("EdDSA", std::string("{\"sub\":\"user-1\",\"tenant_id\":\"") + kTenant +
                                         "\",\"aud\":\"axiam:user\",\"exp\":" +
                                         std::to_string(kNow + 900) + extra + "}");
    }
};

AuthenticatorOptions fixed_clock() {
    AuthenticatorOptions opts;
    opts.now = [] { return kNow; };
    return opts;
}

AuthenticatorOptions audience(const std::string& aud = "axiam:user") {
    AuthenticatorOptions opts = fixed_clock();
    opts.expected_audience = aud;
    return opts;
}

}  // namespace

// ---- A: §10.1 "Rule 6 at start-up" and rule 14 ------------------------------------------

AXIAM_TEST("1.75 A: a guard with no audience and no opt-out refuses to start") {
    Rig r;
    AXIAM_REQUIRE_THROWS_AS(TokenAuthenticator(r.jwks, kTenant, fixed_clock()), std::invalid_argument);
    AXIAM_REQUIRE_THROWS_AS(TokenAuthenticator(r.jwks, kTenant, audience("")), std::invalid_argument);
}

AXIAM_TEST("1.75 A: a permission token is not a sign-in") {
    Rig r;
    TokenAuthenticator auth(r.jwks, kTenant, audience());
    AXIAM_REQUIRE_THROWS_AS(auth.authenticate(r.token(",\"permissions\":[]")), AuthError);
    AXIAM_REQUIRE_THROWS_AS(auth.authenticate(r.token(",\"permissions\":null")), AuthError);
}

namespace {

const std::string kDoc = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

/// What the constructor said, or "" when it accepted the options.
std::string refusal(Rig& r, const AuthenticatorOptions& opts) {
    try {
        TokenAuthenticator auth(r.jwks, kTenant, opts);
    } catch (const std::invalid_argument& e) {
        return e.what();
    }
    return "";
}

bool names(const std::string& message, const std::string& a, const std::string& b) {
    return message.find(a) != std::string::npos && message.find(b) != std::string::npos;
}

std::string rpt_claim(const std::string& exp = std::to_string(4000000000LL),
                      const std::string& id = kDoc) {
    return ",\"permissions\":[{\"resource_id\":\"" + id +
           "\",\"resource_scopes\":[\"read\"],\"exp\":" + exp + "}]";
}

std::vector<std::string> bad_claims() {
    return {",\"permissions\":null",
            ",\"permissions\":\"all\"",
            ",\"permissions\":{}",
            ",\"permissions\":[7]",
            ",\"permissions\":[{\"resource_id\":\"doc\",\"resource_scopes\":[],\"exp\":1}]",
            ",\"permissions\":[{\"resource_id\":\"" + kDoc + "\",\"resource_scopes\":[1],\"exp\":1}]",
            ",\"permissions\":[{\"resource_id\":\"" + kDoc + "\",\"resource_scopes\":[]}]",
            rpt_claim("1e300"), rpt_claim("-1"), rpt_claim("\"4000000000\""),
            rpt_claim("253402300800")};
}

}  // namespace

AXIAM_TEST("1.75 A: the start-up refusal names both options, and every blank form is unset") {
    Rig r;
    AXIAM_CHECK(names(refusal(r, fixed_clock()), "expected_audience", "accept_any_tenant_audience"));
    AXIAM_CHECK(names(refusal(r, fixed_clock()), "axiam:user", "axiam:m2m"));
    AXIAM_CHECK_FALSE(refusal(r, audience(" \t")).empty());
    for (const auto& list : {std::vector<std::string>{}, std::vector<std::string>{""},
                             std::vector<std::string>{"axiam:user", " "}}) {
        AuthenticatorOptions opts = fixed_clock();
        opts.expected_audiences = list;
        AXIAM_CHECK_FALSE(refusal(r, opts).empty());
    }
    AuthenticatorOptions both = audience();
    both.accept_any_tenant_audience = true;
    AXIAM_CHECK(names(refusal(r, both), "expected_audience", "accept_any_tenant_audience"));
    AuthenticatorOptions mcp = fixed_clock();
    mcp.accept_any_tenant_audience = true;
    mcp.resource_metadata_url = "https://api.example.test/.well-known/oauth-protected-resource";
    AXIAM_CHECK(names(refusal(r, mcp), "resource_metadata_url", "accept_any_tenant_audience"));
    AuthenticatorOptions differ = audience();
    differ.expected_audiences = {"axiam:m2m"};
    AXIAM_CHECK(names(refusal(r, differ), "expected_audience", "expected_audiences"));
    AuthenticatorOptions same = audience();
    same.expected_audiences = {"axiam:user", "axiam:user"};
    AXIAM_CHECK(refusal(r, same).empty());
    Client client = Client::builder()
                        .base_url("https://api.example.test")
                        .tenant_id(kTenant)
                        .build();  // a client with no guard asks for nothing
    AXIAM_REQUIRE_THROWS_AS(make_authenticator(client, kTenant), std::invalid_argument);
}

AXIAM_TEST("1.75 A: several audiences admit either and refuse a third") {
    Rig r;
    AuthenticatorOptions opts = fixed_clock();
    opts.expected_audiences = {"https://a.example", "axiam:user"};
    TokenAuthenticator auth(r.jwks, kTenant, opts);
    AXIAM_REQUIRE_NOTHROW(auth.authenticate(r.token()));
    AXIAM_REQUIRE_NOTHROW(auth.authenticate(r.token(",\"aud\":[\"x\",\"https://a.example\"]")));
    AXIAM_REQUIRE_THROWS_AS(auth.authenticate(r.token(",\"aud\":\"axiam:m2m\"")), AuthError);
}

AXIAM_TEST("1.75 A: the opt-out skips the audience rule and nothing else") {
    Rig r;
    AuthenticatorOptions opts = fixed_clock();
    opts.accept_any_tenant_audience = true;
    TokenAuthenticator auth(r.jwks, kTenant, opts);
    AXIAM_REQUIRE_NOTHROW(auth.authenticate(r.token(",\"aud\":\"https://elsewhere.example\"")));
    AXIAM_REQUIRE_THROWS_AS(auth.authenticate(r.token(",\"tenant_id\":\"other\"")), AuthError);
    AXIAM_REQUIRE_THROWS_AS(auth.authenticate(r.token(",\"exp\":1")), AuthError);
    for (const auto& claim : bad_claims()) {
        AXIAM_REQUIRE_THROWS_AS(auth.authenticate(r.token(claim)), AuthError);
    }
    AXIAM_REQUIRE_THROWS_AS(auth.authenticate(r.token(rpt_claim())), AuthError);
}

AXIAM_TEST("1.75 A: the opt-in admits a well-formed permission token and says what it is") {
    Rig r;
    AuthenticatorOptions opts = audience();
    opts.accept_permission_tokens = true;
    TokenAuthenticator auth(r.jwks, kTenant, opts);

    const AxiamUser rpt = auth.authenticate(r.token(rpt_claim()));
    AXIAM_REQUIRE(rpt.is_permission_token());
    AXIAM_CHECK(rpt.permissions->size() == 1 && rpt.permissions->front().resource_id == kDoc);
    const AxiamUser empty = auth.authenticate(r.token(",\"permissions\":[]"));
    AXIAM_CHECK(empty.is_permission_token() && empty.permissions->empty());
    AXIAM_CHECK_FALSE(auth.authenticate(r.token()).is_permission_token());
    for (const auto& claim : bad_claims()) {
        AXIAM_REQUIRE_THROWS_AS(auth.authenticate(r.token(claim)), AuthError);
    }
    AXIAM_REQUIRE_THROWS_AS(auth.authenticate(r.token(rpt_claim() + ",\"aud\":\"axiam:m2m\"")),
                            AuthError);
    // The opt-in relaxes rule 14 alone: it is no audience.
    AuthenticatorOptions no_audience = fixed_clock();
    no_audience.accept_permission_tokens = true;
    AXIAM_CHECK_FALSE(refusal(r, no_audience).empty());
}

// One rule for every time claim: a number in [0, 253402300799], fractions included (RFC
// 7519), rounded so that the token never lives longer: exp down, nbf and iat up.
AXIAM_TEST("1.75: every time claim of an access token is a number in range") {
    Rig r;
    TokenAuthenticator auth(r.jwks, kTenant, audience());
    const std::string soon = std::to_string(kNow + 900);
    for (const char* name : {"exp", "nbf", "iat"}) {
        for (const char* bad : {"\"1\"", "null", "-1", "-0.5", "1e300", "253402300799.5", "253402300800"}) {
            const std::string claim = std::string(",\"") + name + "\":" + bad;
            AXIAM_REQUIRE_THROWS_AS(auth.authenticate(r.token(claim)), AuthError);
        }
    }
    AXIAM_REQUIRE_NOTHROW(auth.authenticate(r.token(",\"exp\":" + soon + ".0")));
    AXIAM_REQUIRE_NOTHROW(auth.authenticate(r.token(",\"iat\":1.5,\"nbf\":1e3")));
    // The default skew is 30 s. Half a second past it, either way, is refused.
    const auto at = [](std::int64_t t) { return std::to_string(t) + ".5"; };
    AXIAM_REQUIRE_NOTHROW(auth.authenticate(r.token(",\"exp\":" + at(kNow - 30))));
    AXIAM_REQUIRE_THROWS_AS(auth.authenticate(r.token(",\"exp\":" + at(kNow - 31))), AuthError);
    AXIAM_REQUIRE_THROWS_AS(auth.authenticate(r.token(",\"nbf\":" + at(kNow + 30))), AuthError);

    AuthenticatorOptions opts = audience();
    opts.accept_permission_tokens = true;
    TokenAuthenticator rpt(r.jwks, kTenant, opts);
    for (const char* exp : {"4000000000.5", "1e10", "253402300799"}) {
        AXIAM_REQUIRE_NOTHROW(rpt.authenticate(r.token(rpt_claim(exp))));
    }
}

AXIAM_TEST("1.75 A: the §11 helpers on a permission token") {
    auto st = std::make_shared<FakeState>();
    bool allow = true;
    int checks = 0;
    st->router = [&allow, &checks](const HttpRequest& req, FakeState&) {
        if (req.url.find("/api/v1/authz/check") != std::string::npos) ++checks;
        HttpResponse resp;
        resp.status = 200;
        resp.body = allow ? R"({"allowed":true})" : R"({"allowed":false})";
        return resp;
    };
    Client client = Client::builder()
                        .base_url("https://api.example.test")
                        .tenant_id(kTenant)
                        .transport(axtest::make_fake(st))
                        .build();

    AxiamUser user{"user-1", kTenant, {"admin"}};
    user.scope = "read";
    user.permissions = std::vector<UmaRptPermission>{
        {kDoc, {"read"}, 4000000000L}, {"99999999-0000-0000-0000-000000000000", {"read"}, 1}};
    const std::optional<AxiamUser> rpt = user;

    AXIAM_REQUIRE_NOTHROW(require_auth(rpt));
    AXIAM_REQUIRE_THROWS_AS(require_role(rpt, {"admin"}), AuthzError);
    AXIAM_REQUIRE_THROWS_AS(require_scope(rpt, {"read"}), AuthzError);

    AXIAM_REQUIRE_NOTHROW(require_access(client, rpt, "read", kDoc));
    AXIAM_REQUIRE_NOTHROW(require_access(client, rpt, "read", "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"));
    AXIAM_CHECK(checks == 2);
    allow = false;  // the server's answer is final
    AXIAM_REQUIRE_THROWS_AS(require_access(client, rpt, "read", kDoc), AuthzError);
    AXIAM_CHECK(checks == 3);

    allow = true;
    const std::optional<McpChallenges> no_challenges;
    AXIAM_REQUIRE_THROWS_AS(require_access(client, rpt, "write", kDoc), AuthzError);
    AXIAM_REQUIRE_THROWS_AS(require_access(client, rpt, "read", "b0000000-0000-4000-8000-000000000003"), AuthzError);
    AXIAM_REQUIRE_THROWS_AS(
        require_access(client, rpt, "read", "99999999-0000-0000-0000-000000000000"), AuthzError);
    AXIAM_REQUIRE_THROWS_AS(require_access(client, rpt, "write", kDoc, no_challenges), AuthzError);
    user.permissions = std::vector<UmaRptPermission>{};
    AXIAM_REQUIRE_THROWS_AS(require_access(client, std::optional<AxiamUser>(user), "read", kDoc),
                            AuthzError);
    AXIAM_CHECK(checks == 3);
}

// ---- B: §12.4 rule 1, the JWK decides the algorithm --------------------------------------

namespace {

/// The one-key set of `key`, with `alg_member` (`,"alg":…`, or "") in the key and `more`
/// keys after it.
std::string jwks_with(const TestKey& key, const std::string& alg_member, const std::string& more = "") {
    std::string set = key.jwks_json();
    set.insert(set.find('}'), alg_member);
    set.insert(set.rfind(']'), more);
    return set;
}

}  // namespace

AXIAM_TEST("1.75 B: a JWK whose alg is not EdDSA verifies nothing; an absent one is implied") {
    for (const char* bad : {",\"alg\":\"ES256\"", ",\"alg\":\"\"", ",\"alg\":null", ",\"alg\":7",
                            ",\"alg\":\"ML-DSA-65\""}) {
        TestKey key;
        auto st = std::make_shared<FakeState>();
        JwksVerifier jwks(jwks_transport(st, jwks_with(key, bad)), "https://api.example.test");
        const std::string token = key.make_jwt("EdDSA", "{}");
        AXIAM_CHECK_FALSE(jwks.verify_with_reason(token).ok);  // ID and logout tokens
        AXIAM_CHECK_FALSE(jwks.verify_access_token_signature_unchecked(token).ok);
        AXIAM_CHECK(jwks.cached_key_count() == 0);  // the set still loaded
    }
    for (const char* good : {"", ",\"alg\":\"EdDSA\""}) {
        TestKey key;
        auto st = std::make_shared<FakeState>();
        JwksVerifier jwks(jwks_transport(st, jwks_with(key, good)), "https://api.example.test");
        AXIAM_CHECK(jwks.verify_with_reason(key.make_jwt("EdDSA", "{}")).ok);
    }
}

AXIAM_TEST("1.75 B: an unknown key type leaves the set usable and ML-DSA-65 costs no fetch") {
    TestKey key;
    auto st = std::make_shared<FakeState>();
    const std::string set = jwks_with(
        key, "", ",{\"kty\":\"AKP\",\"alg\":\"ML-DSA-65\",\"kid\":\"pq\",\"pub\":\"AAAA\"},{\"kty\":1},7");
    JwksVerifier jwks(jwks_transport(st, set), "https://api.example.test");
    AXIAM_CHECK(jwks.verify_with_reason(key.make_jwt("EdDSA", "{}")).ok);
    const auto fetches = st->count_path("/oauth2/jwks");
    const auto pq = jwks.verify_with_reason(
        key.make_jwt_with_header("{\"alg\":\"ML-DSA-65\",\"kid\":\"pq\"}", "{}"));
    AXIAM_CHECK_FALSE(pq.ok);
    AXIAM_CHECK(st->count_path("/oauth2/jwks") == fetches);
}

// Converting a double no int64 holds is undefined behaviour, so such a server number is
// refused where it is required and read as absent where it is not.
AXIAM_TEST("1.75: a server number no int64 holds is never converted") {
    for (const char* bad : {"1e300", "-1e300", "18446744073709551615"}) {
        const auto body = nlohmann::json::parse(
            std::string("{\"binding\":\"HttpPost\",\"url\":\"u\",\"index\":") + bad + "}");
        AXIAM_REQUIRE_THROWS_AS(body.get<management::AcsEndpoint>(), nlohmann::json::exception);
    }
}

// ---- The findings of the third SDK review ----------------------------------------------

AXIAM_TEST("1.75 M1: with resource_metadata_url there is exactly one audience") {
    Rig r;
    AuthenticatorOptions opts = fixed_clock();
    opts.expected_audiences = {"https://api.example.test", "axiam:m2m"};
    opts.resource_metadata_url = "https://api.example.test/.well-known/oauth-protected-resource";
    AXIAM_CHECK(names(refusal(r, opts), "resource_metadata_url", "exactly one"));
    opts.expected_audiences = {"https://api.example.test", "https://api.example.test"};
    AXIAM_CHECK(refusal(r, opts).empty());
}

AXIAM_TEST("1.75 L11: a permission's expiry is judged on the authenticator's clock") {
    Rig r;
    AuthenticatorOptions opts = audience();
    opts.accept_permission_tokens = true;
    TokenAuthenticator auth(r.jwks, kTenant, opts);
    // In the past on the system clock, in the future on the injected one.
    const AxiamUser user = auth.authenticate(r.token(rpt_claim(std::to_string(kNow + 100))));
    AXIAM_CHECK(user.is_permitted("read", kDoc));
}

AXIAM_TEST("1.75 L7: require_access refuses an identity with no subject, without a call") {
    auto st = std::make_shared<FakeState>();
    st->router = [](const HttpRequest&, FakeState&) {
        HttpResponse resp;
        resp.status = 200;
        resp.body = R"({"allowed":true})";
        return resp;
    };
    Client client = Client::builder()
                        .base_url("https://api.example.test")
                        .tenant_id(kTenant)
                        .transport(axtest::make_fake(st))
                        .build();
    const std::optional<AxiamUser> nobody = AxiamUser{};
    AXIAM_REQUIRE_THROWS_AS(require_access(client, nobody, "read", kDoc), AuthzError);
    AXIAM_REQUIRE_THROWS_AS(require_access(client, nobody, "read", kDoc, UmaChallenger{}), AuthzError);
    AXIAM_REQUIRE_THROWS_AS(
        require_access(client, nobody, "read", kDoc, std::optional<McpChallenges>{}), AuthzError);
    AXIAM_CHECK(st->count() == 0);
}
