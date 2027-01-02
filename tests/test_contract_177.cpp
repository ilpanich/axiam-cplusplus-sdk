// CONTRACT.md §34.21 (contract 1.77): what the shared vectors cannot express for this SDK.

#include <optional>
#include <string>
#include <vector>

#include "assert.hpp"
#include "axiam/client.hpp"
#include "axiam/errors.hpp"
#include "axiam/management.hpp"
#include "axiam/mcp.hpp"
#include "fake_transport.hpp"

using namespace axiam;
using axtest::FakeState;
using axtest::json_response;

namespace {

struct Fake {
    std::vector<std::string> sent;
    long status = 200;
    std::string body = "{}";

    Client client() {
        return Client::builder()
            .base_url("https://api.example.test")
            .tenant_slug("acme")
            .transport([this](const HttpRequest& req) {
                sent.push_back(req.url);
                return json_response(status, body);
            })
            .build();
    }
};

}  // namespace

AXIAM_TEST("a caller string that is not UTF-8 is an AxiamError and nothing is sent") {
    Fake fake;
    Client c = fake.client();
    const std::string bad = "\xff";
    AXIAM_REQUIRE_THROWS_AS(c.login(bad, "password"), AxiamError);
    AXIAM_REQUIRE_THROWS_AS(c.login("user", bad), AxiamError);
    AXIAM_REQUIRE_THROWS_AS(c.check_access("read", bad), AxiamError);
    AXIAM_REQUIRE_THROWS_AS(c.check_access("read", "r", bad), AxiamError);
    AXIAM_REQUIRE_THROWS_AS(c.batch_check({AccessCheck{bad, "r", std::nullopt, std::nullopt}}),
                            AxiamError);
    AXIAM_CHECK(fake.sent.empty());
}

AXIAM_TEST("an answer of the wrong shape is a denial or an AxiamError, never another type") {
    for (const char* body : {"[]", "\"yes\"", "null", R"({"allowed":"yes"})", R"({"allowed":1})"}) {
        Fake fake;
        fake.body = body;
        Client c = fake.client();
        AXIAM_CHECK(!c.check_access("read", "r").allowed);
    }
    Fake fake;
    fake.status = 403;
    fake.body = R"({"message":null})";
    Client c = fake.client();
    AXIAM_REQUIRE_THROWS_AS(c.check_access("read", "r"), AuthzError);
}

AXIAM_TEST("batch_check refuses an answer that does not hold one result per check") {
    const std::vector<AccessCheck> checks = {{"read", "a", std::nullopt, std::nullopt},
                                             {"read", "b", std::nullopt, std::nullopt}};
    for (const char* body : {"{}", "[]", R"({"results":{}})", R"({"results":[{"allowed":true}]})",
                             R"({"results":[{},{},{}]})"}) {
        Fake fake;
        fake.body = body;
        Client c = fake.client();
        AXIAM_REQUIRE_THROWS_AS(c.batch_check(checks), NetworkError);
    }
}

AXIAM_TEST("an authenticator response with text after a NUL is refused before a request") {
    Fake fake;
    Client c = fake.client();
    const std::string response = std::string("{\"id\":\"a\"}") + '\0' + ",\"current_password\":\"x\"";
    AXIAM_REQUIRE_THROWS_AS(
        c.webauthn_setup_register_finish(Sensitive<std::string>("setup"),
                                         Sensitive<std::string>("state"), "laptop", response),
        AuthError);
    AXIAM_CHECK(fake.sent.empty());
}

AXIAM_TEST("only a well-known resource-metadata path is exempt from authentication") {
    const auto exempt = [](const char* url, const char* path) {
        return is_metadata_document_request(mcp_challenges(url, "https://h.example.test/"), "GET",
                                            path);
    };
    AXIAM_CHECK(exempt("https://h.example.test/.well-known/oauth-protected-resource",
                       "/.well-known/oauth-protected-resource"));
    AXIAM_CHECK(exempt("https://h.example.test/.well-known/oauth-protected-resource/mcp",
                       "/.well-known/oauth-protected-resource/mcp"));
    AXIAM_CHECK(!exempt("https://h.example.test/admin/users", "/admin/users"));
    AXIAM_CHECK(!exempt("https://h.example.test", "/"));
    AXIAM_CHECK(!exempt("https://h.example.test/.well-known/oauth-protected-resources",
                        "/.well-known/oauth-protected-resources"));
}

AXIAM_TEST("§5.2 rule 4: the proofs go out in the wire's form, and only when given") {
    auto st = std::make_shared<FakeState>();
    st->router = [](const HttpRequest& req, FakeState&) {
        if (req.url.find("/auth/login") != std::string::npos) {
            return json_response(200, R"({"session_id":"s","expires_in":900})");
        }
        if (req.url.find("step-up/start") != std::string::npos) {
            return json_response(200, R"({"challenge":{"publicKey":{}},"state_token":"st2"})");
        }
        if (req.url.find("register/finish") != std::string::npos) {
            return json_response(201, R"({"id":"c","name":"key"})");
        }
        return json_response(200, R"({"mfa_enabled":true})");
    };
    Client c = Client::builder()
                   .base_url("https://api.example.test")
                   .tenant_slug("acme")
                   .transport(axtest::make_fake(st))
                   .build();
    c.login("a", "b");
    const std::string user = "9f3c2b1a-0d4e-4f5a-8b6c-7d8e9f0a1b2c";
    const std::optional<Sensitive<std::string>> none;
    const Sensitive<std::string> token("tok");
    const auto totp = SecondFactorProof::totp(Sensitive<std::string>("111111"));
    const auto key =
        SecondFactorProof::webauthn(Sensitive<std::string>("st2"), R"( {"id":"a"})");

    const WebauthnChallenge challenge = c.webauthn_step_up_start();
    AXIAM_CHECK(st->last().method == "POST" && st->last().body.empty());
    AXIAM_CHECK(st->last().url ==
                "https://api.example.test/api/v1/auth/webauthn/step-up/start");

    c.mfa_confirm("222222", none, token, totp);
    AXIAM_CHECK(st->last().body ==
                R"({"factor_proof":{"totp_code":"111111"},"step_up_token":"tok","totp_code":"222222"})");
    c.mfa_confirm("222222");
    AXIAM_CHECK(st->last().body == R"({"totp_code":"222222"})");

    c.webauthn_register_finish(Sensitive<std::string>("st"), "key", R"({"id":"n"})", none, token,
                               key);
    AXIAM_CHECK(st->last().body.find(
                    R"(,"step_up_token":"tok","factor_proof":{"state_token":"st2","response":{"id":"a"}}})") !=
                std::string::npos);

    c.management().users().delete_mfa_method(user, "totp", none, token, key);
    AXIAM_CHECK(st->last().body ==
                R"({"factor_proof":{"response":{"id":"a"},"state_token":"st2"},"step_up_token":"tok"})");
    c.management().users().reset_mfa(user);
    AXIAM_CHECK(st->last().body.empty());

    AXIAM_REQUIRE_THROWS_AS(
        c.mfa_confirm("1", none, none,
                      SecondFactorProof::webauthn(Sensitive<std::string>("s"), "not json")),
        AuthError);
}

AXIAM_TEST("§12.1 rule 12e: sso_complete passes callback_config_id and iss as given, or not at all") {
    auto st = std::make_shared<FakeState>();
    st->router = [](const HttpRequest&, FakeState&) {
        return json_response(200, R"({"user_id":"u","session_id":"s","expires_in":900})");
    };
    Client c = Client::builder()
                   .base_url("https://api.example.test")
                   .tenant_slug("acme")
                   .transport(axtest::make_fake(st))
                   .build();
    c.sso_complete("c", "s");
    AXIAM_CHECK(st->last().body == R"({"code":"c","state":"s"})");
    c.sso_complete("c", "s", "cfg", "https://idp.example.test");
    AXIAM_CHECK(st->last().body ==
                R"({"callback_config_id":"cfg","code":"c","iss":"https://idp.example.test","state":"s"})");
}

AXIAM_TEST("the Protection API takes the PAT and no other credential, also while signed in") {
    std::vector<HttpRequest> seen;
    Client c = Client::builder()
                   .base_url("https://api.example.test")
                   .tenant_slug("acme")
                   .transport([&seen](const HttpRequest& req) {
                       seen.push_back(req);
                       if (req.url.find("/auth/login") != std::string::npos) {
                           auto r = json_response(200, R"({"session_id":"s","expires_in":900})");
                           r.set_cookies = {"axiam_access=a; Path=/", "axiam_csrf=c; Path=/"};
                           return r;
                       }
                       if (req.url.find("/.well-known/") != std::string::npos) {
                           return json_response(
                               200,
                               R"({"issuer":"https://api.example.test",)"
                               R"("token_endpoint":"https://api.example.test/oauth2/token",)"
                               R"("permission_endpoint":"https://api.example.test/uma2/permission",)"
                               R"("resource_registration_endpoint":"https://api.example.test/uma2/rreg"})");
                       }
                       return json_response(200, "[]");
                   })
                   .build();
    c.login("a", "b");
    (void)c.uma_list_resources(Sensitive<std::string>("pat"));
    const HttpRequest& sent = seen.back();
    AXIAM_CHECK(sent.sessionless && sent.no_stored_cookies);
    AXIAM_CHECK(sent.cookie_jar == nullptr);
    AXIAM_CHECK(sent.headers.count("Cookie") == 0);
    AXIAM_CHECK(sent.headers.count("X-CSRF-Token") == 0);
    AXIAM_CHECK(sent.headers.at("Authorization") == "Bearer pat");
}
