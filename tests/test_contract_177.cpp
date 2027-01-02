// CONTRACT.md §34.21 (contract 1.77): what the shared vectors cannot express for this SDK.

#include <string>
#include <vector>

#include "assert.hpp"
#include "axiam/client.hpp"
#include "axiam/errors.hpp"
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
