// The findings of the re-check: CONTRACT.md §5.2 rule 4 (a password or a single-use proof is
// sent once), §9 (account operations refresh once), §6.1 rule 11 (logout of a device
// credential) and §12.1 rule 4 (a public client revokes). Every test counts the requests.
#include <memory>
#include <string>

#include "assert.hpp"
#include "axiam/client.hpp"
#include "axiam/errors.hpp"
#include "axiam/management.hpp"
#include "fake_transport.hpp"

namespace {

using axiam::HttpRequest;
using axiam::HttpResponse;
using axiam::Sensitive;
using axtest::FakeState;
using axtest::json_response;

constexpr const char* kTenant = "11111111-1111-4111-8111-111111111111";
constexpr const char* kId = "22222222-2222-4222-8222-222222222222";

bool has(const std::string& s, const char* part) { return s.find(part) != std::string::npos; }

/// Signs in and refreshes; everything else is `answer`.
std::shared_ptr<FakeState> server(std::function<HttpResponse(const HttpRequest&)> answer) {
    auto st = std::make_shared<FakeState>();
    st->router = [answer](const HttpRequest& req, FakeState&) -> HttpResponse {
        if (has(req.url, "/auth/login")) {
            return json_response(
                200, R"({"session_id":"s","expires_in":900,"user":{"id":"u","username":"a",)"
                     R"("email":"a@x.io","tenant_id":"t"}})");
        }
        if (has(req.url, "/auth/refresh")) return json_response(200, R"({"expires_in":900})");
        return answer(req);
    };
    return st;
}

axiam::Client signed_in(const std::shared_ptr<FakeState>& st) {
    axiam::Client c = axiam::Client::builder()
                          .base_url("https://iam.example.com")
                          .tenant_id(kTenant)
                          .org_id(kId)
                          .transport(axtest::make_fake(st))
                          .build();
    c.login("a@x.io", "pw");
    return c;
}

template <typename Run>
void sent_once(const char* route, Run run) {
    auto st = server([](const HttpRequest&) { return json_response(401, "{}"); });
    axiam::Client c = signed_in(st);
    AXIAM_REQUIRE_THROWS_AS(run(c), axiam::AuthError);
    AXIAM_CHECK(st->count_path(route) == 1);
    AXIAM_CHECK(st->count_path("/auth/refresh") == 0);
}

/// `route` answers 401 once and `ok` from then on.
template <typename Run>
void refreshed_once(const char* route, const std::string& ok, Run run) {
    auto refused = std::make_shared<bool>(false);
    auto st = server([refused, route, ok](const HttpRequest& req) {
        if (has(req.url, route) && !*refused) {
            *refused = true;
            return json_response(401, "{}");
        }
        return json_response(200, ok);
    });
    axiam::Client c = signed_in(st);
    run(c);
    AXIAM_CHECK(st->count_path(route) == 2);
    AXIAM_CHECK(st->count_path("/auth/refresh") == 1);
}

Sensitive<std::string> secret() { return Sensitive<std::string>("wrong"); }

}  // namespace

AXIAM_TEST("recheck: a user update with a password is sent once") {
    sent_once("/users/", [](axiam::Client& c) {
        axiam::management::UpdateUserRequest body;
        body.current_password = secret();
        c.management().users().update(kId, body);
    });
}

AXIAM_TEST("recheck: deleting an MFA method with a password is sent once") {
    sent_once("/mfa-methods/", [](axiam::Client& c) {
        c.management().users().delete_mfa_method(kId, "m", secret());
    });
}

AXIAM_TEST("recheck: resetting MFA with a password is sent once") {
    sent_once("/reset-mfa", [](axiam::Client& c) {
        c.management().users().reset_mfa(kId, secret());
    });
}

AXIAM_TEST("recheck: a federation authorize with a password is sent once") {
    sent_once("/oidc/authorize", [](axiam::Client& c) {
        axiam::management::OidcAuthorizeRequest body;
        body.config_id = kId;
        body.current_password = secret();
        body.nonce = "n";
        body.redirect_uri = "https://app.test/cb";
        c.management().federation().oidc_authorize(body);
    });
}

AXIAM_TEST("recheck: a federation callback with its state is sent once") {
    sent_once("/oidc/callback", [](axiam::Client& c) {
        axiam::management::OidcCallbackRequest body;
        body.code = "c";
        body.config_id = kId;
        body.nonce = "n";
        body.redirect_uri = "https://app.test/cb";
        body.state = "s";
        c.management().federation().oidc_callback(body);
    });
}

AXIAM_TEST("recheck: a cancellation token is sent once") {
    sent_once("/account/delete/cancel",
              [](axiam::Client& c) { c.management().privacy().cancel_delete("tok"); });
}

// Contract 1.76 §27.8: the 401 refresh of download_export is that of any operation.
AXIAM_TEST("recheck: an export download answered 401 is refreshed once") {
    refreshed_once("/account/export/", "{}",
                   [](axiam::Client& c) { c.management().privacy().download_export("tok"); });
}

AXIAM_TEST("recheck: a user update without a password is still refreshed and replayed") {
    refreshed_once("/users/", "{}", [](axiam::Client& c) {
        c.management().users().delete_mfa_method(kId, "m", std::nullopt);
    });
}

AXIAM_TEST("recheck: mfa_enroll is refreshed once") {
    refreshed_once("/auth/mfa/enroll",
                   R"({"secret_base32":"S","totp_uri":"otpauth://totp/x"})",
                   [](axiam::Client& c) { c.mfa_enroll(); });
}

AXIAM_TEST("recheck: resend_own_verification is refreshed once") {
    refreshed_once("/users/me/resend-verification", "{}",
                   [](axiam::Client& c) { c.resend_own_verification(); });
}

AXIAM_TEST("recheck: webauthn_register_start is refreshed once") {
    refreshed_once("/webauthn/register/start", R"({"challenge":{},"state_token":"s"})",
                   [](axiam::Client& c) { c.webauthn_register_start(); });
}

AXIAM_TEST("recheck: logout with a device credential sends nothing and succeeds") {
    auto st = std::make_shared<FakeState>();
    st->router = [](const HttpRequest& req, FakeState&) -> HttpResponse {
        if (has(req.url, "/auth/device")) {
            return json_response(200,
                                 R"({"access_token":"device-token","token_type":"Bearer",)"
                                 R"("expires_in":900})");
        }
        return json_response(401, "{}");
    };
    axiam::Client c = axiam::Client::builder()
                          .base_url("https://iam.example.com")
                          .tenant_id(kTenant)
                          .with_client_cert("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
                                            "-----BEGIN AXIAM TEST PLACEHOLDER-----\nMIIB\n-----END AXIAM TEST PLACEHOLDER-----\n")
                          .transport(axtest::make_fake(st))
                          .build();
    c.authenticate_device();
    c.logout();
    AXIAM_CHECK_FALSE(c.has_session());
    AXIAM_CHECK(st->count_path("/auth/logout") == 0);
}

AXIAM_TEST("recheck: a public client revokes with its client_id alone") {
    auto st = std::make_shared<FakeState>();
    st->router = [](const HttpRequest& req, FakeState&) -> HttpResponse {
        if (has(req.url, "openid-configuration")) {
            return json_response(
                200, R"({"issuer":"https://iam.example.com",)"
                     R"("authorization_endpoint":"https://iam.example.com/oauth2/authorize",)"
                     R"("token_endpoint":"https://iam.example.com/oauth2/token",)"
                     R"("jwks_uri":"https://iam.example.com/oauth2/jwks",)"
                     R"("revocation_endpoint":"https://iam.example.com/oauth2/revoke",)"
                     R"("response_types_supported":["code"],"subject_types_supported":["public"],)"
                     R"("id_token_signing_alg_values_supported":["EdDSA"]})");
        }
        return json_response(200, "{}");
    };
    axiam::Client c = axiam::Client::builder()
                          .base_url("https://iam.example.com")
                          .tenant_id(kTenant)
                          .oidc_client_id("public-app")
                          .transport(axtest::make_fake(st))
                          .build();
    c.revoke(Sensitive<std::string>("t"));
    AXIAM_CHECK(st->count_path("/oauth2/revoke") == 1);
    const auto sent = st->last();
    AXIAM_CHECK(has(sent.body, "client_id=public-app"));
    AXIAM_CHECK_FALSE(has(sent.body, "client_secret"));
    AXIAM_CHECK(sent.headers.count("Authorization") == 0);
    AXIAM_REQUIRE_THROWS_AS(c.introspect(Sensitive<std::string>("t")), axiam::AuthError);
}
