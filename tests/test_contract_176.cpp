// Contract 1.76 (§34.20): the client-side clauses, and the decoding of the new members.
#include <stdexcept>
#include <string>
#include <type_traits>
#include <vector>

#include <nlohmann/json.hpp>

#include "assert.hpp"
#include "axiam/management.hpp"
#include "management_test_util.hpp"
#include "secret_util.hpp"

using namespace axiam;
using namespace axiam::management;
using axtest::mgmt::path_of;
using axtest::mgmt::query_of;
using axtest::mgmt::signed_in;
using json = nlohmann::json;

namespace {

const char* kId = "33333333-3333-3333-3333-333333333333";

// §27.18(f): the three texts are required, so the body cannot be built without them.
static_assert(!std::is_default_constructible_v<SetEmailTemplateRequest>,
              "SetEmailTemplateRequest is a replacement: all three texts are required");

json service_account() {
    return {{"id", kId},           {"tenant_id", kId},
            {"name", "device"},    {"client_id", "svc-1"},
            {"status", "Active"},  {"created_at", "2026-01-01T00:00:00Z"},
            {"updated_at", "2026-01-01T00:00:00Z"}};
}

json lock_report() {
    return {{"id", kId},
            {"tenant_id", kId},
            {"user_id", kId},
            {"change_id", kId},
            {"old_email", "old@example.test"},
            {"new_email", "new@example.test"},
            {"changed_at", "2026-01-01T00:00:00Z"},
            {"reported_at", "2026-01-02T00:00:00Z"},
            {"status", "open"},
            {"previous_address_restored", false},
            {"lock_incomplete", false}};
}

json directory_config() {
    return {{"id", kId},
            {"tenant_id", kId},
            {"enabled", true},
            {"kind", "ldap"},
            {"url", "ldaps://ldap.example.test"},
            {"start_tls", false},
            {"bind_dn", "cn=svc"},
            {"base_dn", "dc=example"},
            {"user_filter", "(uid={username})"},
            {"user_attribute_map", {{"username", "uid"}, {"email", "mail"}, {"display_name", "cn"}, {"external_id", "entryUUID"}}},
            {"group_member_attribute", "memberOf"},
            {"group_nesting_depth", 3},
            {"group_mappings", json::array()},
            {"sync_interval_secs", 3600},
            {"jit_provisioning", true},
            {"trust_anchors_pem", json::array()},
            {"created_at", "2026-01-01T00:00:00Z"},
            {"updated_at", "2026-01-01T00:00:00Z"}};
}

}  // namespace

AXIAM_TEST("1.76: an empty or dot path value is refused with no request") {
    for (const char* value : {"", ".", ".."}) {
        auto f = signed_in(200, service_account().dump());
        const std::size_t before = f.state->count();
        AXIAM_REQUIRE_THROWS_AS(f.client.service_accounts().get(value), std::invalid_argument);
        AXIAM_REQUIRE_THROWS_AS(f.client.email_templates().get_org(value), std::invalid_argument);
        AXIAM_CHECK(f.state->count() == before);
    }
}

AXIAM_TEST("1.76: reserved characters in a path value stay in one segment") {
    // Contract 1.77: only a text parameter can still hold such characters.
    auto f = signed_in(204, "");
    f.client.privacy().withdraw_scope_consent("a/../b?c#d");
    AXIAM_CHECK(path_of(f.state->last().url).find("/a%2F..%2Fb%3Fc%23d") != std::string::npos);
    AXIAM_CHECK(query_of(f.state->last().url).empty());
}

// §27.4 rule 2, "Three are text": these three parameters are not UUIDs.
AXIAM_TEST("1.76: the three text path parameters reach the wire") {
    auto f = signed_in(204, "");
    f.client.users().delete_mfa_method(kId, "totp");
    AXIAM_CHECK(path_of(f.state->last().url) ==
                "/api/v1/users/" + std::string(kId) + "/mfa-methods/totp");

    auto g = signed_in(204, "");
    g.client.privacy().withdraw_scope_consent("https://app.example.test/client?v=1");
    AXIAM_CHECK(path_of(g.state->last().url).find(
                    "/https%3A%2F%2Fapp.example.test%2Fclient%3Fv%3D1") != std::string::npos);
    AXIAM_CHECK(query_of(g.state->last().url).empty());

    auto h = signed_in(200, "");
    const std::string token = axtest::random_secret("exp.");
    h.client.privacy().download_export(token + "+a/b");
    AXIAM_CHECK(path_of(h.state->last().url) == "/api/v1/account/export/" + token + "%2Ba%2Fb");
}

// §27.8 "Raw bodies": the two exports return what the server sent.
AXIAM_TEST("1.76: the exports return their body byte for byte") {
    const std::string sent("{\"n\":\"\xc3\xa9\"}\n\0{}\n", 14);
    auto f = signed_in(200, sent);
    AXIAM_CHECK(f.client.privacy().download_export("tok") == sent);
    AXIAM_CHECK(f.state->last().headers.at("Accept") == "*/*");
    auto g = signed_in(200, sent);
    AXIAM_CHECK(g.client.tenants().export_audit(kId) == sent);
    auto h = signed_in(200, "");
    AXIAM_CHECK(h.client.tenants().export_audit(kId).empty());
}

AXIAM_TEST("1.76: download_export is never retried, and a 404 maps as usual") {
    auto f = axtest::mgmt::signed_in_two(503, "{}", 200, "late");
    AXIAM_REQUIRE_THROWS_AS(f.client.privacy().download_export("tok"), NetworkError);
    AXIAM_CHECK(f.state->count_path("/account/export/") == 1);

    auto g = signed_in(200, "");
    // HTTP libraries quote the URL in their errors; the path of this one is the token.
    g.state->router = [](const HttpRequest& req, axtest::FakeState&) {
        HttpResponse resp;
        resp.transport_error = "GET " + req.url + ": transfer closed";
        return resp;
    };
    const std::string token = axtest::random_secret("exp.");
    std::string what;
    try {
        g.client.privacy().download_export(token);
    } catch (const NetworkError& e) {
        what = e.what();
    }
    AXIAM_CHECK(!what.empty());
    AXIAM_CHECK(what.find(token) == std::string::npos);
    AXIAM_CHECK(what.find("/account/export/") == std::string::npos);
    AXIAM_CHECK(g.state->count_path("/account/export/") == 1);

    auto h = signed_in(404, R"({"error":"not_found","message":"no such export"})");
    AXIAM_REQUIRE_THROWS_AS(h.client.privacy().download_export("tok"), NotFoundError);
    AXIAM_CHECK(h.state->count_path("/account/export/") == 1);
}

// §16.2: cancel_delete spends a single-use token.
AXIAM_TEST("1.76: cancel_delete is sent once, on a connection of its own") {
    auto f = axtest::mgmt::signed_in_two(503, "{}", 200, "");
    AXIAM_REQUIRE_THROWS_AS(f.client.privacy().cancel_delete("tok"), NetworkError);
    AXIAM_CHECK(f.state->count_path("/account/delete/cancel") == 1);
    AXIAM_CHECK(f.state->last().single_use);
}

// §12.1 rule 3 "A secret in a URL": a transport's own text quotes the URL.
AXIAM_TEST("1.76: no error shows a token from a URL") {
    auto f = signed_in(200, "");
    f.state->router = [](const HttpRequest& req, axtest::FakeState&) {
        HttpResponse resp;
        resp.transport_error = "GET " + req.url + ": transfer closed";
        return resp;
    };
    const std::string token = axtest::random_secret("tk.");
    const auto error_of = [](auto&& call) {
        try {
            call();
        } catch (const NetworkError& e) {
            return std::string(e.what()) + " " + e.cause();
        }
        return std::string();
    };
    for (const std::string& what :
         {error_of([&] { f.client.privacy().cancel_delete(token); }),
          error_of([&] { f.client.password_reset_context(Sensitive<std::string>(token)); })}) {
        AXIAM_CHECK(!what.empty());
        AXIAM_CHECK(what.find(token) == std::string::npos);
        AXIAM_CHECK(what.find("?token=") == std::string::npos);
    }
}

// §12.1 rule 3 "Discovery": a public document, so no bearer goes with the request.
AXIAM_TEST("1.76: discovery carries no bearer") {
    auto st = std::make_shared<axtest::FakeState>();
    st->router = [](const HttpRequest& req, axtest::FakeState&) {
        if (req.url.find("/auth/device") != std::string::npos) {
            return axtest::json_response(
                200, R"({"access_token":"d","token_type":"Bearer","expires_in":900})");
        }
        return axtest::json_response(404, "{}");
    };
    Client c = Client::builder()
                   .base_url("https://iam.example.com")
                   .tenant_slug("acme")
                   .with_client_cert("-----BEGIN X-----", "-----BEGIN Y-----")
                   .transport(axtest::make_fake(st))
                   .build();
    c.authenticate_device();
    AXIAM_REQUIRE_THROWS_AS(c.oidc_discover(), AxiamError);
    AXIAM_CHECK(st->last().headers.count("Authorization") == 0);
    AXIAM_REQUIRE_THROWS_AS(c.uma_discover(), AxiamError);
    AXIAM_CHECK(st->last().url.find("/.well-known/") != std::string::npos);
    AXIAM_CHECK(st->last().headers.count("Authorization") == 0);
}

AXIAM_TEST("1.76: the template lists are bare arrays and keep unknown kind and source") {
    const json view = {{"kind", "a_later_kind"},   {"source", "a_later_source"},
                       {"subject", "s"},           {"html_body", "<p>h</p>"},
                       {"text_body", "t"},         {"placeholders", json::array()},
                       {"required_placeholders", json::array()}};
    auto f = signed_in(200, json::array({view}).dump());
    const auto list = f.client.email_templates().list_org();
    AXIAM_REQUIRE(list.size() == 1);
    AXIAM_CHECK(list[0].kind == TemplateKind::Unknown);
    AXIAM_CHECK(list[0].source == TemplateSource::Unknown);
    AXIAM_CHECK(!list[0].updated_at.has_value());
}

AXIAM_TEST("1.76: the consent client read omits an unset redirect_uri") {
    const json info = {{"client_id", "c"},
                       {"name", "n"},
                       {"redirect_origins", json::array({"https://app.example.test"})},
                       {"verified", false}};
    auto f = signed_in(200, info.dump());
    f.client.privacy().get_oidc_consent_client("c");
    AXIAM_CHECK(query_of(f.state->last().url) == "client_id=c");
}

AXIAM_TEST("1.76: a lock report decodes with and without address_history") {
    auto f = signed_in(200, lock_report().dump());
    AXIAM_CHECK(!f.client.users().get_lock_report(kId).address_history.has_value());

    json with = lock_report();
    with["address_history"] = json::array({{{"changed_at", "2026-01-01T00:00:00Z"},
                                            {"old_email", "a@example.test"},
                                            {"new_email", "b@example.test"}}});
    auto g = signed_in(200, with.dump());
    const auto report = g.client.users().get_lock_report(kId);
    AXIAM_REQUIRE(report.address_history.has_value());
    AXIAM_CHECK(report.address_history->size() == 1);
    AXIAM_CHECK((*report.address_history)[0].old_email == "a@example.test");
}

AXIAM_TEST("1.76: to_input() carries link_deletion_grace_days, zero included") {
    json config = directory_config();
    auto f = signed_in(200, config.dump());
    AXIAM_CHECK(!f.client.directory().get().to_input().link_deletion_grace_days.has_value());

    config["link_deletion_grace_days"] = 0;
    auto g = signed_in(200, config.dump());
    const auto input = g.client.directory().get().to_input();
    AXIAM_REQUIRE(input.link_deletion_grace_days.has_value());
    AXIAM_CHECK(*input.link_deletion_grace_days == 0);
}

AXIAM_TEST("1.76: an update of link_deletion_grace_days alone sends only that member") {
    auto f = signed_in(200, directory_config().dump());
    UpdateDirectoryConfig body;
    body.link_deletion_grace_days = 0;
    f.client.directory().update(body);
    AXIAM_CHECK(json::parse(f.state->last().body) == json({{"link_deletion_grace_days", 0}}));
}

AXIAM_TEST("1.76: tokens_valid_after is optional") {
    auto f = signed_in(200, service_account().dump());
    AXIAM_CHECK(!f.client.service_accounts().get(kId).tokens_valid_after.has_value());

    json with = service_account();
    with["tokens_valid_after"] = "2026-02-01T00:00:00Z";
    auto g = signed_in(200, with.dump());
    AXIAM_CHECK(g.client.service_accounts().get(kId).tokens_valid_after ==
                std::string("2026-02-01T00:00:00Z"));
}

// §27.4 rule 1: platform.health, platform.ready and privacy.cancel_delete are
// `authenticated: false` and need no session.
AXIAM_TEST("1.76: health, ready and cancel_delete need no session") {
    for (const bool logged_out : {false, true}) {
        for (int which = 0; which < 3; ++which) {
            auto f = logged_out ? signed_in(200, "") : axtest::mgmt::anonymous();
            if (logged_out) {
                f.state->router = [](const HttpRequest&, axtest::FakeState&) {
                    return axtest::json_response(204, "");
                };
                f.client.logout();
            }
            auto status = std::make_shared<long>(200);
            f.state->router = [status](const HttpRequest&, axtest::FakeState&) {
                return axtest::json_response(*status,
                                             R"({"status":"ok","profile":"full","database":"ok"})");
            };
            const auto call = [&] {
                if (which == 0) f.client.platform().health();
                if (which == 1) f.client.platform().ready();
                if (which == 2) f.client.privacy().cancel_delete("tok");
            };
            const auto sent = [&] { return f.state->count_path(""); };
            int before = sent();
            call();
            AXIAM_CHECK(sent() == before + 1);
            const auto request = f.state->last();
            AXIAM_CHECK(request.headers.count("Authorization") == 0);
            AXIAM_CHECK(request.headers.count("X-CSRF-Token") == 0);
            AXIAM_CHECK(request.no_stored_cookies);
            // A 401 starts no refresh.
            *status = 401;
            before = sent();
            AXIAM_REQUIRE_THROWS_AS(call(), AuthError);
            AXIAM_CHECK(sent() == before + 1);
            // health and ready keep their retry; cancel_delete is sent once.
            *status = 503;
            before = sent();
            AXIAM_REQUIRE_THROWS_AS(call(), NetworkError);
            AXIAM_CHECK(sent() == before + (which == 2 ? 1 : 3));
            // Every other operation is still refused, with no request.
            before = sent();
            AXIAM_REQUIRE_THROWS_AS(f.client.privacy().request_export(), AuthError);
            AXIAM_CHECK(sent() == before);
            // A closed client still refuses.
            f.client.close();
            AXIAM_REQUIRE_THROWS_AS(call(), NetworkError);
            AXIAM_CHECK(sent() == before);
        }
    }
}
