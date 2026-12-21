// CONTRACT.md 1.74: the management-surface changes (§27.16) and the §5.2 rule 4 step-up
// password. The §38 self-service link flow is not bound by this SDK (§38.6: C++ -- not
// bound); only the management surface (invite_provider_link, generated) applies.

#include <string>

#include <nlohmann/json.hpp>

#include "assert.hpp"
#include "axiam/axiam.hpp"
#include "axiam/management.hpp"
#include "management_json.hpp"
#include "management_test_util.hpp"
#include "secret_util.hpp"

namespace {

using namespace axiam;
using namespace axiam::management;

constexpr const char* kUuid = "11111111-1111-4111-8111-111111111111";
// Drawn at run time: no credential literal in the suite (secret_scanning).
const std::string kSecret = axtest::random_secret("");

const std::string kRoleJson =
    R"json({"created_at":"2026-08-26T00:00:00Z","description":"d",)json"
    R"json("id":"11111111-1111-4111-8111-111111111111","is_global":false,)json"
    R"json("name":"auditor","tenant_id":"11111111-1111-4111-8111-111111111111",)json"
    R"json("updated_at":"2026-08-26T00:00:00Z"})json";

const std::string kUserJson =
    R"json({"created_at": "2026-08-26T00:00:00Z", "email": "a@example.org", "email_verified": true,)json"
    R"json( "failed_login_attempts": 0, "id": "11111111-1111-4111-8111-111111111111",)json"
    R"json( "is_locked": false, "metadata": {}, "mfa_enabled": false, "status": "Active",)json"
    R"json( "tenant_id": "11111111-1111-4111-8111-111111111111",)json"
    R"json( "updated_at": "2026-08-26T00:00:00Z", "username": "ada"})json";

std::string report_json(const std::string& status, const std::string& outcome) {
    return std::string(R"json({"change_id":"11111111-1111-4111-8111-111111111111",)json") +
           R"json("changed_at":"2026-08-26T00:00:00Z","id":"11111111-1111-4111-8111-111111111111",)json" +
           R"json("lock_incomplete":false,"new_email":"n@example.org","old_email":"o@example.org",)json" +
           R"json("previous_address_restored":true,"reported_at":"2026-08-26T00:00:00Z",)json" +
           R"json("status":")json" + status + R"json(",)json" +
           (outcome.empty() ? std::string() : R"json("outcome":")json" + outcome + R"json(",)json") +
           R"json("tenant_id":"11111111-1111-4111-8111-111111111111",)json" +
           R"json("user_id":"11111111-1111-4111-8111-111111111111"})json";
}

bool has_header(const axtest::RecordedReq& r, const std::string& name) {
    return r.headers.find(name) != r.headers.end();
}

}  // namespace

AXIAM_TEST("1.74 §27.16 (a): list_roles decodes direct, group (with and without names), unknown source") {
    const std::string body =
        "[{\"role\":" + kRoleJson + ",\"source\":\"direct\"},"
        "{\"role\":" + kRoleJson + ",\"source\":\"group\",\"group_id\":\"" + kUuid +
        "\",\"group_name\":\"ops\"},"
        "{\"role\":" + kRoleJson + ",\"source\":\"group\"},"
        "{\"role\":" + kRoleJson + ",\"source\":\"delegated\"}]";
    auto fixture = axtest::mgmt::signed_in(200, body);
    const auto rows = fixture.client.management().users().list_roles(kUuid);
    AXIAM_REQUIRE(rows.size() == 4);
    AXIAM_CHECK(rows[0].source == UserRoleSource::Direct);
    AXIAM_CHECK(!rows[0].group_id.has_value());
    AXIAM_CHECK(rows[1].source == UserRoleSource::Group);
    AXIAM_REQUIRE(rows[1].group_id.has_value());
    AXIAM_CHECK(*rows[1].group_id == kUuid);
    AXIAM_REQUIRE(rows[1].group_name.has_value());
    AXIAM_CHECK(*rows[1].group_name == "ops");
    AXIAM_CHECK(rows[2].source == UserRoleSource::Group);
    AXIAM_CHECK(!rows[2].group_id.has_value());
    AXIAM_CHECK(!rows[2].group_name.has_value());
    AXIAM_CHECK(rows[3].source == UserRoleSource::Unknown);
}

AXIAM_TEST("1.74 §27.16 (b): users.update sends current_password only when given, never renders it") {
    {
        auto fixture = axtest::mgmt::signed_in(200, kUserJson);
        UpdateUserRequest req{};
        req.email = "new@example.org";
        req.current_password = Sensitive<std::string>(kSecret);
        fixture.client.management().users().update(kUuid, req);
        const auto sent = nlohmann::json::parse(fixture.state->last().body);
        AXIAM_CHECK(sent.at("current_password") == kSecret);
        AXIAM_CHECK(sent.at("email") == "new@example.org");
        // Sensitive<T> renders redacted wherever it is streamed.
        AXIAM_CHECK(axtest::no_fragment(req.current_password->to_string(), kSecret));
    }
    {
        auto fixture = axtest::mgmt::signed_in(200, kUserJson);
        UpdateUserRequest req{};
        req.username = "ada2";
        fixture.client.management().users().update(kUuid, req);
        const auto sent = nlohmann::json::parse(fixture.state->last().body);
        AXIAM_CHECK(!sent.contains("current_password"));
    }
}

AXIAM_TEST("1.74 §27.16 (d): delete_mfa_method with and without current_password") {
    {
        auto fixture = axtest::mgmt::signed_in(204, "");
        fixture.client.management().users().delete_mfa_method(kUuid, kUuid,
                                                              Sensitive<std::string>(kSecret));
        const auto& r = fixture.state->last();
        AXIAM_CHECK(r.method == "DELETE");
        AXIAM_CHECK(r.body == "{\"current_password\":\"" + kSecret + "\"}");
        AXIAM_CHECK(has_header(r, "Content-Type"));
    }
    {
        auto fixture = axtest::mgmt::signed_in(204, "");
        fixture.client.management().users().delete_mfa_method(kUuid, kUuid);
        const auto& r = fixture.state->last();
        AXIAM_CHECK(r.body.empty());
        AXIAM_CHECK(!has_header(r, "Content-Type"));
    }
}

AXIAM_TEST("1.74 §27.16 (d): reset_mfa with and without current_password") {
    {
        auto fixture = axtest::mgmt::signed_in(204, "");
        fixture.client.management().users().reset_mfa(kUuid, Sensitive<std::string>(kSecret));
        const auto& r = fixture.state->last();
        AXIAM_CHECK(r.method == "POST");
        AXIAM_CHECK(r.body == "{\"current_password\":\"" + kSecret + "\"}");
    }
    {
        auto fixture = axtest::mgmt::signed_in(204, "");
        fixture.client.management().users().reset_mfa(kUuid);
        const auto& r = fixture.state->last();
        AXIAM_CHECK(r.body.empty());
        AXIAM_CHECK(!has_header(r, "Content-Type"));
    }
}

AXIAM_TEST("1.74 §27.16 (f): oidc_authorize returns state and wraps current_password") {
    auto fixture = axtest::mgmt::signed_in(200, R"json({"state":"st-1","url":"https://idp/authz"})json");
    OidcAuthorizeRequest req{};
    req.config_id = kUuid;
    req.nonce = "n";
    req.redirect_uri = "https://app/cb";
    req.current_password = Sensitive<std::string>(kSecret);
    const auto resp = fixture.client.management().federation().oidc_authorize(req);
    AXIAM_CHECK(resp.state == "st-1");
    AXIAM_CHECK(resp.url == "https://idp/authz");
    const auto sent = nlohmann::json::parse(fixture.state->last().body);
    AXIAM_CHECK(sent.at("current_password") == kSecret);
    AXIAM_CHECK(axtest::no_fragment(req.current_password->to_string(), kSecret));
}

AXIAM_TEST("1.74 §27.16 (f): oidc_callback decodes external_account") {
    auto fixture = axtest::mgmt::signed_in(
        200,
        std::string(R"json({"external_account":"ada@idp","federation_link_id":")json") + kUuid +
            R"json(","newly_provisioned":false,"user_id":")json" + kUuid + R"json("})json");
    OidcCallbackRequest req{};
    const auto resp = fixture.client.management().federation().oidc_callback(req);
    AXIAM_CHECK(resp.external_account == "ada@idp");
    AXIAM_CHECK(!resp.newly_provisioned);
}

AXIAM_TEST("1.74 §27.16: resolve_lock_report sends outcome and note, decodes UnlockResponse") {
    auto fixture = axtest::mgmt::signed_in(
        200, std::string(R"json({"account_status":"Active","password_reset_sent":true,"report":)json") +
                 report_json("resolved", "restore_previous") + "}");
    UnlockRequest req{};
    req.outcome = UnlockOutcome::RestorePrevious;
    req.resolution_note = "verified by phone";
    const auto resp = fixture.client.management().users().resolve_lock_report(kUuid, req);
    const auto sent = nlohmann::json::parse(fixture.state->last().body);
    AXIAM_CHECK(sent.at("outcome") == "restore_previous");
    AXIAM_CHECK(sent.at("resolution_note") == "verified by phone");
    AXIAM_CHECK(resp.password_reset_sent);
    AXIAM_CHECK(resp.report.status == AccountLockReportStatus::Resolved);
    AXIAM_REQUIRE(resp.report.outcome.has_value());
    AXIAM_CHECK(*resp.report.outcome == UnlockOutcome::RestorePrevious);
}

AXIAM_TEST("1.74 §27.13 rule 2: unknown lock-report status and outcome decode openly") {
    auto fixture = axtest::mgmt::signed_in(
        200, std::string(R"json({"account_status":"Active","password_reset_sent":false,"report":)json") +
                 report_json("escalated", "quarantine") + "}");
    UnlockRequest req{};
    req.outcome = UnlockOutcome::RejectReport;
    const auto resp = fixture.client.management().users().resolve_lock_report(kUuid, req);
    AXIAM_CHECK(resp.report.status == AccountLockReportStatus::Unknown);
    AXIAM_REQUIRE(resp.report.outcome.has_value());
    AXIAM_CHECK(*resp.report.outcome == UnlockOutcome::Unknown);
}

AXIAM_TEST("1.74 §27.16: lock-report reads and the invitation operation reach their routes") {
    {
        auto fixture = axtest::mgmt::signed_in(200, report_json("open", ""));
        const auto rep = fixture.client.management().users().get_lock_report(kUuid);
        AXIAM_CHECK(rep.status == AccountLockReportStatus::Open);
        AXIAM_CHECK(axtest::mgmt::path_of(fixture.state->last().url) ==
                    std::string("/api/v1/account-lock-reports/") + kUuid);
    }
    {
        auto fixture = axtest::mgmt::signed_in(
            201, std::string(R"json({"id":")json") + kUuid + R"json(","user_id":")json" + kUuid +
                     R"json(","federation_config_id":")json" + kUuid +
                     R"json(","expires_at":"2026-12-31T00:00:00Z","mail_sent":true})json");
        CreateFederationLinkInvitationRequest req{};
        req.federation_config_id = kUuid;
        const auto resp = fixture.client.management().users().invite_provider_link(kUuid, req);
        AXIAM_CHECK(resp.mail_sent);
        AXIAM_CHECK(axtest::mgmt::path_of(fixture.state->last().url) ==
                    std::string("/api/v1/users/") + kUuid + "/federation-link-invitations");
    }
}
