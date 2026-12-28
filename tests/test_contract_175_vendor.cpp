// Contract 1.75, the final spec: revoking a registration token (H-063), the status an account
// had before a lock report, a federation listing from a server up to 1.7.1, and a paged walk
// that stops at `total`.
#include <string>

#include "assert.hpp"
#include "axiam/axiam.hpp"
#include "axiam/management.hpp"
#include "management_test_util.hpp"

using namespace axiam;
namespace am = axiam::management;

namespace {

const std::string kId = "11111111-1111-4111-8111-111111111111";

std::string report(const std::string& previous) {
    return "{\"items\":[{\"id\":\"" + kId + "\",\"tenant_id\":\"" + kId + "\",\"user_id\":\"" + kId +
           "\",\"change_id\":\"" + kId + "\",\"status\":\"open\",\"changed_at\":\"t\",\"reported_at\":\"t\","
           "\"old_email\":\"a@example.test\",\"new_email\":\"b@example.test\"," + previous +
           "\"previous_address_restored\":true,\"email_restored\":true,\"lock_incomplete\":false}],"
           "\"total\":1,\"offset\":0,\"limit\":50}";
}

}  // namespace

AXIAM_TEST("1.75 a registration token is revoked, and a used and an unknown one are told apart") {
    auto ok = axtest::mgmt::signed_in(204, "");
    ok.client.management().oauth2_clients().revoke_registration_token(kId);
    auto used = axtest::mgmt::signed_in(409, R"({"error":"conflict","message":"used"})");
    AXIAM_REQUIRE_THROWS_AS(used.client.management().oauth2_clients().revoke_registration_token(kId), am::ConflictError);
    auto unknown = axtest::mgmt::signed_in(404, R"({"error":"not_found","message":"no"})");
    AXIAM_REQUIRE_THROWS_AS(unknown.client.management().oauth2_clients().revoke_registration_token(kId), am::NotFoundError);
}

AXIAM_TEST("1.75 a lock report says the status the account had") {
    auto set = axtest::mgmt::signed_in(200, report("\"previous_status\":\"Inactive\","));
    const auto with = set.client.management().users().list_lock_reports();
    AXIAM_REQUIRE(with.items.at(0).previous_status == am::UserStatus::Inactive);
    auto none = axtest::mgmt::signed_in(200, report("\"previous_status\":null,"));
    AXIAM_REQUIRE_FALSE(none.client.management().users().list_lock_reports().items.at(0).previous_status);
}

AXIAM_TEST("1.75 a federation listing from a server up to 1.7.1 decodes") {
    auto f = axtest::mgmt::signed_in(200,
        "{\"items\":[{\"id\":\"" + kId + "\",\"tenant_id\":\"" + kId + "\",\"protocol\":\"OidcConnect\","
        "\"provider\":\"x\",\"provider_kind\":\"generic_oidc\",\"client_id\":\"c\",\"enabled\":true,"
        "\"attribute_map\":{},\"allowed_algorithms\":[],\"allowed_issuer_tenants\":[],"
        "\"allow_tenant_inheritance\":false,\"created_at\":\"t\",\"updated_at\":\"t\","
        "\"effective_scopes\":[],\"has_bundled_mark\":false,\"mints_client_secret\":false,"
        "\"pkce_required\":true,\"scopes\":[],\"provider_slug\":\"x\",\"native_login\":{\"enabled\":false,\"client_ids\":[],\"max_token_age_secs\":1},"
        "\"token_exchange\":{\"enabled\":true,\"accepted_audiences\":[],\"scope_map\":{},"
        "\"subject_mapping\":\"x\",\"max_lifetime_secs\":1,\"max_token_age_secs\":1}}],"
        "\"total\":1,\"offset\":0,\"limit\":50}");
    const auto page = f.client.management().federation().list_configs();
    const auto& config = page.items.at(0);
    AXIAM_REQUIRE_FALSE(config.manages_accounts);
    AXIAM_REQUIRE_FALSE(config.token_exchange.single_use);
    AXIAM_REQUIRE(config.token_exchange.allowed_client_ids.empty());
}
