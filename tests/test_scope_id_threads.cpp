// One client, several threads: management calls that take their organization and tenant id from
// the sign-in, while other threads sign in and out. The client is configured with slugs, so the
// sign-in is the only source of the ids. CI runs this under ThreadSanitizer as well.
#include <atomic>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "assert.hpp"
#include "axiam/axiam.hpp"
#include "axiam/management.hpp"
#include "axiam/revocation.hpp"
#include "fake_transport.hpp"

using namespace axiam;

namespace {

const std::string kTenantA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const std::string kTenantB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
constexpr int kRounds = 300;

std::atomic<int> wrong{0};

/// Runs `f`, whose call may fail with one of the §2 types when a logout overtakes it. A path id
/// that is not a UUID (`std::invalid_argument`) is one read while it was being replaced.
template <class F>
void attempt(F&& f) {
    try {
        f();
    } catch (const AxiamError&) {
    } catch (const std::invalid_argument&) {
        ++wrong;
    }
}

}  // namespace

AXIAM_TEST("management calls name one account's ids while other threads sign in and out") {
    std::atomic<int> scoped{0};
    wrong = 0;
    const auto check_id = [&](const std::string& url, const std::string& marker) {
        const auto at = url.find(marker);
        if (at == std::string::npos) return;
        ++scoped;
        const std::string id = url.substr(at + marker.size(), 37);
        if (id != kTenantA + "/" && id != kTenantB + "/") ++wrong;
    };
    const Transport transport = [&](const HttpRequest& req) {
        check_id(req.url, "/tenants/");
        check_id(req.url, "/organizations/");
        if (req.url.find("/auth/login") != std::string::npos) {
            const std::string& id = req.body.find("b@x") != std::string::npos ? kTenantB : kTenantA;
            return axtest::json_response(200, R"({"session_id":"s","expires_in":900,"user":{"id":"u",)"
                                              R"("username":"u","email":"u@x","tenant_id":")" + id +
                                                  R"(","org_id":")" + id +
                                                  R"(","organization_level":true}})");
        }
        if (req.url.find("/auth/logout") != std::string::npos) {
            return axtest::json_response(204, "");
        }
        if (req.url.find("/oauth2/revocations") != std::string::npos) {
            return axtest::json_response(200, R"({"alg":"SHA-256","ttl":900,"revoked":[]})");
        }
        return axtest::json_response(200, R"({"allowed":true,"expires_in":900})");
    };
    Client client = Client::builder()
                        .base_url("https://iam.example.com")
                        .tenant_slug("acme")
                        .org_slug("globex")
                        .transport(transport)
                        .build();
    RevocationFeed feed(transport, "https://iam.example.com");

    std::atomic<bool> done{false};
    const auto repeat = [&done](auto call) {
        return [&done, call] {
            while (!done) attempt(call);
        };
    };
    client.login("a@x", "pw");
    std::vector<std::thread> threads;
    threads.emplace_back(repeat([&client] { client.email_config().get_tenant(); }));
    threads.emplace_back(repeat([&client] { client.email_config().get_org(); }));
    threads.emplace_back(repeat([&] {
        client.check_access("read", kTenantA);
        client.refresh();
        feed.refresh();
        client.acting_tenant(kTenantA);
        client.clear_acting_tenant();
    }));
    for (int i = 0; i < kRounds || scoped < kRounds; ++i) {
        attempt([&] { client.login(i % 2 ? "a@x" : "b@x", "pw"); });
        if (i % 3 == 0) attempt([&] { client.logout(); });
    }
    done = true;
    for (auto& thread : threads) thread.join();
    AXIAM_CHECK(wrong == 0);
}
