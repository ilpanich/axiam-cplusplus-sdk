// CONTRACT.md §27.4 rule 3: an organization or tenant id taken from the session goes out only
// under that session's credentials. The seam runs after the id was settled and before the
// request is made, so no threads and no sleeps. The client is configured with slugs unless a
// test says so.
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "assert.hpp"
#include "axiam/client.hpp"
#include "axiam/errors.hpp"
#include "axiam/management.hpp"
#include "client_impl.hpp"
#include "fake_transport.hpp"
#include "opaque_fake.hpp"

using namespace axiam;
using axtest::FakeNative;
using axtest::FakeState;
using axtest::json_response;
using axtest::ScopedFakeNative;

namespace {

const std::string kA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const std::string kB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const std::string kC = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";

using Change = std::function<void(Client&)>;

/// Runs `change` once, right after the next id was settled.
struct AfterScopeId {
    AfterScopeId(Client& client, Change change) {
        detail::scope_id_hook() = [&client, change, this] {
            if (!std::exchange(ran, true)) change(client);
        };
    }
    ~AfterScopeId() { detail::scope_id_hook() = nullptr; }
    AfterScopeId(const AfterScopeId&) = delete;
    AfterScopeId& operator=(const AfterScopeId&) = delete;
    bool ran = false;
};

std::shared_ptr<FakeState> server() {
    auto st = std::make_shared<FakeState>();
    st->router = [](const HttpRequest& req, FakeState&) -> HttpResponse {
        const auto at = [&](const char* path) { return req.url.find(path) != std::string::npos; };
        if (at("/auth/login")) {
            const bool b = req.body.find("b@x") != std::string::npos;
            HttpResponse resp = json_response(
                200, R"({"session_id":"s","expires_in":900,"user":{"id":"u","username":"u",)"
                     R"("email":"u@x","tenant_id":")" + (b ? kB : kA) + R"(","org_id":")" +
                         (b ? kB : kA) + R"(","organization_level":true}})");
            resp.headers["X-CSRF-Token"] = b ? "csrf-b" : "csrf-a";
            return resp;
        }
        if (at("/auth/refresh")) {
            HttpResponse resp = json_response(200, R"({"expires_in":900})");
            resp.headers["X-CSRF-Token"] = "csrf-a2";
            return resp;
        }
        if (at("/auth/logout")) return json_response(204, "");
        if (at("/opaque/register/start")) {
            return json_response(200, R"({"opaque_session":"h","registration_response":"72",)"
                                      R"("ksf":"argon2id","memory_kib":19456,"iterations":2,)"
                                      R"("parallelism":1})");
        }
        return json_response(200, "{}");
    };
    return st;
}

Client signed_in(const std::shared_ptr<FakeState>& st, bool configured = false) {
    auto builder = Client::builder();
    builder.base_url("https://iam.example.com").transport(axtest::make_fake(st));
    builder.tenant_slug("acme").org_slug("globex");
    if (configured) builder.tenant_id(kC).org_id(kC);
    Client client = builder.build();
    client.login("a@x", "pw");
    return client;
}

struct Call {
    const char* path;
    std::function<void(Client&)> plain;
    std::function<void(Client&)> scoped;
};

const std::vector<Call>& calls() {
    static const std::vector<Call> all{
        {"/email-config", [](Client& c) { c.email_config().delete_org(); },
         [](Client& c) { c.email_config().in_org(kC).delete_org(); }},
        {"/email-config", [](Client& c) { c.email_config().delete_tenant(); },
         [](Client& c) { c.email_config().for_tenant(kC).delete_tenant(); }},
        {"/audit-export", [](Client& c) { c.tenants().export_audit(kC); },
         [](Client& c) { c.tenants().in_org(kC).export_audit(kC); }},
    };
    return all;
}

const Change kSignInB = [](Client& c) { c.login("b@x", "pw"); };
const Change kLogout = [](Client& c) { c.logout(); };
const Change kLogoutAndSignInB = [](Client& c) {
    c.logout();
    c.login("b@x", "pw");
};
const Change kRefresh = [](Client& c) { c.refresh(); };

void refused_after(const Change& change) {
    for (const Call& call : calls()) {
        const auto st = server();
        Client client = signed_in(st);
        const AfterScopeId seam(client, change);
        AXIAM_REQUIRE_THROWS_AS(call.plain(client), AuthError);
        AXIAM_CHECK(seam.ran);
        AXIAM_CHECK(st->count_path(call.path) == 0);
        AXIAM_CHECK(st->count_path("/auth/refresh") == 0);
    }
}

void sent(const std::shared_ptr<FakeState>& st, Client& client, const Change& change,
          const std::function<void(Client&)>& run, const std::string& id, const char* csrf) {
    const AfterScopeId seam(client, change);
    run(client);
    AXIAM_CHECK(seam.ran);
    const auto last = st->last();
    AXIAM_CHECK(last.url.find("/" + id + "/") != std::string::npos);
    AXIAM_CHECK(last.headers.at("X-CSRF-Token") == csrf);
}

}  // namespace

AXIAM_TEST("§27.4 rule 3: an id of the session is not sent after another sign-in") {
    refused_after(kSignInB);
}

AXIAM_TEST("§27.4 rule 3: an id of the session is not sent after a logout") {
    refused_after(kLogout);
    refused_after(kLogoutAndSignInB);
}

AXIAM_TEST("§27.4 rule 3: a refresh of the same session is no change") {
    for (const Call& call : calls()) {
        const auto st = server();
        Client client = signed_in(st);
        sent(st, client, kRefresh, call.plain, kA, "csrf-a2");
    }
}

AXIAM_TEST("§27.4 rule 3: an id of the handle or the configuration follows the session") {
    for (const Call& call : calls()) {
        const auto st = server();
        Client client = signed_in(st);
        sent(st, client, kSignInB, call.scoped, kC, "csrf-b");
        Client configured = signed_in(st, true);
        sent(st, configured, kSignInB, call.plain, kC, "csrf-b");
    }
}

AXIAM_TEST("§27.4 rule 3: the own OPAQUE enrolment names the tenant of its session only") {
    FakeNative fake;
    ScopedFakeNative native(fake);
    for (const Change& change : {kSignInB, kLogout, kLogoutAndSignInB}) {
        const auto st = server();
        Client client = signed_in(st);
        const AfterScopeId seam(client, change);
        AXIAM_REQUIRE_THROWS_AS((void)client.opaque_enrollment_for_self("pw"), AuthError);
        AXIAM_CHECK(seam.ran);
        AXIAM_CHECK(st->count_path("/opaque/register/start") == 0);
    }
    const auto st = server();
    Client client = signed_in(st);
    const AfterScopeId seam(client, kRefresh);
    (void)client.opaque_enrollment_for_self("pw");
    AXIAM_CHECK(st->count_path("/opaque/register/start") == 1);
    AXIAM_CHECK_FALSE(fake.leaked());
}
