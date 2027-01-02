// CONTRACT.md §27.6.1 (contract 1.51) — the three manifest additions: resource
// metadata, the two-shape role binding (plain / resource-scoped with `inherit`), and
// `service_accounts`. Required by §27.9's "Manifest additions" list, alongside §27.6
// rule 6's idempotence test, which every scenario here also satisfies where it applies.

#include <functional>
#include <memory>
#include <string>
#include <vector>

#include <json.hpp>

#include "assert.hpp"
#include "axiam/axiam.hpp"
#include "axiam/management_manifest.hpp"
#include "fake_transport.hpp"
#include "axiam/management_models.hpp"
#include "axiam/opaque.hpp"

using namespace axiam;
using namespace axiam::management;
using axtest::FakeState;
using json = nlohmann::json;

namespace {

constexpr const char* kUuid = "11111111-1111-4111-8111-111111111111";
constexpr const char* kResourceId = "22222222-2222-4222-8222-222222222222";
constexpr const char* kRoleId = "33333333-3333-4333-8333-333333333333";
constexpr const char* kGroupId = "44444444-4444-4444-8444-444444444444";
constexpr const char* kResourceIdTwo = "55555555-5555-4555-8555-555555555555";
constexpr const char* kGroupIdTwo = "66666666-6666-4666-8666-666666666666";
constexpr const char* kRoleIdTwo = "77777777-7777-4777-8777-777777777777";
constexpr const char* kServiceAccountId = "88888888-8888-4888-8888-888888888888";

// Every response in this file is built from a real json value and dumped explicitly --
// never handed to json_response() as a bare json object, which would implicitly (and
// wrongly) stringify it as a JSON STRING rather than serialize it.
HttpResponse ok(const json& body) {
    HttpResponse r;
    r.status = 200;
    r.body = body.dump();
    return r;
}
HttpResponse ok_empty() {
    HttpResponse r;
    r.status = 200;
    r.body = "{}";
    return r;
}
HttpResponse status_only(long status, const json& body) {
    HttpResponse r;
    r.status = status;
    r.body = body.dump();
    return r;
}

// The caller sets st->router BEFORE calling this.
Client login_client(std::shared_ptr<FakeState> st) {
    return Client::builder()
        .base_url("https://iam.example.com")
        .tenant_id(kUuid)
        .org_id(kUuid)
        .transport(axtest::make_fake(st))
        .build();
}

json role_json(const std::string& id, const std::string& name, bool is_global = false) {
    return json{{"id", id},         {"name", name},
               {"description", "d"}, {"is_global", is_global},
               {"tenant_id", kUuid}, {"created_at", "2026-08-26T00:00:00Z"},
               {"updated_at", "2026-08-26T00:00:00Z"}};
}

// Resource.metadata is a genuine JSON OBJECT on the wire; this SDK's model holds it as
// JSON TEXT (a std::string), converted via .dump()/parse() at the edge (see
// gen_management.py's "json_text" field kind). `metadata_text` is parsed here so the
// fixture embeds the object, not its text.
json resource_json(const std::string& id, const std::string& name,
                   const std::string& metadata_text) {
    return json{{"id", id},
               {"name", name},
               {"resource_type", "folder"},
               {"metadata", json::parse(metadata_text)},
               {"tenant_id", kUuid},
               {"created_at", "2026-08-26T00:00:00Z"},
               {"updated_at", "2026-08-26T00:00:00Z"}};
}

json group_json(const std::string& id, const std::string& name) {
    return json{{"id", id},         {"name", name},        {"description", "d"},
               {"metadata", json::object()}, {"tenant_id", kUuid},
               {"created_at", "2026-08-26T00:00:00Z"}, {"updated_at", "2026-08-26T00:00:00Z"}};
}

json service_account_json(const std::string& id, const std::string& name) {
    return json{{"id", id},         {"name", name},        {"client_id", "client-" + id},
               {"status", "Active"}, {"tenant_id", kUuid},
               {"created_at", "2026-08-26T00:00:00Z"}, {"updated_at", "2026-08-26T00:00:00Z"}};
}

json role_assignment_json(const json& role, std::optional<std::string> resource_id,
                          std::optional<bool> inherit,
                          std::optional<std::vector<std::string>> tenant_scope = std::nullopt) {
    json j{{"role", role}};
    if (resource_id) j["resource_id"] = *resource_id;
    if (inherit) j["inherit"] = *inherit;
    if (tenant_scope) j["tenant_scope"] = *tenant_scope;
    return j;
}

json page_of(const json& items) { return json{{"items", items}, {"total", items.size()}}; }

ManifestEntity resource_entity(const std::string& key, const std::string& name,
                               std::optional<std::string> metadata_json) {
    ManifestEntity e;
    e.kind = ManifestKind::Resource;
    e.key = key;
    e.name = name;
    e.resource_type = "folder";
    e.metadata_json = std::move(metadata_json);
    return e;
}

ManifestEntity role_entity(const std::string& key, const std::string& name,
                           bool is_global = false) {
    ManifestEntity e;
    e.kind = ManifestKind::Role;
    e.key = key;
    e.name = name;
    e.is_global = is_global;
    return e;
}

// ---------------------------------------------------------------------------
// §27.6.1 item 1: resources[].metadata
// ---------------------------------------------------------------------------

AXIAM_TEST("§27.6.1 item 1: metadata round-trips -- apply then plan is NoChange") {
    auto st = std::make_shared<FakeState>();
    bool created = false;
    st->router = [&](const HttpRequest& req, FakeState&) -> HttpResponse {
        if (req.url.find("/auth/login") != std::string::npos) return ok_empty();
        if (req.method == "GET" && req.url.find("/resources") != std::string::npos) {
            if (!created) return ok(page_of(json::array()));
            return ok(page_of(
                json::array({resource_json(kResourceId, "docs", R"({"team":"docs"})")})));
        }
        if (req.method == "POST" && req.url.find("/resources") != std::string::npos) {
            created = true;
            const auto body = json::parse(req.body);
            AXIAM_REQUIRE(body.at("metadata") == json::parse(R"({"team":"docs"})"));
            return ok(resource_json(kResourceId, "docs", R"({"team":"docs"})"));
        }
        return ok_empty();
    };
    auto client = login_client(st);
    client.login("a", "b");

    Manifest m{{resource_entity("docs", "docs", R"({"team":"docs"})")}};
    const auto report = client.management().manifest().apply(m);
    AXIAM_CHECK(report.complete());

    const auto replan = client.management().manifest().plan(m);
    AXIAM_CHECK(replan.converged());
}

AXIAM_TEST("§27.6.1 item 1: a changed metadata key yields Update whose body carries "
          "the WHOLE object") {
    auto st = std::make_shared<FakeState>();
    st->router = [&](const HttpRequest& req, FakeState&) -> HttpResponse {
        if (req.url.find("/auth/login") != std::string::npos) return ok_empty();
        if (req.method == "GET" && req.url.find("/resources") != std::string::npos) {
            return ok(page_of(json::array(
                {resource_json(kResourceId, "docs", R"({"team":"docs","old":"x"})")})));
        }
        if (req.method == "PUT" && req.url.find("/resources/") != std::string::npos) {
            const auto body = json::parse(req.body);
            // The WHOLE new object, not a merge -- "old" is gone, not preserved.
            AXIAM_REQUIRE(body.at("metadata") == json::parse(R"({"team":"eng"})"));
            return ok(resource_json(kResourceId, "docs", R"({"team":"eng"})"));
        }
        return ok_empty();
    };
    auto client = login_client(st);
    client.login("a", "b");

    Manifest m{{resource_entity("docs", "docs", R"({"team":"eng"})")}};
    const auto plan = client.management().manifest().plan(m);
    AXIAM_CHECK(plan.changes[0].action == ChangeAction::Update);

    const auto report = client.management().manifest().apply(m);
    AXIAM_CHECK(report.complete());
}

// ---------------------------------------------------------------------------
// §27.6.1 item 2: the two-shape role binding
// ---------------------------------------------------------------------------

AXIAM_TEST("§27.6.1 item 2: a resource-scoped binding with inherit:false sends "
          "resource_id and inherit:false; inherit omitted sends no inherit key") {
    auto st = std::make_shared<FakeState>();
    std::string captured_scoped_body, captured_plain_body;
    st->router = [&](const HttpRequest& req, FakeState&) -> HttpResponse {
        if (req.url.find("/auth/login") != std::string::npos) return ok_empty();
        if (req.method == "GET" && req.url.find("/resources") != std::string::npos) {
            return ok(page_of(json::array({resource_json(kResourceId, "docs", "{}")})));
        }
        if (req.method == "GET" && req.url.find("/roles") != std::string::npos &&
            req.url.find("/groups") == std::string::npos) {
            return ok(page_of(json::array({role_json(kRoleId, "editor")})));
        }
        if (req.method == "GET" && req.url.find("/groups") != std::string::npos &&
            req.url.find("/roles") == std::string::npos) {
            return ok(page_of(json::array()));  // both groups are new
        }
        if (req.method == "POST" && req.url.find("/groups") != std::string::npos &&
            req.url.find("/roles") == std::string::npos) {
            const auto body = json::parse(req.body);
            const std::string name = body.value("name", "");
            return ok(group_json(name == "scoped-group" ? kGroupId : kGroupIdTwo, name));
        }
        if (req.method == "POST" && req.url.find("/roles/") != std::string::npos &&
            req.url.find("/groups") != std::string::npos) {
            if (req.body.find(kResourceId) != std::string::npos) {
                captured_scoped_body = req.body;
            } else {
                captured_plain_body = req.body;
            }
            return ok_empty();
        }
        return ok_empty();
    };
    auto client = login_client(st);
    client.login("a", "b");

    ManifestEntity group_scoped;
    group_scoped.kind = ManifestKind::Group;
    group_scoped.key = "g1";
    group_scoped.name = "scoped-group";
    group_scoped.roles = {ManifestRoleBinding{"editor_role", std::string("docs"), false}};

    ManifestEntity group_plain;
    group_plain.kind = ManifestKind::Group;
    group_plain.key = "g2";
    group_plain.name = "plain-group";
    group_plain.roles = {ManifestRoleBinding{"editor_role", std::nullopt, std::nullopt}};

    Manifest m{{resource_entity("docs", "docs", std::nullopt), role_entity("editor_role", "editor"),
               group_scoped, group_plain}};
    const auto report = client.management().manifest().apply(m);
    AXIAM_CHECK(report.complete());

    AXIAM_CHECK(!captured_scoped_body.empty());
    const auto scoped = json::parse(captured_scoped_body);
    AXIAM_CHECK(scoped.at("resource_id") == kResourceId);
    AXIAM_CHECK(scoped.at("inherit") == false);

    AXIAM_CHECK(!captured_plain_body.empty());
    const auto plain = json::parse(captured_plain_body);
    AXIAM_CHECK(!plain.contains("resource_id"));
    AXIAM_CHECK(!plain.contains("inherit"));
}

// One subject, role and resource stated twice is rejected with zero wire calls: a subject
// holds a role at most once per scope (§27.6.1, contract 1.75). Several scopes are
// legal, which "§27.9: two resources and tenant-wide" below shows.
AXIAM_TEST("§27.6.1 item 2: one subject, role and resource stated twice is rejected "
          "client-side, zero wire calls") {
    auto st = std::make_shared<FakeState>();
    st->router = [](const HttpRequest&, FakeState&) -> HttpResponse { return ok_empty(); };
    auto client = login_client(st);
    // No login() -- this must fail before ANY wire call, login included.

    ManifestEntity group;
    group.kind = ManifestKind::Group;
    group.key = "g";
    group.name = "g";
    const ManifestRoleBinding plain{"r", std::nullopt, std::nullopt};
    const ManifestRoleBinding scoped{"r", std::string("docs"), std::nullopt};
    const ManifestRoleBinding narrow{"r", std::string("docs"), false};
    for (const auto& roles : {std::vector<ManifestRoleBinding>{plain, plain},
                              std::vector<ManifestRoleBinding>{plain, scoped, narrow}}) {
        group.roles = roles;
        Manifest m{{resource_entity("docs", "docs", std::nullopt), role_entity("r", "editor"), group}};
        std::string message;
        try {
            client.management().manifest().plan(m);
        } catch (const ManifestError& e) {
            message = e.what();
        }
        AXIAM_CHECK(message.find("\"g\"") != std::string::npos);
        AXIAM_CHECK(message.find("\"r\"") != std::string::npos);
        AXIAM_CHECK(message.find(roles.size() == 2 ? "tenant-wide" : "\"docs\"") != std::string::npos);
    }
    AXIAM_CHECK(st->count() == 0);
}

// Moving a binding to another resource assigns the new scope BEFORE it unassigns the old
// one (contract 1.75); tenant_scope goes with it.
AXIAM_TEST("§27.6.1 item 2: moving a binding assigns first, then removes, and carries "
          "tenant_scope") {
    auto st = std::make_shared<FakeState>();
    std::vector<std::string> call_order;
    st->router = [&](const HttpRequest& req, FakeState&) -> HttpResponse {
        if (req.url.find("/auth/login") != std::string::npos) return ok_empty();
        if (req.method == "GET" && req.url.find("/resources") != std::string::npos) {
            return ok(page_of(json::array({resource_json(kResourceId, "docs", "{}"),
                                          resource_json(kResourceIdTwo, "eng", "{}")})));
        }
        if (req.method == "GET" && req.url.find("/roles") != std::string::npos &&
            req.url.find("/groups") == std::string::npos) {
            return ok(page_of(json::array({role_json(kRoleId, "editor")})));
        }
        if (req.method == "GET" && req.url.find("/groups") != std::string::npos &&
            req.url.find("/roles") == std::string::npos) {
            return ok(page_of(json::array({group_json(kGroupId, "g")})));
        }
        if (req.method == "GET" && req.url.find("/groups/") != std::string::npos &&
            req.url.find("/roles") != std::string::npos) {
            // Currently bound to the FIRST resource, with a tenant_scope that must
            // survive the rebind.
            return status_only(
                200, json::array({role_assignment_json(role_json(kRoleId, "editor"), kResourceId,
                                                       std::nullopt,
                                                       std::vector<std::string>{kUuid})}));
        }
        if (req.method == "DELETE" && req.url.find("/roles/") != std::string::npos) {
            AXIAM_CHECK(req.url.find(std::string("resource_id=") + kResourceId) != std::string::npos);
            call_order.push_back("unassign");
            return ok_empty();
        }
        if (req.method == "POST" && req.url.find("/roles/") != std::string::npos &&
            req.url.find("/groups") != std::string::npos) {
            call_order.push_back("assign");
            const auto body = json::parse(req.body);
            AXIAM_REQUIRE(body.contains("tenant_scope"));
            return ok_empty();
        }
        return ok_empty();
    };
    auto client = login_client(st);
    client.login("a", "b");

    ManifestEntity group;
    group.kind = ManifestKind::Group;
    group.key = "g";
    group.name = "g";
    // Declares the SECOND resource -- the server currently has it bound to the first.
    group.roles = {ManifestRoleBinding{"r", std::string("eng"), std::nullopt}};

    Manifest m{{resource_entity("docs", "docs", std::nullopt), resource_entity("eng", "eng", std::nullopt),
               role_entity("r", "editor"), group}};

    const auto report = client.management().manifest().apply(m);
    AXIAM_CHECK(report.complete());
    // REQUIRE, not CHECK: call_order[0]/[1] below index unconditionally, and a
    // regression that drops one of the two calls must fail this test cleanly rather
    // than read past the end of the vector.
    AXIAM_REQUIRE(call_order.size() == 2);
    AXIAM_CHECK(call_order[0] == "assign");
    AXIAM_CHECK(call_order[1] == "unassign");
}

// When the assign half of a rebind fails, the previous binding is assigned again and
// the original failure is still what apply() reports.
AXIAM_TEST("§27.6.1 item 2: a failed rebind assign restores the previous binding") {
    auto st = std::make_shared<FakeState>();
    int assign_calls = 0;
    std::vector<std::string> assign_resource_ids;
    st->router = [&](const HttpRequest& req, FakeState&) -> HttpResponse {
        if (req.url.find("/auth/login") != std::string::npos) return ok_empty();
        if (req.method == "GET" && req.url.find("/resources") != std::string::npos) {
            return ok(page_of(json::array({resource_json(kResourceId, "docs", "{}"),
                                          resource_json(kResourceIdTwo, "eng", "{}")})));
        }
        if (req.method == "GET" && req.url.find("/roles") != std::string::npos &&
            req.url.find("/groups") == std::string::npos) {
            return ok(page_of(json::array({role_json(kRoleId, "editor")})));
        }
        if (req.method == "GET" && req.url.find("/groups") != std::string::npos &&
            req.url.find("/roles") == std::string::npos) {
            return ok(page_of(json::array({group_json(kGroupId, "g")})));
        }
        if (req.method == "GET" && req.url.find("/groups/") != std::string::npos &&
            req.url.find("/roles") != std::string::npos) {
            return status_only(
                200, json::array({role_assignment_json(role_json(kRoleId, "editor"), kResourceId,
                                                       std::nullopt, std::nullopt)}));
        }
        if (req.method == "DELETE" && req.url.find("/roles/") != std::string::npos) {
            return ok_empty();
        }
        if (req.method == "POST" && req.url.find("/roles/") != std::string::npos &&
            req.url.find("/groups") != std::string::npos) {
            ++assign_calls;
            const auto body = json::parse(req.body);
            assign_resource_ids.push_back(body.value("resource_id", std::string("<none>")));
            // The FIRST assign (the new binding, to "eng") fails; the RESTORE assign
            // (back to "docs") must still succeed.
            if (assign_calls == 1) {
                return status_only(500, json{{"message", "server error"}});
            }
            return ok_empty();
        }
        return ok_empty();
    };
    auto client = login_client(st);
    client.login("a", "b");

    ManifestEntity group;
    group.kind = ManifestKind::Group;
    group.key = "g";
    group.name = "g";
    group.roles = {ManifestRoleBinding{"r", std::string("docs"), false}};

    Manifest m{{resource_entity("docs", "docs", std::nullopt), resource_entity("eng", "eng", std::nullopt),
               role_entity("r", "editor"), group}};

    const auto report = client.management().manifest().apply(m);
    AXIAM_CHECK(!report.complete());  // the original failure is still reported
    AXIAM_CHECK(assign_calls == 2);   // the failed attempt, then the restore
    AXIAM_CHECK(assign_resource_ids.size() == 2);
    AXIAM_CHECK(assign_resource_ids[0] == kResourceId);  // tried the new inherit
    AXIAM_CHECK(assign_resource_ids[1] == kResourceId);     // restored the old one

    // C-12 / §27.6.1: "report both outcomes" -- the restore succeeded, so the report
    // says so, and names the binding (the OLD one, kResourceId, that the restore
    // itself re-addressed) it was for.
    AXIAM_CHECK(report.restore_attempted == true);
    AXIAM_CHECK(report.restore_succeeded == true);
    AXIAM_CHECK(!report.restore_error.has_value());
    AXIAM_REQUIRE(report.failed_binding.has_value());
    AXIAM_CHECK(report.failed_binding->find(kResourceId) != std::string::npos);
}

AXIAM_TEST("S2-R6: a 404 on unassign counts as removed and the change goes on") {
    auto st = std::make_shared<FakeState>();
    int assign_calls = 0;
    std::vector<std::string> assign_resource_ids;
    st->router = [&](const HttpRequest& req, FakeState&) -> HttpResponse {
        if (req.url.find("/auth/login") != std::string::npos) return ok_empty();
        if (req.method == "GET" && req.url.find("/resources") != std::string::npos) {
            return ok(page_of(json::array({resource_json(kResourceId, "docs", "{}"),
                                          resource_json(kResourceIdTwo, "eng", "{}")})));
        }
        if (req.method == "GET" && req.url.find("/roles") != std::string::npos &&
            req.url.find("/groups") == std::string::npos) {
            return ok(page_of(json::array({role_json(kRoleId, "editor")})));
        }
        if (req.method == "GET" && req.url.find("/groups") != std::string::npos &&
            req.url.find("/roles") == std::string::npos) {
            return ok(page_of(json::array({group_json(kGroupId, "g")})));
        }
        if (req.method == "GET" && req.url.find("/groups/") != std::string::npos &&
            req.url.find("/roles") != std::string::npos) {
            return status_only(
                200, json::array({role_assignment_json(role_json(kRoleId, "editor"), kResourceId,
                                                       std::nullopt, std::nullopt)}));
        }
        if (req.method == "DELETE" && req.url.find("/roles/") != std::string::npos) {
            return status_only(404, json{{"error", "not_found"}});
        }
        if (req.method == "POST" && req.url.find("/roles/") != std::string::npos &&
            req.url.find("/groups") != std::string::npos) {
            ++assign_calls;
            const auto body = json::parse(req.body);
            assign_resource_ids.push_back(body.value("resource_id", std::string("<none>")));
            return ok_empty();
        }
        return ok_empty();
    };
    auto client = login_client(st);
    client.login("a", "b");

    ManifestEntity group;
    group.kind = ManifestKind::Group;
    group.key = "g";
    group.name = "g";
    group.roles = {ManifestRoleBinding{"r", std::string("docs"), false}};

    Manifest m{{resource_entity("docs", "docs", std::nullopt), resource_entity("eng", "eng", std::nullopt),
               role_entity("r", "editor"), group}};

    const auto report = client.management().manifest().apply(m);
    AXIAM_CHECK(report.complete());
    AXIAM_CHECK(assign_calls == 1);
}

AXIAM_TEST("S2-R6: a 404 that is not AXIAM's does not count as removed") {
  for (const std::string& foreign :
       {std::string(), std::string("<html>not found</html>"), std::string("{}"),
        std::string("{\"error\":\"no_route\"}"), std::string("\"not_found\"")}) {
    auto st = std::make_shared<FakeState>();
    int assign_calls = 0;
    std::vector<std::string> assign_resource_ids;
    st->router = [&](const HttpRequest& req, FakeState&) -> HttpResponse {
        if (req.url.find("/auth/login") != std::string::npos) return ok_empty();
        if (req.method == "GET" && req.url.find("/resources") != std::string::npos) {
            return ok(page_of(json::array({resource_json(kResourceId, "docs", "{}"),
                                          resource_json(kResourceIdTwo, "eng", "{}")})));
        }
        if (req.method == "GET" && req.url.find("/roles") != std::string::npos &&
            req.url.find("/groups") == std::string::npos) {
            return ok(page_of(json::array({role_json(kRoleId, "editor")})));
        }
        if (req.method == "GET" && req.url.find("/groups") != std::string::npos &&
            req.url.find("/roles") == std::string::npos) {
            return ok(page_of(json::array({group_json(kGroupId, "g")})));
        }
        if (req.method == "GET" && req.url.find("/groups/") != std::string::npos &&
            req.url.find("/roles") != std::string::npos) {
            return status_only(
                200, json::array({role_assignment_json(role_json(kRoleId, "editor"), kResourceId,
                                                       std::nullopt, std::nullopt)}));
        }
        if (req.method == "DELETE" && req.url.find("/roles/") != std::string::npos) {
            HttpResponse resp = status_only(404, json::object());
            resp.body = foreign;
            return resp;
        }
        if (req.method == "POST" && req.url.find("/roles/") != std::string::npos &&
            req.url.find("/groups") != std::string::npos) {
            ++assign_calls;
            const auto body = json::parse(req.body);
            assign_resource_ids.push_back(body.value("resource_id", std::string("<none>")));
            return ok_empty();
        }
        return ok_empty();
    };
    auto client = login_client(st);
    client.login("a", "b");

    ManifestEntity group;
    group.kind = ManifestKind::Group;
    group.key = "g";
    group.name = "g";
    group.roles = {ManifestRoleBinding{"r", std::string("docs"), false}};

    Manifest m{{resource_entity("docs", "docs", std::nullopt), resource_entity("eng", "eng", std::nullopt),
               role_entity("r", "editor"), group}};

    const auto report = client.management().manifest().apply(m);
    AXIAM_CHECK(!report.complete());
    AXIAM_CHECK(assign_calls == 0);
  }
}

AXIAM_TEST("S2-R6: a failed assign after a 404 restores nothing") {
    auto st = std::make_shared<FakeState>();
    int assign_calls = 0;
    std::vector<std::string> assign_resource_ids;
    st->router = [&](const HttpRequest& req, FakeState&) -> HttpResponse {
        if (req.url.find("/auth/login") != std::string::npos) return ok_empty();
        if (req.method == "GET" && req.url.find("/resources") != std::string::npos) {
            return ok(page_of(json::array({resource_json(kResourceId, "docs", "{}"),
                                          resource_json(kResourceIdTwo, "eng", "{}")})));
        }
        if (req.method == "GET" && req.url.find("/roles") != std::string::npos &&
            req.url.find("/groups") == std::string::npos) {
            return ok(page_of(json::array({role_json(kRoleId, "editor")})));
        }
        if (req.method == "GET" && req.url.find("/groups") != std::string::npos &&
            req.url.find("/roles") == std::string::npos) {
            return ok(page_of(json::array({group_json(kGroupId, "g")})));
        }
        if (req.method == "GET" && req.url.find("/groups/") != std::string::npos &&
            req.url.find("/roles") != std::string::npos) {
            return status_only(
                200, json::array({role_assignment_json(role_json(kRoleId, "editor"), kResourceId,
                                                       std::nullopt, std::nullopt)}));
        }
        if (req.method == "DELETE" && req.url.find("/roles/") != std::string::npos) {
            return status_only(404, json{{"error", "not_found"}});
        }
        if (req.method == "POST" && req.url.find("/roles/") != std::string::npos &&
            req.url.find("/groups") != std::string::npos) {
            ++assign_calls;
            const auto body = json::parse(req.body);
            assign_resource_ids.push_back(body.value("resource_id", std::string("<none>")));
            if (assign_calls == 1) return status_only(500, json{{"message", "server error"}});
            return ok_empty();
        }
        return ok_empty();
    };
    auto client = login_client(st);
    client.login("a", "b");

    ManifestEntity group;
    group.kind = ManifestKind::Group;
    group.key = "g";
    group.name = "g";
    group.roles = {ManifestRoleBinding{"r", std::string("docs"), false}};

    Manifest m{{resource_entity("docs", "docs", std::nullopt), resource_entity("eng", "eng", std::nullopt),
               role_entity("r", "editor"), group}};

    const auto report = client.management().manifest().apply(m);
    AXIAM_CHECK(!report.complete());
    AXIAM_CHECK(assign_calls == 1);  // this run removed nothing, so it puts nothing back
    AXIAM_CHECK(!report.restore_attempted);
    AXIAM_CHECK(report.failure.find("the previous assignment was already gone; "
                                     "the subject holds no such binding") != std::string::npos);
}

// A Remove (the second half of a move) that answers 404 is done too; the same call made by
// the application still reports it.
AXIAM_TEST("S2-R6: a 404 on a manifest Remove is done, on a direct unassign it is reported") {
    auto st = std::make_shared<FakeState>();
    int deletes = 0;
    st->router = [&](const HttpRequest& req, FakeState&) -> HttpResponse {
        if (req.url.find("/auth/login") != std::string::npos) return ok_empty();
        if (req.method == "DELETE") {
            ++deletes;
            return status_only(404, json{{"error", "not_found"}});
        }
        if (req.method == "GET" && req.url.find("/groups/") != std::string::npos &&
            req.url.find("/roles") != std::string::npos) {
            return status_only(
                200, json::array({role_assignment_json(role_json(kRoleId, "editor"), kResourceId,
                                                       std::nullopt, std::nullopt),
                                  role_assignment_json(role_json(kRoleId, "editor"), kResourceIdTwo,
                                                       std::nullopt, std::nullopt)}));
        }
        if (req.method == "GET" && req.url.find("/resources") != std::string::npos) {
            return ok(page_of(json::array({resource_json(kResourceId, "docs", "{}"),
                                          resource_json(kResourceIdTwo, "eng", "{}")})));
        }
        if (req.method == "GET" && req.url.find("/roles") != std::string::npos) {
            return ok(page_of(json::array({role_json(kRoleId, "editor")})));
        }
        if (req.method == "GET" && req.url.find("/groups") != std::string::npos) {
            return ok(page_of(json::array({group_json(kGroupId, "g")})));
        }
        return ok_empty();
    };
    auto client = login_client(st);
    client.login("a", "b");

    ManifestEntity group;
    group.kind = ManifestKind::Group;
    group.key = "g";
    group.name = "g";
    group.roles = {ManifestRoleBinding{"r", std::string("docs"), std::nullopt}};
    Manifest m{{resource_entity("docs", "docs", std::nullopt), role_entity("r", "editor"), group}};

    const auto report = client.management().manifest().apply(m);
    AXIAM_CHECK(report.complete());
    AXIAM_CHECK(deletes == 1);

    AXIAM_REQUIRE_THROWS_AS(
        client.management().roles().unassign_from_group(kRoleId, kGroupId,
                                                        std::string(kResourceIdTwo)),
        NotFoundError);
}

// The other half of "report both outcomes": the restore ALSO fails. The ORIGINAL
// failure is still what `failed`/`failure` report (§27.7 -- apply() does not swap in
// the restore's own error as if it were the reason apply stopped), but
// `restore_succeeded` is false and `restore_error` carries the restore's own message,
// which must be a DIFFERENT string from the original failure's.
AXIAM_TEST("§27.6.1 item 2: a failed rebind whose restore ALSO fails reports both "
          "failures") {
    auto st = std::make_shared<FakeState>();
    int assign_calls = 0;
    st->router = [&](const HttpRequest& req, FakeState&) -> HttpResponse {
        if (req.url.find("/auth/login") != std::string::npos) return ok_empty();
        if (req.method == "GET" && req.url.find("/resources") != std::string::npos) {
            return ok(page_of(json::array({resource_json(kResourceId, "docs", "{}"),
                                          resource_json(kResourceIdTwo, "eng", "{}")})));
        }
        if (req.method == "GET" && req.url.find("/roles") != std::string::npos &&
            req.url.find("/groups") == std::string::npos) {
            return ok(page_of(json::array({role_json(kRoleId, "editor")})));
        }
        if (req.method == "GET" && req.url.find("/groups") != std::string::npos &&
            req.url.find("/roles") == std::string::npos) {
            return ok(page_of(json::array({group_json(kGroupId, "g")})));
        }
        if (req.method == "GET" && req.url.find("/groups/") != std::string::npos &&
            req.url.find("/roles") != std::string::npos) {
            return status_only(
                200, json::array({role_assignment_json(role_json(kRoleId, "editor"), kResourceId,
                                                       std::nullopt, std::nullopt)}));
        }
        if (req.method == "DELETE" && req.url.find("/roles/") != std::string::npos) {
            return ok_empty();
        }
        if (req.method == "POST" && req.url.find("/roles/") != std::string::npos &&
            req.url.find("/groups") != std::string::npos) {
            ++assign_calls;
            // BOTH the new binding's assign AND the restore's assign fail, with
            // DIFFERENT messages, so a test asserting on the wrong one is caught. 403,
            // not 500: client_impl.hpp's raise_for_status echoes the body's `message`
            // for 403/409 but collapses every 5xx to a fixed "server error (N)" string,
            // which would make the two failures indistinguishable on the wire.
            if (assign_calls == 1) {
                return status_only(403, json{{"message", "new binding rejected"}});
            }
            return status_only(403, json{{"message", "restore also rejected"}});
        }
        return ok_empty();
    };
    auto client = login_client(st);
    client.login("a", "b");

    ManifestEntity group;
    group.kind = ManifestKind::Group;
    group.key = "g";
    group.name = "g";
    group.roles = {ManifestRoleBinding{"r", std::string("docs"), false}};

    Manifest m{{resource_entity("docs", "docs", std::nullopt), resource_entity("eng", "eng", std::nullopt),
               role_entity("r", "editor"), group}};

    const auto report = client.management().manifest().apply(m);
    AXIAM_CHECK(!report.complete());
    AXIAM_CHECK(assign_calls == 2);
    // The ORIGINAL failure, not the restore's -- §27.7 stops at the first failure and
    // reports IT; the restore is a best-effort recovery attempt, not a replacement
    // outcome.
    AXIAM_CHECK(report.failure.find("new binding rejected") != std::string::npos);

    AXIAM_CHECK(report.restore_attempted == true);
    AXIAM_CHECK(report.restore_succeeded == false);
    AXIAM_REQUIRE(report.restore_error.has_value());
    AXIAM_CHECK(report.restore_error->find("restore also rejected") != std::string::npos);
}

// The twin: a rebind that succeeds on the FIRST assign never enters the restore path
// at all, so the four restore fields stay at their defaults -- exactly what an
// ApplyReport from before this field existed would report.
AXIAM_TEST("§27.6.1 item 2: a successful rebind leaves the restore fields at their "
          "defaults") {
    auto st = std::make_shared<FakeState>();
    st->router = [&](const HttpRequest& req, FakeState&) -> HttpResponse {
        if (req.url.find("/auth/login") != std::string::npos) return ok_empty();
        if (req.method == "GET" && req.url.find("/resources") != std::string::npos) {
            return ok(page_of(json::array({resource_json(kResourceId, "docs", "{}"),
                                          resource_json(kResourceIdTwo, "eng", "{}")})));
        }
        if (req.method == "GET" && req.url.find("/roles") != std::string::npos &&
            req.url.find("/groups") == std::string::npos) {
            return ok(page_of(json::array({role_json(kRoleId, "editor")})));
        }
        if (req.method == "GET" && req.url.find("/groups") != std::string::npos &&
            req.url.find("/roles") == std::string::npos) {
            return ok(page_of(json::array({group_json(kGroupId, "g")})));
        }
        if (req.method == "GET" && req.url.find("/groups/") != std::string::npos &&
            req.url.find("/roles") != std::string::npos) {
            return status_only(
                200, json::array({role_assignment_json(role_json(kRoleId, "editor"), kResourceId,
                                                       std::nullopt,
                                                       std::vector<std::string>{kUuid})}));
        }
        if (req.method == "DELETE" && req.url.find("/roles/") != std::string::npos) {
            return ok_empty();
        }
        if (req.method == "POST" && req.url.find("/roles/") != std::string::npos &&
            req.url.find("/groups") != std::string::npos) {
            return ok_empty();  // the new binding's assign succeeds outright
        }
        return ok_empty();
    };
    auto client = login_client(st);
    client.login("a", "b");

    ManifestEntity group;
    group.kind = ManifestKind::Group;
    group.key = "g";
    group.name = "g";
    group.roles = {ManifestRoleBinding{"r", std::string("docs"), false}};

    Manifest m{{resource_entity("docs", "docs", std::nullopt), resource_entity("eng", "eng", std::nullopt),
               role_entity("r", "editor"), group}};

    const auto report = client.management().manifest().apply(m);
    AXIAM_CHECK(report.complete());
    AXIAM_CHECK(report.restore_attempted == false);
    AXIAM_CHECK(report.restore_succeeded == false);
    AXIAM_CHECK(!report.restore_error.has_value());
    AXIAM_CHECK(!report.failed_binding.has_value());
}

// ---------------------------------------------------------------------------
// §27.6.1 item 3: service_accounts
// ---------------------------------------------------------------------------

AXIAM_TEST("§27.6.1 item 3: a Create outcome carries client_secret as Sensitive<T>, "
          "still returned when a LATER action of the same apply fails") {
    auto st = std::make_shared<FakeState>();
    st->router = [](const HttpRequest& req, FakeState&) -> HttpResponse {
        if (req.url.find("/auth/login") != std::string::npos) return ok_empty();
        if (req.method == "GET" && req.url.find("/service-accounts") != std::string::npos) {
            return ok(page_of(json::array()));
        }
        if (req.method == "POST" && req.url.find("/service-accounts") != std::string::npos) {
            const auto body = json::parse(req.body);
            const std::string name = body.value("name", "");
            if (name == "device-a") {
                json resp = service_account_json("a0000000-0000-4000-8000-000000000005", "device-a");
                resp["client_secret"] = "the-one-time-secret";
                return ok(resp);
            }
            // The SECOND service account (ordered after "device-a" by manifest key)
            // fails -- the first one's secret above must still be reported on ITS OWN
            // outcome, in `applied`, exactly as §27.6 rule 7 already requires for any
            // action attempted before a failure.
            return status_only(409, json{{"message", "already exists"}});
        }
        return ok_empty();
    };
    auto client = login_client(st);
    client.login("a", "b");

    ManifestEntity sa_a;
    sa_a.kind = ManifestKind::ServiceAccount;
    sa_a.key = "a";  // sorts before "b" -- processed first, within the same kind
    sa_a.name = "device-a";

    ManifestEntity sa_b;
    sa_b.kind = ManifestKind::ServiceAccount;
    sa_b.key = "b";
    sa_b.name = "device-b";

    Manifest m{{sa_a, sa_b}};
    const auto report = client.management().manifest().apply(m);

    AXIAM_CHECK(!report.complete());
    AXIAM_CHECK(report.applied.size() == 1);
    AXIAM_CHECK(report.applied[0].entity.key == "a");
    AXIAM_CHECK(report.applied[0].service_account_secret.has_value());
    AXIAM_CHECK(axiam::detail::reveal(*report.applied[0].service_account_secret) ==
               "the-one-time-secret");
    AXIAM_CHECK(report.applied[0].service_account_secret->to_string() == "[SENSITIVE]");
}

AXIAM_TEST("§27.6.1 item 3: a second apply is NoChange and issues no rotate-secret "
          "request") {
    auto st = std::make_shared<FakeState>();
    int rotate_calls = 0;
    st->router = [&](const HttpRequest& req, FakeState&) -> HttpResponse {
        if (req.url.find("/auth/login") != std::string::npos) return ok_empty();
        if (req.url.find("/rotate-secret") != std::string::npos) {
            ++rotate_calls;
            return ok(json{{"client_secret", "rotated"}});
        }
        if (req.method == "GET" && req.url.find("/service-accounts") != std::string::npos) {
            return ok(page_of(json::array({service_account_json("a0000000-0000-4000-8000-000000000005", "device-fleet")})));
        }
        return ok_empty();
    };
    auto client = login_client(st);
    client.login("a", "b");

    ManifestEntity sa;
    sa.kind = ManifestKind::ServiceAccount;
    sa.key = "device";
    sa.name = "device-fleet";
    Manifest m{{sa}};

    const auto report = client.management().manifest().apply(m);
    AXIAM_CHECK(report.complete());
    AXIAM_CHECK(report.applied.empty());  // already existed, description matches -> NoChange
    AXIAM_CHECK(rotate_calls == 0);
}

AXIAM_TEST("§27.6.1 item 3: two existing service accounts with a stated name make plan "
          "fail before any write") {
    auto st = std::make_shared<FakeState>();
    st->router = [](const HttpRequest& req, FakeState&) -> HttpResponse {
        if (req.url.find("/auth/login") != std::string::npos) return ok_empty();
        if (req.method == "GET" && req.url.find("/service-accounts") != std::string::npos) {
            return ok(page_of(json::array({service_account_json("a0000000-0000-4000-8000-000000000005", "device-fleet"),
                                          service_account_json("sa-2", "device-fleet")})));
        }
        return status_only(500, json{{"message", "unexpected write"}});
    };
    auto client = login_client(st);
    client.login("a", "b");

    ManifestEntity sa;
    sa.kind = ManifestKind::ServiceAccount;
    sa.key = "device";
    sa.name = "device-fleet";
    Manifest m{{sa}};

    bool threw = false;
    try {
        client.management().manifest().plan(m);
    } catch (const ManifestError&) {
        threw = true;
    }
    AXIAM_CHECK(threw);
}

// ---------------------------------------------------------------------------
// validate() -- the rest of §27.6.1 item 2's client-side refusals
// ---------------------------------------------------------------------------

AXIAM_TEST("§27.6.1 item 2: a binding naming an undeclared role is refused, "
          "zero wire calls") {
    auto st = std::make_shared<FakeState>();
    st->router = [](const HttpRequest&, FakeState&) -> HttpResponse { return ok_empty(); };
    auto client = login_client(st);

    ManifestEntity group;
    group.kind = ManifestKind::Group;
    group.key = "g";
    group.name = "g";
    group.roles = {ManifestRoleBinding{"no-such-role", std::nullopt, std::nullopt}};
    Manifest m{{group}};

    bool threw = false;
    try {
        client.management().manifest().plan(m);
    } catch (const ManifestError&) {
        threw = true;
    }
    AXIAM_CHECK(threw);
    AXIAM_CHECK(st->count() == 0);
}

AXIAM_TEST("§27.6.1 item 2: a binding naming an undeclared resource is refused, "
          "zero wire calls") {
    auto st = std::make_shared<FakeState>();
    st->router = [](const HttpRequest&, FakeState&) -> HttpResponse { return ok_empty(); };
    auto client = login_client(st);

    ManifestEntity group;
    group.kind = ManifestKind::Group;
    group.key = "g";
    group.name = "g";
    group.roles = {ManifestRoleBinding{"r", std::string("no-such-resource"), std::nullopt}};
    Manifest m{{role_entity("r", "editor"), group}};

    bool threw = false;
    try {
        client.management().manifest().plan(m);
    } catch (const ManifestError&) {
        threw = true;
    }
    AXIAM_CHECK(threw);
    AXIAM_CHECK(st->count() == 0);
}

// §27.6.1 item 2: "`inherit` [is] a boolean defaulting to `true`" -- a manifest MAY
// state it explicitly; that is a valid, inheritable binding, planned exactly like one
// that omits the field. What the contract forbids is different: "An SDK MUST NOT send
// inherit: true explicitly, so that an inheritable binding's body stays byte-for-byte a
// pre-1.51 body." So a STATED `true` is accepted, reaches no `inherit` key on the wire,
// and apply(m) then plan(m) over it is NoChange -- exactly as if the field had been
// omitted.
AXIAM_TEST("§27.6.1 item 2: inherit stated as true is accepted and never reaches the "
          "wire -- apply then plan is NoChange") {
    auto st = std::make_shared<FakeState>();
    bool group_created = false;
    bool role_assigned = false;
    std::string captured_body;
    st->router = [&](const HttpRequest& req, FakeState&) -> HttpResponse {
        if (req.url.find("/auth/login") != std::string::npos) return ok_empty();
        // The role-binding drift check in plan() reads the tenant's resources
        // unconditionally once a Group/ServiceAccount declares any binding, even one
        // that names no resource -- this manifest has none, so the list stays empty.
        if (req.method == "GET" && req.url.find("/resources") != std::string::npos) {
            return ok(page_of(json::array()));
        }
        if (req.method == "GET" && req.url.find("/roles") != std::string::npos &&
            req.url.find("/groups") == std::string::npos) {
            return ok(page_of(json::array({role_json(kRoleId, "editor")})));
        }
        if (req.method == "GET" && req.url.find("/groups") != std::string::npos &&
            req.url.find("/roles") == std::string::npos) {
            if (!group_created) return ok(page_of(json::array()));
            return ok(page_of(json::array({group_json(kGroupId, "g")})));
        }
        if (req.method == "POST" && req.url.find("/groups") != std::string::npos &&
            req.url.find("/roles") == std::string::npos) {
            group_created = true;
            return ok(group_json(kGroupId, "g"));
        }
        if (req.method == "GET" && req.url.find("/groups/") != std::string::npos &&
            req.url.find("/roles") != std::string::npos) {
            if (!role_assigned) return status_only(200, json::array());
            // The server reports `inherit` ABSENT -- inheriting, exactly what the
            // manifest that stated `inherit: true` declares.
            return status_only(
                200, json::array({role_assignment_json(role_json(kRoleId, "editor"),
                                                       std::nullopt, std::nullopt)}));
        }
        if (req.method == "POST" && req.url.find("/roles/") != std::string::npos &&
            req.url.find("/groups") != std::string::npos) {
            role_assigned = true;
            captured_body = req.body;
            return ok_empty();
        }
        return ok_empty();
    };
    auto client = login_client(st);
    client.login("a", "b");

    ManifestEntity group;
    group.kind = ManifestKind::Group;
    group.key = "g";
    group.name = "g";
    group.roles = {ManifestRoleBinding{"r", std::nullopt, true}};  // inherit STATED true
    Manifest m{{role_entity("r", "editor"), group}};

    const auto report = client.management().manifest().apply(m);
    AXIAM_CHECK(report.complete());

    AXIAM_CHECK(!captured_body.empty());
    const auto body = json::parse(captured_body);
    AXIAM_CHECK(!body.contains("inherit"));  // never sent, though the manifest states true

    const auto replan = client.management().manifest().plan(m);
    AXIAM_CHECK(replan.converged());
}

AXIAM_TEST("§27.6.1 item 2: a global role bound with inherit:false is refused, "
          "zero wire calls") {
    auto st = std::make_shared<FakeState>();
    st->router = [](const HttpRequest&, FakeState&) -> HttpResponse { return ok_empty(); };
    auto client = login_client(st);

    ManifestEntity group;
    group.kind = ManifestKind::Group;
    group.key = "g";
    group.name = "g";
    group.roles = {ManifestRoleBinding{"r", std::string("docs"), false}};
    Manifest m{{resource_entity("docs", "docs", std::nullopt),
               role_entity("r", "global-role", /*is_global=*/true), group}};

    bool threw = false;
    try {
        client.management().manifest().plan(m);
    } catch (const ManifestError&) {
        threw = true;
    }
    AXIAM_CHECK(threw);
    AXIAM_CHECK(st->count() == 0);
}

// CONTRACT 1.52 N6.2 (C-12): "inherit without a resource is refused
// client-side." `inherit: false` NARROWS a binding to one resource; a plain
// (unscoped) binding names none, so the pairing has nothing to mean. Before
// this fix, `{role, resource: nullopt, inherit: false}` validated and
// reached the wire as `inherit: false` with no `resource` at all.
AXIAM_TEST("§27.6.1 item 2: a plain binding with inherit:false (no resource) is "
          "refused, zero wire calls (C-12 N6.2)") {
    auto st = std::make_shared<FakeState>();
    st->router = [](const HttpRequest&, FakeState&) -> HttpResponse { return ok_empty(); };
    auto client = login_client(st);

    ManifestEntity group;
    group.kind = ManifestKind::Group;
    group.key = "g";
    group.name = "g";
    group.roles = {ManifestRoleBinding{"r", std::nullopt, false}};  // no resource
    Manifest m{{role_entity("r", "editor"), group}};

    bool threw = false;
    try {
        client.management().manifest().plan(m);
    } catch (const ManifestError&) {
        threw = true;
    }
    AXIAM_CHECK(threw);
    AXIAM_CHECK(st->count() == 0);
}

// ---------------------------------------------------------------------------
// service_accounts[].roles[] -- the whole reconciliation path, end to end
// ---------------------------------------------------------------------------

AXIAM_TEST("§27.6.1 items 2+3: a NEW service account's role bindings are all "
          "assigned on Create") {
    auto st = std::make_shared<FakeState>();
    std::vector<std::string> assigned;
    st->router = [&](const HttpRequest& req, FakeState&) -> HttpResponse {
        if (req.url.find("/auth/login") != std::string::npos) return ok_empty();
        if (req.method == "GET" && req.url.find("/service-accounts") != std::string::npos) {
            return ok(page_of(json::array()));
        }
        if (req.method == "POST" && req.url.find("/service-accounts") != std::string::npos &&
            req.url.find("/roles/") == std::string::npos) {
            json body = service_account_json("a0000000-0000-4000-8000-000000000005", "device-fleet");
            body["client_secret"] = "secret";
            return ok(body);
        }
        if (req.method == "GET" && req.url.find("/roles") != std::string::npos &&
            req.url.find("/service-accounts") == std::string::npos) {
            return ok(page_of(json::array({role_json(kRoleId, "editor")})));
        }
        if (req.method == "POST" && req.url.find("/roles/") != std::string::npos &&
            req.url.find("/service-accounts") != std::string::npos) {
            assigned.push_back(req.body);
            return ok_empty();
        }
        return ok_empty();
    };
    auto client = login_client(st);
    client.login("a", "b");

    ManifestEntity sa;
    sa.kind = ManifestKind::ServiceAccount;
    sa.key = "device";
    sa.name = "device-fleet";
    sa.roles = {ManifestRoleBinding{"r", std::nullopt, std::nullopt}};

    Manifest m{{role_entity("r", "editor"), sa}};
    const auto report = client.management().manifest().apply(m);
    AXIAM_CHECK(report.complete());
    AXIAM_CHECK(assigned.size() == 1);
    const auto assigned_body = json::parse(assigned[0]);
    AXIAM_CHECK(assigned_body.at("service_account_id") == "a0000000-0000-4000-8000-000000000005");
}

// A service account with a description drift (an Update for a REAL reason) whose
// EXISTING role binding already matches -- covers the description-Update branch and
// the NoChange binding entry together.
AXIAM_TEST("§27.6.1 items 2+3: an existing service account's description-Update "
          "leaves an already-satisfied role binding untouched") {
    auto st = std::make_shared<FakeState>();
    int assign_calls = 0;
    st->router = [&](const HttpRequest& req, FakeState&) -> HttpResponse {
        if (req.url.find("/auth/login") != std::string::npos) return ok_empty();
        if (req.method == "GET" && req.url.find("/service-accounts") != std::string::npos &&
            req.url.find("/roles") == std::string::npos) {
            return ok(page_of(json::array({service_account_json("a0000000-0000-4000-8000-000000000005", "device-fleet")})));
        }
        if (req.method == "GET" && req.url.find("/service-accounts/") != std::string::npos &&
            req.url.find("/roles") != std::string::npos) {
            // Already bound, exactly as declared: plain, no resource.
            return status_only(
                200, json::array({role_assignment_json(role_json(kRoleId, "editor"),
                                                       std::nullopt, std::nullopt)}));
        }
        if (req.method == "GET" && req.url.find("/roles") != std::string::npos &&
            req.url.find("/service-accounts") == std::string::npos) {
            return ok(page_of(json::array({role_json(kRoleId, "editor")})));
        }
        if (req.method == "PUT" &&
            req.url.find("/service-accounts/") != std::string::npos) {
            const auto body = json::parse(req.body);
            AXIAM_REQUIRE(body.at("description") == "new description");
            return ok(service_account_json("a0000000-0000-4000-8000-000000000005", "device-fleet"));
        }
        if (req.method == "POST" && req.url.find("/roles/") != std::string::npos &&
            req.url.find("/service-accounts") != std::string::npos) {
            ++assign_calls;
            return ok_empty();
        }
        return ok_empty();
    };
    auto client = login_client(st);
    client.login("a", "b");

    ManifestEntity sa;
    sa.kind = ManifestKind::ServiceAccount;
    sa.key = "device";
    sa.name = "device-fleet";
    sa.description = "new description";  // differs from the server's (empty)
    sa.roles = {ManifestRoleBinding{"r", std::nullopt, std::nullopt}};

    Manifest m{{role_entity("r", "editor"), sa}};
    const auto plan = client.management().manifest().plan(m);
    AXIAM_REQUIRE(plan.changes.size() == 3);
    AXIAM_CHECK(plan.changes[1].action == ChangeAction::Update);      // the account
    AXIAM_CHECK(plan.changes[2].action == ChangeAction::Unchanged);   // its binding

    const auto report = client.management().manifest().apply(m);
    AXIAM_CHECK(report.complete());
    AXIAM_CHECK(assign_calls == 0);  // already satisfied -- a NoChange binding entry
}

// A resource-scoped binding naming a resource that does NOT YET EXIST on the server
// (this same apply is about to create it) must not be read as already-satisfied at
// plan() time for an otherwise-existing subject.
AXIAM_TEST("§27.6.1 item 2: an existing group's binding to a NOT-YET-CREATED resource "
          "plans as Create") {
    auto st = std::make_shared<FakeState>();
    st->router = [](const HttpRequest& req, FakeState&) -> HttpResponse {
        if (req.url.find("/auth/login") != std::string::npos) return ok_empty();
        if (req.method == "GET" && req.url.find("/resources") != std::string::npos) {
            return ok(page_of(json::array()));  // "docs" does not exist yet
        }
        if (req.method == "GET" && req.url.find("/roles") != std::string::npos &&
            req.url.find("/groups") == std::string::npos) {
            return ok(page_of(json::array({role_json(kRoleId, "editor")})));
        }
        if (req.method == "GET" && req.url.find("/groups") != std::string::npos &&
            req.url.find("/roles") == std::string::npos) {
            return ok(page_of(json::array({group_json(kGroupId, "g")})));
        }
        if (req.method == "GET" && req.url.find("/groups/") != std::string::npos &&
            req.url.find("/roles") != std::string::npos) {
            return ok(json::array());  // the group holds no bindings at all yet
        }
        return status_only(500, json{{"message", "unexpected write in a plan()-only test"}});
    };
    auto client = login_client(st);
    client.login("a", "b");

    ManifestEntity group;
    group.kind = ManifestKind::Group;
    group.key = "g";
    group.name = "g";
    group.roles = {ManifestRoleBinding{"r", std::string("docs"), false}};

    Manifest m{{resource_entity("docs", "docs", std::nullopt), role_entity("r", "editor"), group}};
    const auto plan = client.management().manifest().plan(m);
    const auto& group_change =
        plan.changes[plan.changes.size() - 1];  // Group sorts last among these kinds
    AXIAM_CHECK(group_change.entity.kind == ManifestKind::Group);
    AXIAM_CHECK(group_change.binding.has_value());
    AXIAM_CHECK(group_change.action == ChangeAction::Create);
}

// PlannedChange::describe() names every kind, ServiceAccount included.
AXIAM_TEST("PlannedChange::describe() names a service_account entity") {
    PlannedChange change;
    change.entity.kind = ManifestKind::ServiceAccount;
    change.entity.key = "device";
    change.action = ChangeAction::Create;

    AXIAM_CHECK(change.describe() == "create service_account:device");
}

// An existing GROUP's description-Update, with no role bindings at all -- the other
// half of the Group description-vs-role-binding-only distinction the fix for the
// description-clearing hazard introduced.
AXIAM_TEST("§27.6.1: an existing group's description drift alone yields an Update "
          "whose PUT body carries it") {
    auto st = std::make_shared<FakeState>();
    std::string captured_body;
    st->router = [&](const HttpRequest& req, FakeState&) -> HttpResponse {
        if (req.url.find("/auth/login") != std::string::npos) return ok_empty();
        if (req.method == "GET" && req.url.find("/groups") != std::string::npos) {
            return ok(page_of(json::array({group_json(kGroupId, "g")})));
        }
        if (req.method == "PUT" && req.url.find("/groups/") != std::string::npos) {
            captured_body = req.body;
            return ok(group_json(kGroupId, "g"));
        }
        return ok_empty();
    };
    auto client = login_client(st);
    client.login("a", "b");

    ManifestEntity group;
    group.kind = ManifestKind::Group;
    group.key = "g";
    group.name = "g";
    group.description = "a real new description";  // server's is "d" -- genuine drift

    Manifest m{{group}};
    const auto plan = client.management().manifest().plan(m);
    AXIAM_CHECK(plan.changes[0].action == ChangeAction::Update);

    const auto report = client.management().manifest().apply(m);
    AXIAM_CHECK(report.complete());
    AXIAM_CHECK(!captured_body.empty());
    const auto body = json::parse(captured_body);
    AXIAM_CHECK(body.at("description") == "a real new description");
}

// A plain binding over a scoped assignment names another scope: the tenant-wide one is
// created, and the scoped one, which the manifest does not list, is removed.
AXIAM_TEST("§27.6.1 item 2: a plain binding over a scoped server assignment is a "
          "Create and a Remove") {
    auto st = std::make_shared<FakeState>();
    std::vector<std::string> call_order;
    std::string assign_body;
    st->router = [&](const HttpRequest& req, FakeState&) -> HttpResponse {
        if (req.url.find("/auth/login") != std::string::npos) return ok_empty();
        if (req.method == "GET" && req.url.find("/resources") != std::string::npos) {
            return ok(page_of(json::array({resource_json(kResourceId, "docs", "{}")})));
        }
        if (req.method == "GET" && req.url.find("/roles") != std::string::npos &&
            req.url.find("/groups") == std::string::npos) {
            return ok(page_of(json::array({role_json(kRoleId, "editor")})));
        }
        if (req.method == "GET" && req.url.find("/groups") != std::string::npos &&
            req.url.find("/roles") == std::string::npos) {
            return ok(page_of(json::array({group_json(kGroupId, "g")})));
        }
        if (req.method == "GET" && req.url.find("/groups/") != std::string::npos &&
            req.url.find("/roles") != std::string::npos) {
            // Currently bound SCOPED to "docs" -- the manifest below declares it plain.
            return status_only(
                200, json::array({role_assignment_json(role_json(kRoleId, "editor"),
                                                       kResourceId, std::nullopt)}));
        }
        if (req.method == "DELETE" && req.url.find("/roles/") != std::string::npos) {
            call_order.push_back("unassign");
            return ok_empty();
        }
        if (req.method == "POST" && req.url.find("/roles/") != std::string::npos &&
            req.url.find("/groups") != std::string::npos) {
            call_order.push_back("assign");
            assign_body = req.body;
            return ok_empty();
        }
        return ok_empty();
    };
    auto client = login_client(st);
    client.login("a", "b");

    ManifestEntity group;
    group.kind = ManifestKind::Group;
    group.key = "g";
    group.name = "g";
    // Declares the PLAIN shape -- no resource -- for a role the server holds scoped.
    group.roles = {ManifestRoleBinding{"r", std::nullopt, std::nullopt}};

    Manifest m{{resource_entity("docs", "docs", std::nullopt), role_entity("r", "editor"), group}};

    const auto plan = client.management().manifest().plan(m);
    const auto pending = plan.pending();
    AXIAM_REQUIRE(pending.size() == 2);
    AXIAM_CHECK(pending[0].describe() == "create group:g role:r (tenant-wide)");
    AXIAM_CHECK(pending[1].describe() == "remove group:g role:r resource:docs");

    const auto report = client.management().manifest().apply(m);
    AXIAM_CHECK(report.complete());
    // REQUIRE, not CHECK: call_order[0]/[1] below index unconditionally, and a
    // regression that drops one of the two calls must fail this test cleanly rather
    // than read past the end of the vector.
    AXIAM_REQUIRE(call_order.size() == 2);
    AXIAM_CHECK(call_order[0] == "assign");
    AXIAM_CHECK(call_order[1] == "unassign");
    AXIAM_CHECK(!assign_body.empty());
    const auto body = json::parse(assign_body);
    AXIAM_CHECK(!body.contains("resource_id"));
}

// §27.9's "Manifest additions" list ties rule 6's idempotence test to ALL THREE
// additions together, not each in isolation: metadata, a resource-scoped binding with
// inherit:false, and a service account with a role binding, applied in one manifest,
// then re-planned. The existing metadata and nested-resource idempotence tests cover
// their own additions alone; this is the one that exercises all three at once, the way
// a real tenant's manifest would.
AXIAM_TEST("§27.6.1: apply then plan converges with metadata, a resource-scoped "
          "inherit:false binding and a service account's role binding together") {
    auto st = std::make_shared<FakeState>();
    bool resource_created = false;
    bool group_created = false;
    bool group_role_assigned = false;
    bool sa_created = false;
    bool sa_role_assigned = false;
    st->router = [&](const HttpRequest& req, FakeState&) -> HttpResponse {
        if (req.url.find("/auth/login") != std::string::npos) return ok_empty();

        if (req.method == "GET" && req.url.find("/resources") != std::string::npos) {
            if (!resource_created) return ok(page_of(json::array()));
            return ok(page_of(
                json::array({resource_json(kResourceId, "docs", R"({"team":"docs"})")})));
        }
        if (req.method == "POST" && req.url.find("/resources") != std::string::npos) {
            resource_created = true;
            const auto body = json::parse(req.body);
            AXIAM_REQUIRE(body.at("metadata") == json::parse(R"({"team":"docs"})"));
            return ok(resource_json(kResourceId, "docs", R"({"team":"docs"})"));
        }

        if (req.method == "GET" && req.url.find("/roles") != std::string::npos &&
            req.url.find("/groups") == std::string::npos &&
            req.url.find("/service-accounts") == std::string::npos) {
            return ok(page_of(json::array(
                {role_json(kRoleId, "editor"), role_json(kRoleIdTwo, "viewer")})));
        }

        if (req.method == "GET" && req.url.find("/groups") != std::string::npos &&
            req.url.find("/roles") == std::string::npos) {
            if (!group_created) return ok(page_of(json::array()));
            return ok(page_of(json::array({group_json(kGroupId, "g")})));
        }
        if (req.method == "POST" && req.url.find("/groups") != std::string::npos &&
            req.url.find("/roles") == std::string::npos) {
            group_created = true;
            return ok(group_json(kGroupId, "g"));
        }
        if (req.method == "GET" && req.url.find("/groups/") != std::string::npos &&
            req.url.find("/roles") != std::string::npos) {
            if (!group_role_assigned) return status_only(200, json::array());
            return status_only(
                200, json::array({role_assignment_json(role_json(kRoleId, "editor"),
                                                       kResourceId, false)}));
        }
        if (req.method == "POST" && req.url.find("/roles/") != std::string::npos &&
            req.url.find("/groups") != std::string::npos) {
            group_role_assigned = true;
            const auto body = json::parse(req.body);
            AXIAM_REQUIRE(body.at("resource_id") == kResourceId);
            AXIAM_REQUIRE(body.at("inherit") == false);
            return ok_empty();
        }

        if (req.method == "GET" && req.url.find("/service-accounts") != std::string::npos &&
            req.url.find("/roles") == std::string::npos) {
            if (!sa_created) return ok(page_of(json::array()));
            return ok(page_of(json::array({service_account_json(kServiceAccountId, "sa")})));
        }
        if (req.method == "POST" && req.url.find("/service-accounts") != std::string::npos &&
            req.url.find("/roles/") == std::string::npos) {
            sa_created = true;
            json body = service_account_json(kServiceAccountId, "sa");
            body["client_secret"] = "secret";
            return ok(body);
        }
        if (req.method == "GET" && req.url.find("/service-accounts/") != std::string::npos &&
            req.url.find("/roles") != std::string::npos) {
            if (!sa_role_assigned) return status_only(200, json::array());
            return status_only(
                200, json::array({role_assignment_json(role_json(kRoleIdTwo, "viewer"),
                                                       std::nullopt, std::nullopt)}));
        }
        if (req.method == "POST" && req.url.find("/roles/") != std::string::npos &&
            req.url.find("/service-accounts") != std::string::npos) {
            sa_role_assigned = true;
            const auto body = json::parse(req.body);
            AXIAM_REQUIRE(!body.contains("resource_id"));
            AXIAM_REQUIRE(!body.contains("inherit"));
            return ok_empty();
        }

        return ok_empty();
    };
    auto client = login_client(st);
    client.login("a", "b");

    ManifestEntity group;
    group.kind = ManifestKind::Group;
    group.key = "g";
    group.name = "g";
    group.roles = {ManifestRoleBinding{"editor_role", std::string("docs"), false}};

    ManifestEntity sa;
    sa.kind = ManifestKind::ServiceAccount;
    sa.key = "sa";
    sa.name = "sa";
    sa.roles = {ManifestRoleBinding{"viewer_role", std::nullopt, std::nullopt}};

    Manifest m{{resource_entity("docs", "docs", R"({"team":"docs"})"),
               role_entity("editor_role", "editor"), role_entity("viewer_role", "viewer"),
               group, sa}};

    const auto report = client.management().manifest().apply(m);
    AXIAM_CHECK(report.complete());

    const auto replan = client.management().manifest().plan(m);
    AXIAM_CHECK(replan.converged());
}

// ---------------------------------------------------------------------------
// §27.9 (contract 1.75): one role on several scopes, for both subject kinds
// ---------------------------------------------------------------------------

// A tenant with one group and one service account ("g", "sa"), the role "editor", the
// resources "a" and "b", and whatever the subject holds. It applies what it is sent.
struct Tenant {
    ManifestKind kind;
    std::shared_ptr<FakeState> st = std::make_shared<FakeState>();
    std::vector<json> held;            // the subject's assignments
    std::vector<std::string> writes;   // "assign <resource>" / "unassign <resource>"
    std::vector<json> assigned;        // the assign bodies
    std::vector<std::string> methods;  // of every management request
    long assign_status = 200;
    long unassign_status = 200;

    explicit Tenant(ManifestKind subject) : kind(subject) {
        st->router = [this](const HttpRequest& req, FakeState&) { return route(req); };
    }

    static std::string label(const std::string& id) {
        return id == kResourceId ? "a" : id == kResourceIdTwo ? "b" : id.empty() ? "tenant" : id;
    }

    HttpResponse route(const HttpRequest& req) {
        const auto has = [&req](const char* part) { return req.url.find(part) != std::string::npos; };
        if (has("/auth/login")) return ok_empty();
        methods.push_back(req.method);
        const char* subjects = kind == ManifestKind::Group ? "/groups" : "/service-accounts";
        if (req.method == "GET" && has(subjects) && has("/roles")) return ok(json(held));
        if (req.method == "POST" && has("/roles/")) {
            const auto body = json::parse(req.body);
            const std::string resource = body.value("resource_id", std::string());
            writes.push_back("assign " + label(resource));
            assigned.push_back(body);
            if (assign_status != 200) return status_only(assign_status, {{"message", "refused"}});
            held.push_back(row(resource, body.value("inherit", true)));
            if (body.contains("tenant_scope")) held.back()["tenant_scope"] = body["tenant_scope"];
            return ok_empty();
        }
        if (req.method == "DELETE" && has("/roles/")) {
            const auto at = req.url.find("resource_id=");
            const std::string resource = at == std::string::npos ? "" : req.url.substr(at + 12, 36);
            writes.push_back("unassign " + label(resource));
            if (unassign_status != 200) return status_only(unassign_status, {{"message", "refused"}});
            for (auto it = held.begin(); it != held.end(); ++it) {
                if (it->value("resource_id", std::string()) == resource &&
                    (*it)["role"]["name"] == "editor") {
                    held.erase(it);
                    break;
                }
            }
            return ok_empty();
        }
        if (has("/resources")) {
            return ok(page_of(json::array({resource_json(kResourceId, "a", "{}"),
                                           resource_json(kResourceIdTwo, "b", "{}")})));
        }
        if (has(subjects)) {
            const json subject = kind == ManifestKind::Group
                                     ? group_json(kGroupId, "g")
                                     : service_account_json(kServiceAccountId, "sa");
            return ok(page_of(json::array({subject})));
        }
        if (has("/roles")) return ok(page_of(json::array({role_json(kRoleId, "editor")})));
        return status_only(500, {{"message", "unexpected " + req.url}});
    }

    static json row(const std::string& resource, bool inherit = true,
                    const std::vector<std::string>& tenants = {}, const char* role = "editor") {
        return role_assignment_json(
            role_json(kRoleId, role), resource.empty() ? std::nullopt : std::optional(resource),
            inherit ? std::nullopt : std::optional(false),
            tenants.empty() ? std::nullopt : std::optional(tenants));
    }

    Manifest manifest(std::vector<ManifestRoleBinding> roles) const {
        ManifestEntity subject;
        subject.kind = kind;
        subject.key = "s";
        subject.name = kind == ManifestKind::Group ? "g" : "sa";
        subject.roles = std::move(roles);
        return Manifest{{resource_entity("a", "a", std::nullopt), resource_entity("b", "b", std::nullopt),
                         role_entity("r", "editor"), subject}};
    }

    bool only_reads() const {
        for (const auto& m : methods) {
            if (m != "GET") return false;
        }
        return true;
    }
};

const ManifestRoleBinding kTenantWide{"r", std::nullopt, std::nullopt};
const ManifestRoleBinding kOnA{"r", std::string("a"), std::nullopt};
const ManifestRoleBinding kOnB{"r", std::string("b"), std::nullopt};
const std::vector<ManifestKind> kSubjects{ManifestKind::Group, ManifestKind::ServiceAccount};

std::vector<std::string> pending_lines(const Plan& plan) {
    std::vector<std::string> out;
    for (const auto& c : plan.pending()) out.push_back(c.describe());
    return out;
}

ApplyReport applied(Tenant& t, const Manifest& m) {
    auto client = login_client(t.st);
    client.login("a", "b");
    return client.management().manifest().apply(m);
}

Plan planned(Tenant& t, const Manifest& m) {
    auto client = login_client(t.st);
    client.login("a", "b");
    return client.management().manifest().plan(m);
}

using Lines = std::vector<std::string>;

AXIAM_TEST("§27.9: two resources and tenant-wide are three assignments, then NoChange") {
    for (const auto kind : kSubjects) {
        Tenant t(kind);
        const auto m = t.manifest({kOnA, kTenantWide, kOnB});
        AXIAM_CHECK(applied(t, m).complete());
        AXIAM_CHECK(t.writes == (Lines{"assign a", "assign tenant", "assign b"}));
        for (const auto& body : t.assigned) AXIAM_CHECK(!body.contains("tenant_scope"));
        const auto again = planned(t, m);
        AXIAM_CHECK(again.converged());
        AXIAM_CHECK(again.changes.size() == 7);  // 4 entities, 3 bindings
    }
}

AXIAM_TEST("§27.9: moving a role assigns the new scope first, then removes the old one") {
    for (const auto kind : kSubjects) {
        Tenant t(kind);
        t.held = {Tenant::row(kResourceId)};
        const auto m = t.manifest({kOnB});
        const auto plan = planned(t, m);
        AXIAM_CHECK(t.only_reads());
        AXIAM_CHECK(plan.pending().size() == 2);
        AXIAM_CHECK(plan.pending()[0].action == ChangeAction::Create);
        AXIAM_CHECK(plan.pending()[1].action == ChangeAction::Remove);
        AXIAM_CHECK(plan.pending()[1].binding->resource == std::optional<std::string>("a"));
        AXIAM_CHECK(applied(t, m).complete());
        AXIAM_CHECK(t.writes == (Lines{"assign b", "unassign a"}));
    }
}

AXIAM_TEST("§27.9: a refused Create removes nothing, and a refused Remove says what remains") {
    for (const auto kind : kSubjects) {
        Tenant refused_create(kind);
        refused_create.held = {Tenant::row(kResourceId)};
        refused_create.assign_status = 409;  // a server older than AXIAM 1.8.0
        const auto first = applied(refused_create, refused_create.manifest({kOnB}));
        AXIAM_CHECK(!first.complete());
        AXIAM_CHECK(refused_create.writes == Lines{"assign b"});
        AXIAM_CHECK(first.failure.find("AXIAM 1.8.0 or later") != std::string::npos);

        Tenant refused_remove(kind);
        refused_remove.held = {Tenant::row(kResourceId), Tenant::row(kResourceIdTwo)};
        refused_remove.unassign_status = 403;
        const auto second = applied(refused_remove, refused_remove.manifest({kTenantWide}));
        AXIAM_CHECK(!second.complete());
        AXIAM_CHECK(refused_remove.writes == (Lines{"assign tenant", "unassign a"}));
        AXIAM_CHECK(second.failure.find("remains") != std::string::npos);
        AXIAM_CHECK(second.failure.find("resource:a") != std::string::npos);
        AXIAM_CHECK(second.remaining.size() == 1);
    }
}

AXIAM_TEST("§27.9: every unlisted scope is removed, tenant-wide first; other roles stay") {
    for (const auto kind : kSubjects) {
        Tenant t(kind);
        t.held = {Tenant::row(kResourceIdTwo), Tenant::row(kResourceId), Tenant::row(""),
                  Tenant::row(kResourceId, true, {}, "auditor")};
        const auto m = t.manifest({kOnB});
        AXIAM_CHECK(applied(t, m).complete());
        AXIAM_CHECK(t.writes == (Lines{"unassign tenant", "unassign a"}));
        AXIAM_CHECK(t.held.size() == 2);  // b, and the role the manifest does not name

        // A subject whose roles are omitted loses nothing.
        t.writes.clear();
        AXIAM_CHECK(planned(t, t.manifest({})).converged());
    }
}

AXIAM_TEST("§27.9: a changed inherit on one of two scopes is one Update and one NoChange") {
    for (const auto kind : kSubjects) {
        Tenant t(kind);
        t.held = {Tenant::row(kResourceId), Tenant::row(kResourceIdTwo)};
        const auto m = t.manifest({ManifestRoleBinding{"r", std::string("a"), false}, kOnB});
        const auto plan = planned(t, m);
        AXIAM_CHECK(pending_lines(plan) == Lines{"update " + std::string(kind == ManifestKind::Group ? "group" : "service_account") + ":s role:r resource:a"});
        AXIAM_CHECK(applied(t, m).complete());
        AXIAM_CHECK(t.writes == (Lines{"unassign a", "assign a"}));
        AXIAM_CHECK(planned(t, m).converged());
    }
}

AXIAM_TEST("§27.9: a new scope carries the common tenant_scope, and different ones refuse") {
    const std::string one = kResourceId, two = kResourceIdTwo;
    for (const auto kind : kSubjects) {
        Tenant same(kind);
        same.held = {Tenant::row("", true, {one, two}), Tenant::row(kResourceId, true, {two, one})};
        const auto m = same.manifest({kTenantWide, kOnA, kOnB});
        const auto plan = planned(same, m);
        AXIAM_CHECK(plan.pending().size() == 1);
        AXIAM_CHECK(plan.pending()[0].describe().find("tenant_scope:") != std::string::npos);
        AXIAM_CHECK(applied(same, m).complete());
        AXIAM_REQUIRE(same.assigned.size() == 1);
        const auto sent = same.assigned[0].at("tenant_scope").get<std::vector<std::string>>();
        AXIAM_CHECK(sent.size() == 2);

        Tenant differ(kind);
        differ.held = {Tenant::row("", true, {one}), Tenant::row(kResourceId, true, {two})};
        std::string message;
        try {
            applied(differ, differ.manifest({kTenantWide, kOnA, kOnB}));
        } catch (const ManifestError& e) {
            message = e.what();
        }
        AXIAM_CHECK(message.find("\"s\"") != std::string::npos);
        AXIAM_CHECK(message.find("\"editor\"") != std::string::npos);
        AXIAM_CHECK(differ.only_reads());

        // With nothing to create there is nothing to choose.
        const auto removal = planned(differ, differ.manifest({kOnA}));
        AXIAM_CHECK(removal.pending().size() == 1);
        AXIAM_CHECK(removal.pending()[0].action == ChangeAction::Remove);
    }
}

AXIAM_TEST("§5.2.3: an empty tenant_scope the server holds is never carried as absent") {
    // Carrying it as absent would reach every tenant; sending it would be refused.
    for (const auto kind : kSubjects) {
        Tenant t(kind);
        t.held = {Tenant::row(kResourceId)};
        t.held[0]["tenant_scope"] = json::array();
        const ManifestRoleBinding narrowedA{"r", std::string("a"), false};
        for (const auto& roles : {std::vector<ManifestRoleBinding>{kOnA, kOnB},
                                  std::vector<ManifestRoleBinding>{narrowedA}}) {
            std::string message;
            try {
                applied(t, t.manifest(roles));
            } catch (const ManifestError& e) {
                message = e.what();
            }
            AXIAM_CHECK(message.find("empty tenant_scope") != std::string::npos);
        }
        AXIAM_CHECK(t.only_reads());
        AXIAM_CHECK(planned(t, t.manifest({kOnA})).pending().empty());
    }
}

AXIAM_TEST("§27.9: a binding on a resource not yet created never matches the tenant-wide one") {
    for (const auto kind : kSubjects) {
        Tenant t(kind);
        t.held = {Tenant::row("")};
        Manifest m = t.manifest({ManifestRoleBinding{"r", std::string("new"), std::nullopt}});
        m.entities.push_back(resource_entity("new", "new", std::nullopt));
        const auto plan = planned(t, m);
        std::vector<ChangeAction> bindings;
        for (const auto& c : plan.changes) {
            if (c.binding) bindings.push_back(c.action);
        }
        AXIAM_CHECK(bindings == (std::vector<ChangeAction>{ChangeAction::Create, ChangeAction::Remove}));
    }
}

// Two specs with one natural name would each remove what the other lists (or flip what the
// other set), so the manifest is refused before any request, naming both keys.
AXIAM_TEST("§27.6.1: two entities of one kind with one natural name are refused, naming both") {
    for (const auto kind : {ManifestKind::Permission, ManifestKind::Role, ManifestKind::Group,
                            ManifestKind::ServiceAccount}) {
        ManifestEntity first;
        first.kind = kind;
        first.key = "one-key";
        first.name = "same";
        first.action = "same";
        ManifestEntity second = first;
        second.key = "other-key";
        std::string message;
        try {
            ManifestApi::validate(Manifest{{first, second}});
        } catch (const ManifestError& e) {
            message = e.what();
        }
        AXIAM_CHECK(message.find("\"one-key\"") != std::string::npos);
        AXIAM_CHECK(message.find("\"other-key\"") != std::string::npos);
    }
    // One name in two kinds is two different things.
    ManifestEntity group;
    group.kind = ManifestKind::Group;
    group.key = "g";
    group.name = "editor";
    AXIAM_REQUIRE_NOTHROW(ManifestApi::validate(Manifest{{role_entity("r", "editor"), group}}));
}

AXIAM_TEST("§27.6.1: a binding on a name two resources share is refused before any write") {
    Tenant t(ManifestKind::Group);
    auto route = t.st->router;
    t.st->router = [route](const HttpRequest& req, FakeState& st) {
        if (req.method == "GET" && req.url.find("/resources") != std::string::npos) {
            return ok(page_of(json::array({resource_json(kResourceId, "a", "{}"),
                                           resource_json(kResourceIdTwo, "a", "{}")})));
        }
        return route(req, st);
    };
    AXIAM_REQUIRE_THROWS_AS(planned(t, t.manifest({kOnA})), ManifestError);
    AXIAM_CHECK(t.writes.empty());
}

}  // namespace

AXIAM_TEST("§23: an OPAQUE enrolment converts to the type the management requests carry") {
    const axiam::OpaqueEnrollment enrolment{"session", "0a1b"};
    const axiam::management::OpaqueEnrollment model = enrolment.to_management_model();
    AXIAM_CHECK(model.opaque_session == "session");
    AXIAM_CHECK(model.registration_record == "0a1b");
}
