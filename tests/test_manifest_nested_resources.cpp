// §13 row-17 of the dogfooding remediation plan: the flat-entity-tier manifests (PHP,
// Swift, C, C++) never sent a resource's `parent_id` on Create, so a nested manifest was
// created flat; and Swift/C/C++ silently defaulted `resource_type` to `"folder"` when a
// spec gave none. Each defect gets its own idempotence test over a NESTED manifest,
// asserting the parent on the wire.

#include <memory>
#include <string>

#include <json.hpp>

#include "assert.hpp"
#include "axiam/axiam.hpp"
#include "axiam/management_manifest.hpp"
#include "fake_transport.hpp"

using namespace axiam;
using namespace axiam::management;
using axtest::FakeState;
using json = nlohmann::json;

namespace {

constexpr const char* kUuid = "11111111-1111-4111-8111-111111111111";
constexpr const char* kRootId = "22222222-2222-4222-8222-222222222222";
constexpr const char* kChildId = "33333333-3333-4333-8333-333333333333";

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

Client login_client(std::shared_ptr<FakeState> st) {
    return Client::builder()
        .base_url("https://iam.example.com")
        .tenant_id(kUuid)
        .org_id(kUuid)
        .transport(axtest::make_fake(st))
        .build();
}

json resource_json(const std::string& id, const std::string& name,
                   const std::string& resource_type,
                   std::optional<std::string> parent_id = std::nullopt) {
    json j{{"id", id},
          {"name", name},
          {"resource_type", resource_type},
          {"metadata", json::object()},
          {"tenant_id", kUuid},
          {"created_at", "2026-08-26T00:00:00Z"},
          {"updated_at", "2026-08-26T00:00:00Z"}};
    if (parent_id) j["parent_id"] = *parent_id;
    return j;
}

json page_of(const json& items) { return json{{"items", items}, {"total", items.size()}}; }

// ---------------------------------------------------------------------------
// §13 row-17, defect 1: parent_id never sent for a nested resource
// ---------------------------------------------------------------------------

AXIAM_TEST("§13 row-17: a nested resource's Create body carries the created parent's "
          "parent_id, and apply-then-plan is empty") {
    auto st = std::make_shared<FakeState>();
    bool root_created = false, child_created = false;
    json captured_child_body;
    st->router = [&](const HttpRequest& req, FakeState&) -> HttpResponse {
        if (req.url.find("/auth/login") != std::string::npos) return ok_empty();
        if (req.method == "GET" && req.url.find("/resources") != std::string::npos) {
            json items = json::array();
            if (root_created) items.push_back(resource_json(kRootId, "root", "folder"));
            if (child_created) {
                items.push_back(resource_json(kChildId, "child", "folder", kRootId));
            }
            return ok(page_of(items));
        }
        if (req.method == "POST" && req.url.find("/resources") != std::string::npos) {
            const auto body = json::parse(req.body);
            if (body.at("name") == "root") {
                root_created = true;
                AXIAM_REQUIRE(!body.contains("parent_id"));  // the root has none to send
                return ok(resource_json(kRootId, "root", "folder"));
            }
            // The child: this is the assertion the defect is about.
            captured_child_body = body;
            child_created = true;
            AXIAM_REQUIRE(body.contains("parent_id"));
            AXIAM_REQUIRE(body.at("parent_id") == kRootId);
            return ok(resource_json(kChildId, "child", "folder", kRootId));
        }
        return ok_empty();
    };
    auto client = login_client(st);
    client.login("a", "b");

    ManifestEntity root;
    root.kind = ManifestKind::Resource;
    root.key = "root";
    root.name = "root";
    root.resource_type = "folder";

    ManifestEntity child;
    child.kind = ManifestKind::Resource;
    child.key = "child";
    child.name = "child";
    child.resource_type = "folder";
    child.depends_on = "root";  // the nesting

    Manifest m{{root, child}};
    const auto report = client.management().manifest().apply(m);
    AXIAM_CHECK(report.complete());
    AXIAM_CHECK(root_created);
    AXIAM_CHECK(child_created);
    AXIAM_CHECK(!captured_child_body.is_null());
    AXIAM_CHECK(captured_child_body.at("parent_id") == kRootId);

    // apply(m) then plan(m) is all-NoChange (§27.6 rule 6) -- the tree the SECOND read
    // reports (with the real parent_id, from root_created/child_created above) matches
    // what was declared, because the parent is now genuinely part of the created state.
    const auto replan = client.management().manifest().plan(m);
    AXIAM_CHECK(replan.converged());
}

// ---------------------------------------------------------------------------
// §13 row-17, defect 2: resource_type silently defaulted to "folder"
// ---------------------------------------------------------------------------

// The stated type reaches the wire verbatim -- never silently "folder" for a resource
// that asked for something else. A NESTED manifest (parent "space", child "endpoint")
// so the assertion is not vacuously true of a lone root.
AXIAM_TEST("§13 row-17: the resource_type sent is the one stated, never a silent "
          "\"folder\", and apply-then-plan is empty") {
    auto st = std::make_shared<FakeState>();
    bool root_created = false, child_created = false;
    json captured_root_type, captured_child_type;
    st->router = [&](const HttpRequest& req, FakeState&) -> HttpResponse {
        if (req.url.find("/auth/login") != std::string::npos) return ok_empty();
        if (req.method == "GET" && req.url.find("/resources") != std::string::npos) {
            json items = json::array();
            if (root_created) items.push_back(resource_json(kRootId, "space", "workspace"));
            if (child_created) {
                items.push_back(resource_json(kChildId, "endpoint", "service", kRootId));
            }
            return ok(page_of(items));
        }
        if (req.method == "POST" && req.url.find("/resources") != std::string::npos) {
            const auto body = json::parse(req.body);
            if (body.at("name") == "space") {
                root_created = true;
                captured_root_type = body.at("resource_type");
                return ok(resource_json(kRootId, "space", "workspace"));
            }
            child_created = true;
            captured_child_type = body.at("resource_type");
            return ok(resource_json(kChildId, "endpoint", "service", kRootId));
        }
        return ok_empty();
    };
    auto client = login_client(st);
    client.login("a", "b");

    ManifestEntity root;
    root.kind = ManifestKind::Resource;
    root.key = "space";
    root.name = "space";
    root.resource_type = "workspace";  // deliberately NOT "folder"

    ManifestEntity child;
    child.kind = ManifestKind::Resource;
    child.key = "endpoint";
    child.name = "endpoint";
    child.resource_type = "service";  // also deliberately NOT "folder"
    child.depends_on = "space";

    Manifest m{{root, child}};
    const auto report = client.management().manifest().apply(m);
    AXIAM_CHECK(report.complete());

    AXIAM_CHECK(captured_root_type == "workspace");
    AXIAM_CHECK(captured_child_type == "service");

    const auto replan = client.management().manifest().plan(m);
    AXIAM_CHECK(replan.converged());
}

// The other half: a resource that states NO type is refused client-side, before any
// request -- never silently sent as "folder".
AXIAM_TEST("§13 row-17: a resource with no stated resource_type is refused client-side, "
          "zero wire calls") {
    auto st = std::make_shared<FakeState>();
    st->router = [](const HttpRequest&, FakeState&) -> HttpResponse { return ok_empty(); };
    auto client = login_client(st);
    // No login() -- this must fail before ANY wire call.

    ManifestEntity res;
    res.kind = ManifestKind::Resource;
    res.key = "r";
    res.name = "r";
    // res.resource_type left empty on purpose.

    Manifest m{{res}};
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
// §27.6 rule 2: a resource's natural key is its name within its parent
// ---------------------------------------------------------------------------

constexpr const char* kOtherId = "44444444-4444-4444-8444-444444444444";
constexpr const char* kDocsA = "55555555-5555-4555-8555-555555555555";
constexpr const char* kDocsB = "66666666-6666-4666-8666-666666666666";

ManifestEntity resource(const std::string& key, const std::string& name,
                        std::optional<std::string> in = std::nullopt) {
    ManifestEntity e;
    e.kind = ManifestKind::Resource;
    e.key = key;
    e.name = name;
    e.resource_type = "folder";
    e.depends_on = std::move(in);
    return e;
}

std::shared_ptr<FakeState> holding(json rows) {
    auto st = std::make_shared<FakeState>();
    st->router = [rows = std::move(rows)](const HttpRequest& req, FakeState&) -> HttpResponse {
        if (req.method == "GET" && req.url.find("/resources") != std::string::npos) {
            return ok(page_of(rows));
        }
        if (req.url.find("/groups") != std::string::npos ||
            req.url.find("/roles") != std::string::npos) {
            return ok(json{{"items", json::array()}, {"total", 0}});
        }
        return ok_empty();
    };
    return st;
}

std::string planned(const Plan& plan, const std::string& key) {
    for (const auto& c : plan.changes) {
        if (c.entity.key != key || c.binding) continue;
        const std::string action = c.action == ChangeAction::Create   ? "create"
                                   : c.action == ChangeAction::Update ? "update"
                                                                      : "unchanged";
        return action + (c.id ? " " + *c.id : "");
    }
    return "absent";
}

Plan plan_of(std::shared_ptr<FakeState> st, const Manifest& manifest) {
    auto client = login_client(st);
    client.login("a", "b");
    return client.management().manifest().plan(manifest);
}

AXIAM_TEST("§27.6 rule 2: a root is not matched by a namesake under a parent") {
    const auto st = holding(json::array({resource_json(kRootId, "a", "folder"),
                                         resource_json(kDocsA, "docs", "folder", kRootId)}));
    const auto plan = plan_of(st, Manifest{{resource("docs", "docs")}});
    AXIAM_CHECK(planned(plan, "docs") == "create");
}

AXIAM_TEST("§27.6 rule 2: a child is matched under its own parent only") {
    const auto rows = json::array({resource_json(kRootId, "a", "folder"),
                                   resource_json(kOtherId, "b", "folder"),
                                   resource_json(kDocsA, "docs", "folder", kRootId)});
    Manifest manifest{{resource("b", "b"), resource("docs", "docs", "b")}};
    AXIAM_CHECK(planned(plan_of(holding(rows), manifest), "docs") == "create");

    auto both = rows;
    both.push_back(resource_json(kDocsB, "docs", "folder", kOtherId));
    both.push_back(resource_json(kChildId, "docs", "folder"));
    AXIAM_CHECK(planned(plan_of(holding(both), manifest), "docs") ==
                std::string("unchanged ") + kDocsB);
}

AXIAM_TEST("§27.6 rule 2: a child of a parent still to be created is a create") {
    const auto st = holding(json::array({resource_json(kDocsA, "docs", "folder")}));
    const auto plan =
        plan_of(st, Manifest{{resource("new", "new"), resource("docs", "docs", "new")}});
    AXIAM_CHECK(planned(plan, "docs") == "create");
}

AXIAM_TEST("§27.6 rule 2: two server resources of one name under one parent are refused") {
    const auto st = holding(json::array({resource_json(kDocsA, "docs", "folder"),
                                         resource_json(kDocsB, "docs", "folder")}));
    bool refused = false;
    try {
        plan_of(st, Manifest{{resource("docs", "docs")}});
    } catch (const ManifestError&) {
        refused = true;
    }
    AXIAM_CHECK(refused);
}

AXIAM_TEST("§27.6 rule 2: two declarations of one name under one parent are refused") {
    bool refused = false;
    try {
        ManifestApi::validate(Manifest{{resource("x", "docs"), resource("y", "docs")}});
    } catch (const ManifestError&) {
        refused = true;
    }
    AXIAM_CHECK(refused);
    ManifestApi::validate(Manifest{
        {resource("a", "a"), resource("x", "docs"), resource("y", "docs", "a")}});
}

AXIAM_TEST("§27.6 rule 2: a binding goes to the resource under the declared parent") {
    const auto st = holding(json::array({resource_json(kRootId, "a", "folder"),
                                         resource_json(kOtherId, "b", "folder"),
                                         resource_json(kDocsB, "docs", "folder", kOtherId),
                                         resource_json(kDocsA, "docs", "folder", kRootId)}));
    ManifestEntity role;
    role.kind = ManifestKind::Role;
    role.key = role.name = "editor";
    ManifestEntity group;
    group.kind = ManifestKind::Group;
    group.key = group.name = "staff";
    ManifestRoleBinding binding;
    binding.role = "editor";
    binding.resource = "docs";
    group.roles = {binding};

    const auto plan = plan_of(
        st, Manifest{{resource("b", "b"), resource("docs", "docs", "b"), role, group}});
    std::string bound;
    for (const auto& c : plan.changes) {
        if (c.binding && c.binding->resource_id) bound = *c.binding->resource_id;
    }
    AXIAM_CHECK(bound == kDocsB);
}

/// `GET /api/v1/organizations` ignores `offset`: the same row, every time.
AXIAM_TEST("§27.4 rule 4: the manifest's walk ends on a list that ignores the offset") {
    auto st = std::make_shared<FakeState>();
    int reads = 0;
    st->router = [&reads](const HttpRequest& req, FakeState&) -> HttpResponse {
        if (req.method != "GET") return ok_empty();
        json items = json::array();
        if (++reads <= 5) items.push_back(resource_json(kRootId, "only", "folder"));
        return ok(json{{"items", items}, {"total", 1}});
    };
    const auto plan = plan_of(st, Manifest{{resource("only", "only")}});
    AXIAM_CHECK(planned(plan, "only") == std::string("unchanged ") + kRootId);
    AXIAM_CHECK(reads == 1);
}

}  // namespace
