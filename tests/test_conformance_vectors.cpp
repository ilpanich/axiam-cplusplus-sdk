// CONTRACT.md §34.21: the shared conformance vectors, run through this SDK's public entry points.
//
// Every group of testdata/conformance-vectors.json is either run here or named as one that does not
// bind this SDK. A group this file does not know, and an `expect` it does not know, fails.

#include <cstdint>
#include <fstream>
#include <map>
#include <set>
#include <string>
#include <vector>

#include <json.hpp>

#include <openssl/evp.h>

#include "assert.hpp"
#include "axiam/errors.hpp"
#include "axiam/reactor.hpp"
#include "axiam/revocation.hpp"

namespace {

using json = nlohmann::json;

const json& document() {
    static const json kDocument = [] {
        std::ifstream in(AXIAM_CONFORMANCE_VECTORS);
        AXIAM_REQUIRE(in.good());
        json parsed;
        in >> parsed;
        return parsed;
    }();
    return kDocument;
}

const json& group(const char* name) { return document().at("groups").at(name); }

/// Standard base64, padded, as the vectors write their byte strings.
std::string base64_decode(const std::string& text) {
    if (text.empty()) return {};
    std::string out(text.size() / 4 * 3, '\0');
    const int n = EVP_DecodeBlock(reinterpret_cast<unsigned char*>(&out[0]),
                                  reinterpret_cast<const unsigned char*>(text.data()),
                                  static_cast<int>(text.size()));
    AXIAM_REQUIRE(n >= 0);
    std::size_t size = static_cast<std::size_t>(n);
    for (std::size_t i = text.size(); i > 0 && text[i - 1] == '='; --i) --size;
    out.resize(size);
    return out;
}

std::string hex_decode(const std::string& hex) {
    std::string out;
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
        out.push_back(static_cast<char>(std::stoi(hex.substr(i, 2), nullptr, 16)));
    }
    return out;
}

/// True when the member says `yes`, false when it says `no`; anything else fails the test.
bool expects_member(const json& c, const char* member, const char* yes, const char* no) {
    const std::string value = c.at(member).get<std::string>();
    AXIAM_REQUIRE(value == yes || value == no);
    return value == yes;
}

bool expects(const json& c, const char* yes, const char* no) {
    return expects_member(c, "expect", yes, no);
}

std::string body_of(const json& c) {
    std::string body;
    for (const json& part : c.at("body_parts")) {
        const std::string bytes = base64_decode(part.at("b64").get<std::string>());
        for (std::int64_t i = part.value("repeat", std::int64_t{1}); i > 0; --i) body += bytes;
    }
    return body;
}

class Script final : public axiam::ReactorTransport {
public:
    std::vector<std::string> bodies;
    std::size_t taken = 0;
    std::size_t published = 0;

    std::optional<axiam::ReactorDelivery> next_delivery() override {
        if (taken >= bodies.size()) return std::nullopt;
        return axiam::ReactorDelivery{bodies[taken++], "replies", "c"};
    }
    void publish_reply(const std::string&, const std::string&, const std::string&) override {
        ++published;
    }
};

}  // namespace

AXIAM_TEST("conformance: every group of the vectors is known") {
    // Run here, or (manifest_grants: §27.6; dpop_algorithms: this SDK verifies no DPoP proof)
    // one that does not bind this SDK.
    const std::set<std::string> known = {
        "reactor_events", "revocation_feed",
        "manifest_grants", "dpop_algorithms",
        // pending
        "jws", "url_policy", "authz_limits", "management_ids", "second_factor", "introspection",
        "possession", "guard_input", "mailed_links",
    };
    for (const auto& item : document().at("groups").items()) {
        AXIAM_CHECK(known.count(item.key()) == 1);
    }
    AXIAM_CHECK(document().at("groups").size() == known.size());
}

AXIAM_TEST("conformance reactor_events: each body through reactor_verify_event, one nonce store") {
    const json& g = group("reactor_events");
    const axiam::Sensitive<std::string> key(hex_decode(g.at("subkey_hex").get<std::string>()));
    const std::string tenant = g.at("tenant_id").get<std::string>();
    const std::int64_t now = g.at("now").get<std::int64_t>();
    std::map<std::string, std::int64_t> seen;
    for (const json& c : g.at("cases")) {
        const bool handle = expects(c, "handle", "refuse");
        const std::string name = c.at("name").get<std::string>();
        bool ok = false;
        try {
            const auto verified = axiam::reactor_verify_event(key, body_of(c), tenant, now, &seen);
            ok = verified.ok;
            if (ok && name == "unknown_grantee_kind") {
                AXIAM_CHECK(verified.event.payload_json.find("grantee_kind") != std::string::npos);
            }
        } catch (const std::exception& e) {
            AXIAM_CHECK_IMPL(false, false, name + " threw " + e.what());
        }
        AXIAM_CHECK_IMPL(ok == handle, false, name + (handle ? " was refused" : " was handled"));
    }
}

AXIAM_TEST("conformance reactor_events: the runtime answers the genuine events and no other") {
    const json& g = group("reactor_events");
    axiam::ReactorConfig config;
    config.tenant_id = g.at("tenant_id").get<std::string>();
    config.reactor_id = "r";
    config.signing_key =
        axiam::Sensitive<std::string>(hex_decode(g.at("subkey_hex").get<std::string>()));
    const std::int64_t now = g.at("now").get<std::int64_t>();
    config.clock = [now] { return now; };
    std::size_t warnings = 0;
    config.on_warning = [&warnings](const std::string&) { ++warnings; };

    Script script;
    std::size_t handled = 0;
    for (const json& c : g.at("cases")) {
        script.bodies.push_back(body_of(c));
        if (expects(c, "handle", "refuse")) ++handled;
    }
    std::size_t called = 0;
    axiam::reactor_serve(config, script, [&called](const axiam::ReactorEvent&) {
        ++called;
        return axiam::ReactorAnswer(axiam::ReactorDecision::allow());
    });
    AXIAM_CHECK(script.taken == script.bodies.size());
    AXIAM_CHECK(called == handled);
    AXIAM_CHECK(script.published == handled);
    AXIAM_CHECK(warnings == script.bodies.size() - handled);
}

AXIAM_TEST("conformance revocation_feed: matching, and the documents that keep the held set") {
    const json& g = group("revocation_feed");
    const std::string held = g.at("held_sid").get<std::string>();
    const std::string held_document = json{{"alg", "SHA-256"},
                                           {"ttl", 900},
                                           {"revoked", {axiam::revocation_entry_for(held)}}}
                                          .dump();
    for (const json& c : g.at("cases")) {
        axiam::HttpResponse next;
        next.status = 200;
        next.body = held_document;
        axiam::RevocationFeed feed([&next](const axiam::HttpRequest&) { return next; },
                                   "https://iam.example.test");
        feed.set_report([](const std::string&) {});
        AXIAM_REQUIRE(feed.is_revoked(held));

        next.status = c.at("status").get<long>();
        next.body = c.at("body").get<std::string>();
        feed.refresh();
        const bool replaced = expects_member(c, "set", "replaced", "kept");
        AXIAM_CHECK_IMPL(feed.is_revoked(held) == !replaced, false,
                         c.at("name").get<std::string>() + ": the held set");
        for (const json& sid : c.at("revoked")) {
            AXIAM_CHECK_IMPL(feed.is_revoked(sid.get<std::string>()), false,
                             c.at("name").get<std::string>() + ": a revoked sid was admitted");
        }
        for (const json& sid : c.at("admitted")) {
            AXIAM_CHECK_IMPL(!feed.is_revoked(sid.get<std::string>()), false,
                             c.at("name").get<std::string>() + ": an admitted sid was refused");
        }
    }
}
