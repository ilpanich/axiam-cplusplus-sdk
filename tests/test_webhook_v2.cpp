// CONTRACT §13 (contract 1.75): the v2 webhook signature, driven by the shared
// cross-SDK vectors in testdata/webhook-signature-vectors.json.
#include <nlohmann/json.hpp>

#include <fstream>
#include <string>

#include "assert.hpp"
#include "axiam/webhook.hpp"

using namespace axiam;
namespace wh = axiam::webhook;
using Json = nlohmann::json;

namespace {

const Json& vectors() {
    static const Json parsed = [] {
        std::ifstream file(AXIAM_WEBHOOK_VECTORS);
        return Json::parse(file);
    }();
    return parsed;
}

Json case_named(const std::string& name) {
    for (const Json& c : vectors().at("cases")) {
        if (c.at("name") == name) return c;
    }
    throw std::runtime_error("no vector named " + name);
}

std::string unhex(const std::string& hex) {
    std::string out;
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
        out.push_back(static_cast<char>(std::stoi(hex.substr(i, 2), nullptr, 16)));
    }
    return out;
}

wh::Options options_of(const Json& c) {
    wh::Options o;
    const std::int64_t now = c.at("now").get<std::int64_t>();
    o.now = [now] { return now; };
    o.tolerance = std::chrono::seconds(vectors().at("tolerance_secs").get<int>());
    if (c.at("delivery_header").is_string()) o.delivery_id = c.at("delivery_header");
    if (c.at("event_header").is_string()) o.event_type = c.at("event_header");
    o.require_v2 = c.at("require_v2").get<bool>();
    return o;
}

void run_case(const Json& c) {
    const std::string name = c.at("name");
    const std::string body = unhex(c.at("body_hex"));
    const wh::Options o = options_of(c);
    const wh::Result r = wh::verify(Sensitive<std::string>(c.at("secret").get<std::string>()),
                                    c.at("signature_header").get<std::string>(), body, o);
    if (c.at("expect") != "accept") {
        if (r.ok) std::cerr << "accepted: " << name << std::endl;
        AXIAM_CHECK_FALSE(r.ok);
        AXIAM_CHECK(r.event.delivery_id.empty());
        AXIAM_CHECK(r.event.event_type.empty());
        AXIAM_CHECK(r.event.signature_version == wh::SignatureVersion::kNone);
        return;
    }
    const bool v2 = c.at("signed_by") == "v2";
    if (!r.ok) std::cerr << "refused: " << name << std::endl;
    AXIAM_REQUIRE(r.ok);
    AXIAM_CHECK(r.event.signature_version ==
                (v2 ? wh::SignatureVersion::kV2 : wh::SignatureVersion::kV1));
    AXIAM_CHECK(r.event.timestamp == 1785700000);
    AXIAM_CHECK(r.event.body == body);
    if (v2) {
        AXIAM_CHECK(r.event.delivery_id == o.delivery_id);
        AXIAM_CHECK(r.event.event_type == o.event_type);
    } else {
        AXIAM_CHECK(r.event.delivery_id.empty());
        const Json parsed = Json::parse(body, nullptr, false);
        const bool has_event = parsed.is_object() && parsed.contains("event");
        AXIAM_CHECK(r.event.event_type ==
                    (has_event ? parsed.at("event").get<std::string>() : std::string()));
    }
}

wh::Result verify_mixed(const std::string& header, const std::string& delivery,
                        const std::string& event) {
    const Json c = case_named("mixed");
    wh::Options o = options_of(c);
    o.delivery_id = delivery;
    o.event_type = event;
    return wh::verify(Sensitive<std::string>(c.at("secret").get<std::string>()),
                      header.empty() ? c.at("signature_header").get<std::string>() : header,
                      unhex(c.at("body_hex")), o);
}

const char* kDelivery = "0197f3a0-0000-7000-8000-000000000001";

}  // namespace

AXIAM_TEST("webhook v2: v2_only") { run_case(case_named("v2_only")); }
AXIAM_TEST("webhook v2: delivery_id_changed") { run_case(case_named("delivery_id_changed")); }
AXIAM_TEST("webhook v2: wrong_v2_good_v1") { run_case(case_named("wrong_v2_good_v1")); }

AXIAM_TEST("webhook v2: every shared vector") {
    AXIAM_REQUIRE(vectors().at("cases").size() == 40);
    for (const Json& c : vectors().at("cases")) run_case(c);
}

AXIAM_TEST("webhook v2: delivery values outside the limits are refused") {
    for (const std::string& bad :
         {std::string("a b"), std::string("a\x7f"), std::string("a\x80"), std::string(129, 'a'),
          std::string("a\0b", 3)}) {
        AXIAM_CHECK(verify_mixed("", bad, "user.created").error ==
                    wh::VerifyError::kMalformedHeader);
    }
    for (const std::string& bad : {std::string("a\tb"), std::string(256, 'a')}) {
        AXIAM_CHECK(verify_mixed("", kDelivery, bad).error == wh::VerifyError::kMalformedHeader);
    }
    // At the limits the values are signable, so only the MAC refuses them.
    AXIAM_CHECK(verify_mixed("", std::string(128, 'a'), std::string(255, 'a')).error ==
                wh::VerifyError::kSignatureMismatch);
}

AXIAM_TEST("webhook v2: candidates, empty values and require_v2") {
    const std::string good = case_named("mixed").at("signature_header");
    const std::string v2 = good.substr(good.find("v2="));
    const std::string t = "t=1785700000,";
    AXIAM_CHECK(verify_mixed(t + "v2=zz,v2=" + std::string(128, '0') + "," + v2, kDelivery,
                             "user.created")
                    .ok);
    AXIAM_CHECK(verify_mixed(t + "v2=" + std::string(64, '0'), kDelivery, "user.created").error ==
                wh::VerifyError::kSignatureMismatch);
    AXIAM_CHECK(verify_mixed(t + "v2=", kDelivery, "user.created").error ==
                wh::VerifyError::kSignatureMismatch);
    // Only a v2, and nothing to check it with.
    AXIAM_CHECK(verify_mixed(t + v2, "", "").error == wh::VerifyError::kMissingSignature);
}
