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
#include "axiam/authenticator.hpp"
#include "axiam/client.hpp"
#include "axiam/errors.hpp"
#include "axiam/guard.hpp"
#include "axiam/jwks.hpp"
#include "axiam/management.hpp"
#include "axiam/reactor.hpp"
#include "axiam/revocation.hpp"
#include "axiam/ssf.hpp"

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
        "reactor_events", "revocation_feed", "jws", "url_policy", "introspection", "management_ids", "second_factor", "guard_input", "authz_limits",
        "manifest_grants", "dpop_algorithms",
        // pending
        "second_factor", "introspection",
        "possession", "mailed_links",  // no helper here takes a verdict or a link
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
    std::size_t warnings = 0, late = 0;
    // The genuine events allow 500 ms from receipt, which the 1 MiB one outruns under valgrind:
    // an event that is late by that budget was still verified and handled.
    config.on_warning = [&](const std::string& text) {
        ++(text.find("timeout_ms") != std::string::npos ? late : warnings);
    };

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
    AXIAM_CHECK(script.published + late == handled);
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

namespace {

/// A deployment at the vectors' issuer: discovery, the case's JWKS and the case's token as the
/// ID token of a code exchange.
struct Issuer {
    std::string issuer;
    std::string jwks;
    std::string id_token;
    int jwks_fetches = 0;

    axiam::Transport transport() {
        return [this](const axiam::HttpRequest& req) {
            axiam::HttpResponse r;
            r.status = 200;
            if (req.url.find("/.well-known/openid-configuration") != std::string::npos) {
                r.body = json{{"issuer", issuer},
                              {"authorization_endpoint", issuer + "/oauth2/authorize"},
                              {"token_endpoint", issuer + "/oauth2/token"},
                              {"userinfo_endpoint", issuer + "/oauth2/userinfo"},
                              {"jwks_uri", issuer + "/oauth2/jwks"},
                              {"revocation_endpoint", issuer + "/oauth2/revoke"},
                              {"introspection_endpoint", issuer + "/oauth2/introspect"},
                              {"response_types_supported", {"code"}},
                              {"subject_types_supported", {"public"}},
                              {"id_token_signing_alg_values_supported", {"EdDSA", "ES384"}},
                              {"scopes_supported", {"openid"}},
                              {"token_endpoint_auth_methods_supported", {"client_secret_post"}},
                              {"claims_supported", {"sub"}},
                              {"grant_types_supported", {"authorization_code"}}}
                             .dump();
            } else if (req.url.find("jwks") != std::string::npos) {
                ++jwks_fetches;
                r.body = jwks;
            } else if (req.url.find("/oauth2/token") != std::string::npos) {
                r.body = json{{"access_token", "a"},
                              {"token_type", "Bearer"},
                              {"expires_in", 900},
                              {"id_token", id_token}}
                             .dump();
            } else {
                r.status = 404;
            }
            return r;
        };
    }
};

bool accepts_token(const json& g, const json& c, Issuer& server) {
    const std::string kind = c.at("kind").get<std::string>();
    const std::string token = c.at("token").get<std::string>();
    const std::string tenant = g.at("tenant_id").get<std::string>();
    const std::string audience = g.at("audience").at(kind).get<std::string>();
    const std::int64_t now = g.at("now").get<std::int64_t>();
    server.id_token = token;
    try {
        if (kind == "access_token") {
            axiam::JwksVerifier verifier(server.transport(), server.issuer);
            axiam::AuthenticatorOptions options;
            options.expected_issuer = server.issuer;
            options.expected_audience = audience;
            options.now = [now] { return now; };
            (void)axiam::TokenAuthenticator(verifier, tenant, options).authenticate(token);
            return true;
        }
        auto client = axiam::Client::builder()
                          .base_url(server.issuer)
                          .tenant_id(tenant)
                          .oidc_client_id(kind == "set" ? "portal" : audience)
                          .transport(server.transport())
                          .build();
        client._set_wall_clock_test_seam([now] { return now; });
        if (kind == "id_token") {
            axiam::OidcExchangeParams params;
            params.code = "code";
            params.code_verifier = axiam::Sensitive<std::string>("verifier");
            params.redirect_uri = "https://app.example.test/callback";
            params.nonce = g.at("nonce").get<std::string>();
            (void)client.oidc_exchange(params);
        } else if (kind == "logout_token") {
            (void)client.verify_logout_token(token);
        } else {
            AXIAM_REQUIRE(kind == "set");
            axiam::ssf::SsfReceiverConfig config;
            config.issuer = server.issuer;
            config.audience = audience;
            config.keys = axiam::ssf::SsfKeySource::jwks_uri(server.issuer + "/oauth2/jwks");
            axiam::ssf::SsfReceiver receiver(client, config);
            receiver._set_wall_clock_for_testing([now] {
                return std::chrono::system_clock::time_point(std::chrono::seconds(now));
            });
            (void)receiver.verify_set(token);
        }
        return true;
    } catch (const axiam::AxiamError&) {
        return false;
    }
}

}  // namespace

AXIAM_TEST("conformance jws: access, ID, logout and security event tokens") {
    const json& g = group("jws");
    for (const json& c : g.at("cases")) {
        const bool accept = expects(c, "accept", "refuse");
        Issuer server;
        server.issuer = g.at("issuer").get<std::string>();
        server.jwks = c.at("jwks").dump();
        const std::string name = c.at("name").get<std::string>();
        AXIAM_CHECK_IMPL(accepts_token(g, c, server) == accept, false,
                         name + (accept ? " was refused" : " was accepted"));
    }
}

AXIAM_TEST("conformance url_policy: every option that takes an address") {
    const axiam::Transport silent = [](const axiam::HttpRequest&) {
        AXIAM_CHECK(false);  // a refused address is refused before any request
        return axiam::HttpResponse{};
    };
    const auto built = [](const std::function<void()>& build) {
        try {
            build();
            return true;
        } catch (const std::invalid_argument&) {
            return false;
        }
    };
    const auto client = axiam::Client::builder()
                            .base_url("https://iam.example.test")
                            .tenant_slug("acme")
                            .transport(silent)
                            .build();
    for (const json& c : group("url_policy").at("cases")) {
        const bool accept = expects(c, "accept", "refuse");
        const std::string url = c.at("url").get<std::string>();
        const auto check = [&](const char* option, const std::function<void()>& build) {
            AXIAM_CHECK_IMPL(built(build) == accept, false,
                             std::string(option) + " " + url +
                                 (accept ? " was refused" : " was accepted"));
        };
        check("Client base_url", [&] {
            (void)axiam::Client::builder().base_url(url).tenant_slug("acme").transport(silent).build();
        });
        check("JwksVerifier base_url", [&] { axiam::JwksVerifier verifier(silent, url); });
        check("RevocationFeed base_url", [&] { axiam::RevocationFeed feed(silent, url); });
        for (const bool discovery : {false, true}) {
            check(discovery ? "SSF discovery_url" : "SSF jwks_uri", [&] {
                axiam::ssf::SsfReceiverConfig config;
                config.issuer = "https://iam.example.test";
                config.audience = "a";
                config.keys = discovery ? axiam::ssf::SsfKeySource::discovery_url(url)
                                        : axiam::ssf::SsfKeySource::jwks_uri(url);
                axiam::ssf::SsfReceiver receiver(client, config);
            });
        }
    }
}

AXIAM_TEST("conformance url_policy: every endpoint a discovery document names") {
    // An operation whose endpoint is refused fails before any request to it; the issuer's
    // scheme is no part of the check.
    for (const char* refused : {"http://iam.example.test/token", "iam.example.test/token"}) {
        std::vector<std::string> asked;
        const axiam::Transport transport = [&asked, refused](const axiam::HttpRequest& req) {
            asked.push_back(req.url);
            axiam::HttpResponse r;
            r.status = 200;
            r.body = json{{"issuer", "http://iam.example.test"},
                          {"authorization_endpoint", "https://iam.example.test/authorize"},
                          {"token_endpoint", refused},
                          {"permission_endpoint", refused},
                          {"resource_registration_endpoint", refused},
                          {"introspection_endpoint", refused},
                          {"revocation_endpoint", refused},
                          {"jwks_uri", "https://iam.example.test/jwks"}}
                         .dump();
            return r;
        };
        auto client = axiam::Client::builder()
                          .base_url("https://iam.example.test")
                          .tenant_id("11111111-1111-1111-1111-111111111111")
                          .oidc_client_id("portal")
                          .oidc_client_secret("s")
                          .transport(transport)
                          .build();
        axiam::OidcExchangeParams params;
        params.code = "c";
        params.code_verifier = axiam::Sensitive<std::string>("v");
        params.redirect_uri = "https://app.example.test/cb";
        params.nonce = "n";
        const axiam::Sensitive<std::string> token("t");
        AXIAM_REQUIRE_THROWS_AS(client.oidc_exchange(params), axiam::AuthError);
        AXIAM_REQUIRE_THROWS_AS(client.introspect(token), axiam::AuthError);
        AXIAM_REQUIRE_THROWS_AS(client.revoke(token), axiam::AuthError);
        AXIAM_REQUIRE_THROWS_AS(client.uma_discover(), axiam::AuthError);
        for (const std::string& url : asked) {
            AXIAM_CHECK(url.find("https://iam.example.test/.well-known/") == 0);
        }
    }
}

AXIAM_TEST("conformance introspection: cnf, aud and permissions, absent and empty") {
    for (const json& c : group("introspection").at("cases")) {
        const std::string name = c.at("name").get<std::string>();
        const std::string answer = c.at("body").dump();
        auto client =
            axiam::Client::builder()
                .base_url("https://iam.example.test")
                .tenant_id("11111111-1111-1111-1111-111111111111")
                .oidc_client_id("portal")
                .oidc_client_secret("s")
                .transport([&answer](const axiam::HttpRequest& req) {
                    axiam::HttpResponse r;
                    r.status = 200;
                    r.body = req.url.find("/.well-known/") == std::string::npos
                                 ? answer
                                 : json{{"issuer", "https://iam.example.test"},
                                        {"authorization_endpoint", "https://iam.example.test/a"},
                                        {"token_endpoint", "https://iam.example.test/t"},
                                        {"introspection_endpoint", "https://iam.example.test/i"},
                                        {"jwks_uri", "https://iam.example.test/jwks"}}
                                       .dump();
                    return r;
                })
                .build();
        const axiam::IntrospectionResult result =
            client.introspect(axiam::Sensitive<std::string>("t"));

        // What the typed result says, written back in the wire's words.
        json seen = json::object();
        if (result.cnf) {
            seen["cnf"] = json::object();
            if (result.cnf->x5t_s256) seen["cnf"]["x5t#S256"] = *result.cnf->x5t_s256;
            if (result.cnf->jkt) seen["cnf"]["jkt"] = *result.cnf->jkt;
        }
        if (result.audience) seen["aud"] = *result.audience;
        if (result.permissions) {
            seen["permissions"] = json::array();
            for (const auto& p : *result.permissions) {
                seen["permissions"].push_back({{"resource_id", p.resource_id},
                                               {"resource_scopes", p.resource_scopes},
                                               {"exp", p.exp}});
            }
        }
        AXIAM_CHECK_IMPL(seen == c.at("present"), false, name + ": " + seen.dump());
        for (const json& absent : c.at("absent")) {
            AXIAM_CHECK_IMPL(!seen.contains(absent.get<std::string>()), false, name);
        }
    }
}

AXIAM_TEST("conformance management_ids: a path id is a whole UUID, or nothing is sent") {
    std::size_t sent = 0;
    auto client = axiam::Client::builder()
                      .base_url("https://iam.example.test")
                      .tenant_id("11111111-1111-1111-1111-111111111111")
                      .org_id("22222222-2222-2222-2222-222222222222")
                      .transport([&sent](const axiam::HttpRequest& req) {
                          ++sent;
                          axiam::HttpResponse r;
                          r.status = 204;
                          if (req.url.find("/auth/login") != std::string::npos) {
                              r.status = 200;
                              r.body = R"({"session_id":"s","expires_in":900})";
                          }
                          return r;
                      })
                      .build();
    client.login("a", "b");
    for (const json& c : group("management_ids").at("cases")) {
        const bool accept = expects(c, "accept", "refuse");
        const std::string id = c.at("value").get<std::string>();
        const auto check = [&](const char* operation, const std::function<void()>& call) {
            const std::size_t before = sent;
            bool refused = false;
            try {
                call();
            } catch (const std::invalid_argument&) {
                refused = true;
            } catch (const axiam::AxiamError&) {
                // an accepted id may still end in a complaint about the scripted answer
            }
            AXIAM_CHECK_IMPL(refused != accept && (accept || sent == before), false,
                             std::string(operation) + " " + c.at("value").dump());
        };
        check("users.delete", [&] { client.management().users().delete_(id); });
        check("uma_delete_resource", [&] {
            client.uma_delete_resource(axiam::Sensitive<std::string>("pat"), id);
        });
    }
    // The three that are text reach the wire.
    const std::size_t before = sent;
    client.management().users().delete_mfa_method("9f3c2b1a-0d4e-4f5a-8b6c-7d8e9f0a1b2c", "totp");
    client.management().privacy().withdraw_scope_consent("https://app.example.test/client");
    AXIAM_CHECK(sent == before + 2);
}

AXIAM_TEST("conformance second_factor: the refusal that asks for one, and the sign-in stands") {
    for (const json& c : group("second_factor").at("cases")) {
        const std::string name = c.at("name").get<std::string>();
        const std::string expected = c.at("expect").get<std::string>();
        AXIAM_REQUIRE(expected == "SecondFactorRequired" || expected == "AuthzError" ||
                      expected == "AuthError");
        std::vector<std::string> asked;
        auto client = axiam::Client::builder()
                          .base_url("https://iam.example.test")
                          .tenant_slug("acme")
                          .transport([&](const axiam::HttpRequest& req) {
                              asked.push_back(req.url);
                              axiam::HttpResponse r;
                              r.status = 200;
                              if (req.url.find("/auth/login") != std::string::npos) {
                                  r.body = R"({"session_id":"s","expires_in":900})";
                              } else {
                                  r.status = c.at("status").get<long>();
                                  r.body = c.at("body").dump();
                              }
                              return r;
                          })
                          .build();
        client.login("a", "b");
        const std::vector<std::function<void()>> operations = {
            [&] { client.mfa_confirm("123456"); },
            [&] {
                client.webauthn_register_finish(axiam::Sensitive<std::string>("st"), "key",
                                                R"({"id":"a"})");
            },
            [&] {
                client.management().users().reset_mfa("9f3c2b1a-0d4e-4f5a-8b6c-7d8e9f0a1b2c");
            }};
        for (const auto& operation : operations) {
            asked.clear();
            std::string seen = "admitted";
            try {
                operation();
            } catch (const axiam::SecondFactorRequired&) {
                seen = "SecondFactorRequired";
            } catch (const axiam::AuthzError&) {
                seen = "AuthzError";
            } catch (const axiam::AuthError&) {
                seen = "AuthError";
            }
            AXIAM_CHECK_IMPL(seen == expected, false, name + ": " + seen);
            if (c.at("status") == 403) AXIAM_CHECK_IMPL(asked.size() == 1, false, name);
            AXIAM_CHECK_IMPL(client.has_session(), false, name);
        }
    }
}

AXIAM_TEST("conformance guard_input: a guard ends in its documented error, whatever arrives") {
    const json& g = group("jws");
    Issuer server;
    server.issuer = g.at("issuer").get<std::string>();
    server.jwks = g.at("cases").at(0).at("jwks").dump();
    axiam::JwksVerifier verifier(server.transport(), server.issuer);
    axiam::AuthenticatorOptions options;
    options.expected_issuer = server.issuer;
    options.expected_audience = g.at("audience").at("access_token").get<std::string>();
    const axiam::TokenAuthenticator authenticator(verifier, g.at("tenant_id").get<std::string>(),
                                                  options);
    auto client = axiam::Client::builder()
                      .base_url("https://iam.example.test")
                      .tenant_slug("acme")
                      .transport([](const axiam::HttpRequest&) {
                          AXIAM_CHECK(false);  // refused before any request
                          return axiam::HttpResponse{};
                      })
                      .build();
    for (const json& c : group("guard_input").at("cases")) {
        const std::string name = c.at("name").get<std::string>();
        const std::string where = c.at("where").get<std::string>();
        const std::string value = base64_decode(c.at("value_b64").get<std::string>());
        AXIAM_REQUIRE(where == "bearer_token" || where == "session_cookie" ||
                      where == "resource_id");
        int status = 200;
        try {
            if (where == "resource_id") {
                const axiam::AxiamUser user{"22222222-2222-4222-8222-222222222222",
                                            "11111111-1111-4111-8111-111111111111",
                                            {}};
                axiam::require_access(client, user, "read", value);
            } else if (where == "bearer_token") {
                (void)authenticator.authenticate(value);
            } else {
                const auto token = axiam::TokenAuthenticator::token_from_cookie_header(
                    "axiam_access=" + value, "GET", "");
                (void)axiam::require_auth(token ? authenticator.try_authenticate(*token)
                                                : std::nullopt);
            }
        } catch (const axiam::AuthError&) {
            status = 401;
        } catch (const std::invalid_argument&) {
            status = 400;
        } catch (const std::exception& e) {
            AXIAM_CHECK_IMPL(false, false, name + " escaped: " + e.what());
        }
        AXIAM_CHECK_IMPL(status == c.at("status").get<int>(), false,
                         name + ": " + std::to_string(status));
    }
}

AXIAM_TEST("conformance authz_limits: nothing above the server's limits is sent") {
    const json& g = group("authz_limits");
    std::size_t requests = 0, items = 0;
    auto client = axiam::Client::builder()
                      .base_url("https://iam.example.test")
                      .tenant_slug("acme")
                      .transport([&](const axiam::HttpRequest& req) {
                          ++requests;
                          const json body = json::parse(req.body);
                          json answer = {{"allowed", true}};
                          if (body.contains("checks")) {
                              items = body.at("checks").size();
                              answer = {{"results", json(items, answer)}};
                          }
                          axiam::HttpResponse r;
                          r.status = 200;
                          r.body = answer.dump();
                          return r;
                      })
                      .build();
    const auto refused = [&](const std::function<void()>& call) {
        const std::size_t before = requests;
        try {
            call();
        } catch (const axiam::NetworkError&) {
            return requests == before;
        }
        return false;
    };
    // This SDK refuses a long list, so the `without_split` column is the one that binds it.
    for (const json& c : g.at("batches")) {
        const std::size_t count = c.at("items").get<std::size_t>();
        const std::vector<axiam::AccessCheck> checks(count,
                                                     {"read", "r", std::nullopt, std::nullopt});
        if (expects_member(c, "without_split", "accept", "refuse")) {
            AXIAM_CHECK(client.batch_check(checks).size() == count && items == count);
        } else {
            AXIAM_CHECK(refused([&] { client.batch_check(checks); }));
        }
    }
    for (const json& c : g.at("cases")) {
        const std::string value = c.at("value").get<std::string>();
        AXIAM_CHECK(value.size() == c.at("utf8_bytes").get<std::size_t>());
        const std::vector<std::function<void()>> calls = {
            [&] { client.check_access(value, "r"); },
            [&] { client.check_access("read", "r", value); },
            [&] { client.batch_check({{value, "r", std::nullopt, std::nullopt}}); },
            [&] { client.batch_check({{"read", "r", value, std::nullopt}}); }};
        for (const auto& call : calls) {
            const std::size_t before = requests;
            if (expects(c, "accept", "refuse")) {
                call();
                AXIAM_CHECK(requests == before + 1);
            } else {
                AXIAM_CHECK_IMPL(refused(call), false, c.at("name").get<std::string>());
            }
        }
    }
}
