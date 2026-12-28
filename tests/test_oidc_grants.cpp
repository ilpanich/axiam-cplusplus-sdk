// CONTRACT.md §12.7 (logout), §14 (RFC 8628 device grant), §15 (RFC 8693 token
// exchange), and §12.1's §9-conformant single-flight for `oidc_refresh`.
//
// §14.2 is titled "the part implementations get wrong", and its four rules are
// all about the SHAPE OF THE POLLING LOOP rather than about parsing: whether
// `slow_down` sticks, where the initial interval comes from, whether the two
// refusals stay distinguishable, and whether the deadline is honoured. None of
// that is observable from a return value, so the assertions here read the
// recorded sleeps and count requests.
//
// §15 is a list of things an SDK must NOT helpfully do, so every one of its
// tests asserts an ABSENCE: no retry, no rewritten request, no auto-narrowed
// scope, no refresh token, no adopted session.
//
// §12.7's two halves sit on opposite sides of the flow. `logout_url` is a URL
// builder whose tests are about what it refuses to invent. `verify_logout_token`
// is the half carrying security weight: its input arrives unsolicited, from the
// network, and instructs the RP to terminate a session — so the two tests that
// matter most are the two an implementer is most likely to skip.

#include <cctype>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

#include "assert.hpp"
#include "axiam/authenticator.hpp"
#include "axiam/client.hpp"
#include "client_impl.hpp"
#include "fake_transport.hpp"
#include "test_key.hpp"

namespace {

const char* kTenantUuid = "22222222-2222-2222-2222-222222222222";
const char* kClientId = "example-rp";
const char* kClientSecret = "example-secret";
const char* kIssuer = "https://issuer.test";

const char* kDiscovery = R"({
  "issuer":"https://issuer.test",
  "authorization_endpoint":"https://iam.example.com/oauth2/authorize",
  "token_endpoint":"https://iam.example.com/oauth2/token",
  "jwks_uri":"https://iam.example.com/oauth2/jwks",
  "end_session_endpoint":"https://iam.example.com/oauth2/end_session",
  "device_authorization_endpoint":"https://iam.example.com/oauth2/device_authorization"
})";

struct Replies {
    std::vector<std::pair<long, std::string>> token_script;
    std::size_t token_calls = 0;
    std::size_t device_calls = 0;
    long device_status = 200;
    // `Retry-After` set on every 429 the token script answers (contract 1.64, §14.6).
    std::string retry_after_429;
    // `Retry-After` set on every 5xx the token script answers (C164-36).
    std::string retry_after_5xx;
    std::string device_body = "{}";
    std::string jwks_body = R"({"keys":[]})";
    // Widen the coalescing window for the §9 single-flight tests, exactly as the
    // §9 cookie-refresh test does — without it the leader can finish before a
    // follower arrives and the test would pass for the wrong reason.
    std::chrono::milliseconds token_delay{0};
    // The same window, made deterministic. A fixed delay is a bet that every
    // follower gets scheduled within it, and under valgrind — one core, every
    // thread slowed — that bet loses: the leader finishes first and the test
    // fails for a reason that has nothing to do with the guard.
    //
    // So the leader also waits for `gate_expect` callers to have ENTERED the
    // operation, which each worker signals by bumping `gate_arrived` on its way
    // in. If the guard works, followers park and never reach here; if it were
    // broken they would arrive here too, and `token_calls` would say so. Either
    // way nothing deadlocks: a late arrival finds the count already satisfied.
    std::atomic<int> gate_arrived{0};
    int gate_expect = 0;
    std::mutex mtx;
    // When set, answers every token request from the request itself, so a test can
    // tell WHICH call each caller's outcome came from (concurrent calls reach the
    // router in no fixed order).
    std::function<std::pair<long, std::string>(const axiam::HttpRequest&)> token_by_request;
    // Holds every token request on the transport until `wire_expect` of them are
    // there at once (bounded), so a test can prove flights of different keys run
    // concurrently rather than one after another.
    std::atomic<int> wire_started{0};
    int wire_expect = 0;
    std::atomic<bool> wire_timed_out{false};
};

axiam::Transport routed(std::shared_ptr<axtest::FakeState> st, std::shared_ptr<Replies> r) {
    st->router = [r](const axiam::HttpRequest& req, axtest::FakeState&) -> axiam::HttpResponse {
        const std::string& url = req.url;
        auto reply = [r](long status, const std::string& body) {
            axiam::HttpResponse resp;
            if (status == 0) {
                resp.transport_error = "connection refused";
                return resp;
            }
            resp.status = status;
            resp.body = body;
            if (status == 429 && !r->retry_after_429.empty()) {
                resp.headers["Retry-After"] = r->retry_after_429;
            }
            if (status >= 500 && !r->retry_after_5xx.empty()) {
                resp.headers["Retry-After"] = r->retry_after_5xx;
            }
            return resp;
        };
        if (url.find("openid-configuration") != std::string::npos) return reply(200, kDiscovery);
        if (url.find("/oauth2/jwks") != std::string::npos) return reply(200, r->jwks_body);
        if (url.find("/oauth2/device_authorization") != std::string::npos) {
            std::lock_guard<std::mutex> lock(r->mtx);
            ++r->device_calls;
            return reply(r->device_status, r->device_body);
        }
        if (url.find("/oauth2/token") != std::string::npos) {
            std::size_t i;
            std::chrono::milliseconds delay;
            int expect;
            {
                std::lock_guard<std::mutex> lock(r->mtx);
                i = r->token_calls++;
                delay = r->token_delay;
                expect = r->gate_expect;
            }
            if (r->wire_expect > 0) {
                r->wire_started.fetch_add(1, std::memory_order_acq_rel);
                const auto limit = std::chrono::steady_clock::now() + std::chrono::seconds(10);
                while (r->wire_started.load(std::memory_order_acquire) < r->wire_expect) {
                    if (std::chrono::steady_clock::now() >= limit) {
                        r->wire_timed_out = true;
                        break;
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                }
            }
            if (expect > 0) {
                // Bounded, so a genuine regression fails the assertion rather
                // than hanging the suite until the job times out.
                const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
                while (r->gate_arrived.load(std::memory_order_acquire) < expect &&
                       std::chrono::steady_clock::now() < deadline) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                }
            }
            if (delay.count() > 0) std::this_thread::sleep_for(delay);
            std::lock_guard<std::mutex> lock(r->mtx);
            if (r->token_by_request) {
                const auto answer = r->token_by_request(req);
                return reply(answer.first, answer.second);
            }
            if (r->token_script.empty()) return reply(200, "{}");
            const auto& answer = r->token_script[std::min(i, r->token_script.size() - 1)];
            return reply(answer.first, answer.second);
        }
        return reply(404, "{}");
    };
    return axtest::make_fake(std::move(st));
}

struct Fixture {
    std::shared_ptr<axtest::FakeState> st = std::make_shared<axtest::FakeState>();
    std::shared_ptr<Replies> replies = std::make_shared<Replies>();
    /// Recorded waits, so §14.2's intervals become assertable and a 600-second
    /// grant runs in microseconds.
    std::shared_ptr<std::vector<std::chrono::milliseconds>> sleeps =
        std::make_shared<std::vector<std::chrono::milliseconds>>();
};

axiam::Client make_client(Fixture& f, const char* secret = kClientSecret,
                          bool tenant_uuid = true, const char* tenant_value = kTenantUuid) {
    auto builder = axiam::Client::builder()
                       .base_url("https://iam.example.com")
                       .tenant_slug("acme")
                       .oidc_client_id(kClientId)
                       .transport(routed(f.st, f.replies));
    if (tenant_uuid) builder.tenant_id(tenant_value);
    if (secret != nullptr) builder.oidc_client_secret(secret);
    auto client = builder.build();
    auto sleeps = f.sleeps;
    client._set_retry_test_seams([] { return 0.5; },
                                 [sleeps](std::chrono::milliseconds d) { sleeps->push_back(d); });
    return client;
}

axtest::RecordedReq last_request(axtest::FakeState& st, const std::string& needle) {
    std::lock_guard<std::mutex> lock(st.mtx);
    for (auto it = st.requests.rbegin(); it != st.requests.rend(); ++it) {
        if (it->url.find(needle) != std::string::npos) return *it;
    }
    return {};
}

bool body_has_field(axtest::FakeState& st, const std::string& needle, const std::string& field) {
    const auto req = last_request(st, needle);
    const std::string prefix = field + "=";
    if (req.body.rfind(prefix, 0) == 0) return true;
    return req.body.find("&" + prefix) != std::string::npos;
}

std::int64_t now() { return static_cast<std::int64_t>(std::time(nullptr)); }

std::string device_body(const std::string& interval_json, std::int64_t expires) {
    return R"({"device_code":"the-device-code","user_code":"WDJB-MJHT",)"
           R"("verification_uri":"https://id.test/device","expires_in":)" +
           std::to_string(expires) + interval_json + "}";
}

const char* kSuccessTokens =
    R"({"access_token":"the-access-token","token_type":"Bearer","expires_in":900})";

}  // namespace

// ---------------------------------------------------------------------------
// §14.1 device_authorize
// ---------------------------------------------------------------------------

AXIAM_TEST("§14.1 device_authorize works from a public client, with no secret field") {
    Fixture f;
    f.replies->device_body = device_body(R"(,"interval":3)", 600);
    // A PUBLIC client. §14.1 forbids refusing to call this from one, because a
    // device that cannot show a browser also cannot hold a secret.
    auto client = make_client(f, /*secret=*/nullptr);
    const auto a = client.device_authorize();

    AXIAM_REQUIRE(a.user_code == "WDJB-MJHT");
    AXIAM_REQUIRE(a.interval == 3);
    AXIAM_REQUIRE_FALSE(body_has_field(*f.st, "/oauth2/device_authorization", "client_secret"));
    AXIAM_REQUIRE(body_has_field(*f.st, "/oauth2/device_authorization", "client_id"));
    // §14.3: surfaced when present, and NOT concatenated when absent — its
    // format is the server's to choose.
    AXIAM_REQUIRE_FALSE(a.verification_uri_complete.has_value());
}

// ---------------------------------------------------------------------------
// §14.1 rule 2 (contract 1.62): the device grant authenticates its client.
// 1.60 said "SDKs MUST NOT send client_secret on it"; that sentence is replaced.
// ---------------------------------------------------------------------------

namespace {

bool has_header(const axtest::RecordedReq& req, const std::string& name) {
    for (const auto& h : req.headers) {
        std::string lower = h.first;
        for (auto& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (lower == name) return true;
    }
    return false;
}

/// Every token-endpoint request this fixture recorded, oldest first.
std::vector<axtest::RecordedReq> token_requests(axtest::FakeState& st) {
    std::lock_guard<std::mutex> lock(st.mtx);
    std::vector<axtest::RecordedReq> out;
    for (const auto& r : st.requests) {
        if (r.url.find("/oauth2/token") != std::string::npos) out.push_back(r);
    }
    return out;
}

bool body_field_is(const axtest::RecordedReq& req, const std::string& field, const std::string& value) {
    const std::string pair = field + "=" + value;
    return req.body == pair || req.body.rfind(pair + "&", 0) == 0 ||
           req.body.find("&" + pair + "&") != std::string::npos ||
           (req.body.size() > pair.size() &&
            req.body.compare(req.body.size() - pair.size() - 1, pair.size() + 1, "&" + pair) == 0);
}

}  // namespace

AXIAM_TEST("§14.1 rule 2 (1.62): a client configured with a secret sends it, in the form body, at device_authorize and at every poll -- and no Authorization header at either") {
    // The SDK has no notion of the client's registration: client_secret_post and
    // client_secret_basic both come out as this one request (§12.1 rule 3), so a single
    // configured client covers "whichever of the two it is registered for".
    Fixture f;
    f.replies->device_body = device_body(R"(,"interval":1)", 600);
    f.replies->token_script = {{400, R"({"error":"authorization_pending"})"},
                               {400, R"({"error":"authorization_pending"})"},
                               {200, kSuccessTokens}};
    auto client = make_client(f);  // kClientId + kClientSecret

    client.device_login(nullptr);

    const auto authorize = last_request(*f.st, "/oauth2/device_authorization");
    AXIAM_REQUIRE(body_field_is(authorize, "client_id", kClientId));
    AXIAM_REQUIRE(body_field_is(authorize, "client_secret", kClientSecret));
    AXIAM_REQUIRE_FALSE(has_header(authorize, "authorization"));
    AXIAM_REQUIRE(authorize.headers.at("Content-Type") == "application/x-www-form-urlencoded");

    const auto polls = token_requests(*f.st);
    AXIAM_REQUIRE(polls.size() == 3);
    for (const auto& poll : polls) {
        AXIAM_REQUIRE(poll.body.find("grant_type=") != std::string::npos);
        AXIAM_REQUIRE(poll.body.find("device_code") != std::string::npos);
        AXIAM_REQUIRE(body_field_is(poll, "device_code", "the-device-code"));
        AXIAM_REQUIRE(body_field_is(poll, "client_id", kClientId));  // §14.1 rule 3: every poll
        AXIAM_REQUIRE(body_field_is(poll, "client_secret", kClientSecret));
        AXIAM_REQUIRE_FALSE(has_header(poll, "authorization"));
        AXIAM_REQUIRE(poll.body.find("client_assertion") == std::string::npos);
    }
}

AXIAM_TEST("§14.1 rule 2 (1.62): a public client sends no credential at either endpoint, and is not refused client-side") {
    Fixture f;
    f.replies->device_body = device_body(R"(,"interval":1)", 600);
    f.replies->token_script = {{400, R"({"error":"authorization_pending"})"}, {200, kSuccessTokens}};
    auto client = make_client(f, /*secret=*/nullptr);

    const auto set = client.device_login(nullptr);
    AXIAM_REQUIRE(axiam::detail::reveal(set.access_token) == "the-access-token");

    auto requests = std::vector<axtest::RecordedReq>{last_request(*f.st, "/oauth2/device_authorization")};
    for (const auto& r : token_requests(*f.st)) requests.push_back(r);
    AXIAM_REQUIRE(requests.size() == 3);
    for (const auto& r : requests) {
        AXIAM_REQUIRE(body_field_is(r, "client_id", kClientId));
        AXIAM_REQUIRE(r.body.find("client_secret") == std::string::npos);
        AXIAM_REQUIRE(r.body.find("client_assertion") == std::string::npos);
        AXIAM_REQUIRE_FALSE(has_header(r, "authorization"));
    }
}

AXIAM_TEST("§14.1 rule 2 (1.62): the credential is only ever the caller's own -- none is borrowed, and the secret is not in the request URL") {
    Fixture f;
    f.replies->device_body = device_body(R"(,"interval":1)", 600);
    auto client = make_client(f);
    client.device_authorize();
    const auto authorize = last_request(*f.st, "/oauth2/device_authorization");
    // tenant_id is a QUERY parameter and the secret never is (§12.1 rules).
    AXIAM_REQUIRE(authorize.url.find("tenant_id=") != std::string::npos);
    AXIAM_REQUIRE(authorize.url.find(kClientSecret) == std::string::npos);
    AXIAM_REQUIRE(authorize.body.find("tenant_id") == std::string::npos);
}

AXIAM_TEST("§14.1 rule 4 (1.62): a 401 invalid_client from device_authorize is an OAuthProtocolError, sent once, never retried") {
    Fixture f;
    f.replies->device_status = 401;
    f.replies->device_body = R"({"error":"invalid_client","error_description":"client authentication failed"})";
    auto client = make_client(f);
    try {
        client.device_authorize();
        AXIAM_REQUIRE(false);
    } catch (const axiam::OAuthProtocolError& e) {
        AXIAM_REQUIRE(e.error_code() == "invalid_client");
    }
    AXIAM_REQUIRE(f.replies->device_calls == 1);
    AXIAM_REQUIRE(f.replies->token_calls == 0);
}

AXIAM_TEST("§14.2 rule 5 (1.62): a 401 invalid_client from the poll is an OAuthProtocolError, terminal: one request, no retry, no refresh") {
    for (const char* mode : {"device_poll", "device_login"}) {
        Fixture f;
        f.replies->device_body = device_body(R"(,"interval":1)", 600);
        f.replies->token_script = {{401, R"({"error":"invalid_client"})"}, {200, kSuccessTokens}};
        auto client = make_client(f);
        try {
            if (std::string(mode) == "device_poll") {
                client.device_poll(axiam::Sensitive<std::string>("dc"));
            } else {
                client.device_login(nullptr);
            }
            AXIAM_REQUIRE(false);
        } catch (const axiam::OAuthProtocolError& e) {
            AXIAM_REQUIRE(e.error_code() == "invalid_client");
        }
        // Exactly one poll: not retried inside it (§16 retries 5xx and transport failures,
        // not a 401) and not repeated by the device_login loop (terminal).
        AXIAM_REQUIRE(f.replies->token_calls == 1);
        // It does not enter a §9 refresh: every token request is the device-code grant.
        for (const auto& r : token_requests(*f.st)) {
            AXIAM_REQUIRE(r.body.find("grant_type=refresh_token") == std::string::npos);
        }
        AXIAM_REQUIRE_FALSE(client.has_session());
    }
}

AXIAM_TEST("§14.2 rule 8 (1.62): a DPoP-bound grant's response is surfaced as the server says -- token_type DPoP, never assumed Bearer") {
    // This SDK generates no DPoP proofs (§21.7.3 declined), so it cannot drive a bound client:
    // the server refuses such a poll `401 invalid_client` (rule 5, tested above). What it does
    // owe is reading `token_type` from the response.
    Fixture f;
    f.replies->token_script = {{200, R"({"access_token":"bound","token_type":"DPoP","expires_in":900})"}};
    auto client = make_client(f);
    const auto set = client.device_poll(axiam::Sensitive<std::string>("dc"));
    AXIAM_REQUIRE(set.token_type == "DPoP");
    AXIAM_REQUIRE(axiam::detail::reveal(set.access_token) == "bound");
}

AXIAM_TEST("§14.2 rule 2 an omitted interval defaults to five seconds") {
    // The initial interval comes from the RESPONSE, and RFC 8628 §3.2's default
    // is 5 s. No SDK may hard-code a faster floor.
    Fixture f;
    f.replies->device_body = device_body("", 600);
    auto client = make_client(f);
    AXIAM_REQUIRE(client.device_authorize().interval == axiam::kDeviceDefaultIntervalSeconds);
}

// ---------------------------------------------------------------------------
// §14.2 polling
// ---------------------------------------------------------------------------

AXIAM_TEST("§14.2 rule 3 the two refusals stay distinct") {
    // `access_denied` means a human said no; `expired_token` means nobody
    // answered. Collapsing them loses the only information the device can act on
    // — retry versus stop asking.
    for (const char* code : {"access_denied", "expired_token", "invalid_grant"}) {
        Fixture f;
        f.replies->token_script = {{400, std::string(R"({"error":")") + code + "\"}"}};
        auto client = make_client(f);
        try {
            client.device_poll(axiam::Sensitive<std::string>("dc"));
            AXIAM_REQUIRE(false);
        } catch (const axiam::OAuthProtocolError& e) {
            // §14.2 rule 5: all five arrive as 400, which §2 would map to a
            // generic error. Dispatch is on the `error` field, and it survives.
            AXIAM_REQUIRE(e.error_code() == code);
        }
    }
}

AXIAM_TEST("§14.3 rule 2 device_login surfaces the codes before the first poll") {
    Fixture f;
    f.replies->device_body = device_body(R"(,"interval":1)", 600);
    f.replies->token_script = {{400, R"({"error":"authorization_pending"})"},
                               {200, kSuccessTokens}};
    auto client = make_client(f);

    std::string seen_code;
    std::size_t polls_when_called = 999;
    int display_calls = 0;
    const auto set = client.device_login([&](const axiam::DeviceAuthorization& a) {
        ++display_calls;
        seen_code = a.user_code;
        std::lock_guard<std::mutex> lock(f.replies->mtx);
        polls_when_called = f.replies->token_calls;
    });

    // Ordering, not just presence. A device must be able to display the codes,
    // and the SDK must not begin polling before the caller has had the chance.
    AXIAM_REQUIRE(display_calls == 1);
    AXIAM_REQUIRE(polls_when_called == 0);
    AXIAM_REQUIRE(seen_code == "WDJB-MJHT");
    // `authorization_pending` LOOPS rather than raising.
    AXIAM_REQUIRE(f.replies->token_calls == 2);
    AXIAM_REQUIRE(axiam::detail::reveal(set.access_token) == "the-access-token");
    // §14.3 rule 4: the token set is returned, NOT adopted.
    AXIAM_REQUIRE_FALSE(client.has_session());
}

AXIAM_TEST("§14.2 rule 1 slow_down raises the interval permanently") {
    // The interval starts at 1 s; the first poll is told to slow down, which
    // must take it to 6 s and KEEP it there. An SDK that backed off for one
    // round and returned to 1 s would show a 1000 ms third sleep here — and in
    // production would be told to slow down again, forever.
    Fixture f;
    f.replies->device_body = device_body(R"(,"interval":1)", 600);
    f.replies->token_script = {{400, R"({"error":"slow_down"})"},
                               {400, R"({"error":"authorization_pending"})"},
                               {200, kSuccessTokens}};
    auto client = make_client(f);
    client.device_login(nullptr);

    AXIAM_REQUIRE(f.sleeps->size() == 3);
    AXIAM_REQUIRE((*f.sleeps)[0] == std::chrono::milliseconds(1000));
    // +5 s, cumulative, applied to the CURRENT interval...
    AXIAM_REQUIRE((*f.sleeps)[1] == std::chrono::milliseconds(6000));
    // ...and it persists across the subsequent poll — never reset.
    AXIAM_REQUIRE((*f.sleeps)[2] == std::chrono::milliseconds(6000));
}

AXIAM_TEST("§14.2 rule 9 (1.64): a 429 rate_limit_exceeded on a poll is waited out -- the loop waits Retry-After, polls again and completes, the interval unchanged") {
    // Interval 2 s, Retry-After 9 s. One 429, then the tokens. The wait after the 429 is the
    // Retry-After (a minimum, and it counts as the one interval), the poll after it is back at
    // the 2 s the loop held -- not 7 s (+5), which is what reading the 429 as slow_down gives.
    Fixture f;
    f.replies->device_body = device_body(R"(,"interval":2)", 600);
    f.replies->retry_after_429 = "9";
    // Two 429s through the loop. This case does not by itself prove the 429 is not retried inside
    // the poll (section 16 also floors at Retry-After, so the calls and sleeps would match);
    // that guard is the single-poll case below, which sees exactly one request (C164-33).
    f.replies->token_script = {{429, R"({"error":"rate_limit_exceeded"})"},
                               {429, R"({"error":"rate_limit_exceeded"})"},
                               {200, kSuccessTokens}};
    auto client = make_client(f);
    const auto set = client.device_login(nullptr);

    AXIAM_REQUIRE(axiam::detail::reveal(set.access_token) == "the-access-token");
    // One request per loop round: the 429 is not retried inside the poll and is not terminal.
    AXIAM_REQUIRE(f.replies->token_calls == 3);
    AXIAM_REQUIRE(f.sleeps->size() == 3);
    AXIAM_REQUIRE((*f.sleeps)[0] == std::chrono::milliseconds(2000));
    AXIAM_REQUIRE((*f.sleeps)[1] >= std::chrono::milliseconds(9000));  // Retry-After, a minimum
    AXIAM_REQUIRE((*f.sleeps)[2] >= std::chrono::milliseconds(9000));
}

AXIAM_TEST("§14.2 rule 9 (1.64): a single device_poll answered 429 raises after exactly one request, carrying Retry-After") {
    Fixture f;
    f.replies->device_body = device_body(R"(,"interval":2)", 600);
    f.replies->retry_after_429 = "9";
    f.replies->token_script = {{429, R"({"error":"rate_limit_exceeded"})"}, {200, kSuccessTokens}};
    auto client = make_client(f);
    try {
        client.device_poll(axiam::Sensitive<std::string>("dc"));
        AXIAM_REQUIRE(false);
    } catch (const axiam::OAuthProtocolError& e) {
        AXIAM_REQUIRE(e.error_code() == "rate_limit_exceeded");
        AXIAM_REQUIRE(e.retry_after() == std::optional<std::chrono::milliseconds>(std::chrono::milliseconds(9000)));
    }
    AXIAM_REQUIRE(f.replies->token_calls == 1);
}

AXIAM_TEST("§14.2 rule 6 / §16.2 (1.64 amended, C164-35): the device poll is §16-retried inside the attempt on a 5xx -- three requests, a 429 is not") {
    const std::string body500 = R"({"error":"server_error","error_description":"db"})";

    // Two 500s then 200 (the attempt cap of section 16.1 is 3 in total): a single device_poll
    // makes three requests and returns the token set.
    {
        Fixture f;
        f.replies->device_body = device_body(R"(,"interval":5)", 600);
        f.replies->token_script = {{500, body500}, {500, body500}, {200, kSuccessTokens}};
        auto client = make_client(f);
        const auto set = client.device_poll(axiam::Sensitive<std::string>("dc"));
        AXIAM_REQUIRE(axiam::detail::reveal(set.access_token) == "the-access-token");
        AXIAM_REQUIRE(f.replies->token_calls == 3);
    }
    // device_login completes within ONE interval with those three requests: the only loop wait
    // is the 5 s interval, the other two are section 16 backoffs.
    {
        Fixture f;
        f.replies->device_body = device_body(R"(,"interval":5)", 600);
        f.replies->token_script = {{500, body500}, {500, body500}, {200, kSuccessTokens}};
        auto client = make_client(f);
        client.device_login(nullptr);
        AXIAM_REQUIRE(f.replies->token_calls == 3);
        AXIAM_REQUIRE(f.sleeps->size() == 3);
        AXIAM_REQUIRE((*f.sleeps)[0] == std::chrono::milliseconds(5000));
        AXIAM_REQUIRE((*f.sleeps)[1] < std::chrono::milliseconds(5000));
        AXIAM_REQUIRE((*f.sleeps)[2] < std::chrono::milliseconds(5000));
    }
    // A third 500 in a row exhausts the cap: three requests, then device_poll surfaces it.
    {
        Fixture f;
        f.replies->device_body = device_body(R"(,"interval":5)", 600);
        f.replies->token_script = {{500, body500}};
        auto client = make_client(f);
        AXIAM_REQUIRE_THROWS_AS(client.device_poll(axiam::Sensitive<std::string>("dc")), axiam::NetworkError);
        AXIAM_REQUIRE(f.replies->token_calls == 3);
    }
    // A 429 is not retried inside the poll: one request, the wait is the loop's (rule 9).
    {
        Fixture f;
        f.replies->device_body = device_body(R"(,"interval":5)", 600);
        f.replies->retry_after_429 = "4";
        f.replies->token_script = {{429, R"({"error":"rate_limit_exceeded"})"}, {200, kSuccessTokens}};
        auto client = make_client(f);
        AXIAM_REQUIRE_THROWS_AS(client.device_poll(axiam::Sensitive<std::string>("dc")), axiam::OAuthProtocolError);
        AXIAM_REQUIRE(f.replies->token_calls == 1);
    }
    // With retry disabled a 5xx makes one request per poll.
    {
        Fixture f;
        f.replies->device_body = device_body(R"(,"interval":5)", 600);
        f.replies->token_script = {{500, body500}, {200, kSuccessTokens}};
        auto client = axiam::Client::builder()
                          .base_url("https://iam.example.com")
                          .tenant_slug("acme")
                          .oidc_client_id(kClientId)
                          .tenant_id(kTenantUuid)
                          .oidc_client_secret(kClientSecret)
                          .retry_enabled(false)
                          .transport(routed(f.st, f.replies))
                          .build();
        AXIAM_REQUIRE_THROWS_AS(client.device_poll(axiam::Sensitive<std::string>("dc")), axiam::NetworkError);
        AXIAM_REQUIRE(f.replies->token_calls == 1);
    }
}

AXIAM_TEST("§14.2 rule 6 / §16.2 (1.64 amended, C164-38/39): the in-poll retry covers a transport failure -- three requests, then the network error; retry off is one") {
    // `{0, ""}` is a connection refused at the transport (no HTTP answer at all).
    {
        Fixture f;
        f.replies->device_body = device_body(R"(,"interval":5)", 600);
        f.replies->token_script = {{0, ""}, {0, ""}, {200, kSuccessTokens}};
        auto client = make_client(f);
        const auto set = client.device_poll(axiam::Sensitive<std::string>("dc"));
        AXIAM_REQUIRE(axiam::detail::reveal(set.access_token) == "the-access-token");
        AXIAM_REQUIRE(f.replies->token_calls == 3);
    }
    {
        Fixture f;
        f.replies->device_body = device_body(R"(,"interval":5)", 600);
        f.replies->token_script = {{0, ""}, {0, ""}, {200, kSuccessTokens}};
        auto client = make_client(f);
        client.device_login(nullptr);
        AXIAM_REQUIRE(f.replies->token_calls == 3);
        AXIAM_REQUIRE(f.sleeps->size() == 3);  // one interval, two section 16 backoffs
        AXIAM_REQUIRE((*f.sleeps)[0] == std::chrono::milliseconds(5000));
        AXIAM_REQUIRE((*f.sleeps)[1] < std::chrono::milliseconds(5000));
        AXIAM_REQUIRE((*f.sleeps)[2] < std::chrono::milliseconds(5000));
    }
    {
        Fixture f;
        f.replies->device_body = device_body(R"(,"interval":5)", 600);
        f.replies->token_script = {{0, ""}};
        auto client = make_client(f);
        AXIAM_REQUIRE_THROWS_AS(client.device_poll(axiam::Sensitive<std::string>("dc")), axiam::NetworkError);
        AXIAM_REQUIRE(f.replies->token_calls == 3);
    }
    {
        Fixture f;
        f.replies->device_body = device_body(R"(,"interval":5)", 600);
        f.replies->token_script = {{0, ""}, {200, kSuccessTokens}};
        auto client = axiam::Client::builder()
                          .base_url("https://iam.example.com")
                          .tenant_slug("acme")
                          .oidc_client_id(kClientId)
                          .tenant_id(kTenantUuid)
                          .oidc_client_secret(kClientSecret)
                          .retry_enabled(false)
                          .transport(routed(f.st, f.replies))
                          .build();
        AXIAM_REQUIRE_THROWS_AS(client.device_poll(axiam::Sensitive<std::string>("dc")), axiam::NetworkError);
        AXIAM_REQUIRE(f.replies->token_calls == 1);
    }
}

AXIAM_TEST("§14.2 rule 6 (1.64 amended): after the cap is exhausted device_login takes its next interval, and polls again") {
    // Three 500s exhaust the in-poll budget; the loop then waits the interval and the fourth
    // request succeeds: 4 calls, sleeps [interval, backoff, backoff, interval].
    Fixture f;
    f.replies->device_body = device_body(R"(,"interval":5)", 600);
    const std::string body500 = R"({"error":"server_error","error_description":"db"})";
    f.replies->token_script = {{500, body500}, {500, body500}, {500, body500}, {200, kSuccessTokens}};
    auto client = make_client(f);
    client.device_login(nullptr);
    AXIAM_REQUIRE(f.replies->token_calls == 4);
    AXIAM_REQUIRE(f.sleeps->size() == 4);
    AXIAM_REQUIRE((*f.sleeps)[0] == std::chrono::milliseconds(5000));
    AXIAM_REQUIRE((*f.sleeps)[1] < std::chrono::milliseconds(5000));
    AXIAM_REQUIRE((*f.sleeps)[2] < std::chrono::milliseconds(5000));
    AXIAM_REQUIRE((*f.sleeps)[3] == std::chrono::milliseconds(5000));
}

namespace {
/// A virtual clock for the device grant's deadline: the recorded sleeper advances it, so a test
/// can say "nothing is sent at or after the deadline" without waiting (C164-36).
std::shared_ptr<std::int64_t> use_virtual_clock(Fixture& f, axiam::Client& client) {
    auto t = std::make_shared<std::int64_t>(1'000'000);  // milliseconds
    auto sleeps = f.sleeps;
    client._set_clock_test_seam([t] { return *t; });
    client._set_retry_test_seams([] { return 0.5; }, [t, sleeps](std::chrono::milliseconds d) {
        sleeps->push_back(d);
        *t += d.count();
    });
    return t;
}
}  // namespace

AXIAM_TEST("§14.2 rule 4 (C164-36): a 503 + Retry-After past expires_in is not retried inside the poll -- nothing is sent at or after the deadline, expired_token") {
    Fixture f;
    f.replies->device_body = device_body(R"(,"interval":5)", 30);
    f.replies->retry_after_5xx = "120";
    f.replies->token_script = {{503, R"({"error":"temporarily_unavailable"})"}};
    auto client = make_client(f);
    const auto t = use_virtual_clock(f, client);
    const auto start = *t;
    try {
        client.device_login(nullptr);
        AXIAM_REQUIRE(false);
    } catch (const axiam::OAuthProtocolError& e) {
        AXIAM_REQUIRE(e.error_code() == "expired_token");
    }
    AXIAM_REQUIRE(f.replies->token_calls == 1);       // the first poll only
    AXIAM_REQUIRE(*t - start < 30000);                // never waited into or past the deadline
    AXIAM_REQUIRE(f.sleeps->size() == 1);             // the 5 s interval; the 120 s was not served

    // A bare device_poll outside the loop keeps the unbounded section 16 behaviour.
    Fixture g;
    g.replies->device_body = device_body(R"(,"interval":5)", 30);
    g.replies->retry_after_5xx = "120";
    g.replies->token_script = {{503, R"({"error":"temporarily_unavailable"})"}};
    auto bare = make_client(g);
    AXIAM_REQUIRE_THROWS_AS(bare.device_poll(axiam::Sensitive<std::string>("dc")), axiam::NetworkError);
    AXIAM_REQUIRE(g.replies->token_calls == 3);
}

namespace {
/// A virtual clock whose sleeper OVERSLEEPS: every sleep shorter than one second (the section 16
/// waits) advances the clock by `extra_ms` more than asked, as a loaded OS scheduler would; the
/// interval sleeps are exact unless `all` (C164-54).
std::shared_ptr<std::int64_t> use_oversleeping_clock(Fixture& f, axiam::Client& client,
                                                     std::int64_t extra_ms, bool all) {
    auto t = std::make_shared<std::int64_t>(1'000'000);
    auto sleeps = f.sleeps;
    client._set_clock_test_seam([t] { return *t; });
    client._set_retry_test_seams([] { return 0.5; },
                                 [t, sleeps, extra_ms, all](std::chrono::milliseconds d) {
                                     sleeps->push_back(d);
                                     *t += d.count() + ((all || d.count() < 1000) ? extra_ms : 0);
                                 });
    return t;
}
}  // namespace

AXIAM_TEST("§14.2 rule 4 (C164-54): an OS oversleep of the interval wait does not carry the poll past the deadline -- nothing is sent") {
    // Interval 5 s of a 6 s grant, but the sleeper takes 2 s too long (7 s): the pre-sleep check
    // passed (5 < 6), the post-sleep one must refuse.
    Fixture f;
    f.replies->device_body = device_body(R"(,"interval":5)", 6);
    f.replies->token_script = {{200, kSuccessTokens}};
    auto client = make_client(f);
    use_oversleeping_clock(f, client, 2000, /*all=*/true);
    try {
        client.device_login(nullptr);
        AXIAM_REQUIRE(false);
    } catch (const axiam::OAuthProtocolError& e) {
        AXIAM_REQUIRE(e.error_code() == "expired_token");
    }
    AXIAM_REQUIRE(f.replies->token_calls == 0);
}

AXIAM_TEST("§14.2 rule 4 (C164-58): a sleep that ends EXACTLY on the deadline sends nothing -- the post-sleep re-check is >=, device interval wait") {
    // 6 s grant, 5 s interval, a sleeper that takes 1 s too long: the clock lands on the deadline
    // to the millisecond. A `>` in the re-check would send the poll.
    Fixture f;
    f.replies->device_body = device_body(R"(,"interval":5)", 6);
    f.replies->token_script = {{200, kSuccessTokens}};
    auto client = make_client(f);
    use_oversleeping_clock(f, client, 1000, /*all=*/true);
    try {
        client.device_login(nullptr);
        AXIAM_REQUIRE(false);
    } catch (const axiam::OAuthProtocolError& e) {
        AXIAM_REQUIRE(e.error_code() == "expired_token");
    }
    AXIAM_REQUIRE(f.replies->token_calls == 0);
}

AXIAM_TEST("§14.2 rule 4 (C164-58): a section 16 wait inside a poll that ends EXACTLY on the deadline sends no retry -- the re-check is >=") {
    // Poll at 5 s of a 7 s grant answered 500; the 100 ms backoff (jitter 0.5) passes the pre-sleep
    // check (5.1 < 7) and the sleeper takes 1.9 s too long, so the clock lands on 7.0 s exactly.
    Fixture f;
    f.replies->device_body = device_body(R"(,"interval":5)", 7);
    f.replies->token_script = {{500, R"({"error":"server_error"})"}, {200, kSuccessTokens}};
    auto client = make_client(f);
    use_oversleeping_clock(f, client, 1900, /*all=*/false);
    try {
        client.device_login(nullptr);
        AXIAM_REQUIRE(false);
    } catch (const axiam::OAuthProtocolError& e) {
        AXIAM_REQUIRE(e.error_code() == "expired_token");
    }
    AXIAM_REQUIRE(f.replies->token_calls == 1);
}

AXIAM_TEST("§14.2 rule 4 (C164-58): a hostile expires_in cannot overflow the deadline -- a hugely negative or zero value expires at once, no request") {
    // -9e18 * 1000 overflows a signed 64-bit integer (UBSan reports it, and the wrapped deadline
    // was far in the future, so the poll was served). The clamp to [0, 1e9] makes it 0: expired.
    for (const std::int64_t expires : {std::int64_t(-9'000'000'000'000'000'000LL), std::int64_t(-1), std::int64_t(0)}) {
        Fixture f;
        f.replies->device_body = device_body(R"(,"interval":5)", expires);
        f.replies->token_script = {{200, kSuccessTokens}};
        auto client = make_client(f);
        try {
            client.device_login(nullptr);
            AXIAM_REQUIRE(false);
        } catch (const axiam::OAuthProtocolError& e) {
            AXIAM_REQUIRE(e.error_code() == "expired_token");
        }
        AXIAM_REQUIRE(f.replies->token_calls == 0);
    }
    // And a hugely POSITIVE one is clamped (about 31 years), not wrapped: the grant completes.
    Fixture g;
    g.replies->device_body = device_body(R"(,"interval":5)", std::int64_t(9'000'000'000'000'000'000LL));
    g.replies->token_script = {{200, kSuccessTokens}};
    auto client = make_client(g);
    const auto set = client.device_login(nullptr);
    AXIAM_REQUIRE(axiam::detail::reveal(set.access_token) == "the-access-token");
}

AXIAM_TEST("§14.2 rule 4 (C164-54): an OS oversleep of the section 16 wait inside a poll does not carry the retry past the deadline") {
    // Poll at 5 s of a 10 s grant answered 500; the 100 ms backoff passes the pre-sleep check
    // (5.1 < 10), but the sleeper takes 6 s too long: the retry must not be sent.
    Fixture f;
    f.replies->device_body = device_body(R"(,"interval":5)", 10);
    f.replies->token_script = {{500, R"({"error":"server_error"})"}, {200, kSuccessTokens}};
    auto client = make_client(f);
    use_oversleeping_clock(f, client, 6000, /*all=*/false);
    try {
        client.device_login(nullptr);
        AXIAM_REQUIRE(false);
    } catch (const axiam::OAuthProtocolError& e) {
        AXIAM_REQUIRE(e.error_code() == "expired_token");
    }
    AXIAM_REQUIRE(f.replies->token_calls == 1);
}

AXIAM_TEST("§14.2 rule 4 (C164-36/48): the deadline is exact to the millisecond -- a retry landing ON it is refused, one landing before it is served") {
    // Poll at t = 5 s of a 6 s grant, answered 500 + Retry-After 1: the retry would land exactly
    // on the deadline (6000 ms >= 6000 ms), so nothing more is sent. A `>` instead of `>=` would
    // send it.
    {
        Fixture f;
        f.replies->device_body = device_body(R"(,"interval":5)", 6);
        f.replies->retry_after_5xx = "1";
        f.replies->token_script = {{500, R"({"error":"server_error"})"}, {200, kSuccessTokens}};
        auto client = make_client(f);
        use_virtual_clock(f, client);
        try {
            client.device_login(nullptr);
            AXIAM_REQUIRE(false);
        } catch (const axiam::OAuthProtocolError& e) {
            AXIAM_REQUIRE(e.error_code() == "expired_token");
        }
        AXIAM_REQUIRE(f.replies->token_calls == 1);
    }
    // The same poll answered 500 with no Retry-After: the 100 ms backoff lands at 5.1 s, well
    // inside the 6 s grant, so it IS retried and the grant completes. (Whole-second rounding
    // refused this retry and ended the grant about a second early.)
    {
        Fixture f;
        f.replies->device_body = device_body(R"(,"interval":5)", 6);
        f.replies->token_script = {{500, R"({"error":"server_error"})"}, {200, kSuccessTokens}};
        auto client = make_client(f);
        use_virtual_clock(f, client);
        const auto set = client.device_login(nullptr);
        AXIAM_REQUIRE(axiam::detail::reveal(set.access_token) == "the-access-token");
        AXIAM_REQUIRE(f.replies->token_calls == 2);
    }
}

AXIAM_TEST("§14.2 rule 9 (1.64 amended): a 429 whose body says slow_down is the wait, not the polling signal -- the interval is unchanged") {
    // A server before 1.1.2, or an intermediary, answers a 429 slow_down (C164-04): the status
    // decides, only the 400 raises the interval.
    Fixture f;
    f.replies->device_body = device_body(R"(,"interval":2)", 600);
    f.replies->retry_after_429 = "1";
    f.replies->token_script = {{429, R"({"error":"slow_down"})"},
                               {400, R"({"error":"authorization_pending"})"},
                               {200, kSuccessTokens}};
    auto client = make_client(f);
    client.device_login(nullptr);
    AXIAM_REQUIRE(f.sleeps->size() == 3);
    for (const auto& s : *f.sleeps) AXIAM_REQUIRE(s == std::chrono::milliseconds(2000));
}

AXIAM_TEST("§14.2 rule 9 (1.64 amended): a bodiless 429 honours Retry-After as a floor and does not raise the interval") {
    Fixture f;
    f.replies->device_body = device_body(R"(,"interval":2)", 600);
    f.replies->retry_after_429 = "7";
    f.replies->token_script = {{429, ""}, {400, R"({"error":"authorization_pending"})"}, {200, kSuccessTokens}};
    auto client = make_client(f);
    client.device_login(nullptr);
    AXIAM_REQUIRE(f.replies->token_calls == 3);
    AXIAM_REQUIRE(f.sleeps->size() == 3);
    AXIAM_REQUIRE((*f.sleeps)[0] == std::chrono::milliseconds(2000));
    AXIAM_REQUIRE((*f.sleeps)[1] >= std::chrono::milliseconds(7000));
    AXIAM_REQUIRE((*f.sleeps)[2] == std::chrono::milliseconds(2000));
}

AXIAM_TEST("§14.2 rule 9 (1.64): after a 429 the next wait is the held interval again, not a raised one") {
    Fixture f;
    f.replies->device_body = device_body(R"(,"interval":2)", 600);
    f.replies->retry_after_429 = "7";
    f.replies->token_script = {{429, R"({"error":"rate_limit_exceeded"})"},
                               {400, R"({"error":"authorization_pending"})"},
                               {200, kSuccessTokens}};
    auto client = make_client(f);
    client.device_login(nullptr);
    AXIAM_REQUIRE(f.sleeps->size() == 3);
    AXIAM_REQUIRE((*f.sleeps)[1] >= std::chrono::milliseconds(7000));
    AXIAM_REQUIRE((*f.sleeps)[2] == std::chrono::milliseconds(2000));  // unchanged
}

AXIAM_TEST("§14.2 rule 9 (1.64): a Retry-After past the expires_in deadline is capped at it -- expired_token, nothing sent after the deadline") {
    Fixture f;
    f.replies->device_body = device_body(R"(,"interval":1)", 30);
    f.replies->retry_after_429 = "3600";
    f.replies->token_script = {{429, R"({"error":"rate_limit_exceeded"})"},
                               {200, kSuccessTokens}};
    auto client = make_client(f);
    try {
        client.device_login(nullptr);
        AXIAM_REQUIRE(false);
    } catch (const axiam::OAuthProtocolError& e) {
        AXIAM_REQUIRE(e.error_code() == "expired_token");
    }
    AXIAM_REQUIRE(f.replies->token_calls == 1);  // the 429 poll only
}

AXIAM_TEST("§14.2 rule 4 polling stops at expires_in even with no expired_token answer") {
    // The deadline is authoritative. This server never says `expired_token` — it
    // answers `authorization_pending` forever — and the loop must stop anyway,
    // because the extra requests are pure load.
    //
    // The recorded sleeps do not advance the real clock, so the deadline here is
    // wall-clock: a 0-second grant means the very first attempt already falls
    // outside it, which is the branch this asserts. The persistence of the
    // raised interval is covered above.
    Fixture f;
    f.replies->device_body = device_body(R"(,"interval":3)", 0);
    f.replies->token_script = {{400, R"({"error":"authorization_pending"})"}};
    auto client = make_client(f);
    try {
        client.device_login(nullptr);
        AXIAM_REQUIRE(false);
    } catch (const axiam::OAuthProtocolError& e) {
        // The SDK reports the grant's own expiry even though the server never
        // did.
        AXIAM_REQUIRE(e.error_code() == "expired_token");
    }
    // Not one poll: it is the NEXT ATTEMPT that must fall inside the deadline,
    // and it does not. A `now < deadline` check before sleeping would have let
    // this request through.
    AXIAM_REQUIRE(f.replies->token_calls == 0);
}

AXIAM_TEST("§14.2 rule 6 a 500 mid-poll is retried rather than treated as terminal") {
    // §16.2's one token-endpoint exception. A server restart mid-flow must not
    // lose a grant the user has already approved. The §16 budget is PER POLL
    // ATTEMPT: one poll that hits a 500 makes up to three requests and then the
    // loop continues — it does not consume the grant's own `expires_in` window.
    Fixture f;
    f.replies->device_body = device_body(R"(,"interval":1)", 600);
    f.replies->token_script = {{503, ""}, {503, ""}, {503, ""}, {200, kSuccessTokens}};
    auto client = make_client(f);
    client.device_login(nullptr);
    // Three attempts inside the first poll (§16.1's 1 + 2), then the loop's own
    // second poll succeeds. A terminal treatment would have stopped at one.
    AXIAM_REQUIRE(f.replies->token_calls == 4);
}

AXIAM_TEST("§14.2 rule 6 (1.64 amended): a 500 {\"error\":\"server_error\"} mid-poll is a transport failure, not terminal -- the status is read before the body") {
    // The body AXIAM's token endpoint sends on a datastore fault (C164-03). Dispatching on
    // `error` first would raise OAuthProtocolError("server_error") and lose the grant.
    Fixture f;
    f.replies->device_body = device_body(R"(,"interval":1)", 600);
    const std::string body = R"({"error":"server_error","error_description":"db"})";
    f.replies->token_script = {{500, body}, {500, body}, {500, body}, {200, kSuccessTokens}};
    auto client = make_client(f);
    const auto set = client.device_login(nullptr);
    AXIAM_REQUIRE(axiam::detail::reveal(set.access_token) == "the-access-token");
    AXIAM_REQUIRE(f.replies->token_calls == 4);
    // The interval is unchanged: the loop waits the 1 s the server gave.
    AXIAM_REQUIRE((*f.sleeps).front() == std::chrono::milliseconds(1000));
    AXIAM_REQUIRE((*f.sleeps).back() == std::chrono::milliseconds(1000));
}

AXIAM_TEST("§14.2 rule 6 (1.64 amended): a single device_poll answered 500 {server_error} is a NetworkError, not an OAuthProtocolError") {
    Fixture f;
    f.replies->device_body = device_body(R"(,"interval":1)", 600);
    f.replies->token_script = {{500, R"({"error":"server_error"})"}};
    auto client = make_client(f);
    AXIAM_REQUIRE_THROWS_AS(client.device_poll(axiam::Sensitive<std::string>("dc")), axiam::NetworkError);
}

// ---------------------------------------------------------------------------
// §15 token exchange
// ---------------------------------------------------------------------------

namespace {

axiam::TokenExchangeParams exchange(const char* actor = nullptr,
                                    std::vector<std::string> scopes = {}) {
    axiam::TokenExchangeParams p;
    p.subject_token = axiam::Sensitive<std::string>("subject-token");
    // §15.1: required. The same-domain exchange these tests exercise names it
    // explicitly, exactly as a caller now must.
    p.subject_token_type = axiam::kAccessTokenType;
    if (actor != nullptr) p.actor_token = axiam::Sensitive<std::string>(actor);
    p.scopes = std::move(scopes);
    return p;
}

}  // namespace

AXIAM_TEST("§15.2 a delegation narrows scopes and reports what was granted") {
    Fixture f;
    f.replies->token_script = {
        {200,
         R"({"access_token":"narrow","issued_token_type":"urn:ietf:params:oauth:token-type:access_token",)"
         R"("token_type":"Bearer","expires_in":300,"scope":"invoices:read"})"}};
    auto client = make_client(f);
    const auto t = client.token_exchange(exchange("actor-token", {"invoices:read", "invoices:write"}));

    const auto req = last_request(*f.st, "/oauth2/token");
    AXIAM_REQUIRE(req.body.find("actor_token=") != std::string::npos);
    AXIAM_REQUIRE(req.body.find("actor_token_type=") != std::string::npos);
    AXIAM_REQUIRE(req.body.find("scope=invoices%3Aread%20invoices%3Awrite") != std::string::npos);
    // §15.2 rule 7: the response's scope is the GRANTED set, which may be
    // narrower than what was asked for even on success.
    AXIAM_REQUIRE(t.scope.value_or("") == "invoices:read");
    // Rule 6: surfaced, never dropped.
    AXIAM_REQUIRE(t.issued_token_type == axiam::kAccessTokenType);
}

AXIAM_TEST("§15.2 rule 1 omitting the actor token asks for impersonation") {
    Fixture f;
    f.replies->token_script = {
        {200,
         R"({"access_token":"inherited","token_type":"Bearer","expires_in":300,"scope":"a b"})"}};
    auto client = make_client(f);
    const auto t = client.token_exchange(exchange());

    // Omitted, not sent empty.
    AXIAM_REQUIRE_FALSE(body_has_field(*f.st, "/oauth2/token", "scope"));
    // The ABSENCE of an actor token is what selects impersonation. This SDK
    // supplies no default and never substitutes the client's own session — the
    // assertion is that nothing named `actor_token` went out.
    AXIAM_REQUIRE_FALSE(body_has_field(*f.st, "/oauth2/token", "actor_token"));
    AXIAM_REQUIRE(t.scope.value_or("") == "a b");
}

AXIAM_TEST("§15.2 rule 11 client_ip is sent once, and only when given") {
    for (const bool given : {false, true}) {
        Fixture f;
        f.replies->token_script = {{200, R"({"access_token":"t","token_type":"Bearer","expires_in":300})"}};
        auto client = make_client(f);
        auto params = exchange();
        if (given) params.client_ip = "2001:db8::1";
        client.token_exchange(params);
        const auto body = last_request(*f.st, "/oauth2/token").body;
        const auto first = body.find("axiam_client_ip=2001%3Adb8%3A%3A1");
        AXIAM_REQUIRE((first != std::string::npos) == given);
        if (given) AXIAM_REQUIRE(body.find("axiam_client_ip=", first + 1) == std::string::npos);
        if (!given) AXIAM_REQUIRE_FALSE(body_has_field(*f.st, "/oauth2/token", "axiam_client_ip"));
    }
}

AXIAM_TEST("§15.2 rule 2 unauthorized_client is surfaced verbatim, with no retry or rewrite") {
    Fixture f;
    f.replies->token_script = {
        {400, R"({"error":"unauthorized_client","error_description":"impersonation not granted"})"}};
    auto client = make_client(f);
    try {
        client.token_exchange(exchange());
        AXIAM_REQUIRE(false);
    } catch (const axiam::OAuthProtocolError& e) {
        AXIAM_REQUIRE(e.error_code() == "unauthorized_client");
    }
    // It means either "this client may not exchange at all" or "this client may
    // not impersonate". Both are registration facts an operator must fix. An SDK
    // that retried, downgraded, or reworked the request into a delegation would
    // be sending a request the caller did not write — so: exactly one request,
    // and it still carries no actor_token.
    AXIAM_REQUIRE(f.replies->token_calls == 1);
    AXIAM_REQUIRE_FALSE(body_has_field(*f.st, "/oauth2/token", "actor_token"));
}

AXIAM_TEST("§15.2 rule 3 invalid_scope is not auto-narrowed and re-sent") {
    Fixture f;
    f.replies->token_script = {{400, R"({"error":"invalid_scope"})"}};
    auto client = make_client(f);
    AXIAM_REQUIRE_THROWS_AS(client.token_exchange(exchange(nullptr, {"a", "b", "c"})),
                            axiam::OAuthProtocolError);
    // The server refuses rather than silently narrowing precisely so the caller
    // finds out here. One request — no second attempt with fewer scopes.
    AXIAM_REQUIRE(f.replies->token_calls == 1);
}

AXIAM_TEST("§15.3 a cross-tenant subject token answers invalid_grant, unrefined") {
    Fixture f;
    f.replies->token_script = {{400, R"({"error":"invalid_grant"})"}};
    auto client = make_client(f);
    try {
        client.token_exchange(exchange());
        AXIAM_REQUIRE(false);
    } catch (const axiam::OAuthProtocolError& e) {
        // The server collapses "wrong tenant" into "bad token" because telling
        // them apart is a tenant-enumeration signal. The SDK reports what it was
        // told and adds no guess — the message must not speculate about tenancy.
        AXIAM_REQUIRE(e.error_code() == "invalid_grant");
        AXIAM_REQUIRE(std::string(e.what()).find("tenant") == std::string::npos);
    }
}

AXIAM_TEST("§15.2 rules 4 and 5 the exchanged token carries no refresh token and is not adopted") {
    // The server sends a refresh_token it should not; there is nowhere to put
    // it, so it is dropped rather than synthesised into the result — an exchange
    // only ever narrows, and a refresh token would let the holder re-widen
    // later. And the client's own session is untouched: this is a MUST NOT where
    // adoption elsewhere is a MAY.
    Fixture f;
    f.replies->token_script = {
        {200,
         R"({"access_token":"narrow","token_type":"Bearer","expires_in":300,"refresh_token":"nope"})"}};
    auto client = make_client(f);
    const auto t = client.token_exchange(exchange());
    AXIAM_REQUIRE_FALSE(client.has_session());
    AXIAM_REQUIRE(client.refresh_call_count() == 0);
    AXIAM_REQUIRE(axiam::detail::reveal(t.access_token) == "narrow");
}

AXIAM_TEST("§15.1 token_exchange refuses a public client with no wire call") {
    Fixture f;
    auto client = make_client(f, /*secret=*/nullptr);
    AXIAM_REQUIRE_THROWS_AS(client.token_exchange(exchange()), axiam::AuthError);
    AXIAM_REQUIRE(f.st->count() == 0);
}

// ---------------------------------------------------------------------------
// §15.7 external-IdP subject tokens (X4)
//
// No new operation: the same token_exchange carries a partner IdP's token. What
// changes is which subject tokens the server accepts and what its refusals
// mean, so these tests are about not getting in the way of either.
// ---------------------------------------------------------------------------

namespace {

/// A token minted by a partner's IdP. Opaque to the SDK — deliberately not a
/// well-formed JWT, because nothing here may decode it.
constexpr const char* kExternalSubjectToken = "partner-idp-subject-token";

/// The one normative `error_description` (§15.7). It means "fix the AXIAM trust
/// configuration", not "fix your token".
constexpr const char* kIssuerNotConfigured =
    "the subject token's issuer is not configured for token exchange";

/// Percent-encoded as `Form::pct` emits them — every URN colon becomes %3A.
constexpr const char* kEncJwtType = "urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Ajwt";
constexpr const char* kEncAccessType =
    "urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token";

/// `exchange()`, plus the §15.7 subject_token_type and an explicit subject.
axiam::TokenExchangeParams external_exchange(const char* subject_token_type,
                                             const char* actor = nullptr,
                                             const char* subject = kExternalSubjectToken) {
    axiam::TokenExchangeParams p;
    p.subject_token = axiam::Sensitive<std::string>(subject);
    // nullptr means "the caller named nothing" — which §15.1 now refuses.
    if (subject_token_type != nullptr) p.subject_token_type = std::string(subject_token_type);
    if (actor != nullptr) p.actor_token = axiam::Sensitive<std::string>(actor);
    return p;
}

}  // namespace

AXIAM_TEST("§15.7 an external subject_token_type is sent verbatim and the result surfaces unchanged") {
    Fixture f;
    f.replies->token_script = {
        {200,
         R"({"access_token":"narrow","issued_token_type":"urn:ietf:params:oauth:token-type:access_token",)"
         R"("token_type":"Bearer","expires_in":300,"scope":"read:orders"})"}};
    auto client = make_client(f);
    const auto t = client.token_exchange(external_exchange(axiam::kJwtTokenType));

    const auto req = last_request(*f.st, "/oauth2/token");
    // The caller named …:jwt, so …:jwt goes on the wire. §15.7: the SDK must not
    // inspect the subject token to pick this, and must not override it.
    AXIAM_REQUIRE(req.body.find(std::string("subject_token_type=") + kEncJwtType) !=
                  std::string::npos);
    AXIAM_REQUIRE(req.body.find(std::string("subject_token=") + kExternalSubjectToken) !=
                  std::string::npos);
    // Delegation across a trust boundary is unsupported; nothing may add one.
    AXIAM_REQUIRE_FALSE(body_has_field(*f.st, "/oauth2/token", "actor_token"));

    // The cross-domain path is not a different result shape, and §15.2
    // rules 6-7 still hold.
    AXIAM_REQUIRE(axiam::detail::reveal(t.access_token) == "narrow");
    AXIAM_REQUIRE(t.issued_token_type == axiam::kAccessTokenType);
    AXIAM_REQUIRE(t.scope.value_or("") == "read:orders");
}

AXIAM_TEST("§15.7 subject_token_type is never inferred from the token itself") {
    Fixture f;
    f.replies->token_script = {
        {200, R"({"access_token":"narrow","token_type":"Bearer","expires_in":300})"}};
    auto client = make_client(f);
    // A subject token that *looks* exactly like a JWT, presented as an access
    // token. An SDK that sniffed the token would "correct" this to …:jwt;
    // §15.7 says it must not look, so what the caller named is what goes out.
    // Being able to hold this wrong is the point: only the caller knows.
    client.token_exchange(external_exchange(
        axiam::kAccessTokenType, nullptr,
        "eyJhbGciOiJFZERTQSJ9.eyJpc3MiOiJodHRwczovL3BhcnRuZXIuZXhhbXBsZS8ifQ.sig"));

    const auto req = last_request(*f.st, "/oauth2/token");
    AXIAM_REQUIRE(req.body.find(std::string("subject_token_type=") + kEncAccessType) !=
                  std::string::npos);
}

AXIAM_TEST("§15.1 an omitted subject_token_type never reaches the wire") {
    // The type is REQUIRED and has no default. C++ cannot make an aggregate
    // member mandatory, so the demand lands at the call — client-side, with no
    // wire call. Sending …:access_token instead would be the SDK choosing on
    // the caller's behalf, which §15.7 forbids; and for a caller who actually
    // held a refresh token it would trade the invalid_request that NAMES the
    // type for a generic invalid_grant.
    Fixture f;
    f.replies->token_script = {
        {200, R"({"access_token":"narrow","token_type":"Bearer","expires_in":300})"}};
    auto client = make_client(f);

    AXIAM_REQUIRE_THROWS_AS(client.token_exchange(external_exchange(nullptr)),
                            axiam::AuthError);
    AXIAM_REQUIRE(f.replies->token_calls == 0);
}

AXIAM_TEST("§15.7 an actor token with an external subject token is refused without retry") {
    Fixture f;
    f.replies->token_script = {
        {400,
         R"({"error":"invalid_request","error_description":"actor_token is not supported for an external subject token"})"}};
    auto client = make_client(f);
    try {
        client.token_exchange(external_exchange(axiam::kJwtTokenType, "actor-token"));
        AXIAM_REQUIRE(false);
    } catch (const axiam::OAuthProtocolError& e) {
        AXIAM_REQUIRE(e.error_code() == "invalid_request");
    }

    // §15.7: no retry, and no rewriting. Dropping the actor token and re-sending
    // would turn a delegation the caller asked for into an impersonation they
    // did not.
    AXIAM_REQUIRE(f.replies->token_calls == 1);
    const auto req = last_request(*f.st, "/oauth2/token");
    AXIAM_REQUIRE(req.body.find("actor_token=actor-token") != std::string::npos);
    AXIAM_REQUIRE(req.body.find(std::string("subject_token_type=") + kEncJwtType) !=
                  std::string::npos);
}

AXIAM_TEST("§15.6 (contract 1.60) / §15.2 rule 9: an actor_token not issued to the exchanging client surfaces unchanged, one request, no rewriting") {
    Fixture f;
    f.replies->token_script = {
        {400,
         R"({"error":"invalid_request","error_description":"actor_token was not issued to the exchanging client"})"}};
    auto client = make_client(f);
    try {
        client.token_exchange(exchange("another-clients-actor-token", {"invoices:read"}));
        AXIAM_REQUIRE(false);
    } catch (const axiam::OAuthProtocolError& e) {
        // Surfaced as every OAuth2 invalid_request is (§15.3): the code and the
        // server's description, unchanged.
        AXIAM_REQUIRE(e.error_code() == "invalid_request");
        AXIAM_REQUIRE(e.error_description() == "actor_token was not issued to the exchanging client");
    }

    // Exactly one request. Not retried, not re-sent without the actor token (which would
    // turn the delegation the caller asked for into an impersonation they did not), and
    // not repaired by substituting a token of the SDK's own (rule 9, rule 1).
    AXIAM_REQUIRE(f.replies->token_calls == 1);
    const auto req = last_request(*f.st, "/oauth2/token");
    AXIAM_REQUIRE(req.body.find("actor_token=another-clients-actor-token") != std::string::npos);
    AXIAM_REQUIRE(req.body.find("scope=invoices%3Aread") != std::string::npos);
    AXIAM_REQUIRE(!req.replayable);  // §34.2 P11: a never-retried write, on a fresh connection
}

AXIAM_TEST("§15.7 a refused subject_token_type is never retried as another") {
    // A refresh token is a re-authentication credential and an ID token is an
    // assertion to a client about a login; neither is a bearer credential for an
    // API, so both are refused BY NAME. Retrying as …:jwt would present one as
    // if it were.
    const std::vector<std::pair<const char*, const char*>> cases = {
        {"urn:ietf:params:oauth:token-type:refresh_token",
         "urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Arefresh_token"},
        {"urn:ietf:params:oauth:token-type:id_token",
         "urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aid_token"},
    };
    for (const auto& [refused, encoded] : cases) {
        Fixture f;
        f.replies->token_script = {
            {400,
             R"({"error":"invalid_request","error_description":"unsupported subject_token_type"})"}};
        auto client = make_client(f);
        AXIAM_REQUIRE_THROWS_AS(client.token_exchange(external_exchange(refused)),
                                axiam::OAuthProtocolError);

        AXIAM_REQUIRE(f.replies->token_calls == 1);
        const auto req = last_request(*f.st, "/oauth2/token");
        AXIAM_REQUIRE(req.body.find(std::string("subject_token_type=") + encoded) !=
                      std::string::npos);
    }
}

AXIAM_TEST("§15.7 the issuer-not-configured description reaches the caller intact") {
    Fixture f;
    f.replies->token_script = {
        {400,
         std::string(R"({"error":"invalid_grant","error_description":")") + kIssuerNotConfigured +
             R"("})"}};
    auto client = make_client(f);
    try {
        client.token_exchange(external_exchange(axiam::kJwtTokenType));
        AXIAM_REQUIRE(false);
    } catch (const axiam::OAuthProtocolError& e) {
        AXIAM_REQUIRE(e.error_code() == "invalid_grant");
        // This is the ONLY distinguishable external failure, and the whole point
        // of it is that an integrator can tell "fix the AXIAM trust config" from
        // "fix your token". Truncating or rewording it destroys that.
        AXIAM_REQUIRE(e.error_description().value_or("") == kIssuerNotConfigured);
    }
}

AXIAM_TEST("§15.7 no helper re-exchanges an externally exchanged token") {
    // Tokens minted from an external subject token carry ext_exchange, and BOTH
    // exchange paths refuse a subject token bearing it: exchanges do not
    // compose. The SDK's part is to never feed a result back in by itself.
    Fixture f;
    f.replies->token_script = {
        {200,
         R"({"access_token":"narrow","token_type":"Bearer","expires_in":300,"scope":"read:orders"})"}};
    auto client = make_client(f);
    const auto t = client.token_exchange(external_exchange(axiam::kJwtTokenType));

    // Exactly one exchange happened: nothing looped the result back in.
    AXIAM_REQUIRE(f.replies->token_calls == 1);
    // §15.2 rule 5 restated for the cross-domain path: had the result been
    // adopted, the next exchange would carry it as a *subject* token, which is
    // exactly the re-exchange §15.7 forbids, arrived at by accident.
    AXIAM_REQUIRE_FALSE(client.has_session());
    AXIAM_REQUIRE(axiam::detail::reveal(t.access_token) == "narrow");
}

// ---------------------------------------------------------------------------
// §12.1 / §9 rule 2 — oidc_refresh is single-flighted
// ---------------------------------------------------------------------------

AXIAM_TEST("§9 rule 2 concurrent refreshes of one token make exactly one wire call") {
    // §12.1: `oidc_refresh` MUST be governed by a §9-conformant guard, including
    // rule 2's observable requirement — one wire call per burst, that one
    // outcome shared with every concurrent caller. That observable is a COUNT.
    //
    // Why it matters even though the caller supplies the token: AXIAM rotates
    // refresh tokens. Two threads redeeming the same one concurrently produce
    // one winner and one `invalid_grant` — for a token that was good a
    // millisecond earlier, and which the loser cannot distinguish from a
    // genuinely revoked session.
    Fixture f;
    f.replies->token_script = {
        {200,
         R"({"access_token":"rotated-access","token_type":"Bearer","expires_in":900,)"
         R"("refresh_token":"rotated-refresh"})"}};
    f.replies->token_delay = std::chrono::milliseconds(60);
    auto client = make_client(f);
    client.oidc_discover();  // warm the cache so the count is about the grant

    f.replies->gate_expect = 8;

    std::vector<std::thread> threads;
    std::atomic<int> ok{0};
    for (int i = 0; i < 8; ++i) {
        threads.emplace_back([&] {
            f.replies->gate_arrived.fetch_add(1, std::memory_order_release);
            const auto set = client.oidc_refresh(axiam::Sensitive<std::string>("one-token"));
            if (axiam::detail::reveal(set.access_token) == "rotated-access" &&
                set.refresh_token.has_value()) {
                ok.fetch_add(1);
            }
        });
    }
    for (auto& t : threads) t.join();

    AXIAM_REQUIRE(f.replies->token_calls == 1);
    // ...and every worker got that one outcome, whole.
    AXIAM_REQUIRE(ok.load() == 8);
}

AXIAM_TEST("§12.1 (contract 1.60) a refresh's scope is the response's, never the original grant's") {
    // The server intersects the grant with the client's registration at every
    // refresh, so a narrowed registration answers a narrower `scope` (and, once
    // `openid` is gone, no ID token). The token set carries what the response
    // said -- not what the caller asked for, nor what the grant once held.
    Fixture f;
    f.replies->token_script = {
        {200, R"({"access_token":"narrowed","token_type":"Bearer","expires_in":900,)"
              R"("scope":"profile","refresh_token":"rotated"})"},
        {200, R"({"access_token":"unscoped","token_type":"Bearer","expires_in":900})"}};
    auto client = make_client(f);

    const auto narrowed = client.oidc_refresh(axiam::Sensitive<std::string>("grant-token"),
                                              std::string("openid profile email"));
    AXIAM_REQUIRE(narrowed.scope == std::optional<std::string>("profile"));
    AXIAM_REQUIRE(!narrowed.id_token.has_value());

    // A response that states no scope is not filled in from the request.
    const auto unstated = client.oidc_refresh(axiam::Sensitive<std::string>("rotated"),
                                              std::string("openid profile"));
    AXIAM_REQUIRE(!unstated.scope.has_value());
}

AXIAM_TEST("§9 rule 2 distinct refresh tokens do not contend, and a burst is not a cache") {
    // The guard is keyed on the TOKEN, not on the client: coalescing unrelated
    // tokens would be worse than not coalescing at all, because one caller would
    // be handed another caller's freshly-rotated credential.
    Fixture f;
    f.replies->token_script = {
        {200, R"({"access_token":"rotated","token_type":"Bearer","expires_in":900})"}};
    f.replies->token_delay = std::chrono::milliseconds(40);
    auto client = make_client(f);
    client.oidc_discover();

    std::vector<std::thread> threads;
    for (int i = 0; i < 4; ++i) {
        threads.emplace_back([&, i] {
            client.oidc_refresh(axiam::Sensitive<std::string>("token-" + std::to_string(i)));
        });
    }
    for (auto& t : threads) t.join();
    AXIAM_REQUIRE(f.replies->token_calls == 4);

    // A coalesce, not a cache. The flight is vacated after its outcome is
    // published; a caller arriving after the vacate starts a fresh one —
    // anything else would hand out a token whose refresh token has already been
    // spent, with no TTL and no invalidation.
    f.replies->token_delay = std::chrono::milliseconds(0);
    const std::size_t before = f.replies->token_calls;
    client.oidc_refresh(axiam::Sensitive<std::string>("token-0"));
    client.oidc_refresh(axiam::Sensitive<std::string>("token-0"));
    AXIAM_REQUIRE(f.replies->token_calls == before + 2);
}

AXIAM_TEST("§9 rule 6a a same-token caller between publish and vacate joins, not re-presents") {
    // CONTRACT §9 rule 6a / contract-1.6 test requirement: a caller landing after
    // the outcome is published but before the slot is vacated MUST join that
    // outcome. A second wire call would present a rotated (spent) refresh token,
    // which from contract 1.65 is a replay that ends the session.
    Fixture f;
    f.replies->token_script = {
        {200,
         R"({"access_token":"first-access","token_type":"Bearer","expires_in":900,)"
         R"("refresh_token":"rotated-refresh"})"},
        {200,
         R"({"access_token":"second-access","token_type":"Bearer","expires_in":900,)"
         R"("refresh_token":"rotated-again"})"}};
    auto client = make_client(f);
    client.oidc_discover();

    std::mutex m;
    std::condition_variable cv;
    bool window_open = false, release = false, pinned = false;
    axiam::detail::oidc_refresh_published_hook() = [&] {
        std::unique_lock<std::mutex> lk(m);
        if (pinned) return;  // pin the leader only
        pinned = true;
        window_open = true;
        cv.notify_all();
        cv.wait_for(lk, std::chrono::seconds(10), [&] { return release; });
    };

    std::string leader_access;
    std::thread leader([&] {
        leader_access = axiam::detail::reveal(
            client.oidc_refresh(axiam::Sensitive<std::string>("rot-token")).access_token);
    });
    // However the test ends (a failed REQUIRE included): clear the hook, release the
    // window and join, so a failure is reported rather than std::terminate.
    struct Cleanup {
        std::function<void()> fn;
        ~Cleanup() { fn(); }
    } cleanup{[&] {
        {
            std::lock_guard<std::mutex> lk(m);
            release = true;
        }
        cv.notify_all();
        if (leader.joinable()) leader.join();
        axiam::detail::oidc_refresh_published_hook() = nullptr;
    }};
    {
        std::unique_lock<std::mutex> lk(m);
        AXIAM_REQUIRE(cv.wait_for(lk, std::chrono::seconds(10), [&] { return window_open; }));
    }
    // The leader's outcome is published and its slot is not yet vacated.
    std::string late_access, other_access;
    try {
        late_access = axiam::detail::reveal(
            client.oidc_refresh(axiam::Sensitive<std::string>("rot-token")).access_token);
    } catch (...) {
    }
    const std::size_t calls_same = f.replies->token_calls;
    // A DIFFERENT token inside the same window never joins the published outcome: it
    // gets its own wire call and its own result (contract 1.69, §9 rule 7).
    try {
        other_access = axiam::detail::reveal(
            client.oidc_refresh(axiam::Sensitive<std::string>("other-token")).access_token);
    } catch (...) {
    }
    const std::size_t calls_other = f.replies->token_calls;
    cleanup.fn();
    cleanup.fn = [] {};

    AXIAM_REQUIRE(calls_same == 1);  // the same-token caller joined: no second wire call
    AXIAM_REQUIRE(calls_other == 2);  // the different token made exactly one of its own
    AXIAM_REQUIRE(f.replies->token_calls == 2);
    AXIAM_REQUIRE(leader_access == "first-access");
    AXIAM_REQUIRE(late_access == "first-access");
    AXIAM_REQUIRE(other_access == "second-access");

    // Rule 6d still holds once the slot is vacated: a later caller refreshes itself.
    const auto later = client.oidc_refresh(axiam::Sensitive<std::string>("rot-token"));
    AXIAM_REQUIRE(f.replies->token_calls == 3);
    AXIAM_REQUIRE(axiam::detail::reveal(later.access_token) == "second-access");
}

AXIAM_TEST("§9 rule 6c a lagging attempt never vacates a newer leader's flight") {
    using Flight = axiam::Client::Impl::OidcRefreshFlight;
    std::map<std::string, std::shared_ptr<Flight>> flights;
    auto lagging = std::make_shared<Flight>();
    auto newer = std::make_shared<Flight>();
    flights["k"] = newer;  // a new leader has since taken the key
    flights["other"] = std::make_shared<Flight>();

    axiam::detail::vacate_oidc_refresh_flight(flights, "k", lagging);
    AXIAM_REQUIRE(flights.count("k") == 1);
    AXIAM_REQUIRE(flights["k"] == newer);

    // The owner of the entry does vacate it, and only it.
    axiam::detail::vacate_oidc_refresh_flight(flights, "k", newer);
    AXIAM_REQUIRE(flights.count("k") == 0);
    AXIAM_REQUIRE(flights.count("other") == 1);
}

namespace {
// The value of `name=` in a query string or form body, up to the next `&`.
std::string field_of(const std::string& haystack, const std::string& name) {
    const std::string needle = name + "=";
    auto at = haystack.find(needle);
    while (at != std::string::npos && at != 0 && haystack[at - 1] != '?' &&
           haystack[at - 1] != '&') {
        at = haystack.find(needle, at + 1);
    }
    if (at == std::string::npos) return {};
    at += needle.size();
    return haystack.substr(at, haystack.find('&', at) - at);
}

// Echoes the tenant and token a request carried, so each caller's outcome names its own call.
std::pair<long, std::string> echo_tenant_and_token(const axiam::HttpRequest& req) {
    return {200, R"({"access_token":"access-)" + field_of(req.url, "tenant_id") + "-" +
                     field_of(req.body, "refresh_token") +
                     R"(","token_type":"Bearer","expires_in":900})"};
}

const char* kTenantA = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const char* kTenantB = "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff";
}  // namespace

AXIAM_TEST("§9 rule 7 the same token for different tenants is two flights, each its own outcome") {
    Fixture f;
    f.replies->token_by_request = echo_tenant_and_token;
    f.replies->token_delay = std::chrono::milliseconds(60);
    auto client = make_client(f, kClientSecret, true, kTenantA);
    client.oidc_discover();
    f.replies->gate_expect = 2;

    std::string a, b;
    std::thread ta([&] {
        f.replies->gate_arrived.fetch_add(1, std::memory_order_release);
        a = axiam::detail::reveal(client.oidc_refresh(axiam::Sensitive<std::string>("shared-rt"),
                                                      std::nullopt, std::string(kTenantA))
                                      .access_token);
    });
    std::thread tb([&] {
        f.replies->gate_arrived.fetch_add(1, std::memory_order_release);
        b = axiam::detail::reveal(client.oidc_refresh(axiam::Sensitive<std::string>("shared-rt"),
                                                      std::nullopt, std::string(kTenantB))
                                      .access_token);
    });
    ta.join();
    tb.join();

    AXIAM_REQUIRE(f.replies->token_calls == 2);
    AXIAM_REQUIRE(a == std::string("access-") + kTenantA + "-shared-rt");
    AXIAM_REQUIRE(b == std::string("access-") + kTenantB + "-shared-rt");
}

AXIAM_TEST("§9 rule 7 the default tenant explicit, omitted or upper-case is one flight, one call") {
    Fixture f;
    f.replies->token_by_request = echo_tenant_and_token;
    f.replies->token_delay = std::chrono::milliseconds(60);
    auto client = make_client(f, kClientSecret, true, kTenantA);
    client.oidc_discover();
    f.replies->gate_expect = 4;
    f.replies->wire_expect = 1;  // counts requests reaching the transport; releases at once

    std::string upper = kTenantA;
    for (char& ch : upper) ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
    AXIAM_REQUIRE(upper != std::string(kTenantA));

    std::vector<std::string> got(4);
    std::vector<std::thread> threads;
    const std::vector<std::pair<std::optional<std::string>, std::optional<std::string>>> callers = {
        {std::nullopt, upper},                            // the same tenant, upper case: LEADS
        {std::nullopt, std::nullopt},                     // tenant omitted
        {std::nullopt, std::string(kTenantA)},            // default passed explicitly
        {std::string("openid"), std::string(kTenantA)}};  // another scope: not part of the key
    const auto start = [&](std::size_t i) {
        threads.emplace_back([&, i] {
            f.replies->gate_arrived.fetch_add(1, std::memory_order_release);
            got[i] = axiam::detail::reveal(
                client.oidc_refresh(axiam::Sensitive<std::string>("one-rt"), callers[i].first,
                                    callers[i].second)
                    .access_token);
        });
    };
    // The upper-case caller is made the leader: start it first and wait until its
    // request is on the wire, so the lower-case wire tenant is checked on every run.
    start(0);
    const auto limit = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (f.replies->wire_started.load(std::memory_order_acquire) < 1 &&
           std::chrono::steady_clock::now() < limit) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    for (std::size_t i = 1; i < callers.size(); ++i) start(i);
    for (auto& t : threads) t.join();

    AXIAM_REQUIRE(f.replies->token_calls == 1);
    // The one wire call, led by the upper-case caller, carried the canonical lower-case tenant.
    for (const auto& g : got) AXIAM_REQUIRE(g == std::string("access-") + kTenantA + "-one-rt");
}

AXIAM_TEST("§9 rule 7 a different token during a live flight gets its own call") {
    Fixture f;
    f.replies->token_by_request = echo_tenant_and_token;
    f.replies->token_delay = std::chrono::milliseconds(60);
    auto client = make_client(f, kClientSecret, true, kTenantA);
    client.oidc_discover();
    f.replies->gate_expect = 3;

    std::vector<std::string> got(3);
    const char* tokens[] = {"rt-A", "rt-A", "rt-B"};
    std::vector<std::thread> threads;
    for (int i = 0; i < 3; ++i) {
        threads.emplace_back([&, i] {
            f.replies->gate_arrived.fetch_add(1, std::memory_order_release);
            got[i] = axiam::detail::reveal(
                client.oidc_refresh(axiam::Sensitive<std::string>(tokens[i])).access_token);
        });
    }
    for (auto& t : threads) t.join();

    AXIAM_REQUIRE(f.replies->token_calls == 2);  // A's two callers share one call; B has its own
    AXIAM_REQUIRE(got[0] == std::string("access-") + kTenantA + "-rt-A");
    AXIAM_REQUIRE(got[1] == got[0]);
    AXIAM_REQUIRE(got[2] == std::string("access-") + kTenantA + "-rt-B");
}

AXIAM_TEST("§9 rule 7 flights of different tokens run concurrently on the wire") {
    // No lock is held across an oidc_refresh wire call, so a different key's call
    // STARTS while another's is held on the transport. 20 distinct tokens are all
    // held at once (the transport releases them only when all 20 are there); a
    // serialising guard would leave the wait to time out and one call at a time.
    Fixture f;
    f.replies->token_by_request = echo_tenant_and_token;
    auto client = make_client(f);
    client.oidc_discover();
    f.replies->wire_expect = 20;

    std::vector<std::string> got(20);
    std::vector<std::thread> threads;
    for (int i = 0; i < 20; ++i) {
        threads.emplace_back([&, i] {
            got[i] = axiam::detail::reveal(
                client.oidc_refresh(axiam::Sensitive<std::string>("rt-" + std::to_string(i)))
                    .access_token);
        });
    }
    for (auto& t : threads) t.join();

    AXIAM_REQUIRE(!f.replies->wire_timed_out.load());
    AXIAM_REQUIRE(f.replies->token_calls == 20);
    for (int i = 0; i < 20; ++i) {
        AXIAM_REQUIRE(got[i] == std::string("access-") + kTenantUuid + "-rt-" + std::to_string(i));
    }
}

AXIAM_TEST("§9 rule 7 an invalid tenant fails before any slot, discovery or token call") {
    Fixture f;
    auto client = make_client(f);
    bool threw = false;
    try {
        client.oidc_refresh(axiam::Sensitive<std::string>("rt"), std::nullopt,
                            std::string("not-a-uuid"));
    } catch (const axiam::AuthError&) {
        threw = true;
    }
    AXIAM_REQUIRE(threw);
    AXIAM_REQUIRE(f.replies->token_calls == 0);
    AXIAM_REQUIRE(f.st->requests.empty());
}

AXIAM_TEST("§9 rule 2 a failing flight shares its failure with every waiter") {
    // The other half of the rule: "that ONE OUTCOME shared with every concurrent
    // caller" — outcome, not success. Eight threads redeem one already-spent
    // token; one request goes out and all eight see the same `invalid_grant`. A
    // guard that only shared successes would leave the followers to make their
    // own requests and collect a second, differently-worded refusal each.
    Fixture f;
    f.replies->token_script = {{400, R"({"error":"invalid_grant"})"}};
    f.replies->token_delay = std::chrono::milliseconds(60);
    auto client = make_client(f);
    client.oidc_discover();

    f.replies->gate_expect = 8;

    std::vector<std::thread> threads;
    std::atomic<int> refused{0};
    for (int i = 0; i < 8; ++i) {
        threads.emplace_back([&] {
            f.replies->gate_arrived.fetch_add(1, std::memory_order_release);
            try {
                client.oidc_refresh(axiam::Sensitive<std::string>("spent-token"));
            } catch (const axiam::OAuthProtocolError& e) {
                if (e.error_code() == "invalid_grant") refused.fetch_add(1);
            }
        });
    }
    for (auto& t : threads) t.join();

    AXIAM_REQUIRE(f.replies->token_calls == 1);
    AXIAM_REQUIRE(refused.load() == 8);
}

// ---------------------------------------------------------------------------
// §12.7 logout
// ---------------------------------------------------------------------------

AXIAM_TEST("§12.7.2 logout_url uses the discovered endpoint, not concatenation") {
    Fixture f;
    auto client = make_client(f);
    const auto cfg = client.oidc_discover();
    const auto url = axiam::logout_url(cfg, "the-id-token", "https://app.test/bye", "st-1");
    AXIAM_REQUIRE(url.has_value());

    // Rule 1. The fixture's issuer is https://issuer.test while the
    // end_session_endpoint is on https://iam.example.com, so an implementation
    // that built "{issuer}/oauth2/end_session" would produce a different host —
    // the exact failure that works against AXIAM and breaks against every other
    // OP the same code is pointed at.
    AXIAM_REQUIRE(url->rfind("https://iam.example.com/oauth2/end_session?", 0) == 0);
    AXIAM_REQUIRE(url->find(kIssuer) == std::string::npos);
    AXIAM_REQUIRE(url->find("id_token_hint=the-id-token") != std::string::npos);
    AXIAM_REQUIRE(url->find("post_logout_redirect_uri=https%3A%2F%2Fapp.test%2Fbye") !=
                  std::string::npos);
    // Rule 2: passed through unmodified.
    AXIAM_REQUIRE(url->find("state=st-1") != std::string::npos);

    // Omitted when not supplied — and the SDK never INVENTS a state, because the
    // value only means something to the application that receives it back.
    const auto bare = axiam::logout_url(cfg, "the-id-token");
    AXIAM_REQUIRE(bare->find("state=") == std::string::npos);
    AXIAM_REQUIRE(bare->find("post_logout_redirect_uri=") == std::string::npos);

    // Rule 3: NOT pre-validated against a local list. The allow-list lives in
    // the client's server-side registration; a client-side copy would drift and
    // would reject a URI an operator had just registered.
    AXIAM_REQUIRE(axiam::logout_url(cfg, "tok", "https://somewhere-else.example/bye")
                      ->find("somewhere-else.example") != std::string::npos);

    // §12.7.1: there is no hint-less mode — no parameter on the wire names the
    // user another way, and inventing one would encourage exactly the request
    // the server refuses to act on.
    AXIAM_REQUIRE_FALSE(axiam::logout_url(cfg, "").has_value());

    // §12.7.2 rule 1 leaves no fallback: a document advertising no endpoint gets
    // nullopt rather than a guess.
    axiam::OidcConfiguration bare_cfg = cfg;
    bare_cfg.end_session_endpoint.reset();
    AXIAM_REQUIRE_FALSE(axiam::logout_url(bare_cfg, "tok").has_value());
}

namespace {

std::string logout_claims(const std::string& overrides = "") {
    return std::string("{\"iss\":\"") + kIssuer + "\",\"aud\":\"" + kClientId +
           "\",\"sid\":\"session-1\",\"sub\":\"user-1\",\"jti\":\"jti-1\",\"iat\":" +
           std::to_string(now() - 5) + ",\"exp\":" + std::to_string(now() + 120) +
           ",\"events\":{\"" + axiam::kBackchannelLogoutEvent + "\":{}}" + overrides + "}";
}

}  // namespace

AXIAM_TEST("§12.7.3 a valid logout token surfaces sid, sub and jti — and verifies twice") {
    Fixture f;
    axtest::TestKey key;
    f.replies->jwks_body = key.jwks_json();
    auto client = make_client(f);
    const std::string token = key.make_jwt("EdDSA", logout_claims());

    const auto t = client.verify_logout_token(token);
    // NEVER a bare boolean: the RP has to know WHICH session to end, and when
    // `sid` is present it must end that one only.
    AXIAM_REQUIRE(t.sid.value_or("") == "session-1");
    AXIAM_REQUIRE(t.subject.value_or("") == "user-1");
    AXIAM_REQUIRE(t.jwt_id.value_or("") == "jti-1");

    // Rule 7 / §12.7.6: delivery is at-least-once with retry, so a valid token
    // legitimately arrives twice. This SDK deliberately does NOT dedup
    // internally — it has no durable store and would silently drop a real second
    // logout after a restart — so `jti` is surfaced and dedup is the RP's job.
    // An SDK that failed the second delivery would break a legitimate retry.
    AXIAM_REQUIRE_NOTHROW(client.verify_logout_token(token));
}

AXIAM_TEST("§12.7.3 rule 3 a missing events member is rejected") {
    // This is what distinguishes a logout token from an ID token. An SDK that
    // skips it will accept a replayed ID token as a logout instruction.
    Fixture f;
    axtest::TestKey key;
    f.replies->jwks_body = key.jwks_json();
    auto client = make_client(f);
    const std::string payload = std::string("{\"iss\":\"") + kIssuer + "\",\"aud\":\"" +
                                kClientId + "\",\"sid\":\"s\",\"jti\":\"j\",\"iat\":" +
                                std::to_string(now() - 5) + ",\"exp\":" +
                                std::to_string(now() + 120) + "}";
    const std::string token = key.make_jwt("EdDSA", payload);
    try {
        client.verify_logout_token(token);
        AXIAM_REQUIRE(false);
    } catch (const axiam::AuthError& e) {
        AXIAM_REQUIRE(std::string(e.what()).find("events") != std::string::npos);
        // Rule 8: the error must not echo the token.
        AXIAM_REQUIRE(std::string(e.what()).find(token) == std::string::npos);
    }
}

AXIAM_TEST("§12.7.3 rule 4 a replayed ID token is rejected for carrying a nonce") {
    // §12.7.6 names this test and says to assert it with an OTHERWISE-VALID ID
    // token, because that is the actual attack: an attacker who captures an ID
    // token and POSTs it to the RP's back-channel endpoint. Back-Channel Logout
    // 1.0 §2.4 forbids a `nonce`, and its presence is the documented signature
    // of the replay — so this rejects rather than ignoring.
    Fixture f;
    axtest::TestKey key;
    f.replies->jwks_body = key.jwks_json();
    auto client = make_client(f);
    try {
        client.verify_logout_token(key.make_jwt("EdDSA", logout_claims(R"(,"nonce":"n-1")")));
        AXIAM_REQUIRE(false);
    } catch (const axiam::AuthError& e) {
        AXIAM_REQUIRE(std::string(e.what()).find("nonce") != std::string::npos);
    }
}

AXIAM_TEST("§12.7.3 the remaining rules all reject") {
    Fixture f;
    axtest::TestKey key;
    f.replies->jwks_body = key.jwks_json();
    auto client = make_client(f);
    const std::string events =
        std::string(",\"events\":{\"") + axiam::kBackchannelLogoutEvent + "\":{}}";

    // Rule 5: a token naming neither sid nor sub identifies nothing.
    AXIAM_REQUIRE_THROWS_AS(
        client.verify_logout_token(key.make_jwt(
            "EdDSA", std::string("{\"iss\":\"") + kIssuer + "\",\"aud\":\"" + kClientId +
                         "\",\"exp\":" + std::to_string(now() + 120) + events)),
        axiam::AuthError);

    // Rule 2: a token minted for another RP must not be accepted here.
    AXIAM_REQUIRE_THROWS_AS(
        client.verify_logout_token(key.make_jwt(
            "EdDSA", std::string("{\"iss\":\"") + kIssuer +
                         "\",\"aud\":\"other-rp\",\"sid\":\"s\",\"exp\":" +
                         std::to_string(now() + 120) + events)),
        axiam::AuthError);

    // ...and one minted by another OP.
    AXIAM_REQUIRE_THROWS_AS(
        client.verify_logout_token(key.make_jwt(
            "EdDSA", std::string("{\"iss\":\"https://evil.test\",\"aud\":\"") + kClientId +
                         "\",\"sid\":\"s\",\"exp\":" + std::to_string(now() + 120) + events)),
        axiam::AuthError);

    // Rule 6: AXIAM issues a 120 s lifetime, and a stale one is a replay
    // candidate rather than a late delivery.
    AXIAM_REQUIRE_THROWS_AS(
        client.verify_logout_token(key.make_jwt(
            "EdDSA", std::string("{\"iss\":\"") + kIssuer + "\",\"aud\":\"" + kClientId +
                         "\",\"sid\":\"s\",\"exp\":" + std::to_string(now() - 1800) + events)),
        axiam::AuthError);
}

AXIAM_TEST("§12.7.3 rule 1 a bad signature is rejected through the same §12.4 verifier") {
    Fixture f;
    axtest::TestKey key;
    f.replies->jwks_body = key.jwks_json();
    auto client = make_client(f);
    std::string token = key.make_jwt("EdDSA", logout_claims());
    const auto dot = token.find('.');
    token[dot + 3] = (token[dot + 3] == 'a') ? 'b' : 'a';
    try {
        client.verify_logout_token(token);
        AXIAM_REQUIRE(false);
    } catch (const axiam::OidcValidationError& e) {
        // No second key-fetching path, so it fails the same way an ID token
        // would.
        AXIAM_REQUIRE(e.reason() == axiam::OidcValidationReason::kInvalidSignature);
    }
}

// ---------------------------------------------------------------------------
// Contract 1.69 (#880): the logout token carries its JWKS `kid`; the key is
// selected by it, exactly as §12.4 rule 2 does for every other token.
// ---------------------------------------------------------------------------

namespace {

// A JWKS holding both keys, the one that SIGNS second: a verifier that takes the
// first (or the only) key fails the server-shaped test below.
std::string two_key_jwks(const axtest::TestKey& first, const axtest::TestKey& second) {
    const auto member = [](const axtest::TestKey& k) {
        return std::string("{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"kid\":\"") + k.kid +
               "\",\"x\":\"" + axtest::b64url_encode(k.raw_public()) + "\"}";
    };
    return "{\"keys\":[" + member(first) + "," + member(second) + "]}";
}

// The claims the server puts in a logout token: iss, aud, iat, exp, jti, sid, sub, events.
std::string server_logout_claims() { return logout_claims(); }

// The header exactly as the server signs it from contract 1.69. The fixture adds nothing.
std::string server_logout_header(const std::string& kid) {
    return std::string("{\"alg\":\"EdDSA\",\"typ\":\"logout+jwt\",\"kid\":\"") + kid + "\"}";
}

}  // namespace

AXIAM_TEST("§12.7.3 rule 1 (1.69): a server-shaped logout token verifies against a two-key JWKS") {
    Fixture f;
    axtest::TestKey rotated_out;
    rotated_out.kid = "old-key";
    axtest::TestKey signer;
    signer.kid = "new-key";
    f.replies->jwks_body = two_key_jwks(rotated_out, signer);
    auto client = make_client(f);

    const std::string token =
        signer.make_jwt_with_header(server_logout_header(signer.kid), server_logout_claims());
    const auto t = client.verify_logout_token(token);
    AXIAM_REQUIRE(t.sid.value_or("") == "session-1");
    AXIAM_REQUIRE(t.subject.value_or("") == "user-1");
    AXIAM_REQUIRE(t.jwt_id.value_or("") == "jti-1");
}

AXIAM_TEST("§12.7.3 rule 1 (1.69): a kid-less logout token is refused as unknown_kid, even from a one-key JWKS") {
    Fixture f;
    axtest::TestKey key;  // the ONLY key of the set, and it did sign the token
    f.replies->jwks_body = key.jwks_json();
    auto client = make_client(f);

    const std::string token = key.make_jwt_with_header(
        R"({"alg":"EdDSA","typ":"logout+jwt"})", server_logout_claims());
    try {
        client.verify_logout_token(token);
        AXIAM_REQUIRE(false);
    } catch (const axiam::OidcValidationError& e) {
        AXIAM_REQUIRE(e.reason() == axiam::OidcValidationReason::kUnknownKid);
        AXIAM_REQUIRE(std::string(e.what()).find(token) == std::string::npos);
    }
}

AXIAM_TEST("§12.7.3 rule 1 (1.69): an unknown kid on a logout token is refused as unknown_kid") {
    Fixture f;
    axtest::TestKey key;
    f.replies->jwks_body = key.jwks_json();
    auto client = make_client(f);

    const std::string token =
        key.make_jwt_with_header(server_logout_header("not-published"), server_logout_claims());
    try {
        client.verify_logout_token(token);
        AXIAM_REQUIRE(false);
    } catch (const axiam::OidcValidationError& e) {
        AXIAM_REQUIRE(e.reason() == axiam::OidcValidationReason::kUnknownKid);
    }
}

AXIAM_TEST("§10.1 rules 10 and 11 stay off the logout-token and ID-token paths") {
    Fixture f;
    axtest::TestKey key;
    f.replies->jwks_body = key.jwks_json();
    auto client = make_client(f);

    // Logout token: `typ: logout+jwt` is not `at+jwt`, and the verifier still takes it.
    const std::string logout =
        key.make_jwt_with_header(server_logout_header(key.kid), server_logout_claims());
    AXIAM_REQUIRE_NOTHROW(client.verify_logout_token(logout));

    // ID token (`typ: JWT`), through the verifier the access-token guard shares.
    auto st = std::make_shared<axtest::FakeState>();
    axiam::JwksVerifier verifier(axtest::jwks_transport(st, key.jwks_json()),
                                 "https://api.example.test");
    const std::string id_claims = std::string("{\"iss\":\"") + kIssuer + "\",\"aud\":\"" +
                                  kClientId + "\",\"sub\":\"user-1\",\"exp\":" +
                                  std::to_string(now() + 300) + "}";
    const std::string id_token = key.make_jwt_with_header(
        std::string("{\"alg\":\"EdDSA\",\"typ\":\"JWT\",\"kid\":\"") + key.kid + "\"}", id_claims);
    AXIAM_REQUIRE(verifier.verify_with_reason(id_token).ok);
    AXIAM_REQUIRE(verifier.verify_with_reason(logout).ok);

    // ...while the access-token entry point refuses both (rule 10, by header alone).
    const auto id_as_access = verifier.verify_access_token_signature_unchecked(id_token);
    AXIAM_REQUIRE_FALSE(id_as_access.ok);
    AXIAM_REQUIRE(id_as_access.detail == axiam::JwtVerification::kDetailTypNotAccessToken);
    const auto logout_as_access = verifier.verify_access_token_signature_unchecked(logout);
    AXIAM_REQUIRE_FALSE(logout_as_access.ok);
    AXIAM_REQUIRE(logout_as_access.detail == axiam::JwtVerification::kDetailTypNotAccessToken);

    // Rule 11 (`purpose` claim) stays off these paths too: both tokens still verify
    // with a `purpose` member in their claims...
    const std::string logout_p = key.make_jwt_with_header(
        server_logout_header(key.kid), logout_claims(R"(,"purpose":"x")"));
    AXIAM_REQUIRE_NOTHROW(client.verify_logout_token(logout_p));
    AXIAM_REQUIRE(verifier.verify_with_reason(logout_p).ok);
    std::string id_claims_p = id_claims;
    id_claims_p.insert(id_claims_p.size() - 1, R"(,"purpose":"x")");
    const std::string id_token_p = key.make_jwt_with_header(
        std::string("{\"alg\":\"EdDSA\",\"typ\":\"JWT\",\"kid\":\"") + key.kid + "\"}",
        id_claims_p);
    AXIAM_REQUIRE(verifier.verify_with_reason(id_token_p).ok);

    // ...while the access-token guard refuses all of them.
    axiam::AuthenticatorOptions any_audience;
    any_audience.accept_any_tenant_audience = true;  // refused for typ/purpose, not for `aud`
    axiam::TokenAuthenticator auth(verifier, "11111111-1111-1111-1111-111111111111",
                                   any_audience);
    for (const std::string* t : {&logout, &id_token, &logout_p, &id_token_p}) {
        AXIAM_REQUIRE_FALSE(auth.try_authenticate(*t).has_value());
    }
}

AXIAM_TEST("1.75: a logout token whose only subject is unusable names no session") {
    for (const char* bad : {R"({"sub":""})", R"({"sub":42})", R"({"sid":""})"}) {
        Fixture f;
        axtest::TestKey key;
        f.replies->jwks_body = key.jwks_json();
        auto client = make_client(f);
        auto claims = nlohmann::json::parse(logout_claims());
        claims.erase("sid");
        claims.erase("sub");
        claims.update(nlohmann::json::parse(bad));
        AXIAM_REQUIRE_THROWS_AS(client.verify_logout_token(key.make_jwt("EdDSA", claims.dump())),
                                axiam::AuthError);
    }
}

AXIAM_TEST("1.75: a logout token's times are range checked") {
    for (const char* bad : {",\"exp\":1e300", ",\"iat\":1e300", ",\"iat\":-1e300",
                            ",\"iat\":18446744073709551615", ",\"nbf\":\"1\"",
                            ",\"nbf\":null", ",\"nbf\":253402300799"}) {
        Fixture f;
        axtest::TestKey key;
        f.replies->jwks_body = key.jwks_json();
        auto client = make_client(f);
        AXIAM_REQUIRE_THROWS_AS(
            client.verify_logout_token(key.make_jwt("EdDSA", logout_claims(bad))), axiam::AuthError);
    }
}

AXIAM_TEST("1.75 M2: a present sid or sub must be a non-empty string, beside a good one too") {
    for (const char* bad : {R"({"sub":""})", R"({"sub":42})", R"({"sub":null})", R"({"sid":""})",
                            R"({"sid":7})", R"({"sid":null})", R"({"sid":["s"]})"}) {
        for (const bool other : {true, false}) {
            Fixture f;
            axtest::TestKey key;
            f.replies->jwks_body = key.jwks_json();
            auto client = make_client(f);
            auto claims = nlohmann::json::parse(logout_claims());
            claims["sid"] = "session-1";
            claims["sub"] = "user-1";
            if (!other) {
                claims.erase("sid");
                claims.erase("sub");
            }
            claims.update(nlohmann::json::parse(bad));
            AXIAM_REQUIRE_THROWS_AS(client.verify_logout_token(key.make_jwt("EdDSA", claims.dump())),
                                    axiam::AuthError);
        }
    }
}
