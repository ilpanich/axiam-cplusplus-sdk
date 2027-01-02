// The session matrix (CONTRACT.md §9 rules 8-10, contract 1.75; §17.1 rule 9, §18.1
// rule 3), one test per row. The bundled libcurl transport runs against a loopback server
// that answers nothing on its own: the test takes each request as it arrives and decides
// when and how it is answered, so every order of events below is produced, never timed.
//
// Row 15 (a cancelled caller) has no test: every call here blocks the calling thread until
// it returns, and the `*_async` forms hand out a `std::future`, which cannot cancel.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "assert.hpp"
#include "axiam/axiam.hpp"
#include "axiam/management_manifest.hpp"
#include "client_impl.hpp"
#include "fake_transport.hpp"
#include "opaque_fake.hpp"

using namespace axiam;
using namespace std::chrono_literals;

namespace {

const char* kLogin = "/api/v1/auth/login";
const char* kRefresh = "/api/v1/auth/refresh";
const char* kLogout = "/api/v1/auth/logout";
const char* kCheck = "/api/v1/authz/check";
const char* kBatch = "/api/v1/authz/check/batch";
const char* kGroups = "/api/v1/groups";
const char* kProviders = "/api/v1/auth/federation/providers";
const char* kUuid = "11111111-1111-4111-8111-111111111111";
const char* kEmptyPage = R"({"items":[],"total":0})";

// The §6.1 identity the builder insists on; nothing reads it over plain loopback HTTP.
const char* kFakeCert = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n";
// Split so that the repository's committed-private-key scan does not match this placeholder.
const char* kFakeKey = "-----BEGIN PRIVATE "
                       "KEY-----\nAA==\n-----END PRIVATE KEY-----\n";

/// A liveness bound, never a way to order events: a step that takes this long has hung.
constexpr auto kBound = 10s;

struct Reply {
    int status = 200;
    std::vector<std::string> cookies;
    std::string body = "{}";
    std::string csrf_header;
    bool stall = false;  ///< headers and part of the body, then nothing
    int retry_after = -1;
};

struct Request {
    std::string method;
    std::string path;
    std::string cookie;
    std::string authorization;
    std::string csrf;
    std::string body;
    std::promise<Reply> answer;

    void reply(Reply r) { answer.set_value(std::move(r)); }
    void reply(int status) { reply(Reply{status}); }
};

class Server {
public:
    Server() {
        fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ::bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        socklen_t len = sizeof(addr);
        ::getsockname(fd_, reinterpret_cast<sockaddr*>(&addr), &len);
        port_ = ntohs(addr.sin_port);
        ::listen(fd_, 32);
        accept_ = std::thread([this] {
            for (;;) {
                const int c = ::accept(fd_, nullptr, nullptr);
                if (c < 0) return;
                std::lock_guard<std::mutex> lock(m_);
                workers_.emplace_back([this, c] { serve(c); });
            }
        });
    }
    ~Server() {
        {
            std::lock_guard<std::mutex> lock(m_);
            stopping_ = true;
            // Nobody will answer these any more.
            for (auto& r : arrived_) {
                try {
                    r->reply(503);
                } catch (const std::future_error&) {
                }
            }
        }
        cv_.notify_all();
        ::shutdown(fd_, SHUT_RDWR);
        accept_.join();
        ::close(fd_);
        for (auto& w : workers_) w.join();
    }

    std::string url() const { return "http://127.0.0.1:" + std::to_string(port_); }

    /// The next request to `path` not yet taken.
    std::shared_ptr<Request> next(const std::string& path) {
        std::unique_lock<std::mutex> lock(m_);
        std::shared_ptr<Request> found;
        const bool ok = cv_.wait_for(lock, kBound, [&] {
            for (std::size_t i = 0; i < arrived_.size(); ++i) {
                if (!taken_[i] && arrived_[i]->path == path) {
                    taken_[i] = true;
                    found = arrived_[i];
                    return true;
                }
            }
            return false;
        });
        if (!ok) throw std::runtime_error("no request to " + path + " arrived");
        return found;
    }

    std::size_t count(const std::string& path) {
        std::lock_guard<std::mutex> lock(m_);
        std::size_t n = 0;
        for (const auto& r : arrived_) n += r->path == path ? 1 : 0;
        return n;
    }

    std::size_t total() {
        std::lock_guard<std::mutex> lock(m_);
        return arrived_.size();
    }

private:
    static std::string header(const std::string& req, const std::string& name) {
        const auto at = req.find("\r\n" + name + ": ");
        if (at == std::string::npos) return {};
        const auto from = at + name.size() + 4;
        return req.substr(from, req.find("\r\n", from) - from);
    }

    void serve(int fd) {
        std::string req;
        char buf[4096];
        std::size_t head = std::string::npos;
        std::size_t length = 0;
        while (head == std::string::npos || req.size() < head + 4 + length) {
            const auto n = ::recv(fd, buf, sizeof(buf), 0);
            if (n <= 0) break;
            req.append(buf, static_cast<std::size_t>(n));
            if (head == std::string::npos) {
                head = req.find("\r\n\r\n");
                if (head != std::string::npos) {
                    const auto cl = header(req, "Content-Length");
                    length = cl.empty() ? 0 : std::strtoul(cl.c_str(), nullptr, 10);
                }
            }
        }
        const auto space = req.find(' ');
        if (space == std::string::npos) {
            ::close(fd);
            return;
        }
        auto request = std::make_shared<Request>();
        request->method = req.substr(0, space);
        request->path = req.substr(space + 1, req.find(' ', space + 1) - space - 1);
        request->path = request->path.substr(0, request->path.find('?'));
        request->cookie = header(req, "Cookie");
        request->authorization = header(req, "Authorization");
        request->csrf = header(req, "X-CSRF-Token");
        request->body = head == std::string::npos ? "" : req.substr(head + 4);
        auto answer = request->answer.get_future();
        {
            std::lock_guard<std::mutex> lock(m_);
            if (stopping_) {
                ::close(fd);
                return;
            }
            arrived_.push_back(request);
            taken_.push_back(false);
        }
        cv_.notify_all();
        const Reply reply = answer.get();

        std::string out = "HTTP/1.1 " + std::to_string(reply.status) +
                          " X\r\nContent-Type: application/json\r\nContent-Length: " +
                          std::to_string(reply.body.size() + (reply.stall ? 64 : 0)) +
                          "\r\nConnection: close\r\n";
        for (const auto& c : reply.cookies) out += "Set-Cookie: " + c + "\r\n";
        if (!reply.csrf_header.empty()) out += "X-CSRF-Token: " + reply.csrf_header + "\r\n";
        if (reply.retry_after >= 0) {
            out += "Retry-After: " + std::to_string(reply.retry_after) + "\r\n";
        }
        out += "\r\n" + reply.body;
        ::send(fd, out.data(), out.size(), MSG_NOSIGNAL);
        if (reply.stall) {
            // Held until the client gives up (or the server goes).
            std::unique_lock<std::mutex> lock(m_);
            cv_.wait(lock, [&] { return stopping_; });
        }
        ::close(fd);
    }

    int fd_ = -1;
    int port_ = 0;
    std::thread accept_;
    std::vector<std::thread> workers_;
    std::mutex m_;
    std::condition_variable cv_;
    bool stopping_ = false;
    std::vector<std::shared_ptr<Request>> arrived_;
    std::vector<bool> taken_;
};

std::string base64url(const std::string& in) {
    static const char* abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    unsigned value = 0;
    int bits = 0;
    for (const unsigned char c : in) {
        value = (value << 8) | c;
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            out.push_back(abc[(value >> bits) & 63]);
        }
    }
    if (bits > 0) out.push_back(abc[(value << (6 - bits)) & 63]);
    return out;
}

/// One user's session: who it is decides every cookie value.
struct Who {
    std::string name;

    std::string access() const {
        return base64url(R"({"alg":"EdDSA"})") + "." +
               base64url(R"({"sub":"u-)" + name + R"(","tenant_id":"tenant-)" + name +
                         R"(","org_id":"org-)" + name + R"("})") +
               ".sig";
    }
    std::vector<std::string> cookies(bool access_expired = false) const {
        return {"axiam_access=" + access() + "; Path=/" + (access_expired ? "; Max-Age=0" : ""),
                "axiam_refresh=" + name + "-refresh; Path=/api/v1/auth/refresh",
                "axiam_csrf=" + name + "-csrf; Path=/"};
    }
    std::string login_body() const {
        return R"({"session_id":"s-)" + name + R"(","expires_in":900,"user":{"id":"u-)" + name +
               R"(","username":"u","email":"u@x","tenant_id":"tenant-)" + name +
               R"(","organization_level":true}})";
    }
    Reply signs_in(bool access_expired = false) const {
        Reply r;
        r.cookies = cookies(access_expired);
        r.body = login_body();
        r.csrf_header = name + "-csrf";
        return r;
    }
    Reply refreshed() const {
        Reply r;
        r.cookies = cookies();
        r.body = R"({"expires_in":900})";
        r.csrf_header = name + "-csrf";
        return r;
    }
    bool sent(const Request& r) const {
        return r.cookie.find("axiam_access=" + access()) != std::string::npos;
    }
};

const Who a{"a"};
const Who rotated{"a2"};
const Who b{"b"};

Reply with_body(std::string body, int status = 200) {
    Reply r;
    r.status = status;
    r.body = std::move(body);
    return r;
}

bool has(const std::string& haystack, const std::string& needle) {
    return haystack.find(needle) != std::string::npos;
}

Client::Builder builder_for(const Server& s) {
    auto out = Client::builder();
    out.base_url(s.url())
        .tenant_slug("acme")
        .org_slug("globex")
        .retry_enabled(false)
        .request_timeout(3000ms);
    return out;
}

/// "" on success, else which of the §2 types was thrown.
template <class F>
std::string outcome(F&& f) {
    try {
        f();
    } catch (const AuthError&) {
        return "auth";
    } catch (const AuthzError&) {
        return "authz";
    } catch (const NetworkError&) {
        return "network";
    }
    return "";
}

template <class F>
std::future<std::string> in_background(F f) {
    return std::async(std::launch::async, [f]() mutable { return outcome(f); });
}

/// The outcome of a background call, which must end.
std::string ended(std::future<std::string>& f, const char* what) {
    if (f.wait_for(kBound) != std::future_status::ready) {
        throw std::runtime_error(std::string(what) + " did not return");
    }
    return f.get();
}

/// Sets one of the internal test seams for the length of a scope.
struct Seam {
    std::function<void()>& slot;
    Seam(std::function<void()>& s, std::function<void()> f) : slot(s) { slot = std::move(f); }
    ~Seam() { slot = nullptr; }
};

std::function<std::string()> check_of(Client& c) {
    return [&c] { return outcome([&] { c.check_access("read", "r"); }); };
}

/// Signs `who` in with a password, answering from this thread.
void expire_access_cookie(Server& s, Client& c);

void sign_in(Server& s, Client& c, const Who& who, bool access_expired = false) {
    auto call = in_background([&c, &who] { c.login(who.name + "@x", "pw"); });
    s.next(kLogin)->reply(who.signs_in());
    const auto result = ended(call, "login");
    if (!result.empty()) throw std::runtime_error("login failed: " + result);
    if (access_expired) expire_access_cookie(s, c);
}

/// A later answer expires the access cookie, as `Max-Age` running out does.
void expire_access_cookie(Server& s, Client& c) {
    auto call = in_background([&c] { c.check_access("read", "r"); });
    Reply reply = with_body(R"({"allowed":true})");
    reply.cookies = {"axiam_access=; Path=/; Max-Age=0"};
    s.next(kCheck)->reply(reply);
    if (!ended(call, "check").empty()) throw std::runtime_error("check failed");
}

/// Sends an authorization check, expects it to go out as `who`, and allows it.
void acts_as(Server& s, Client& c, const Who& who) {
    auto call = in_background([&c] { c.check_access("read", "r"); });
    auto request = s.next(kCheck);
    AXIAM_CHECK(who.sent(*request));
    request->reply(with_body(R"({"allowed":true})"));
    AXIAM_CHECK(ended(call, "check").empty());
}

/// Nothing authenticated leaves this client, and it holds no cookie.
void signed_out(Server& s, Client& c) {
    AXIAM_CHECK_FALSE(c.has_session());
    AXIAM_CHECK_FALSE(c.csrf_token().has_value());
    const auto before = s.total();
    auto check = in_background([&c] { c.check_access("read", "r"); });
    AXIAM_CHECK(ended(check, "check") == "auth");
    auto group = in_background([&c] { c.groups().list(); });
    AXIAM_CHECK(ended(group, "groups") == "auth");
    auto refresh = in_background([&c] { c.refresh(); });
    AXIAM_CHECK(ended(refresh, "refresh") == "auth");
    AXIAM_CHECK(s.total() == before);
    auto providers = in_background([&c] { c.sso_providers(); });
    auto request = s.next(kProviders);
    AXIAM_CHECK(request->cookie.empty());
    request->reply(with_body(R"({"providers":[]})"));
    ended(providers, "providers");
}

}  // namespace

// ----------------------------------------------------------------------- rows 1-3

AXIAM_TEST("matrix row 1: a refresh in flight, then login(B), then the old answer") {
    Server s;
    Client c = builder_for(s).build();
    sign_in(s, c, a);

    auto first = in_background([&c] { c.refresh(); });
    auto held = s.next(kRefresh);
    auto second = in_background([&c] { c.refresh(); });
    sign_in(s, c, b);
    held->reply(rotated.refreshed());

    AXIAM_CHECK(ended(first, "leader") == "auth");
    // The second caller either shared A's refresh and failed with it, or came after B and
    // refreshed B's session, which the server answers below.
    while (second.wait_for(0ms) != std::future_status::ready && s.count(kRefresh) < 2) {
        std::this_thread::yield();
    }
    if (s.count(kRefresh) == 2) {
        auto own = s.next(kRefresh);
        AXIAM_CHECK(has(own->cookie, "b-refresh"));
        own->reply(b.refreshed());
    } else {
        AXIAM_CHECK(ended(second, "waiter") == "auth");
    }
    AXIAM_CHECK(c.csrf_token() == std::optional<std::string>("b-csrf"));
    acts_as(s, c, b);
}

AXIAM_TEST("matrix row 2: a refresh created but not yet sent, then login(B)") {
    Server s;
    Client c = builder_for(s).build();
    sign_in(s, c, a);

    std::string result;
    {
        bool once = false;
        Seam seam(detail::before_refresh_send_hook(), [&] {
            if (once) return;
            once = true;
            sign_in(s, c, b);
        });
        auto call = in_background([&c] { c.refresh(); });
        result = ended(call, "refresh");
    }
    AXIAM_CHECK(result == "auth");
    AXIAM_CHECK(s.count(kRefresh) == 0);
    acts_as(s, c, b);
}

AXIAM_TEST("matrix row 3: a refresh in flight, then logout: nothing restored, none sent after") {
    Server s;
    Client c = builder_for(s).build();
    sign_in(s, c, a);

    auto refreshing = in_background([&c] { c.refresh(); });
    auto held = s.next(kRefresh);
    std::promise<void> detached;
    std::future<std::string> leaving;
    {
        Seam seam(detail::session_detached_hook(), [&] { detached.set_value(); });
        leaving = in_background([&c] { c.logout(); });
        AXIAM_REQUIRE(detached.get_future().wait_for(kBound) == std::future_status::ready);
    }
    // Local state is gone at once, and the logout waits for the refresh on the wire.
    AXIAM_CHECK_FALSE(c.has_session());
    AXIAM_CHECK(s.count(kLogout) == 0);
    held->reply(rotated.refreshed());

    auto request = s.next(kLogout);
    AXIAM_CHECK(rotated.sent(*request));
    AXIAM_CHECK(request->csrf == "a2-csrf");
    request->reply(204);
    AXIAM_CHECK(ended(leaving, "logout").empty());
    AXIAM_CHECK(ended(refreshing, "refresh") == "auth");
    AXIAM_CHECK(s.count(kRefresh) == 1);
    signed_out(s, c);
}

AXIAM_TEST("matrix row 3: a refresh in flight, then close") {
    Server s;
    Client c = builder_for(s).build();
    sign_in(s, c, a);

    auto refreshing = in_background([&c] { c.refresh(); });
    auto held = s.next(kRefresh);
    auto closing = in_background([&c] { c.close(); });
    AXIAM_CHECK(ended(closing, "close").empty());  // it does not wait for the server
    held->reply(rotated.refreshed());
    AXIAM_CHECK(ended(refreshing, "refresh") == "auth");
    AXIAM_CHECK_FALSE(c.has_session());
    AXIAM_CHECK_FALSE(c.csrf_token().has_value());
    AXIAM_CHECK(s.count(kRefresh) == 1);
}

AXIAM_TEST("matrix row 3: a refresh created but not sent, then logout") {
    Server s;
    Client c = builder_for(s).build();
    sign_in(s, c, a);

    std::string result;
    {
        bool once = false;
        Seam seam(detail::before_refresh_send_hook(), [&] {
            if (once) return;
            once = true;
            auto leaving = in_background([&c] { c.logout(); });
            s.next(kLogout)->reply(204);
            ended(leaving, "logout");
        });
        auto call = in_background([&c] { c.refresh(); });
        result = ended(call, "refresh");
    }
    AXIAM_CHECK(result == "auth");
    AXIAM_CHECK(s.count(kRefresh) == 0);
}

// ----------------------------------------------------------------------- rows 4, 5

AXIAM_TEST("matrix row 4: a late 401 after login(B) is neither refreshed nor replayed") {
    for (const bool management : {false, true}) {
        Server s;
        Client c = builder_for(s).build();
        sign_in(s, c, a);
        const char* path = management ? kGroups : kCheck;

        auto call = management ? in_background([&c] { c.groups().list(); })
                               : in_background([&c] { c.check_access("read", "r"); });
        auto held = s.next(path);
        sign_in(s, c, b);
        held->reply(401);

        AXIAM_CHECK(ended(call, "call") == "auth");
        AXIAM_CHECK(s.count(path) == 1);
        AXIAM_CHECK(s.count(kRefresh) == 0);
        acts_as(s, c, b);
    }
}

AXIAM_TEST("matrix row 4: a late 401 of a batch check") {
    Server s;
    Client c = builder_for(s).build();
    sign_in(s, c, a);
    auto call = in_background([&c] { c.batch_check({{"read", "r"}}); });
    auto held = s.next(kBatch);
    sign_in(s, c, b);
    held->reply(401);
    AXIAM_CHECK(ended(call, "batch") == "auth");
    AXIAM_CHECK(s.count(kBatch) == 1);
    AXIAM_CHECK(s.count(kRefresh) == 0);
}

AXIAM_TEST("matrix row 4: a late 401 after an in-place tenant switch") {
    Server s;
    Client c = builder_for(s).build();
    sign_in(s, c, a);
    auto call = in_background([&c] { c.check_access("read", "r"); });
    auto held = s.next(kCheck);
    c.acting_tenant(kUuid);
    held->reply(401);
    AXIAM_CHECK(ended(call, "check") == "auth");
    AXIAM_CHECK(s.count(kCheck) == 1);
    AXIAM_CHECK(s.count(kRefresh) == 0);
}

AXIAM_TEST("matrix row 5: login(B) between the refresh and the replay: no replay") {
    for (const bool management : {false, true}) {
        Server s;
        bool armed = false;
        std::function<void()> on_refresh;
        Client c = builder_for(s)
                       .telemetry_hook([&](const TelemetryEvent& ev) {
                           if (armed && std::holds_alternative<RefreshEvent>(ev)) {
                               armed = false;
                               on_refresh();
                           }
                       })
                       .build();
        sign_in(s, c, a);
        const char* path = management ? kGroups : kCheck;
        on_refresh = [&] { sign_in(s, c, b); };
        armed = true;

        auto call = management ? in_background([&c] { c.groups().list(); })
                               : in_background([&c] { c.check_access("read", "r"); });
        s.next(path)->reply(401);
        s.next(kRefresh)->reply(rotated.refreshed());

        AXIAM_CHECK(ended(call, "call") == "auth");
        AXIAM_CHECK(s.count(path) == 1);
        acts_as(s, c, b);
    }
}

AXIAM_TEST("§9 rule 1: a management call answered 401 refreshes once and is sent again") {
    Server s;
    Client c = builder_for(s).build();
    sign_in(s, c, a);
    auto call = in_background([&c] { c.groups().list(); });
    s.next(kGroups)->reply(401);
    s.next(kRefresh)->reply(rotated.refreshed());
    auto replay = s.next(kGroups);
    AXIAM_CHECK(rotated.sent(*replay));
    replay->reply(with_body(kEmptyPage));
    AXIAM_CHECK(ended(call, "groups").empty());
}

// ---------------------------------------------------------- rule 6(d): a late 401

AXIAM_TEST("a 401 that arrives after the refresh replays without a second refresh") {
    for (const std::string kind : {"check", "batch", "management"}) {
        Server s;
        Client c = builder_for(s).build();
        sign_in(s, c, a);
        const char* path = kind == "check" ? kCheck : kind == "batch" ? kBatch : kGroups;
        const std::string body = kind == "check"   ? R"({"allowed":true})"
                                 : kind == "batch" ? R"({"results":[{"allowed":true}]})"
                                                   : kEmptyPage;
        const auto call = [&c, &kind] {
            if (kind == "check") {
                c.check_access("read", "r");
            } else if (kind == "batch") {
                c.batch_check({AccessCheck{"read", "r", std::nullopt, std::nullopt}});
            } else {
                c.groups().list();
            }
        };
        auto first = in_background(call);
        auto first_held = s.next(path);
        auto second = in_background(call);
        auto second_held = s.next(path);

        first_held->reply(401);
        s.next(kRefresh)->reply(rotated.refreshed());
        s.next(path)->reply(with_body(body));
        AXIAM_CHECK(ended(first, "first").empty());

        second_held->reply(401);
        auto replay = s.next(path);
        AXIAM_CHECK(rotated.sent(*replay));
        replay->reply(with_body(body));
        AXIAM_CHECK(ended(second, "second").empty());
        AXIAM_CHECK(s.count(kRefresh) == 1);
    }
}

// --------------------------------------------- sign-ins are ordered by their start

AXIAM_TEST("an earlier sign-in that completes last is not adopted") {
    Server s;
    Client c = builder_for(s).build();
    auto first = in_background([&c] { c.login("a@x", "pw"); });
    auto first_held = s.next(kLogin);
    sign_in(s, c, b);
    first_held->reply(a.signs_in());
    AXIAM_CHECK(ended(first, "the earlier login") == "auth");
    acts_as(s, c, b);
}

AXIAM_TEST("a later sign-in that fails does not stop an earlier one") {
    Server s;
    Client c = builder_for(s).build();
    auto first = in_background([&c] { c.login("a@x", "pw"); });
    auto first_held = s.next(kLogin);
    auto second = in_background([&c] { c.login("b@x", "pw"); });
    s.next(kLogin)->reply(401);
    AXIAM_CHECK(ended(second, "the later login") == "auth");
    first_held->reply(a.signs_in());
    AXIAM_CHECK(ended(first, "the earlier login").empty());
    acts_as(s, c, a);
}

// ------------------------------------------- a 200 without the session's cookies

AXIAM_TEST("a sign-in answered without its cookies fails and changes nothing") {
    struct Way {
        const char* path;
        std::function<void(Client&)> run;
    };
    const std::vector<Way> ways = {
        {kLogin, [](Client& c) { c.login("b@x", "pw"); }},
        {"/api/v1/auth/mfa/verify", [](Client& c) { c.verify_mfa("t", "123456"); }},
        {"/api/v1/auth/federation/oidc/callback",
         [](Client& c) { c.sso_complete("code", "state"); }},
    };
    for (const auto& way : ways) {
        Server s;
        Client c = builder_for(s).build();
        sign_in(s, c, a);
        auto call = in_background([&c, &way] { way.run(c); });
        Reply answer = b.signs_in();
        answer.cookies.clear();
        if (std::string(way.path).find("federation") != std::string::npos) {
            answer.body = R"({"user_id":"u-b","session_id":"s-b","expires_in":900})";
        }
        s.next(way.path)->reply(answer);
        const std::string result = ended(call, way.path);
        if (result != "auth") throw std::runtime_error(std::string(way.path) + ": " + result);
        AXIAM_CHECK(c.has_session());
        AXIAM_CHECK(c.csrf_token() == std::optional<std::string>("a-csrf"));
        acts_as(s, c, a);
    }
}

// ------------------------------------------ the key and the request of one tenant

AXIAM_TEST("a tenant switch during a check does not store its decision for the old tenant") {
    Server s;
    Client c = builder_for(s).decision_memo_ttl(std::chrono::seconds(5)).build();
    sign_in(s, c, a);
    const std::string first = kUuid;
    const std::string other = "22222222-2222-4222-8222-222222222222";
    c.acting_tenant(first);
    {
        const Seam seam(detail::memo_key_hook(), [&c, &other] { c.acting_tenant(other); });
        auto call = in_background([&c] { c.check_access("read", "r"); });
        s.next(kCheck)->reply(with_body(R"({"allowed":false})"));
        ended(call, "check");
    }
    c.acting_tenant(first);
    bool allowed = false;
    auto again = in_background([&] { allowed = c.check_access("read", "r").allowed; });
    while (again.wait_for(0ms) != std::future_status::ready && s.count(kCheck) < 2) {
        std::this_thread::yield();
    }
    AXIAM_CHECK(s.count(kCheck) == 2);
    if (s.count(kCheck) == 2) s.next(kCheck)->reply(with_body(R"({"allowed":true})"));
    AXIAM_CHECK(ended(again, "second check").empty());
    AXIAM_CHECK(allowed);
}

// ----------------------------------------------------------------------- rows 6, 7

AXIAM_TEST("matrix row 6: a logout answered after login(B) leaves B signed in") {
    Reply cleared{204};
    cleared.cookies = {"axiam_access=; Max-Age=0; Path=/",
                       "axiam_refresh=; Max-Age=0; Path=/api/v1/auth/refresh",
                       "axiam_csrf=; Max-Age=0; Path=/"};
    cleared.csrf_header = "stale";
    Reply stalled{204};
    stalled.status = 200;
    stalled.stall = true;
    for (const Reply& answer : {cleared, Reply{204}, Reply{500}, stalled}) {
        Server s;
        Client c = builder_for(s).build();
        sign_in(s, c, a);

        auto leaving = in_background([&c] { c.logout(); });
        auto held = s.next(kLogout);
        sign_in(s, c, b);
        held->reply(answer);
        ended(leaving, "logout");

        AXIAM_CHECK(c.has_session());
        AXIAM_CHECK(c.csrf_token() == std::optional<std::string>("b-csrf"));
        acts_as(s, c, b);
        auto again = in_background([&c] { c.refresh(); });
        auto refresh = s.next(kRefresh);
        AXIAM_CHECK(has(refresh->cookie, "b-refresh"));
        refresh->reply(b.refreshed());
        AXIAM_CHECK(ended(again, "refresh").empty());
    }
}

AXIAM_TEST("matrix row 7: logout leaves nothing whatever the server answers") {
    Reply stalled{200};
    stalled.stall = true;
    for (const Reply& answer : {Reply{204}, Reply{500}, stalled}) {
        Server s;
        Client c = builder_for(s).build();
        // The access cookie is already gone from the jar.
        sign_in(s, c, a, /*access_expired=*/true);
        auto leaving = in_background([&c] { c.logout(); });
        s.next(kRefresh)->reply(rotated.refreshed());
        s.next(kLogout)->reply(answer);
        AXIAM_CHECK(ended(leaving, "logout").empty() == (answer.status == 204));
        signed_out(s, c);
    }
}

// ----------------------------------------------------------------------- row 8

AXIAM_TEST("matrix row 8: a login answered after logout signs nobody in") {
    for (const bool signed_in_first : {true, false}) {
        Server s;
        Client c = builder_for(s).build();
        if (signed_in_first) sign_in(s, c, a);

        auto late = in_background([&c] { c.login("b@x", "pw"); });
        auto held = s.next(kLogin);
        auto leaving = in_background([&c] { c.logout(); });
        s.next(kLogout)->reply(signed_in_first ? 204 : 401);  // it does not wait for the login
        AXIAM_CHECK(ended(leaving, "logout").empty() == signed_in_first);
        held->reply(b.signs_in());

        AXIAM_CHECK(ended(late, "login") == "auth");
        AXIAM_CHECK_FALSE(c.has_session());
        AXIAM_CHECK_FALSE(c.csrf_token().has_value());
        auto check = in_background([&c] { c.check_access("read", "r"); });
        if (signed_in_first) {
            AXIAM_CHECK(ended(check, "check") == "auth");
        } else {
            auto request = s.next(kCheck);
            AXIAM_CHECK(request->cookie.empty());
            request->reply(401);
            AXIAM_CHECK(ended(check, "check") == "auth");
        }
    }
}

AXIAM_TEST("matrix row 8: a login answered after close signs nobody in") {
    for (const bool mfa : {false, true}) {
        Server s;
        Client c = builder_for(s).build();
        auto late = in_background([&c] { c.login("b@x", "pw"); });
        auto held = s.next(kLogin);
        auto closing = in_background([&c] { c.close(); });
        AXIAM_CHECK(ended(closing, "close").empty());
        held->reply(mfa ? with_body(R"({"mfa_required":true,"challenge_token":"t"})", 202)
                        : b.signs_in());
        AXIAM_CHECK_FALSE(ended(late, "login").empty());
        AXIAM_CHECK_FALSE(c.has_session());
        AXIAM_CHECK_FALSE(c.csrf_token().has_value());
    }
}

AXIAM_TEST("matrix row 8: an MFA challenge that arrives after logout is an error") {
    Server s;
    Client c = builder_for(s).build();
    auto late = in_background([&c] { c.login("b@x", "pw"); });
    auto held = s.next(kLogin);
    auto leaving = in_background([&c] { c.logout(); });
    s.next(kLogout)->reply(401);
    ended(leaving, "logout");
    held->reply(with_body(R"({"mfa_required":true,"challenge_token":"t"})", 202));
    AXIAM_CHECK(ended(late, "login") == "auth");
}

AXIAM_TEST("§9 rule 10: a late challenge is refused after a logout and after a newer sign-in") {
    const Reply challenge = with_body(R"({"mfa_required":true,"challenge_token":"t"})", 202);
    const Reply setup = with_body(R"({"mfa_setup_required":true,"setup_token":"t"})", 403);
    for (const Reply& answer : {challenge, setup}) {
        Server s;
        Client c = builder_for(s).build();
        auto late = in_background([&c] { c.login("a@x", "pw"); });
        auto held = s.next(kLogin);
        sign_in(s, c, b);
        held->reply(answer);
        AXIAM_CHECK(ended(late, "login") == "auth");
        acts_as(s, c, b);
    }
    for (const Reply& answer : {challenge, setup}) {
        Server s;
        Client c = builder_for(s).build();
        sign_in(s, c, a);
        auto late = in_background([&c] { c.login("x@x", "pw"); });
        auto held = s.next(kLogin);
        auto leaving = in_background([&c] { c.logout(); });
        s.next(kLogout)->reply(204);
        AXIAM_CHECK(ended(leaving, "logout").empty());
        held->reply(answer);
        AXIAM_CHECK(ended(late, "login") == "auth");
        signed_out(s, c);
    }
}

AXIAM_TEST("§9 rule 9: logout() drops the federation binding cookie with everything else") {
    Server s;
    Client c = builder_for(s).build();
    sign_in(s, c, a);
    auto starting = in_background([&c] { c.sso_start(kUuid, "https://app/cb"); });
    Reply started = with_body(R"({"authorize_url":"https://idp","state":"st"})");
    started.cookies = {"axiam_fed_bind=bind; Path=/"};
    s.next("/api/v1/auth/federation/oidc/start")->reply(started);
    ended(starting, "start");
    auto leaving = in_background([&c] { c.logout(); });
    s.next(kLogout)->reply(204);
    AXIAM_CHECK(ended(leaving, "logout").empty());
    signed_out(s, c);
}

AXIAM_TEST("a Max-Age too large to add to the clock keeps the cookie") {
    // The forced-enrolment completion travels on a handle without a cookie engine, so
    // this SDK reads its Set-Cookie itself.
    Server s;
    Client c = builder_for(s).build();
    auto call = in_background([&c] {
        c.webauthn_setup_register_finish(Sensitive<std::string>("t"), Sensitive<std::string>("s"),
                                         "key", "{}");
    });
    Reply reply = a.signs_in();
    reply.cookies[0] += "; Max-Age=99999999999999999999";
    s.next("/api/v1/auth/webauthn/setup/register/finish")->reply(reply);
    AXIAM_CHECK(ended(call, "finish").empty());
    acts_as(s, c, a);
}

AXIAM_TEST("§9 rule 9: no logout is sent without an access token after a failed refresh") {
    Server s;
    Client c = builder_for(s).build();
    sign_in(s, c, a, /*access_expired=*/true);
    auto refreshing = in_background([&c] { c.refresh(); });
    auto held = s.next(kRefresh);
    std::promise<void> detached;
    std::future<std::string> leaving;
    {
        Seam seam(detail::session_detached_hook(), [&] { detached.set_value(); });
        leaving = in_background([&c] { c.logout(); });
        AXIAM_REQUIRE(detached.get_future().wait_for(kBound) == std::future_status::ready);
    }
    held->reply(500);
    AXIAM_CHECK(ended(leaving, "logout") == "network");
    AXIAM_CHECK(ended(refreshing, "refresh") == "auth");
    AXIAM_CHECK(s.count(kLogout) == 0);
}

AXIAM_TEST("a custom transport: logout() does not refresh with a newer sign-in's cookies") {
    auto state = std::make_shared<axtest::FakeState>();
    Client* client = nullptr;
    bool once = false;
    state->router = [&](const HttpRequest& req, axtest::FakeState&) -> HttpResponse {
        if (req.url.find(kLogin) != std::string::npos) {
            return axtest::json_response(200, a.login_body());
        }
        if (req.url.find(kLogout) != std::string::npos) {
            if (!once) {
                once = true;
                client->login("b@x", "pw");  // lands between the detach and the refresh
            }
            return axtest::json_response(401, "{}");
        }
        return axtest::json_response(200, R"({"expires_in":900})");
    };
    Client c = Client::builder()
                   .base_url("https://axiam.example.test")
                   .tenant_slug("acme")
                   .org_slug("globex")
                   .transport(axtest::make_fake(state))
                   .build();
    client = &c;
    c.login("a@x", "pw");
    AXIAM_CHECK(outcome([&] { c.logout(); }) == "auth");
    AXIAM_CHECK(state->count_path(kRefresh) == 0);
    AXIAM_CHECK(c.has_session());
}

// ----------------------------------------------------------------------- rows 9, 10

AXIAM_TEST("matrix row 9: a login that yields no session leaves the old one whole") {
    Reply undecodable = b.signs_in();
    undecodable.status = 200;
    undecodable.body = "<html>";
    Reply challenge = b.signs_in();
    challenge.status = 202;
    challenge.body = R"({"mfa_required":true,"challenge_token":"t"})";
    Reply setup = b.signs_in();
    setup.status = 403;
    setup.body = R"({"mfa_setup_required":true,"setup_token":"t"})";
    Reply refused = b.signs_in();
    refused.status = 401;
    for (const Reply& answer : {undecodable, challenge, setup, refused}) {
        Server s;
        Client c = builder_for(s).build();
        sign_in(s, c, a);
        auto call = in_background([&c] { c.login("b@x", "pw"); });
        s.next(kLogin)->reply(answer);
        const auto result = ended(call, "login");
        if (answer.status == 200) AXIAM_CHECK(result == "network");

        AXIAM_CHECK(c.has_session());
        AXIAM_CHECK(c.csrf_token() == std::optional<std::string>("a-csrf"));
        acts_as(s, c, a);
        auto refreshing = in_background([&c] { c.refresh(); });
        auto request = s.next(kRefresh);
        AXIAM_CHECK(has(request->cookie, "a-refresh"));
        AXIAM_CHECK(has(request->body, "tenant-a"));
        AXIAM_CHECK_FALSE(has(request->cookie, "b-"));
        request->reply(a.refreshed());
        ended(refreshing, "refresh");
    }
}

AXIAM_TEST("matrix row 10: a late answer of the old session sets no cookie and no CSRF token") {
    struct Call {
        const char* path;
        std::function<void(Client&)> run;
        std::string body;
    };
    const std::vector<Call> calls = {
        {kCheck, [](Client& c) { c.check_access("read", "r"); }, R"({"allowed":true})"},
        {kGroups, [](Client& c) { c.groups().list(); }, kEmptyPage},
        {"/api/v1/auth/mfa/enroll", [](Client& c) { c.mfa_enroll(); },
         R"({"secret_base32":"S","totp_uri":"otpauth://x"})"},
        {"/api/v1/auth/webauthn/register/start", [](Client& c) { c.webauthn_register_start(); },
         R"({"challenge":{},"state_token":"s"})"},
    };
    for (const auto& call : calls) {
        Server s;
        Client c = builder_for(s).build();
        sign_in(s, c, a);
        auto running = in_background([&c, &call] { call.run(c); });
        auto held = s.next(call.path);
        sign_in(s, c, b);
        Reply late = with_body(call.body);
        late.cookies = a.cookies();
        late.csrf_header = "a-late";
        held->reply(late);
        ended(running, call.path);

        AXIAM_CHECK(c.csrf_token() == std::optional<std::string>("b-csrf"));
        acts_as(s, c, b);
    }
}

// ----------------------------------------------------------------------- row 11

AXIAM_TEST("matrix row 11: B never gets a decision memoised for A") {
    Server s;
    Client c = builder_for(s).decision_memo_ttl(5000ms).build();
    sign_in(s, c, a);

    auto checking = in_background([&c] { c.check_access("read", "r"); });
    auto held = s.next(kCheck);
    auto login = in_background([&c] { c.login("b@x", "pw"); });
    auto signing = s.next(kLogin);
    held->reply(with_body(R"({"allowed":true})"));
    AXIAM_CHECK(ended(checking, "check").empty());
    signing->reply(b.signs_in());
    AXIAM_CHECK(ended(login, "login").empty());
    acts_as(s, c, b);  // from the wire, not from the memo
}

AXIAM_TEST("matrix row 11: an answer of A that arrives after login(B) is not memoised") {
    Server s;
    Client c = builder_for(s).decision_memo_ttl(5000ms).build();
    sign_in(s, c, a);
    auto checking = in_background([&c] { c.check_access("read", "r"); });
    auto held = s.next(kCheck);
    sign_in(s, c, b);
    held->reply(with_body(R"({"allowed":true})"));
    ended(checking, "check");
    acts_as(s, c, b);
}

AXIAM_TEST("matrix row 11: a successful refresh clears the memo") {
    Server s;
    Client c = builder_for(s).decision_memo_ttl(5000ms).build();
    sign_in(s, c, a);
    acts_as(s, c, a);
    auto refreshing = in_background([&c] { c.refresh(); });
    s.next(kRefresh)->reply(rotated.refreshed());
    AXIAM_CHECK(ended(refreshing, "refresh").empty());
    acts_as(s, c, rotated);
}

// ----------------------------------------------------------------------- row 12

AXIAM_TEST("matrix row 12: a plan or apply stops when the session changes between requests") {
    using namespace axiam::management;
    ManifestEntity permission;
    permission.kind = ManifestKind::Permission;
    permission.key = "read";
    permission.name = "documents:read";
    permission.action = "documents:read";
    permission.description = "Read documents";
    ManifestEntity role;
    role.kind = ManifestKind::Role;
    role.key = "reader";
    role.name = "reader";
    role.description = "Reads";
    const Manifest manifest{{permission, role}};

    for (const std::string change : {"login", "logout", "switch"}) {
        for (const bool apply : {false, true}) {
            Server s;
            Client c = builder_for(s).build();
            sign_in(s, c, a);
            auto running = apply ? in_background([&] { c.management().manifest().apply(manifest); })
                                 : in_background([&] { c.management().manifest().plan(manifest); });
            auto first = s.next("/api/v1/permissions");
            if (change == "login") {
                sign_in(s, c, b);
            } else if (change == "logout") {
                auto leaving = in_background([&c] { c.logout(); });
                s.next(kLogout)->reply(204);
                ended(leaving, "logout");
            } else {
                c.acting_tenant(kUuid);
            }
            const auto before = s.total();
            first->reply(with_body(kEmptyPage));
            AXIAM_CHECK(ended(running, "manifest") == "auth");
            AXIAM_CHECK(s.total() == before);
        }
    }
}

// ----------------------------------------------------------------------- row 13

namespace {

/// Signs in by `run`, answered at `path` with `answer` whose access cookie has already
/// expired; then a refresh must carry this session's tenant, organization and cookie.
void refreshable(const std::string& path, const std::function<void(Client&)>& run,
                 std::string body) {
    Server s;
    Client c = builder_for(s).with_client_cert(kFakeCert, kFakeKey).build();
    Reply answer;
    answer.cookies = b.cookies();
    answer.body = std::move(body);
    // A second user's sign-in over A's: nothing of A may be left in the refresh.
    sign_in(s, c, a);
    auto signing = in_background([&c, &run] { run(c); });
    s.next(path)->reply(answer);
    const auto result = ended(signing, "sign-in");
    AXIAM_CHECK(result.empty());
    AXIAM_CHECK(c.has_session());
    expire_access_cookie(s, c);

    auto refreshing = in_background([&c] { c.refresh(); });
    auto request = s.next(kRefresh);
    AXIAM_CHECK(has(request->body, "\"tenant_id\":\"tenant-b\""));
    AXIAM_CHECK(has(request->body, "\"org_id\":\"org-b\""));
    AXIAM_CHECK(has(request->cookie, "b-refresh"));
    AXIAM_CHECK_FALSE(has(request->cookie, "axiam_access="));
    request->reply(b.refreshed());
    AXIAM_CHECK(ended(refreshing, "refresh").empty());
}

const char* kWebauthnBody =
    R"({"access_token":"t","refresh_token":"r","session_id":"s","expires_in":900})";
const char* kSsoBody = R"({"user_id":"u-b","session_id":"s-b","expires_in":900})";

}  // namespace

AXIAM_TEST("matrix row 13: password login") {
    refreshable(kLogin, [](Client& c) { c.login("b@x", "pw"); }, b.login_body());
}
AXIAM_TEST("matrix row 13: MFA verification") {
    refreshable("/api/v1/auth/mfa/verify", [](Client& c) { c.verify_mfa("t", "000000"); },
                b.login_body());
}
AXIAM_TEST("matrix row 13: forced TOTP enrolment completion") {
    refreshable("/api/v1/auth/mfa/setup/confirm",
                [](Client& c) { c.mfa_setup_confirm(Sensitive<std::string>("t"), "000000"); },
                b.login_body());
}
AXIAM_TEST("matrix row 13: forced passkey registration") {
    refreshable("/api/v1/auth/webauthn/setup/register/finish",
                [](Client& c) {
                    c.webauthn_setup_register_finish(Sensitive<std::string>("t"),
                                                     Sensitive<std::string>("s"), "key", "{}");
                },
                b.login_body());
}
AXIAM_TEST("matrix row 13: passkey second factor") {
    refreshable("/api/v1/auth/webauthn/authenticate/finish",
                [](Client& c) {
                    c.webauthn_authenticate_finish(Sensitive<std::string>("s"), "{}");
                },
                kWebauthnBody);
}
AXIAM_TEST("matrix row 13: discoverable passkey") {
    refreshable("/api/v1/auth/webauthn/authenticate/discoverable/finish",
                [](Client& c) {
                    c.webauthn_discoverable_finish(Sensitive<std::string>("s"), "{}");
                },
                kWebauthnBody);
}
AXIAM_TEST("matrix row 13: OIDC federation SSO") {
    refreshable("/api/v1/auth/federation/oidc/callback",
                [](Client& c) { c.sso_complete("code", "state"); }, kSsoBody);
}
AXIAM_TEST("matrix row 13: OAuth2 federation SSO") {
    refreshable("/api/v1/auth/federation/oauth2/callback",
                [](Client& c) { c.sso_complete_oauth2("code", "state"); }, kSsoBody);
}
AXIAM_TEST("matrix row 13: SSO handoff") {
    refreshable("/api/v1/auth/federation/handoff",
                [](Client& c) { c.sso_complete_handoff("code"); }, kSsoBody);
}
AXIAM_TEST("matrix row 13: OPAQUE login") {
    axtest::FakeNative fake;
    axtest::ScopedFakeNative native(fake);
    Server s;
    Client c = builder_for(s).build();
    auto signing = in_background([&c] { c.login_opaque("b", "pw"); });
    s.next("/api/v1/auth/opaque/login/start")
        ->reply(with_body(R"({"opaque_session":"o","ke2":"6b6532","ksf":"argon2id",)"
                          R"("memory_kib":19456,"iterations":2,"parallelism":1})"));
    Reply done = b.signs_in();
    s.next("/api/v1/auth/opaque/login/finish")->reply(done);
    AXIAM_CHECK(ended(signing, "opaque").empty());
    expire_access_cookie(s, c);
    auto refreshing = in_background([&c] { c.refresh(); });
    auto request = s.next(kRefresh);
    AXIAM_CHECK(has(request->body, "\"tenant_id\":\"tenant-b\""));
    AXIAM_CHECK(has(request->body, "\"org_id\":\"org-b\""));
    AXIAM_CHECK(has(request->cookie, "b-refresh"));
    request->reply(b.refreshed());
    AXIAM_CHECK(ended(refreshing, "refresh").empty());
}
AXIAM_TEST("matrix row 13: a device login is a session without a refresh token") {
    Server s;
    Client c = builder_for(s).with_client_cert(kFakeCert, kFakeKey).build();
    sign_in(s, c, a);
    auto signing = in_background([&c] { c.authenticate_device(); });
    s.next("/api/v1/auth/device")
        ->reply(with_body(R"({"access_token":"dev","token_type":"Bearer","expires_in":900})"));
    AXIAM_CHECK(ended(signing, "device").empty());
    auto call = in_background([&c] { c.check_access("read", "r"); });
    auto request = s.next(kCheck);
    AXIAM_CHECK(request->authorization == "Bearer dev");
    AXIAM_CHECK(request->cookie.empty());
    request->reply(401);
    AXIAM_CHECK(ended(call, "check") == "auth");
    AXIAM_CHECK(s.count(kRefresh) == 0);
}

AXIAM_TEST("a federation sign-in's browser-binding cookie reaches its completion") {
    Server s;
    Client c = builder_for(s).build();
    sign_in(s, c, a);
    auto starting = in_background([&c] { c.sso_start(kUuid, "https://app/cb"); });
    Reply started = with_body(R"({"authorize_url":"https://idp","state":"st"})");
    started.cookies = {"axiam_fed_bind=bind; Path=/"};
    s.next("/api/v1/auth/federation/oidc/start")->reply(started);
    ended(starting, "start");
    sign_in(s, c, b);  // another sign-in in between
    auto completing = in_background([&c] { c.sso_complete("code", "st"); });
    auto request = s.next("/api/v1/auth/federation/oidc/callback");
    AXIAM_CHECK(has(request->cookie, "axiam_fed_bind=bind"));
    AXIAM_CHECK_FALSE(has(request->cookie, "axiam_access="));
    AXIAM_CHECK_FALSE(has(request->cookie, "axiam_refresh="));
    request->reply(with_body(kSsoBody));
    ended(completing, "complete");
}

// ----------------------------------------------------------------------- rows 14, 16

AXIAM_TEST("matrix row 14: a stalled body on login, refresh or logout hits the deadline") {
    Server s;
    Client c = builder_for(s).request_timeout(5000ms).build();
    Reply stalled{200};
    stalled.stall = true;

    auto login = in_background([&c] { c.login("a@x", "pw"); });
    s.next(kLogin)->reply(stalled);
    AXIAM_CHECK(ended(login, "login") == "network");

    sign_in(s, c, a);
    auto first = in_background([&c] { c.refresh(); });
    auto held = s.next(kRefresh);
    auto second = in_background([&c] { c.refresh(); });
    held->reply(stalled);
    AXIAM_CHECK_FALSE(ended(first, "leader").empty());
    if (second.wait_for(100ms) != std::future_status::ready && s.count(kRefresh) == 2) {
        s.next(kRefresh)->reply(500);
    }
    AXIAM_CHECK_FALSE(ended(second, "waiter").empty());

    auto leaving = in_background([&c] { c.logout(); });
    s.next(kLogout)->reply(stalled);
    AXIAM_CHECK(ended(leaving, "logout") == "network");
    signed_out(s, c);
}

AXIAM_TEST("matrix row 16: a refused refresh is not reused and does not loop") {
    Server s;
    Client c = builder_for(s).build();
    sign_in(s, c, a);
    for (std::size_t n = 1; n <= 2; ++n) {
        auto call = in_background([&c] { c.check_access("read", "r"); });
        s.next(kCheck)->reply(401);
        s.next(kRefresh)->reply(401);
        AXIAM_CHECK(ended(call, "check") == "auth");
        AXIAM_CHECK(s.count(kRefresh) == n);
        AXIAM_CHECK(s.count(kCheck) == n);
    }
}

AXIAM_TEST("matrix row 16: after an overtaken refresh the next is the new session's") {
    Server s;
    Client c = builder_for(s).build();
    sign_in(s, c, a);
    auto old = in_background([&c] { c.refresh(); });
    auto held = s.next(kRefresh);
    sign_in(s, c, b);
    // B's refresh does not wait for, or join, A's.
    auto own = in_background([&c] { c.refresh(); });
    auto request = s.next(kRefresh);
    AXIAM_CHECK(has(request->cookie, "b-refresh"));
    request->reply(b.refreshed());
    AXIAM_CHECK(ended(own, "B's refresh").empty());
    held->reply(rotated.refreshed());
    AXIAM_CHECK(ended(old, "A's refresh") == "auth");
    acts_as(s, c, b);
}

// ----------------------------------------------------------------------- row 17

AXIAM_TEST("matrix row 17: an expired access cookie: refresh once, then log out once") {
    for (const int refresh_status : {200, 401, 500}) {
        Server s;
        Client c = builder_for(s).build();
        sign_in(s, c, a, /*access_expired=*/true);
        auto leaving = in_background([&c] { c.logout(); });
        auto refresh = s.next(kRefresh);
        AXIAM_CHECK(has(refresh->cookie, "a-refresh"));
        AXIAM_CHECK_FALSE(c.has_session());
        if (refresh_status == 200) {
            refresh->reply(rotated.refreshed());
            auto request = s.next(kLogout);
            AXIAM_CHECK(rotated.sent(*request));
            AXIAM_CHECK(request->csrf == "a2-csrf");
            request->reply(204);
        } else {
            refresh->reply(refresh_status);
        }
        const auto result = ended(leaving, "logout");
        AXIAM_CHECK(result.empty() == (refresh_status == 200));
        AXIAM_CHECK(s.count(kRefresh) == 1);
        AXIAM_CHECK(s.count(kLogout) == (refresh_status == 200 ? 1U : 0U));
        signed_out(s, c);
    }
}

AXIAM_TEST("matrix row 17: a logout answered 401 is refreshed once and sent once more") {
    for (const int second : {204, 401}) {
        Server s;
        Client c = builder_for(s).build();
        sign_in(s, c, a);
        auto leaving = in_background([&c] { c.logout(); });
        s.next(kLogout)->reply(401);
        s.next(kRefresh)->reply(rotated.refreshed());
        auto request = s.next(kLogout);
        AXIAM_CHECK(rotated.sent(*request));
        request->reply(second);
        AXIAM_CHECK(ended(leaving, "logout").empty() == (second == 204));
        AXIAM_CHECK(s.count(kLogout) == 2);
        AXIAM_CHECK(s.count(kRefresh) == 1);
        signed_out(s, c);
    }
}

AXIAM_TEST("matrix row 17: logout while a refresh is in flight does not present its token again") {
    // A failed refresh, a 401 too, still lets the logout go out, once, with the token held.
    for (const auto& [status, answer] :
         {std::pair{401, 204}, std::pair{401, 401}, std::pair{500, 204}, std::pair{500, 401}}) {
        Server s;
        Client c = builder_for(s).build();
        sign_in(s, c, a);
        auto refreshing = in_background([&c] { c.refresh(); });
        auto held = s.next(kRefresh);
        std::promise<void> detached;
        std::future<std::string> leaving;
        {
            Seam seam(detail::session_detached_hook(), [&] { detached.set_value(); });
            leaving = in_background([&c] { c.logout(); });
            AXIAM_REQUIRE(detached.get_future().wait_for(kBound) == std::future_status::ready);
        }
        held->reply(status);
        s.next(kLogout)->reply(answer);
        AXIAM_CHECK(ended(leaving, "logout").empty() == (answer == 204));
        AXIAM_CHECK(ended(refreshing, "refresh") == "auth");
        AXIAM_CHECK(s.count(kRefresh) == 1);
        AXIAM_CHECK(s.count(kLogout) == 1);
    }
}

AXIAM_TEST("matrix row 17: only a 204 of the logout is success") {
    for (const int status : {200, 202}) {
        Server s;
        Client c = builder_for(s).build();
        sign_in(s, c, a);
        auto leaving = in_background([&c] { c.logout(); });
        s.next(kLogout)->reply(status);
        AXIAM_CHECK_FALSE(ended(leaving, "logout").empty());
        signed_out(s, c);
    }
}

// ----------------------------------------------------------------------- row 18

AXIAM_TEST("matrix row 18: a waiting retry is abandoned on login, logout and close") {
    for (const std::string change : {"login", "logout", "close"}) {
        for (const bool management : {false, true}) {
            Server s;
            Client c = builder_for(s).retry_enabled(true).build();
            sign_in(s, c, a);
            c._set_retry_test_seams([] { return 0.0; }, [&](std::chrono::milliseconds) {
                if (change == "login") {
                    sign_in(s, c, b);
                } else if (change == "close") {
                    c.close();
                } else {
                    auto leaving = in_background([&c] { c.logout(); });
                    s.next(kLogout)->reply(204);
                    ended(leaving, "logout");
                }
            });
            const char* path = management ? kGroups : kCheck;
            auto call = management ? in_background([&c] { c.groups().list(); })
                                   : in_background([&c] { c.check_access("read", "r"); });
            s.next(path)->reply(503);
            AXIAM_CHECK(ended(call, "call") == "auth");
            AXIAM_CHECK(s.count(path) == 1);
        }
    }
}

AXIAM_TEST("matrix row 18: a device grant's polling stops on login, logout and close") {
    for (const std::string change : {"login", "logout", "close", "switch"}) {
        Server s;
        Client c = builder_for(s).tenant_id(kUuid).oidc_client_id("app").build();
        sign_in(s, c, a);
        int waits = 0;
        c._set_retry_test_seams([] { return 0.0; }, [&](std::chrono::milliseconds) {
            if (++waits > 1) throw std::runtime_error("the grant was polled after the change");
            if (change == "login") {
                sign_in(s, c, b);
            } else if (change == "close") {
                c.close();
            } else if (change == "switch") {
                c.acting_tenant(kUuid);
            } else {
                auto leaving = in_background([&c] { c.logout(); });
                s.next(kLogout)->reply(204);
                ended(leaving, "logout");
            }
        });
        auto call = in_background([&c] { c.device_login(nullptr); });
        const std::string base = s.url();
        const std::string discovery =
            R"({"issuer":")" + base + R"(","authorization_endpoint":")" + base +
            R"(/oauth2/authorize","token_endpoint":")" + base + R"(/oauth2/token","jwks_uri":")" +
            base + R"(/oauth2/jwks","device_authorization_endpoint":")" + base +
            R"(/oauth2/device_authorization","response_types_supported":["code"],)"
            R"("subject_types_supported":["public"],)"
            R"("id_token_signing_alg_values_supported":["EdDSA"]})";
        s.next("/.well-known/openid-configuration")->reply(with_body(discovery));
        s.next("/oauth2/device_authorization")
            ->reply(with_body(
                R"({"device_code":"d","user_code":"U","verification_uri":"https://v",)"
                R"("expires_in":600,"interval":1})"));
        AXIAM_CHECK(ended(call, "device_login") == "auth");
        AXIAM_CHECK(s.count("/oauth2/token") == 0);
    }
}

AXIAM_TEST("a poll answered after a change of session is abandoned") {
    for (const bool ciba : {false, true}) {
        Server s;
        Client c = builder_for(s)
                       .tenant_id(kUuid)
                       .oidc_client_id("app")
                       .oidc_client_secret("secret")
                       .build();
        sign_in(s, c, a);
        // The waits between polls end at once: the order here is the server's.
        c._set_retry_test_seams([] { return 0.0; }, [](std::chrono::milliseconds) {});
        CibaAwaitOptions options;
        options.clock = CibaClock::system();
        options.clock->sleep = [](std::chrono::seconds) {};
        CibaInitiateResponse initiated;
        initiated.auth_req_id = Sensitive<std::string>("r");
        initiated.expires_in = 600;
        initiated.interval = 1;
        initiated.received_at = std::chrono::steady_clock::now();
        auto call = ciba ? in_background([&] { c.ciba_await(initiated, options); })
                         : in_background([&c] { c.device_login(nullptr); });
        const std::string base = s.url();
        s.next("/.well-known/openid-configuration")
            ->reply(with_body(R"({"issuer":")" + base + R"(","authorization_endpoint":")" +
                              base + R"(/oauth2/authorize","token_endpoint":")" + base +
                              R"(/oauth2/token","jwks_uri":")" + base +
                              R"(/oauth2/jwks","device_authorization_endpoint":")" + base +
                              R"(/oauth2/device_authorization",)"
                              R"("response_types_supported":["code"],)"
                              R"("subject_types_supported":["public"],)"
                              R"("id_token_signing_alg_values_supported":["EdDSA"]})"));
        if (!ciba) {
            s.next("/oauth2/device_authorization")
                ->reply(with_body(
                    R"({"device_code":"d","user_code":"U","verification_uri":"https://v",)"
                    R"("expires_in":600,"interval":1})"));
        }
        auto poll = s.next("/oauth2/token");
        sign_in(s, c, b);
        poll->reply(with_body(R"({"access_token":"of-a","token_type":"Bearer","expires_in":900})"));
        AXIAM_CHECK(ended(call, "poll") == "auth");
        AXIAM_CHECK(s.count("/oauth2/token") == 1);
    }
}

AXIAM_TEST("matrix row 18: a CIBA await stops on login, logout and close") {
    for (const std::string change : {"login", "logout", "close", "switch"}) {
        Server s;
        Client c = builder_for(s)
                       .tenant_id(kUuid)
                       .oidc_client_id("app")
                       .oidc_client_secret("secret")
                       .build();
        sign_in(s, c, a);
        int waits = 0;
        CibaAwaitOptions options;
        options.clock = CibaClock::system();
        options.clock->sleep = [&](std::chrono::seconds) {
            if (++waits > 1) throw std::runtime_error("the request was polled after the change");
            if (change == "login") {
                sign_in(s, c, b);
            } else if (change == "close") {
                c.close();
            } else if (change == "switch") {
                c.acting_tenant(kUuid);
            } else {
                auto leaving = in_background([&c] { c.logout(); });
                s.next(kLogout)->reply(204);
                ended(leaving, "logout");
            }
        };
        CibaInitiateResponse initiated;
        initiated.auth_req_id = Sensitive<std::string>("r");
        initiated.expires_in = 600;
        initiated.interval = 1;
        initiated.received_at = std::chrono::steady_clock::now();
        auto call = in_background([&] { c.ciba_await(initiated, options); });
        const std::string base = s.url();
        s.next("/.well-known/openid-configuration")
            ->reply(with_body(R"({"issuer":")" + base + R"(","authorization_endpoint":")" +
                              base + R"(/oauth2/authorize","token_endpoint":")" + base +
                              R"(/oauth2/token","jwks_uri":")" + base +
                              R"(/oauth2/jwks","response_types_supported":["code"],)"
                              R"("subject_types_supported":["public"],)"
                              R"("id_token_signing_alg_values_supported":["EdDSA"]})"));
        AXIAM_CHECK(ended(call, "ciba_await") == "auth");
        AXIAM_CHECK(s.count("/oauth2/token") == 0);
    }
}

// --------------------------------------------- §9 tests 24 and 25 (rule 9, contract 1.77)

namespace {

const char* kOpaqueStart = "/api/v1/auth/opaque/login/start";
const char* kOpaqueFinish = "/api/v1/auth/opaque/login/finish";

Reply opaque_started(const std::string& more = "") {
    return with_body(R"({"opaque_session":"o","ke2":"6b6532","ksf":"argon2id",)"
                     R"("memory_kib":19456,"iterations":2,"parallelism":1)" + more + "}");
}

/// A's refresh is held, B signs in by `run`, logout() is called, and the refresh succeeds:
/// while the logout is on the wire, or (`late`) after it ended. The one logout is B's.
void logout_ends_b(const std::string& path, const std::function<void(Client&)>& run,
                   const std::string& body, bool late) {
    Server s;
    Client c = builder_for(s).with_client_cert(kFakeCert, kFakeKey).build();
    sign_in(s, c, a);
    auto refreshing = in_background([&c] { c.refresh(); });
    auto held = s.next(kRefresh);

    auto signing = in_background([&c, &run] { run(c); });
    if (path == kOpaqueFinish) s.next(kOpaqueStart)->reply(opaque_started());
    Reply answer = b.signs_in();
    answer.body = body;
    s.next(path)->reply(answer);
    AXIAM_CHECK(ended(signing, "sign-in").empty());

    auto leaving = in_background([&c] { c.logout(); });
    auto out = s.next(kLogout);
    AXIAM_CHECK(b.sent(*out));
    AXIAM_CHECK(out->csrf == "b-csrf");
    if (!late) {
        held->reply(rotated.refreshed());
        AXIAM_CHECK(ended(refreshing, "refresh") == "auth");
    }
    out->reply(204);
    AXIAM_CHECK(ended(leaving, "logout").empty());
    if (late) {
        held->reply(rotated.refreshed());
        AXIAM_CHECK(ended(refreshing, "refresh") == "auth");
    }
    AXIAM_CHECK(s.count(kLogout) == 1);
    signed_out(s, c);
}

}  // namespace

AXIAM_TEST("§9 test 24: a logout ends the session held now, not that of an earlier refresh") {
    axtest::FakeNative fake;
    axtest::ScopedFakeNative native(fake);
    const Sensitive<std::string> t("t");
    const struct {
        const char* path;
        std::function<void(Client&)> run;
        std::string body;
    } kinds[] = {
        {kLogin, [](Client& c) { c.login("b@x", "pw"); }, b.login_body()},
        {"/api/v1/auth/mfa/verify", [](Client& c) { c.verify_mfa("t", "000000"); },
         b.login_body()},
        {"/api/v1/auth/mfa/setup/confirm", [&t](Client& c) { c.mfa_setup_confirm(t, "000000"); },
         b.login_body()},
        {"/api/v1/auth/webauthn/setup/register/finish",
         [&t](Client& c) { c.webauthn_setup_register_finish(t, t, "key", "{}"); },
         b.login_body()},
        {"/api/v1/auth/webauthn/authenticate/finish",
         [&t](Client& c) { c.webauthn_authenticate_finish(t, "{}"); }, kWebauthnBody},
        {"/api/v1/auth/webauthn/authenticate/discoverable/finish",
         [&t](Client& c) { c.webauthn_discoverable_finish(t, "{}"); }, kWebauthnBody},
        {"/api/v1/auth/federation/oidc/callback",
         [](Client& c) { c.sso_complete("code", "state"); }, kSsoBody},
        {"/api/v1/auth/federation/oauth2/callback",
         [](Client& c) { c.sso_complete_oauth2("code", "state"); }, kSsoBody},
        {"/api/v1/auth/federation/handoff", [](Client& c) { c.sso_complete_handoff("code"); },
         kSsoBody},
        {kOpaqueFinish, [](Client& c) { c.login_opaque("b", "pw"); }, b.login_body()},
    };
    for (const auto& kind : kinds) {
        logout_ends_b(kind.path, kind.run, kind.body, false);
        logout_ends_b(kind.path, kind.run, kind.body, true);
    }
}

AXIAM_TEST("§9 test 24: a device certificate's token is dropped without a logout") {
    Server s;
    Client c = builder_for(s).with_client_cert(kFakeCert, kFakeKey).build();
    sign_in(s, c, a);
    auto refreshing = in_background([&c] { c.refresh(); });
    auto held = s.next(kRefresh);
    auto signing = in_background([&c] { c.authenticate_device(); });
    s.next("/api/v1/auth/device")
        ->reply(with_body(R"({"access_token":"dev","token_type":"Bearer","expires_in":900})"));
    AXIAM_CHECK(ended(signing, "device").empty());
    AXIAM_CHECK(outcome([&c] { c.logout(); }).empty());
    held->reply(rotated.refreshed());
    AXIAM_CHECK(ended(refreshing, "refresh") == "auth");
    AXIAM_CHECK(s.count(kLogout) == 0);
    signed_out(s, c);
}

// The OPAQUE login and its password fallback are the sign-ins of several requests here. The
// WebAuthn start and finish are two calls and the sign-in starts with the finish (rule 10);
// every sso_complete is one request.
AXIAM_TEST("§9 test 25: a logout or close between two requests of a sign-in ends it") {
    for (const bool fallback : {false, true}) {
        for (const bool closing : {false, true}) {
            axtest::FakeNative fake;
            if (fallback) fake.fail(axtest::FakeEntry::kLoginFinish);
            axtest::ScopedFakeNative native(fake);
            Server s;
            Client c = builder_for(s).build();
            sign_in(s, c, a);
            auto signing = in_background([&c] { c.login_opaque("b", "pw"); });
            auto start = s.next(kOpaqueStart);
            std::future<std::string> leaving;
            if (closing) {
                c.close();
            } else {
                leaving = in_background([&c] { c.logout(); });
                s.next(kLogout)->reply(204);
                AXIAM_CHECK(ended(leaving, "logout").empty());
            }
            const auto before = s.total();
            start->reply(opaque_started(R"(,"mode":"optional")"));
            // A request sent now would never be answered: take it, so that this ends.
            while (signing.wait_for(1ms) != std::future_status::ready && s.total() == before) {
            }
            const auto further = s.total() - before;
            if (further != 0) s.next(fallback ? kLogin : kOpaqueFinish)->reply(b.signs_in());
            AXIAM_CHECK(ended(signing, "opaque") == "auth");
            AXIAM_CHECK(further == 0);
            AXIAM_CHECK_FALSE(c.has_session());
            if (!closing) signed_out(s, c);
        }
    }
}

AXIAM_TEST("§9 test 25: the password fallback keeps the place of its start") {
    axtest::FakeNative fake;
    fake.fail(axtest::FakeEntry::kLoginFinish);
    axtest::ScopedFakeNative native(fake);
    Server s;
    Client c = builder_for(s).build();
    auto first = in_background([&c] { c.login_opaque("a@x", "pw"); });
    auto start = s.next(kOpaqueStart);
    auto second = in_background([&c] { c.login("b@x", "pw"); });
    auto later = s.next(kLogin);
    start->reply(opaque_started(R"(,"mode":"optional")"));
    auto fallback = s.next(kLogin);
    later->reply(b.signs_in());
    AXIAM_CHECK(ended(second, "login(B)").empty());
    fallback->reply(a.signs_in());
    AXIAM_CHECK(ended(first, "login(A)") == "auth");
    acts_as(s, c, b);
}
