// CONTRACT.md §9 rules 8 and 9 (contract 1.75, draft): a late refresh or a late 401 never
// crosses into another session, and logout ends the local one whatever the server answers.
// The bundled libcurl transport runs against a loopback server that holds chosen answers,
// so the cookie jar is the real one.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <future>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "assert.hpp"
#include "axiam/client.hpp"
#include "axiam/errors.hpp"
#include "client_impl.hpp"

using namespace axiam;
using namespace std::chrono_literals;

namespace {

struct Seen {
    std::string path;
    std::string cookie;
};

struct Reply {
    int status = 200;
    std::vector<std::string> cookies;
    std::string body = "{}";
};

/// One thread per connection, one request per connection. `hold(path)` makes the next
/// request to that path wait for `release(path)`.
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
        ::listen(fd_, 16);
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
        }
        cv_.notify_all();
        ::shutdown(fd_, SHUT_RDWR);
        accept_.join();
        ::close(fd_);
        for (auto& w : workers_) w.join();
    }

    std::string url() const { return "http://127.0.0.1:" + std::to_string(port_); }

    void hold(const std::string& path) {
        std::lock_guard<std::mutex> lock(m_);
        held_.insert(path);
        released_.erase(path);
    }
    void release(const std::string& path) {
        {
            std::lock_guard<std::mutex> lock(m_);
            released_.insert(path);
        }
        cv_.notify_all();
    }
    /// Whether a request to `path` has arrived `n` times within `bound`.
    bool arrived(const std::string& path, std::size_t n = 1,
                 std::chrono::milliseconds bound = 5000ms) {
        std::unique_lock<std::mutex> lock(m_);
        return cv_.wait_for(lock, bound, [&] { return count_locked(path) >= n; });
    }
    std::size_t count(const std::string& path) {
        std::lock_guard<std::mutex> lock(m_);
        return count_locked(path);
    }
    std::string last_cookie(const std::string& path) {
        std::lock_guard<std::mutex> lock(m_);
        for (auto it = seen_.rbegin(); it != seen_.rend(); ++it) {
            if (it->path == path) return it->cookie;
        }
        return "<none>";
    }
    /// The answer the NEXT request to `path` gets, ahead of the default.
    void answer_next(const std::string& path, Reply reply) {
        std::lock_guard<std::mutex> lock(m_);
        next_[path] = std::move(reply);
    }

private:
    std::size_t count_locked(const std::string& path) const {
        std::size_t n = 0;
        for (const auto& s : seen_) n += s.path == path ? 1 : 0;
        return n;
    }

    static std::string header(const std::string& req, const std::string& name) {
        const auto at = req.find("\r\n" + name + ": ");
        if (at == std::string::npos) return {};
        const auto from = at + name.size() + 4;
        return req.substr(from, req.find("\r\n", from) - from);
    }

    static std::vector<std::string> session(const std::string& who) {
        return {"axiam_access=" + who + "; Path=/",
                "axiam_refresh=" + who + "-refresh; Path=/api/v1/auth/refresh",
                "axiam_csrf=" + who + "-csrf; Path=/"};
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
        std::string path = req.substr(space + 1, req.find(' ', space + 1) - space - 1);
        path = path.substr(0, path.find('?'));
        const std::string body = head == std::string::npos ? "" : req.substr(head + 4);

        Reply reply;
        {
            std::unique_lock<std::mutex> lock(m_);
            const bool wait = held_.erase(path) != 0;
            seen_.push_back({path, header(req, "Cookie")});
            const auto queued = next_.find(path);
            if (queued != next_.end()) {
                reply = queued->second;
                next_.erase(queued);
            } else if (path == "/api/v1/auth/login") {
                const std::string who = body.find("b@x") != std::string::npos ? "b" : "a";
                if (body.find("nocookie") == std::string::npos) reply.cookies = session(who);
                reply.body = R"({"session_id":"s","expires_in":900,"user":{"id":"u-)" + who +
                             R"(","username":"u","email":"u@x","tenant_id":"t"}})";
            } else if (path == "/api/v1/auth/refresh") {
                reply.cookies = session("a-rotated");
                reply.body = R"({"expires_in":900})";
            } else if (path == "/api/v1/auth/logout") {
                reply.status = 204;
                reply.body.clear();
            } else if (path == "/api/v1/auth/federation/providers") {
                reply.body = R"({"providers":[]})";
            } else if (path == "/api/v1/authz/check") {
                reply.body = R"({"allowed":true})";
            }
            cv_.notify_all();
            if (wait) {
                cv_.wait(lock, [&] { return stopping_ || released_.count(path) != 0; });
            }
        }
        std::string out = "HTTP/1.1 " + std::to_string(reply.status) +
                          " X\r\nContent-Type: application/json\r\nContent-Length: " +
                          std::to_string(reply.body.size()) + "\r\nConnection: close\r\n";
        for (const auto& c : reply.cookies) out += "Set-Cookie: " + c + "\r\n";
        out += "\r\n" + reply.body;
        ::send(fd, out.data(), out.size(), MSG_NOSIGNAL);
        ::close(fd);
    }

    int fd_ = -1;
    int port_ = 0;
    std::thread accept_;
    std::vector<std::thread> workers_;
    std::mutex m_;
    std::condition_variable cv_;
    bool stopping_ = false;
    std::set<std::string> held_;
    std::set<std::string> released_;
    std::map<std::string, Reply> next_;
    std::vector<Seen> seen_;
};

const char* kRefresh = "/api/v1/auth/refresh";
const char* kCheck = "/api/v1/authz/check";
const char* kLogin = "/api/v1/auth/login";
const char* kLogout = "/api/v1/auth/logout";
const char* kProviders = "/api/v1/auth/federation/providers";

Client client_for(const Server& s) {
    return Client::builder()
        .base_url(s.url())
        .tenant_slug("acme")
        .retry_enabled(false)
        .request_timeout(1500ms)
        .build();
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

bool has(const std::string& haystack, const std::string& needle) {
    return haystack.find(needle) != std::string::npos;
}

/// Runs a logout on another thread and returns once it has detached the session.
std::future<void> logout_detached(Client& c) {
    std::promise<void> detached;
    detail::session_detached_hook() = [&] { detached.set_value(); };
    auto call = std::async(std::launch::async, [&c] { c.logout(); });
    const bool reached = detached.get_future().wait_for(5000ms) == std::future_status::ready;
    detail::session_detached_hook() = nullptr;
    if (!reached) throw std::runtime_error("logout did not start");
    return call;
}

}  // namespace

AXIAM_TEST("§9 rule 8: a refresh in flight, then login: only the new session's cookies remain") {
    Server s;
    Client c = client_for(s);
    c.login("a@x", "pw");
    s.hold(kRefresh);
    auto refreshing = std::async(std::launch::async, [&] { return outcome([&] { c.refresh(); }); });
    AXIAM_REQUIRE(s.arrived(kRefresh));
    auto login = std::async(std::launch::async, [&] { c.login("b@x", "pw"); });
    login.get();  // it does not wait for the refresh
    s.release(kRefresh);
    AXIAM_CHECK(refreshing.get() == "auth");

    c.check_access("read", "r");
    AXIAM_CHECK(has(s.last_cookie(kCheck), "axiam_access=b"));
    AXIAM_CHECK_FALSE(has(s.last_cookie(kCheck), "rotated"));
}

AXIAM_TEST("§9 rule 8: a refresh in flight, then logout: nobody is left") {
    Server s;
    Client c = client_for(s);
    c.login("a@x", "pw");
    s.hold(kRefresh);
    auto refreshing = std::async(std::launch::async, [&] { return outcome([&] { c.refresh(); }); });
    AXIAM_REQUIRE(s.arrived(kRefresh));
    auto logout = logout_detached(c);
    s.release(kRefresh);
    logout.get();
    AXIAM_CHECK(refreshing.get() == "auth");
    AXIAM_CHECK_FALSE(c.has_session());
    AXIAM_CHECK(outcome([&] { c.check_access("read", "r"); }) == "auth");
    AXIAM_CHECK(s.count(kCheck) == 0);
    c.sso_providers();
    AXIAM_CHECK(s.last_cookie(kProviders).empty());
}

AXIAM_TEST("§9 rule 8: a refresh in flight, then close: its caller gets the authentication error") {
    Server s;
    Client c = client_for(s);
    c.login("a@x", "pw");
    s.hold(kRefresh);
    auto refreshing = std::async(std::launch::async, [&] { return outcome([&] { c.refresh(); }); });
    AXIAM_REQUIRE(s.arrived(kRefresh));
    c.close();  // it does not wait for the server
    s.release(kRefresh);
    AXIAM_CHECK(refreshing.get() == "auth");
}

AXIAM_TEST("§9 rule 8: a 401 that arrives after another login is not refreshed or replayed") {
    Server s;
    Client c = client_for(s);
    c.login("a@x", "pw");
    s.hold(kCheck);
    s.answer_next(kCheck, Reply{401});
    auto checking = std::async(std::launch::async,
                               [&] { return outcome([&] { c.check_access("read", "r"); }); });
    AXIAM_REQUIRE(s.arrived(kCheck));
    c.login("b@x", "pw");
    s.release(kCheck);
    AXIAM_CHECK(checking.get() == "auth");
    AXIAM_CHECK(s.count(kCheck) == 1);
    AXIAM_CHECK(s.count(kRefresh) == 0);
    c.check_access("read", "r");
    AXIAM_CHECK(has(s.last_cookie(kCheck), "axiam_access=b"));
}

AXIAM_TEST("§9 rule 8: nor is a request sent while that login was on the wire") {
    Server s;
    Client c = client_for(s);
    c.login("a@x", "pw");
    s.hold(kLogin);
    auto login = std::async(std::launch::async, [&] { c.login("b@x", "pw"); });
    AXIAM_REQUIRE(s.arrived(kLogin, 2));
    s.hold(kCheck);
    s.answer_next(kCheck, Reply{401});
    auto checking = std::async(std::launch::async,
                               [&] { return outcome([&] { c.check_access("read", "r"); }); });
    AXIAM_REQUIRE(s.arrived(kCheck));
    s.release(kLogin);
    login.get();
    s.release(kCheck);
    AXIAM_CHECK(checking.get() == "auth");
    AXIAM_CHECK(s.count(kCheck) == 1);
    AXIAM_CHECK(s.count(kRefresh) == 0);
}

AXIAM_TEST("§9 rule 8: a §16 retry does not carry a request into the next session") {
    Server s;
    Client c = Client::builder().base_url(s.url()).tenant_slug("acme").build();
    c.login("a@x", "pw");
    s.hold(kCheck);
    s.answer_next(kCheck, Reply{503});
    auto checking = std::async(std::launch::async,
                               [&] { return outcome([&] { c.check_access("read", "r"); }); });
    AXIAM_REQUIRE(s.arrived(kCheck));
    c.login("b@x", "pw");
    s.release(kCheck);
    AXIAM_CHECK(checking.get() == "auth");
    AXIAM_CHECK(s.count(kCheck) == 1);
}

AXIAM_TEST("§9 rule 9: logout clears the session whatever the server answers") {
    // 0: held past the request timeout.
    for (const int status : {204, 401, 500, 0}) {
        Server s;
        Client c = client_for(s);
        c.login("a@x", "pw");
        if (status == 0) {
            s.hold(kLogout);
        } else {
            s.answer_next(kLogout, Reply{status});
        }
        const std::string result = outcome([&] { c.logout(); });
        // A 401 is refreshed once and the logout sent once more (§9 rule 9).
        AXIAM_CHECK(result.empty() == (status == 204 || status == 401));
        const std::size_t refreshes = status == 401 ? 1 : 0;
        AXIAM_CHECK_FALSE(c.has_session());
        AXIAM_CHECK_FALSE(c.csrf_token().has_value());
        AXIAM_CHECK(outcome([&] { c.check_access("read", "r"); }) == "auth");
        AXIAM_CHECK(outcome([&] { c.batch_check({}); }) == "auth");
        AXIAM_CHECK(outcome([&] { c.refresh(); }) == "auth");
        AXIAM_CHECK(s.count(kCheck) == 0);
        AXIAM_CHECK(s.count(kRefresh) == refreshes);
        c.sso_providers();
        AXIAM_CHECK(s.last_cookie(kProviders).empty());
        // A sign-in answered without session cookies is refused and signs nobody in.
        AXIAM_CHECK(outcome([&] { c.login("a@x", "nocookie"); }) == "auth");
        AXIAM_CHECK(outcome([&] { c.refresh(); }) == "auth");
        AXIAM_CHECK(s.count(kRefresh) == refreshes);
        s.release(kLogout);
    }
}

AXIAM_TEST("an expired access cookie still refreshes automatically") {
    Server s;
    Client c = client_for(s);
    c.login("a@x", "pw");
    Reply expired{401};
    expired.cookies = {"axiam_access=; Max-Age=0; Path=/"};
    s.answer_next(kCheck, expired);
    AXIAM_REQUIRE(c.check_access("read", "r").allowed);
    AXIAM_CHECK(s.count(kRefresh) == 1);
    AXIAM_CHECK_FALSE(has(s.last_cookie(kRefresh), "axiam_access="));
}
