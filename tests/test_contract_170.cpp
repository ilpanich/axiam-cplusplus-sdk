// CONTRACT.md §6.2 (contract 1.70) -- post-quantum key exchange.
//
// The REST transport (libcurl) is the only TLS transport this SDK ships, so every test here is
// about it. The three required tests of §6.2, each against a LOCAL TLS 1.3 server presenting a
// certificate the SDK trusts only through `with_custom_ca`:
//
//   1. a hybrid-only server (accepts X25519MLKEM768 and nothing else): the handshake succeeds
//      and the negotiated group reads "X25519MLKEM768" where `post_quantum_kex_available().rest`
//      is true, and FAILS where it is false -- which is what keeps the query honest. Written to
//      be right in both runtimes: OpenSSL 3.5+ (Debian trixie, the gcc:16 CI leg) and 3.0
//      (Ubuntu 24.04);
//   2. an X25519-only server: the handshake succeeds everywhere and reads "x25519";
//   3. no global state: the process-default OpenSSL client configuration (a fresh SSL_CTX's
//      group list) and OPENSSL_CONF are the same after the SDK built a client and completed
//      handshake 1 as before.
//
// The hybrid-only server is an in-process OpenSSL server where the linked OpenSSL knows the
// group (3.5+); otherwise a tiny Go (>= 1.24) program, built at test time from the source
// below, whose crypto/tls has it. If neither can be started, ONLY the hybrid-server half is
// skipped, with a message saying so; nothing is skipped because the SDK failed.
//
// The PKI is generated at test time with the `openssl` CLI into a temp directory removed on
// exit (as test_contract_171.cpp does): this repository's CI refuses committed private keys.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <curl/curl.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#include "assert.hpp"
#include "axiam/axiam.hpp"
#include "axiam/http_curl.hpp"

namespace {

using namespace axiam;

constexpr const char* kUmaBody =
    R"({"issuer":"https://127.0.0.1","token_endpoint":"https://127.0.0.1/oauth2/token",)"
    R"("permission_endpoint":"https://127.0.0.1/uma/permission",)"
    R"("resource_registration_endpoint":"https://127.0.0.1/uma/resource_set"})";

std::string read_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

bool run_quiet(const std::string& cmd) {
    return std::system((cmd + " >/dev/null 2>&1").c_str()) == 0;
}

// A throwaway P-256 CA and a server leaf for 127.0.0.1, in a temp dir removed on exit.
struct Pki {
    char dir[64] = {};
    std::string ca_pem, server_crt, server_key;
    bool ok = false;

    Pki() {
        std::snprintf(dir, sizeof(dir), "/tmp/axiam_cpp_pq_XXXXXX");
        if (::mkdtemp(dir) == nullptr) return;
        const std::string d = dir;
        const std::string gen =
            "openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ";
        bool good = true;
        good &= run_quiet(gen + d + "/ca.key");
        good &= run_quiet("openssl req -x509 -new -key " + d + "/ca.key -out " + d +
                          "/ca.crt -days 2 -subj \"/CN=AXIAM Test PQ CA\"");
        {
            std::ofstream ext(d + "/ext.cnf");
            ext << "subjectAltName = IP:127.0.0.1, DNS:localhost\n";
        }
        good &= run_quiet(gen + d + "/server.key");
        good &= run_quiet("openssl req -new -key " + d + "/server.key -out " + d +
                          "/server.csr -subj \"/CN=127.0.0.1\"");
        good &= run_quiet("openssl x509 -req -in " + d + "/server.csr -CA " + d +
                          "/ca.crt -CAkey " + d + "/ca.key -CAcreateserial -days 2 -out " + d +
                          "/server.crt -extfile " + d + "/ext.cnf");
        if (!good) return;
        ca_pem = read_file(d + "/ca.crt");
        server_crt = d + "/server.crt";
        server_key = d + "/server.key";
        ok = !ca_pem.empty();
    }

    ~Pki() {
        if (dir[0] != '\0') run_quiet(std::string("rm -rf ") + dir);
    }
};

/// A local TLS 1.3 server that accepts exactly one key-exchange group.
class TlsServer {
public:
    virtual ~TlsServer() = default;
    int port = -1;
    std::string kind;  // for the log line
};

/// In-process OpenSSL server, serving connections until destroyed. `start()` is false when the
/// linked OpenSSL does not accept `group` (the hybrid group below OpenSSL 3.5).
class OpenSslServer : public TlsServer {
public:
    OpenSslServer(const Pki& pki, const std::string& group) {
        kind = "in-process OpenSSL " + std::string(OpenSSL_version(OPENSSL_VERSION_STRING));
        ctx_ = SSL_CTX_new(TLS_server_method());
        if (ctx_ == nullptr) return;
        if (SSL_CTX_set_min_proto_version(ctx_, TLS1_3_VERSION) != 1 ||
            SSL_CTX_set1_groups_list(ctx_, group.c_str()) != 1 ||
            SSL_CTX_use_certificate_file(ctx_, pki.server_crt.c_str(), SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_use_PrivateKey_file(ctx_, pki.server_key.c_str(), SSL_FILETYPE_PEM) != 1) {
            ERR_clear_error();
            return;
        }
        fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd_ < 0) return;
        int one = 1;
        ::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
            ::listen(fd_, 8) != 0) {
            return;
        }
        socklen_t alen = sizeof(addr);
        ::getsockname(fd_, reinterpret_cast<sockaddr*>(&addr), &alen);
        port = ntohs(addr.sin_port);
        started_ = true;
        thread_ = std::thread([this] { loop(); });
    }

    ~OpenSslServer() override {
        stop_ = true;
        if (thread_.joinable()) thread_.join();
        if (fd_ >= 0) ::close(fd_);
        if (ctx_ != nullptr) SSL_CTX_free(ctx_);
    }

    bool started() const { return started_; }

private:
    void loop() {
        while (!stop_) {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(fd_, &rfds);
            timeval tv{0, 100000};
            if (::select(fd_ + 1, &rfds, nullptr, nullptr, &tv) <= 0) continue;
            int cfd = ::accept(fd_, nullptr, nullptr);
            if (cfd < 0) continue;
            timeval io{3, 0};
            ::setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &io, sizeof(io));
            ::setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &io, sizeof(io));
            SSL* ssl = SSL_new(ctx_);
            if (ssl != nullptr) {
                SSL_set_fd(ssl, cfd);
                if (SSL_accept(ssl) == 1) {
                    char buf[8192];
                    int total = 0;
                    while (total < static_cast<int>(sizeof(buf)) - 1) {
                        int r = SSL_read(ssl, buf + total,
                                         static_cast<int>(sizeof(buf)) - 1 - total);
                        if (r <= 0) break;
                        total += r;
                        buf[total] = '\0';
                        if (std::strstr(buf, "\r\n\r\n")) break;
                    }
                    const std::string resp =
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
                        std::to_string(std::strlen(kUmaBody)) + "\r\nConnection: close\r\n\r\n" +
                        kUmaBody;
                    SSL_write(ssl, resp.data(), static_cast<int>(resp.size()));
                    SSL_shutdown(ssl);
                }
                SSL_free(ssl);
            }
            ERR_clear_error();
            ::close(cfd);
        }
    }

    SSL_CTX* ctx_ = nullptr;
    int fd_ = -1;
    bool started_ = false;
    std::atomic<bool> stop_{false};
    std::thread thread_;
};

// Test-only Go server: one group, TLS 1.3 only, every path answers the UMA discovery body.
// tls.X25519MLKEM768 exists from Go 1.24, so an older Go fails to BUILD this -- which reads as
// "no hybrid server available", never as an SDK failure.
constexpr const char* kGoServer = R"GO(package main

import (
	"crypto/tls"
	"net"
	"net/http"
	"os"
	"strconv"
)

func main() {
	cert, err := tls.LoadX509KeyPair(os.Args[1], os.Args[2])
	if err != nil {
		os.Exit(2)
	}
	var group tls.CurveID
	switch os.Args[3] {
	case "X25519MLKEM768":
		group = tls.X25519MLKEM768
	case "x25519":
		group = tls.X25519
	default:
		os.Exit(2)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		os.Exit(2)
	}
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	if os.WriteFile(os.Args[4]+".tmp", []byte(port), 0o600) != nil ||
		os.Rename(os.Args[4]+".tmp", os.Args[4]) != nil {
		os.Exit(2)
	}
	body := []byte(os.Args[5])
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Write(body)
		}),
		TLSConfig: &tls.Config{
			MinVersion:       tls.VersionTLS13,
			Certificates:     []tls.Certificate{cert},
			CurvePreferences: []tls.CurveID{group},
		},
	}
	srv.ServeTLS(ln, "", "")
}
)GO";

class GoServer : public TlsServer {
public:
    GoServer(const Pki& pki, const std::string& group) {
        const std::string d = pki.dir;
        {
            std::ofstream src(d + "/pqserver.go");
            src << kGoServer;
        }
        std::string env = "GOTOOLCHAIN=local GOFLAGS= ";
        if (std::getenv("HOME") == nullptr && std::getenv("GOCACHE") == nullptr) {
            env += "GOCACHE=" + d + "/gocache ";
        }
        if (!run_quiet(env + "go build -o " + d + "/pqserver " + d + "/pqserver.go")) return;
        const std::string port_file = d + "/pqserver.port";
        pid_ = ::fork();
        if (pid_ < 0) return;
        if (pid_ == 0) {
            const std::string bin = d + "/pqserver";
            // Go's http.Server logs each refused handshake to stderr; the test asserts on
            // the client's side, so the server's log is noise here.
            if (FILE* devnull = std::fopen("/dev/null", "w")) ::dup2(::fileno(devnull), 2);
            ::execl(bin.c_str(), bin.c_str(), pki.server_crt.c_str(), pki.server_key.c_str(),
                    group.c_str(), port_file.c_str(), kUmaBody, static_cast<char*>(nullptr));
            ::_exit(127);
        }
        for (int i = 0; i < 200 && port < 0; ++i) {  // up to 10 s
            const std::string p = read_file(port_file);
            if (!p.empty()) {
                port = std::atoi(p.c_str());
                break;
            }
            int status = 0;
            if (::waitpid(pid_, &status, WNOHANG) == pid_) {
                pid_ = -1;
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        kind = "Go crypto/tls";
    }

    ~GoServer() override {
        if (pid_ > 0) {
            ::kill(pid_, SIGKILL);
            int status = 0;
            ::waitpid(pid_, &status, 0);
        }
    }

    bool started() const { return pid_ > 0 && port > 0; }

private:
    pid_t pid_ = -1;
};

/// A server that accepts ONLY `group`, or nullptr when neither the linked OpenSSL nor a Go
/// toolchain can provide one.
std::unique_ptr<TlsServer> start_server(const Pki& pki, const std::string& openssl_group,
                                        const std::string& go_group) {
    auto in_process = std::make_unique<OpenSslServer>(pki, openssl_group);
    if (in_process->started()) return in_process;
    in_process.reset();
    auto go = std::make_unique<GoServer>(pki, go_group);
    if (go->started()) return go;
    return nullptr;
}

Client client_for(const Pki& pki, int port) {
    return Client::builder()
        .base_url("https://127.0.0.1:" + std::to_string(port))
        .tenant_slug("acme")
        .connect_timeout(std::chrono::milliseconds(3000))
        .request_timeout(std::chrono::milliseconds(5000))
        .with_custom_ca(pki.ca_pem)
        .build();
}

/// Whether a request through `client` completed a TLS handshake and an HTTP exchange.
bool exchange(Client& client) {
    try {
        const UmaConfiguration cfg = client.uma_discover();
        return !cfg.token_endpoint.empty();
    } catch (const NetworkError&) {
        return false;
    }
}

/// The process-global OpenSSL client state §6.2 test 3 watches: the group list a FRESH client
/// SSL object (default configuration) would offer, plus OPENSSL_CONF.
struct GlobalTlsState {
    std::vector<int> default_groups;
    std::optional<std::string> openssl_conf;

    static GlobalTlsState capture() {
        GlobalTlsState s;
        SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
        if (ctx != nullptr) {
            if (SSL* ssl = SSL_new(ctx)) {
                const int n = SSL_get1_groups(ssl, nullptr);
                if (n > 0) {
                    s.default_groups.resize(static_cast<std::size_t>(n));
                    SSL_get1_groups(ssl, s.default_groups.data());
                }
                SSL_free(ssl);
            }
            SSL_CTX_free(ctx);
        }
        if (const char* conf = std::getenv("OPENSSL_CONF")) s.openssl_conf = conf;
        return s;
    }
    bool operator==(const GlobalTlsState& o) const {
        return default_groups == o.default_groups && openssl_conf == o.openssl_conf;
    }
};

/// What the stack in use implies, computed here independently of the SDK: libcurl's active TLS
/// backend is OpenSSL 3.5+ and is the OpenSSL this binary links.
bool stack_should_offer() {
    const curl_version_info_data* v = curl_version_info(CURLVERSION_NOW);
    if (v == nullptr || v->ssl_version == nullptr) return false;
    const std::string s = v->ssl_version;
    if (s.rfind("OpenSSL/", 0) != 0) return false;
    const std::string ver = s.substr(8, s.find_first_of(" (", 8) - 8);
    if (ver != OpenSSL_version(OPENSSL_VERSION_STRING)) return false;
    int major = 0, minor = 0;
    if (std::sscanf(ver.c_str(), "%d.%d", &major, &minor) != 2) return false;
    return major > 3 || (major == 3 && minor >= 5);
}

}  // namespace

// ---------------------------------------------------------------------------
// rule 4: the capability query
// ---------------------------------------------------------------------------

AXIAM_TEST("§6.2 rule 4 contract 1.70: post_quantum_kex_available() follows the loaded TLS stack") {
    const PostQuantumKexAvailability pq = post_quantum_kex_available();
    std::cout << "    [info] libcurl TLS backend: "
              << curl_version_info(CURLVERSION_NOW)->ssl_version
              << "; post_quantum_kex_available().rest = " << (pq.rest ? "true" : "false")
              << std::endl;
    // Derived from the stack, not hard-coded: it agrees with an independent reading of it.
    AXIAM_CHECK(pq.rest == stack_should_offer());
    AXIAM_CHECK(pq.rest == CurlTransport::offers_post_quantum_kex());
}

AXIAM_TEST("§6.2 rules 3/4 contract 1.70: a client's query reports its own transport, and false for a caller-supplied one") {
    Client bundled = Client::builder().base_url("https://127.0.0.1:1").tenant_slug("acme").build();
    AXIAM_CHECK(bundled.post_quantum_kex_available().rest == post_quantum_kex_available().rest);
    AXIAM_CHECK(!bundled.negotiated_key_exchange_group().has_value());  // no handshake yet

    // A caller-supplied transport is the caller's: the SDK did not configure it and does not
    // claim to know what it offers (and never touches it to find out).
    int calls = 0;
    Client injected = Client::builder()
                          .base_url("https://127.0.0.1:1")
                          .tenant_slug("acme")
                          .transport([&calls](const HttpRequest&) {
                              ++calls;
                              HttpResponse r;
                              r.status = 200;
                              return r;
                          })
                          .build();
    AXIAM_CHECK(!injected.post_quantum_kex_available().rest);
    AXIAM_CHECK(!injected.negotiated_key_exchange_group().has_value());
    AXIAM_CHECK(calls == 0);  // no I/O
}

// ---------------------------------------------------------------------------
// required tests 1 and 3: a hybrid-only server, and no global state
// ---------------------------------------------------------------------------

AXIAM_TEST("§6.2 tests 1 + 3 contract 1.70: a hybrid-only server is reached iff the query says so, and no global TLS state changes") {
    Pki pki;
    AXIAM_REQUIRE(pki.ok);

    const GlobalTlsState before = GlobalTlsState::capture();

    auto hybrid = start_server(pki, "X25519MLKEM768", "X25519MLKEM768");
    if (!hybrid) {
        std::cout << "    [skip] hybrid-only half: no X25519MLKEM768-only server could be "
                     "started (linked OpenSSL "
                  << OpenSSL_version(OPENSSL_VERSION_STRING)
                  << " lacks ML-KEM and no Go >= 1.24 toolchain is on PATH); test 3 runs "
                     "against an X25519-only handshake instead"
                  << std::endl;
        auto classical = start_server(pki, "X25519", "x25519");
        AXIAM_REQUIRE(classical != nullptr);
        Client client = client_for(pki, classical->port);
        AXIAM_REQUIRE(exchange(client));
        AXIAM_CHECK(GlobalTlsState::capture() == before);
        return;
    }
    std::cout << "    [info] hybrid-only server: " << hybrid->kind << std::endl;

    Client client = client_for(pki, hybrid->port);
    const bool offered = client.post_quantum_kex_available().rest;
    const bool reached = exchange(client);
    if (offered) {
        // Offered: the server that accepts nothing else is reached, over the hybrid group.
        AXIAM_CHECK(reached);
        AXIAM_CHECK(client.negotiated_key_exchange_group().value_or("") == "X25519MLKEM768");
    } else {
        // Not offered: the handshake cannot succeed -- which is what keeps `false` honest.
        AXIAM_CHECK(!reached);
        AXIAM_CHECK(!client.negotiated_key_exchange_group().has_value());
    }

    // Test 3: building the client and completing handshake 1 changed no process-global TLS
    // state -- a fresh default SSL_CTX offers the same groups, and OPENSSL_CONF is untouched.
    AXIAM_CHECK(GlobalTlsState::capture() == before);
}

// ---------------------------------------------------------------------------
// required test 2: an X25519-only server
// ---------------------------------------------------------------------------

AXIAM_TEST("§6.2 test 2 contract 1.70: an X25519-only server is reached in every runtime") {
    Pki pki;
    AXIAM_REQUIRE(pki.ok);
    // OpenSSL has X25519 in every version this SDK builds against, so this server always starts.
    auto classical = start_server(pki, "X25519", "x25519");
    AXIAM_REQUIRE(classical != nullptr);

    Client client = client_for(pki, classical->port);
    AXIAM_REQUIRE(exchange(client));
    // Where the stack reports the group (OpenSSL 3.0+, which this build requires to report
    // anything), it is the classical one; the hybrid offer did not get in the way.
    const auto group = client.negotiated_key_exchange_group();
    if (stack_should_offer()) AXIAM_REQUIRE(group.has_value());
    if (group.has_value()) AXIAM_CHECK(*group == "x25519");
}
