// A local TLS test server and its throwaway PKI, shared by the contract 1.70 (§6.2) and 1.73
// (§6.3) handshake tests.
//
// The PKI is generated at test time with the `openssl` CLI into a temp directory removed on
// exit: this repository's CI refuses committed private keys. The server is in-process OpenSSL
// on a loopback ephemeral port; every path answers the UMA discovery body, so a test drives it
// with `Client::uma_discover()`.
#pragma once

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

namespace axtest {

inline constexpr const char* kUmaBody =
    R"({"issuer":"https://127.0.0.1","token_endpoint":"https://127.0.0.1/oauth2/token",)"
    R"("permission_endpoint":"https://127.0.0.1/uma/permission",)"
    R"("resource_registration_endpoint":"https://127.0.0.1/uma/resource_set"})";

inline std::string read_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

inline bool run_quiet(const std::string& cmd) {
    // The CLI tools run on their own libraries: a test run that loads another OpenSSL through
    // LD_LIBRARY_PATH must not load it into them.
    return std::system(("unset LD_LIBRARY_PATH; " + cmd + " >/dev/null 2>&1").c_str()) == 0;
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

/// A local TLS server that accepts exactly one key-exchange group.
class TlsServer {
public:
    virtual ~TlsServer() = default;
    int port = -1;
    std::string kind;  // for the log line
};

/// In-process OpenSSL server, serving connections until destroyed. `started()` is false when the
/// linked OpenSSL does not accept `group` (the hybrid group below OpenSSL 3.5). It speaks exactly
/// the protocol versions `min_version`..`max_version` -- TLS 1.3 only unless told otherwise.
class OpenSslServer : public TlsServer {
public:
    OpenSslServer(const Pki& pki, const std::string& group, int min_version = TLS1_3_VERSION,
                  int max_version = TLS1_3_VERSION) {
        kind = "in-process OpenSSL " + std::string(OpenSSL_version(OPENSSL_VERSION_STRING));
        ctx_ = SSL_CTX_new(TLS_server_method());
        if (ctx_ == nullptr) return;
        SSL_CTX_set_client_hello_cb(ctx_, &OpenSslServer::on_client_hello, this);
        if (SSL_CTX_set_min_proto_version(ctx_, min_version) != 1 ||
            SSL_CTX_set_max_proto_version(ctx_, max_version) != 1 ||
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

    /// The group ids of the last ClientHello: `supported_groups`, and those it sent a key
    /// share for. Read them once the exchange has ended.
    std::vector<int> offered_groups() {
        std::lock_guard<std::mutex> lock(hello_mtx_);
        return offered_;
    }
    std::vector<int> key_share_groups() {
        std::lock_guard<std::mutex> lock(hello_mtx_);
        return shares_;
    }

private:
    static int on_client_hello(SSL* ssl, int*, void* self) {
        auto* server = static_cast<OpenSslServer*>(self);
        std::lock_guard<std::mutex> lock(server->hello_mtx_);
        const unsigned char* p = nullptr;
        std::size_t len = 0;
        const auto u16 = [&p](std::size_t at) { return (p[at] << 8) | p[at + 1]; };
        // Extension 10, supported_groups: a 2-byte length, then 2-byte ids.
        if (SSL_client_hello_get0_ext(ssl, 10, &p, &len) == 1) {
            server->offered_.clear();
            for (std::size_t at = 2; at + 1 < len; at += 2) server->offered_.push_back(u16(at));
        }
        // Extension 51, key_share: a 2-byte length, then (id, 2-byte length, key) entries.
        if (SSL_client_hello_get0_ext(ssl, 51, &p, &len) == 1) {
            server->shares_.clear();
            for (std::size_t at = 2; at + 3 < len; at += 4 + static_cast<std::size_t>(u16(at + 2))) {
                server->shares_.push_back(u16(at));
            }
        }
        return SSL_CLIENT_HELLO_SUCCESS;
    }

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
    std::mutex hello_mtx_;
    std::vector<int> offered_, shares_;
};

}  // namespace axtest
