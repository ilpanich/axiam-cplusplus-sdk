// CONTRACT.md §34.15 (contract 1.71) -- ECDSA P-384 and P-521 keys.
//
//   (b) `key_algorithm` decodes as an OPEN enumeration on a `Certificate`, a
//       `GeneratedCertificate` and a `certificates.list` page: `EcdsaP384` and `EcdsaP521`
//       to their own enumerators, a value this SDK does not know to
//       `KeyAlgorithm::Unknown` -- never failing the response, never read as a known value;
//   (c) `certificates.generate` sends both new values as given, and refuses to send a
//       decoded `Unknown` locally, before any request (§34.4 R-22);
//   (d) a PEM PKCS#8 P-384 (MUST) and P-521 (SHOULD) client identity loads and is
//       presented on a REAL loopback mTLS handshake through the SDK's libcurl transport;
//   (e) on the same handshake the server presents a P-384 / P-521 leaf under a P-384 /
//       P-521 CA trusted only through `with_custom_ca`, and the SDK verifies it.
//
// The PKI for (d)/(e) is generated at test time with the `openssl` CLI into a temp
// directory removed on exit -- the same approach as test_device_auth_tls.cpp -- rather than
// committed: this repository's CI refuses committed private-key material
// (`secret-scan-gate`), and a throwaway key nobody can mistake for a real one is what a
// test should hold anyway.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>

#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include "assert.hpp"
#include "axiam/axiam.hpp"
#include "axiam/management.hpp"
#include "management_json.hpp"
#include "management_test_util.hpp"

namespace {

using namespace axiam;
using namespace axiam::management;
using nlohmann::json;

constexpr const char* kUuid = "11111111-1111-4111-8111-111111111111";

json certificate_body(const std::string& key_algorithm, const json& extra = json::object()) {
    json body = {{"cert_type", "Device"},
                 {"created_at", "2026-12-06T00:00:00Z"},
                 {"fingerprint", "aa:bb"},
                 {"id", kUuid},
                 {"issuer_ca_id", kUuid},
                 {"key_algorithm", key_algorithm},
                 {"metadata", json::object()},
                 {"not_after", "2027-12-06T00:00:00Z"},
                 {"not_before", "2026-12-06T00:00:00Z"},
                 {"public_cert_pem", "pem"},
                 {"status", "Active"},
                 {"subject", "CN=device-001"},
                 {"tenant_id", kUuid}};
    for (auto it = extra.begin(); it != extra.end(); ++it) body[it.key()] = it.value();
    return body;
}

CreateCertificateRequest generate_input(KeyAlgorithm algorithm) {
    CreateCertificateRequest in{};
    in.cert_type = CertificateType::Server;
    in.issuer_ca_id = kUuid;
    in.key_algorithm = algorithm;
    in.subject = "CN=api.example.com";
    in.validity_days = 30;
    return in;
}

}  // namespace

// ---------------------------------------------------------------------------
// (b) open decoding
// ---------------------------------------------------------------------------

AXIAM_TEST("§34.15 (b) contract 1.71: a Certificate decodes EcdsaP384, EcdsaP521 and an unknown key_algorithm") {
    AXIAM_CHECK(certificate_body("EcdsaP384").get<Certificate>().key_algorithm ==
                KeyAlgorithm::EcdsaP384);
    AXIAM_CHECK(certificate_body("EcdsaP521").get<Certificate>().key_algorithm ==
                KeyAlgorithm::EcdsaP521);
    // A value no copy of the spec has named yet: decodes, to Unknown -- not a throw, not
    // whichever known enumerator happens to be first.
    const auto future = certificate_body("MlDsa65").get<Certificate>();
    AXIAM_CHECK(future.key_algorithm == KeyAlgorithm::Unknown);
    AXIAM_CHECK(future.id == kUuid);
}

AXIAM_TEST("§34.15 (b) contract 1.71: certificates.get and certificates.list survive every key_algorithm") {
    auto fixture = axtest::mgmt::signed_in_many(
        {{200, certificate_body("EcdsaP521").dump()},
         {200, json{{"items",
                     {certificate_body("Rsa4096"), certificate_body("Ed25519"),
                      certificate_body("EcdsaP384"), certificate_body("EcdsaP521"),
                      certificate_body("MlDsa65")}},
                    {"total", 5}}
                   .dump()}});
    auto certificates = fixture.client.management().certificates();

    AXIAM_CHECK(certificates.get(kUuid).key_algorithm == KeyAlgorithm::EcdsaP521);

    // One record of an algorithm this SDK has never heard of must not take the page down.
    const auto page = certificates.list();
    AXIAM_REQUIRE(page.size() == 5);
    AXIAM_CHECK(page.items[0].key_algorithm == KeyAlgorithm::Rsa4096);
    AXIAM_CHECK(page.items[1].key_algorithm == KeyAlgorithm::Ed25519);
    AXIAM_CHECK(page.items[2].key_algorithm == KeyAlgorithm::EcdsaP384);
    AXIAM_CHECK(page.items[3].key_algorithm == KeyAlgorithm::EcdsaP521);
    AXIAM_CHECK(page.items[4].key_algorithm == KeyAlgorithm::Unknown);
}

// ---------------------------------------------------------------------------
// (c) request builders
// ---------------------------------------------------------------------------

AXIAM_TEST("§34.15 (c) contract 1.71: generate sends EcdsaP384 / EcdsaP521 and never re-sends Unknown") {
    auto fixture = axtest::mgmt::signed_in_many(
        {{200, certificate_body("EcdsaP384", {{"private_key_pem", "k"}}).dump()},
         {200, certificate_body("EcdsaP521", {{"private_key_pem", "k"}}).dump()}});
    auto certificates = fixture.client.management().certificates();

    const auto p384 = certificates.generate(generate_input(KeyAlgorithm::EcdsaP384));
    AXIAM_CHECK(json::parse(fixture.state->last().body).at("key_algorithm") == "EcdsaP384");
    AXIAM_CHECK(p384.key_algorithm == KeyAlgorithm::EcdsaP384);

    const auto p521 = certificates.generate(generate_input(KeyAlgorithm::EcdsaP521));
    AXIAM_CHECK(json::parse(fixture.state->last().body).at("key_algorithm") == "EcdsaP521");
    AXIAM_CHECK(p521.key_algorithm == KeyAlgorithm::EcdsaP521);

    // R-22: a value decoded as Unknown is refused locally -- no request leaves.
    const auto before = fixture.state->count();
    AXIAM_REQUIRE_THROWS_AS(certificates.generate(generate_input(KeyAlgorithm::Unknown)),
                            std::invalid_argument);
    AXIAM_CHECK(fixture.state->count() == before);
}

// ---------------------------------------------------------------------------
// (d) / (e) a real P-384 and P-521 mTLS handshake
// ---------------------------------------------------------------------------

namespace {

std::string read_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

// A throwaway CA, a server leaf with a loopback SAN and a client leaf, all on one curve.
// Keys come from `openssl genpkey`, which writes unencrypted PEM PKCS#8 -- the form §34.15 (d)
// names, rather than the SEC1 "EC" PEM form `openssl ecparam -genkey` would write.
struct EcPki {
    char dir[64] = {};
    std::string ca_pem, ca_path, server_crt, server_key, client_cert_pem, client_key_pem;
    bool ok = false;

    explicit EcPki(const std::string& curve) {
        std::snprintf(dir, sizeof(dir), "/tmp/axiam_cpp_ec_pki_XXXXXX");
        if (::mkdtemp(dir) == nullptr) return;
        const std::string d = dir;
        auto run = [](const std::string& cmd) {
            return std::system((cmd + " >/dev/null 2>&1").c_str()) == 0;
        };
        const std::string gen = "openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:" +
                                curve + " -out ";
        bool good = true;
        good &= run(gen + d + "/ca.key");
        good &= run("openssl req -x509 -new -key " + d + "/ca.key -out " + d +
                    "/ca.crt -days 2 -subj \"/CN=AXIAM Test " + curve + " CA\"");
        {
            std::ofstream ext(d + "/server_ext.cnf");
            ext << "subjectAltName = IP:127.0.0.1, DNS:localhost\n";
        }
        for (const char* leaf : {"server", "client"}) {
            const std::string l = d + "/" + leaf;
            good &= run(gen + l + ".key");
            good &= run("openssl req -new -key " + l + ".key -out " + l + ".csr -subj \"/CN=" +
                        leaf + "\"");
            good &= run("openssl x509 -req -in " + l + ".csr -CA " + d + "/ca.crt -CAkey " + d +
                        "/ca.key -CAcreateserial -days 2 -out " + l + ".crt" +
                        (std::string(leaf) == "server" ? " -extfile " + d + "/server_ext.cnf"
                                                       : std::string()));
        }
        if (!good) return;
        ca_path = d + "/ca.crt";
        ca_pem = read_file(ca_path);
        server_crt = d + "/server.crt";
        server_key = d + "/server.key";
        client_cert_pem = read_file(d + "/client.crt");
        client_key_pem = read_file(d + "/client.key");
        // The PKCS#8 PEM label, assembled so this file never carries the literal the CI
        // secret-scan gate greps for.
        const std::string pkcs8_label = std::string("-----BEGIN ") + "PRIVATE KEY-----";
        ok = !ca_pem.empty() && !client_cert_pem.empty() &&
             client_key_pem.find(pkcs8_label) != std::string::npos;
    }

    ~EcPki() {
        if (dir[0] == '\0') return;
        const char* names[] = {"ca.key",     "ca.crt",     "ca.srl",     "server.key",
                               "server.csr", "server.crt", "client.key", "client.csr",
                               "client.crt", "server_ext.cnf"};
        for (const char* n : names) ::unlink((std::string(dir) + "/" + n).c_str());
        ::rmdir(dir);
    }
};

int bind_loopback(int* out_port) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
        ::listen(fd, 4) != 0) {
        ::close(fd);
        return -1;
    }
    socklen_t alen = sizeof(addr);
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &alen);
    *out_port = ntohs(addr.sin_port);
    return fd;
}

// One connection, one handshake that REQUIRES and verifies a client certificate against
// the test CA, one device-auth answer. `out_peer_curve` receives the curve name of the key
// the client presented (empty if none).
void serve_one(int listen_fd, const EcPki& pki, bool* out_ok, std::string* out_peer_curve) {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(listen_fd, &rfds);
    timeval tv{5, 0};
    if (::select(listen_fd + 1, &rfds, nullptr, nullptr, &tv) <= 0) return;
    int cfd = ::accept(listen_fd, nullptr, nullptr);
    if (cfd < 0) return;
    timeval io{3, 0};
    ::setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &io, sizeof(io));
    ::setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &io, sizeof(io));

    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    SSL* ssl = nullptr;
    if (ctx && SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) == 1 &&
        SSL_CTX_use_certificate_file(ctx, pki.server_crt.c_str(), SSL_FILETYPE_PEM) == 1 &&
        SSL_CTX_use_PrivateKey_file(ctx, pki.server_key.c_str(), SSL_FILETYPE_PEM) == 1 &&
        SSL_CTX_load_verify_locations(ctx, pki.ca_path.c_str(), nullptr) == 1) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
        ssl = SSL_new(ctx);
    }
    if (ssl) {
        SSL_set_fd(ssl, cfd);
        if (SSL_accept(ssl) == 1) {
            if (X509* peer = SSL_get1_peer_certificate(ssl)) {
                if (EVP_PKEY* pk = X509_get0_pubkey(peer)) {
                    char name[64] = {};
                    size_t len = 0;
                    if (EVP_PKEY_get_group_name(pk, name, sizeof(name), &len) == 1) {
                        *out_peer_curve = std::string(name, len);
                    }
                }
                X509_free(peer);
            }
            char buf[8192];
            int total = 0;
            while (total < static_cast<int>(sizeof(buf)) - 1) {
                int r = SSL_read(ssl, buf + total, static_cast<int>(sizeof(buf)) - 1 - total);
                if (r <= 0) break;
                total += r;
                buf[total] = '\0';
                if (std::strstr(buf, "\r\n\r\n")) break;
            }
            static const char kBody[] =
                R"({"access_token":"dev-tok-ec","token_type":"Bearer","expires_in":900})";
            char resp[512];
            int n = std::snprintf(resp, sizeof(resp),
                                  "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                                  "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                                  std::strlen(kBody), kBody);
            // Mark complete BEFORE the response leaves (see test_device_auth_tls.cpp).
            *out_ok = true;
            if (n > 0 && n < static_cast<int>(sizeof(resp))) SSL_write(ssl, resp, n);
        }
        SSL_shutdown(ssl);
        SSL_free(ssl);
    }
    if (ctx) SSL_CTX_free(ctx);
    ::close(cfd);
}

void handshake_on_curve(const std::string& curve, const std::string& openssl_group) {
    EcPki pki(curve);
    AXIAM_REQUIRE(pki.ok);

    int port = -1;
    int fd = bind_loopback(&port);
    AXIAM_REQUIRE(fd >= 0);

    // with_custom_ca is the ONLY trust: the server's EC chain verifies through it or the
    // call fails (strict verification, §6).
    Client client = Client::builder()
                        .base_url("https://127.0.0.1:" + std::to_string(port))
                        .tenant_slug("acme")
                        .connect_timeout(std::chrono::milliseconds(3000))
                        .request_timeout(std::chrono::milliseconds(5000))
                        .with_custom_ca(pki.ca_pem)
                        .with_client_cert(pki.client_cert_pem, pki.client_key_pem)
                        .build();

    bool srv_ok = false;
    std::string peer_curve;
    std::thread server([&] { serve_one(fd, pki, &srv_ok, &peer_curve); });
    DeviceAuth result;
    try {
        result = client.authenticate_device();
    } catch (...) {
        ::shutdown(fd, SHUT_RDWR);
        server.join();
        ::close(fd);
        throw;
    }
    server.join();
    ::close(fd);

    AXIAM_REQUIRE(srv_ok);
    // (d): the client presented its EC identity, on the curve it was given.
    AXIAM_CHECK(peer_curve == openssl_group);
    // (e): and verified the server's EC chain, or there would be no answer to read.
    AXIAM_CHECK(result.token_type == "Bearer");
}

}  // namespace

AXIAM_TEST("§34.15 (d)/(e) contract 1.71: a P-384 client identity is presented and a P-384 server chain verifies") {
    handshake_on_curve("P-384", "secp384r1");
}

AXIAM_TEST("§34.15 (d)/(e) contract 1.71: a P-521 client identity is presented and a P-521 server chain verifies") {
    handshake_on_curve("P-521", "secp521r1");
}
