// CONTRACT.md §6.3 (contract 1.73) -- TLS 1.3 minimum.
//
// The REST transport (libcurl) is the only TLS transport this SDK ships; JWKS / discovery
// fetches and §6.1 mTLS ride on the same easy handles, so the floor is tested once, on it.
// Rule 5's two tests, each against a LOCAL in-process OpenSSL server presenting a certificate
// the SDK trusts only through `with_custom_ca`:
//
//   1. a server capped at TLS 1.2 is refused, with an error that names the protocol version;
//   2. a TLS 1.3 server is reached.
//
// Rule 2 (no process-global TLS state) is covered by the §6.2 "no global state" test in
// test_contract_170.cpp, which runs a handshake over the same per-handle configuration.

#include <chrono>
#include <iostream>
#include <string>

#include "assert.hpp"
#include "axiam/axiam.hpp"
#include "tls_test_server.hpp"

namespace {

using namespace axiam;

Client client_for(const axtest::Pki& pki, int port) {
    return Client::builder()
        .base_url("https://127.0.0.1:" + std::to_string(port))
        .tenant_slug("acme")
        .connect_timeout(std::chrono::milliseconds(3000))
        .request_timeout(std::chrono::milliseconds(5000))
        .with_custom_ca(pki.ca_pem)
        .build();
}

}  // namespace

AXIAM_TEST("§6.3 rule 5 contract 1.73: a server capped at TLS 1.2 is refused") {
    axtest::Pki pki;
    AXIAM_REQUIRE(pki.ok);
    axtest::OpenSslServer tls12(pki, "X25519", TLS1_2_VERSION, TLS1_2_VERSION);
    AXIAM_REQUIRE(tls12.started());

    Client client = client_for(pki, tls12.port);
    std::string error;
    try {
        client.uma_discover();
    } catch (const NetworkError& e) {
        error = e.what();
    }
    std::cout << "    [info] TLS 1.2-only server refused with: " << error << std::endl;
    AXIAM_REQUIRE(!error.empty());
    // Rule 3: the message names the protocol version where the TLS stack reports it (OpenSSL:
    // "tlsv1 alert protocol version" / "unsupported protocol").
    AXIAM_CHECK(error.find("protocol") != std::string::npos);
}

AXIAM_TEST("§6.3 rule 5 contract 1.73: a TLS 1.3 server is reached") {
    axtest::Pki pki;
    AXIAM_REQUIRE(pki.ok);
    axtest::OpenSslServer tls13(pki, "X25519");  // TLS 1.3 only
    AXIAM_REQUIRE(tls13.started());

    Client client = client_for(pki, tls13.port);
    AXIAM_CHECK(!client.uma_discover().token_endpoint.empty());
}
