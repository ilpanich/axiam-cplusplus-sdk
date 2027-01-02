// HTTP transport seam. The client depends only on the std::function<HttpResponse(
// const HttpRequest&)> alias below; the default implementation is libcurl
// (http_curl.hpp), and tests substitute an in-memory fake for full coverage of
// the logic layer without any network.
#pragma once

#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "axiam/sensitive.hpp"

namespace axiam {

/// Case-insensitive header map key comparison.
struct CaseInsensitiveLess {
    bool operator()(const std::string& a, const std::string& b) const {
        return lower(a) < lower(b);
    }
    static std::string lower(std::string s) {
        for (char& c : s) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        }
        return s;
    }
};

using HeaderMap = std::map<std::string, std::string, CaseInsensitiveLess>;

/// An outgoing HTTP request produced by the client's request builder.
struct HttpRequest {
    std::string method;  // "GET", "POST", ...
    std::string url;     // fully-qualified
    HeaderMap headers;
    std::string body;    // JSON body (may be empty)

    /// CONTRACT.md §24.1 (contract 1.45): `webauthn_setup_register_start` /
    /// `_finish` take a setup token as their ONLY credential and MUST NOT carry
    /// the client's session credential, even when a session is configured. For
    /// this SDK's cookie-jar transport (§4) that means the request must not
    /// replay a cookie the jar holds for this host — a per-request flag rather
    /// than a client-wide switch, because the call still ADOPTS a session on
    /// success (§24.8: "setup/register/finish adopts credentials exactly as
    /// mfa_setup_confirm does") and the resulting Set-Cookie must still reach
    /// the shared jar for every request after this one.
    ///
    /// A transport with no cookie engine of its own (the in-memory fake the
    /// test suite uses, say) has nothing to isolate and MAY ignore this field;
    /// CurlTransport does not ignore it (see http_curl.cpp).
    bool no_stored_cookies = false;

    /// CONTRACT.md §28.12.2 rule 3 / §32.7 (contracts 1.53, 1.56): a request that
    /// is NOT the SDK's session at all — the RFC 7592 registration calls, the SSF
    /// JWKS / discovery fetch and the SSF poll carry their own bearer (or none)
    /// and must neither replay nor ADOPT a cookie. Implies `no_stored_cookies`;
    /// unlike it, a `Set-Cookie` in the response is discarded rather than merged
    /// into the shared jar. Redirects are never followed by any request this SDK
    /// makes (CurlTransport sets `CURLOPT_FOLLOWLOCATION` to 0 for every handle).
    bool sessionless = false;

    /// CONTRACT.md §34.2 P11 (contract 1.60, A6): true when the SDK itself may send this
    /// request again after a transport failure -- a `GET`, an authorization check, a
    /// retried token-endpoint request (§16). Every other request is a write that is never
    /// sent twice, and a transport MUST NOT send it twice behind the SDK's back either: the
    /// bundled CurlTransport puts such a request on a fresh connection
    /// (`CURLOPT_FRESH_CONNECT`) that is not reused afterwards (`CURLOPT_FORBID_REUSE`), so
    /// libcurl has no dead pooled connection to re-send it over. The default, `false`, is
    /// the safe one. A transport with no connection pool MAY ignore this field.
    bool replayable = false;

    /// The cookie jar this request reads and writes, made by
    /// `CurlTransport::make_cookie_jar()`; empty means the transport's own jar. The client
    /// gives each session its own, so an answer that arrives after another sign-in, a
    /// logout or close() cannot touch the newer session's cookies. A transport of your own
    /// may ignore it and keeps its cookies as it always did.
    std::shared_ptr<void> cookie_jar;

    /// True for a `GET` that must not be delivered twice (`privacy.download_export`, whose
    /// link works once): the bundled CurlTransport sends it on a fresh connection, as it does
    /// a write (see `replayable`). Appended last.
    bool single_use = false;

    /// Upper bound for this request in milliseconds, connect to last byte; 0 keeps
    /// TlsConfig::request_timeout_ms.
    long timeout_ms = 0;
};

/// An HTTP response, or a transport failure. When `transport_error` is non-empty
/// the request never completed (connection/DNS/TLS) and the client raises
/// NetworkError; otherwise `status` + `headers` + `body` describe the response.
struct HttpResponse {
    long status = 0;
    HeaderMap headers;
    /// Raw `Set-Cookie` header values, in arrival order. Kept separate from
    /// `headers` because a response sets several cookies (axiam_access,
    /// axiam_refresh, axiam_csrf) and the case-insensitive `HeaderMap` would
    /// collapse the duplicates. Used to recover the access-token JWT so the
    /// org_id/tenant_id claims can be resolved for the refresh body (D-14).
    std::vector<std::string> set_cookies;
    std::string body;
    std::string transport_error;  // empty on a completed HTTP exchange
};

/// The transport seam. Injectable; defaults to the libcurl implementation.
using Transport = std::function<HttpResponse(const HttpRequest&)>;

/// Immutable TLS / mTLS material handed to the libcurl transport factory.
/// Strict server verification is ALWAYS on (§6); these fields only add a custom
/// CA to the trust chain and/or present a client identity certificate (§6.1).
struct TlsConfig {
    std::string custom_ca_pem;       // optional additional trusted CA (PEM)
    std::string client_cert_pem;     // optional mTLS client cert chain (PEM)
    Sensitive<std::string> client_key_pem;  // optional mTLS private key (PEM, §7)
    long connect_timeout_ms = 10000;
    long request_timeout_ms = 30000;

    /// Maximum libcurl easy handles the transport keeps, i.e. the number of
    /// requests it can genuinely have in flight at once.
    ///
    /// Before this existed the transport owned exactly ONE easy handle behind
    /// a mutex, so every call from every thread serialized — a client used
    /// concurrently had a p95 dominated by lock queueing rather than by the
    /// server. Set this to your application's expected concurrency; callers
    /// beyond it wait for a handle rather than opening an unbounded number of
    /// connections.
    ///
    /// Cookies, DNS and TLS session state are shared across the handles (via
    /// libcurl's `CURLSH`), so the session is one session no matter which
    /// handle serves a given request. Connections are NOT shared: each handle
    /// keeps its own hot connection, which is the point.
    ///
    /// The requests that must not touch the cookie jar (every `/oauth2/*` call) ride a second,
    /// cookie-less pool bounded by the same number, so a client holds at most this many of each
    /// kind -- never more than this many `/oauth2/*` requests in flight (C163-20).
    unsigned max_concurrent_requests = 16;

    /// CONTRACT.md §6.2 rule 8: list SecP384r1MLKEM1024 first, ahead of X25519MLKEM768,
    /// where the stack offers post-quantum groups at all. Off by default. A preference only:
    /// no handshake fails because of it. It costs a larger ClientHello (a second hybrid key
    /// share, about 1.7 KB).
    bool prefer_strongest_kex = false;

    bool has_client_cert() const {
        return !client_cert_pem.empty() && !client_key_pem.empty();
    }
    bool has_custom_ca() const { return !custom_ca_pem.empty(); }
};

/// CONTRACT.md §6.2 rule 4 (contract 1.70): whether each TLS transport this SDK
/// ships will offer the hybrid post-quantum group `X25519MLKEM768`, in this
/// runtime, as configured. This SDK ships one TLS transport, REST, so there is
/// one member; it has no gRPC or AMQP transport to report on.
///
/// Derived from the stack actually loaded (libcurl's TLS backend and its
/// version) and from whether the caller injected its own transport, never
/// hard-coded; computing it performs no network I/O. `false` means the
/// handshake proceeds with classical key exchange, not that anything fails.
struct PostQuantumKexAvailability {
    bool rest = false;
};

}  // namespace axiam
