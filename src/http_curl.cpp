#include "axiam/http_curl.hpp"

#include "http_curl_callbacks.hpp"

#include <algorithm>
#include <curl/curl.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#include <condition_variable>
#include <cstdlib>
#include <ctime>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace axiam {

void ensure_curl_global_init() {
    static std::once_flag flag;
    std::call_once(flag, [] { curl_global_init(CURL_GLOBAL_DEFAULT); });
}

namespace {

// ---- CONTRACT.md §6.2 (contract 1.70): post-quantum key exchange. ----
//
// The group lists this transport hands libcurl (CURLOPT_SSL_EC_CURVES, which libcurl's
// OpenSSL backend passes to SSL_CTX_set1_groups_list on the SSL_CTX it creates for
// each connection -- never a process-wide setting, rule 3). The list REPLACES the
// library's, so it ends with OpenSSL's other default classical groups (rule 7).
//
// Default order (rules 1 and 7): X25519MLKEM768 first (AXIAM's rustls listener follows the
// client's order among post-quantum groups), then the two NIST-curve hybrids, X25519, P-256,
// P-384. No pure ML-KEM group. `*` asks for a key share: on X25519MLKEM768 and X25519 only,
// so a classical-only server answers without a HelloRetryRequest and no ClientHello carries
// the larger shares. `?` skips a group this OpenSSL (or its provider) lacks instead of
// failing; X25519MLKEM768 carries none, which is what makes the probe below answer for it.
//
// Set ONLY when offers_post_quantum_kex() is true: OpenSSL older than 3.5 knows neither the
// hybrid group nor this syntax, so below the floor the handshake keeps the library's own
// classical defaults (rule 6: nothing fails, the query reports false).
#define AXIAM_CLASSICAL_GROUPS "*X25519:P-256:P-384:?X448:?P-521:?ffdhe2048:?ffdhe3072"
constexpr const char* kPostQuantumGroups =
    "*X25519MLKEM768:?SecP256r1MLKEM768:?SecP384r1MLKEM1024:" AXIAM_CLASSICAL_GROUPS;
// Rule 8, TlsConfig::prefer_strongest_kex: SecP384r1MLKEM1024 first, with its own share.
constexpr const char* kStrongestGroups =
    "?*SecP384r1MLKEM1024:*X25519MLKEM768:?SecP256r1MLKEM768:" AXIAM_CLASSICAL_GROUPS;
#undef AXIAM_CLASSICAL_GROUPS

// ---- CONTRACT.md §6.3 (contract 1.73): TLS 1.3 minimum. ----
//
// Every easy handle this transport creates refuses anything below TLS 1.3 (rule 1). The floor
// is a per-handle option set once at creation -- the SSL_CTX libcurl builds for the handle's
// connections inherits it, nothing process-wide changes (rule 2) -- and no API lowers it
// (rule 3): a TLS 1.2-only peer fails the handshake as a transport error.
#if LIBCURL_VERSION_NUM < 0x073400  // 7.52.0: CURL_SSLVERSION_TLSv1_3
#error "AXIAM requires libcurl >= 7.52.0 to enforce the TLS 1.3 minimum (CONTRACT.md §6.3)"
#endif

/// A new easy handle with the §6.3 TLS 1.3 floor, or nullptr when libcurl cannot allocate one.
CURL* new_tls13_handle() {
    CURL* h = curl_easy_init();
    if (h != nullptr) curl_easy_setopt(h, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_3);
    return h;
}

/// The OpenSSL version libcurl reports it was loaded with (`OpenSSL/3.5.10`) as
/// "3.5.10", or "" when libcurl's active TLS backend is not OpenSSL (GnuTLS,
/// wolfSSL, BoringSSL, AWS-LC, LibreSSL, Schannel, ...). A libcurl built with
/// several backends lists the inactive ones in parentheses; only the active one
/// (the first, unbracketed) counts.
std::string curl_openssl_version() {
    const curl_version_info_data* v = curl_version_info(CURLVERSION_NOW);
    if (v == nullptr || v->ssl_version == nullptr) return {};
    const std::string s = v->ssl_version;
    static const std::string prefix = "OpenSSL/";
    if (s.compare(0, prefix.size(), prefix) != 0) return {};
    const std::size_t end = s.find_first_of(" (", prefix.size());
    return s.substr(prefix.size(), end == std::string::npos ? std::string::npos
                                                             : end - prefix.size());
}

/// Whether the OpenSSL libcurl runs on is the very library this one links: same
/// version string, so the SSL* libcurl exposes (rule 5) can be read with this
/// library's OpenSSL functions, and a probe of this library's OpenSSL (rule 4)
/// answers for libcurl's connections too.
bool curl_uses_linked_openssl() {
    static const bool same = [] {
        const std::string curl_side = curl_openssl_version();
        if (curl_side.empty()) return false;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
        const char* linked = OpenSSL_version(OPENSSL_VERSION_STRING);  // "3.5.10"
        return linked != nullptr && curl_side == linked;
#else
        return false;
#endif
    }();
    return same;
}

/// What to report for the group of `h`'s live TLS connection: its name, "unknown" where the
/// stack cannot name it, or "" where there is no TLS connection. Read from inside a callback
/// of the transfer, while libcurl still holds the connection: CURLINFO_TLS_SSL_PTR is only
/// valid then.
std::string read_negotiated_group(CURL* h) {
#if LIBCURL_VERSION_NUM >= 0x073000  // 7.48.0
    struct curl_tlssessioninfo* info = nullptr;
    if (curl_easy_getinfo(h, CURLINFO_TLS_SSL_PTR, &info) != CURLE_OK || info == nullptr ||
        info->backend == CURLSSLBACKEND_NONE || info->internals == nullptr) {
        return {};
    }
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    if (info->backend == CURLSSLBACKEND_OPENSSL && curl_uses_linked_openssl()) {
        SSL* ssl = static_cast<SSL*>(info->internals);
        const int group = SSL_get_negotiated_group(ssl);
        return detail::negotiated_group_label(group == 0 ? nullptr
                                                         : SSL_group_to_name(ssl, group));
    }
#endif
    return detail::negotiated_group_label(nullptr);
#else
    (void)h;
    return {};
#endif
}

}  // namespace

namespace detail {

std::string negotiated_group_label(const char* name) {
    return name != nullptr ? std::string(name) : std::string("unknown");
}

std::size_t curl_write_body(char* ptr, std::size_t size, std::size_t nmemb, void* userdata) noexcept {
    try {
        static_cast<std::string*>(userdata)->append(ptr, size * nmemb);
    } catch (...) {
        return 0;  // a short count aborts the transfer (CURLE_WRITE_ERROR)
    }
    return size * nmemb;
}

std::size_t curl_header(char* buffer, std::size_t size, std::size_t nitems, void* userdata) noexcept {
    try {
        auto* sink = static_cast<HeaderSink*>(userdata);
        std::string group = read_negotiated_group(sink->handle);
        if (!group.empty()) sink->group = std::move(group);
        HttpResponse* resp = sink->resp;
        const size_t len = size * nitems;
        std::string line(buffer, len);
        // Strip trailing CRLF.
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
        const auto colon = line.find(':');
        if (colon != std::string::npos) {
            std::string name = line.substr(0, colon);
            std::string value = line.substr(colon + 1);
            // Trim leading spaces on value.
            size_t start = value.find_first_not_of(" \t");
            value = (start == std::string::npos) ? std::string{} : value.substr(start);
            // Set-Cookie repeats per response; keep every value (see HttpResponse).
            if (CaseInsensitiveLess::lower(name) == "set-cookie") {
                resp->set_cookies.push_back(value);
            }
            resp->headers[name] = value;
        }
        return len;
    } catch (...) {
        return 0;  // a short count aborts the transfer
    }
}

}  // namespace detail

namespace {

/// Holds CookieJar::cookie_lock across the window in which libcurl builds and sends
/// a request's header -- the window lib/http.c leaves unlocked on libcurl
/// 8.11.0 - 8.15.x (see CookieJar::cookie_lock). Engaged only on those versions.
///
/// libcurl offers no callback at the end of that window, so its edges are
/// taken from two that do exist and are ordered around it:
///   * CURLOPT_PREREQFUNCTION runs immediately before the protocol's DO phase,
///     i.e. before http_cookies() calls Curl_cookie_getlist();
///   * the first non-TEXT CURLOPT_DEBUGFUNCTION event (CURLINFO_HEADER_OUT,
///     emitted once the header bytes are written) comes after http_cookies()
///     has walked and destroyed its list.
/// The lock is recursive because libcurl's own lock_cb(COOKIE) calls nest
/// inside the window on the same thread. Anything left held when the transfer
/// ends (an error before the header went out) is released by the destructor.
struct CookieWindow {
    std::recursive_mutex* lock = nullptr;
    bool held = false;

    void enter() {
        if (lock != nullptr && !held) {  // a retried request re-runs PREREQ
            lock->lock();
            held = true;
        }
    }
    void leave() {
        if (held) {
            held = false;
            lock->unlock();
        }
    }
    ~CookieWindow() { leave(); }

    static int prereq_cb(void* self, char*, char*, int, int) noexcept {
        try {
            static_cast<CookieWindow*>(self)->enter();
        } catch (...) {
            return CURL_PREREQFUNC_ABORT;
        }
        return CURL_PREREQFUNC_OK;
    }
    static int debug_cb(CURL*, curl_infotype type, char*, size_t, void* self) {
        // Every byte libcurl reports here is discarded: VERBOSE is on only so
        // this callback runs, and nothing (headers, cookies, credentials) is
        // logged or kept.
        if (type != CURLINFO_TEXT) static_cast<CookieWindow*>(self)->leave();
        return 0;
    }
};

}  // namespace

/// One cookie jar: a libcurl share object with its locks. DNS and TLS session state are
/// shared through it too, so every pooled handle serving one session stays one client.
struct CookieJar {
    CURLSH* share = nullptr;
    std::mutex share_locks[CURL_LOCK_DATA_LAST];

    // ---- Issue #83: libcurl 8.11.0 - 8.15.x race on a SHARED cookie jar. ----
    //
    // CURL_LOCK_DATA_COOKIE gets a RECURSIVE mutex of its own, not a slot in
    // share_locks, so transfer() can hold it across the whole window in which
    // libcurl builds the `Cookie:` request header (CookieWindow, above).
    //
    // Why: from 8.11.0, Curl_cookie_getlist() links the jar's OWN `struct
    // Cookie` objects into the caller's list through a node embedded in each
    // cookie (`co->getnode`), and lib/http.c then releases the share's cookie
    // lock BEFORE it walks and destroys that list. Two pooled handles sending
    // the same session cookie at once re-link the same embedded nodes into
    // two lists concurrently, so one thread walks pointers the other is
    // rewriting. Seen on the g++-16 CI leg (Debian trixie, libcurl 8.14.1) as
    // a SIGSEGV in http_cookies() (`co->value` through a NULL node element)
    // and, when the corruption forms a cycle, as a thread spinning forever in
    // Curl_llist_destroy() -- the 120 s ctest timeout. Both reproduced in the
    // gcc:16 image and captured with all-thread backtraces; neither occurs on
    // 8.5 (pre-8.11 getlist returned copies) or on 8.16.0+, where upstream
    // fixed it ("http: do the cookie list access under lock"). TSan never saw
    // it because libcurl itself is not instrumented.
    std::recursive_mutex cookie_lock;

    CookieJar() {
        ensure_curl_global_init();
        share = curl_share_init();
        if (share != nullptr) {
            curl_share_setopt(share, CURLSHOPT_LOCKFUNC, &CookieJar::lock_cb);
            curl_share_setopt(share, CURLSHOPT_UNLOCKFUNC, &CookieJar::unlock_cb);
            curl_share_setopt(share, CURLSHOPT_USERDATA, this);
            curl_share_setopt(share, CURLSHOPT_SHARE, CURL_LOCK_DATA_COOKIE);
            curl_share_setopt(share, CURLSHOPT_SHARE, CURL_LOCK_DATA_DNS);
            curl_share_setopt(share, CURLSHOPT_SHARE, CURL_LOCK_DATA_SSL_SESSION);
        }
    }
    // Every handle is detached from the share as soon as its transfer ends.
    ~CookieJar() {
        if (share != nullptr) curl_share_cleanup(share);
    }
    CookieJar(const CookieJar&) = delete;
    CookieJar& operator=(const CookieJar&) = delete;

    static void lock_cb(CURL*, curl_lock_data data, curl_lock_access, void* user) {
        auto* self = static_cast<CookieJar*>(user);
        if (data == CURL_LOCK_DATA_COOKIE) {
            self->cookie_lock.lock();
        } else {
            self->share_locks[data].lock();
        }
    }
    static void unlock_cb(CURL*, curl_lock_data data, void* user) {
        auto* self = static_cast<CookieJar*>(user);
        if (data == CURL_LOCK_DATA_COOKIE) {
            self->cookie_lock.unlock();
        } else {
            self->share_locks[data].unlock();
        }
    }

    /// The jar's cookies as Netscape lines.
    std::vector<std::string> lines() {
        std::vector<std::string> out;
        CURL* h = curl_easy_init();
        if (h == nullptr) return out;
        curl_easy_setopt(h, CURLOPT_SHARE, share);
        struct curl_slist* list = nullptr;
        curl_easy_getinfo(h, CURLINFO_COOKIELIST, &list);
        for (auto* at = list; at != nullptr; at = at->next) out.emplace_back(at->data);
        curl_slist_free_all(list);
        curl_easy_cleanup(h);
        return out;
    }

    /// Adds Netscape lines, or applies a CURLOPT_COOKIELIST command such as "ALL".
    void write(const std::vector<std::string>& entries) {
        CURL* h = curl_easy_init();
        if (h == nullptr) return;
        curl_easy_setopt(h, CURLOPT_SHARE, share);
        for (const auto& entry : entries) curl_easy_setopt(h, CURLOPT_COOKIELIST, entry.c_str());
        curl_easy_cleanup(h);
    }
};

namespace {

/// The tab-separated field `n` of a Netscape cookie line.
std::string cookie_field(const std::string& line, int n) {
    std::size_t from = 0;
    for (; n > 0; --n) {
        from = line.find('\t', from);
        if (from == std::string::npos) return {};
        ++from;
    }
    const auto end = line.find('\t', from);
    return line.substr(from, end == std::string::npos ? std::string::npos : end - from);
}

/// Lends `handle` a jar for one transfer.
struct JarLease {
    CURL* handle;
    JarLease(CURL* h, CookieJar& jar) : handle(h) { curl_easy_setopt(h, CURLOPT_SHARE, jar.share); }
    ~JarLease() { curl_easy_setopt(handle, CURLOPT_SHARE, nullptr); }
};

}  // namespace

struct CurlTransport::Impl {
    TlsConfig cfg;

    // ---- D2: a POOL of easy handles, not one handle behind a mutex. ----
    //
    // Benchmark run 5 measured this SDK at check p50 3.2 ms / p95 280 ms —
    // the same signature as run 4, unmoved by the I11 connection-lifetime
    // fixes below, and failing the SDK's own acceptance bar (p95 <= 3x p50).
    // The I11 work was not wrong; it was aimed at the wrong thing. The tail
    // was never reconnects.
    //
    // It was this class. `perform()` used to take a lock_guard over a single
    // shared CURL easy handle, so a Client used from N threads served its
    // requests strictly one at a time. p50 3.2 ms is the uncontended service
    // time — the connection really is hot, so I11 did work — and p95 280 ms
    // is what a caller waits when fifteen others hold the lock ahead of it.
    // `std::mutex` is also barging rather than FIFO, so an unlucky thread can
    // be passed over repeatedly; that is why the tail is heavy rather than
    // merely 16x the median, and why the shape reproduced identically across
    // runs.
    //
    // A pool of handles fixes the actual problem. Each handle keeps its own
    // hot connection (which is exactly what the I11 options below are for),
    // while cookies, DNS and TLS session state are SHARED through libcurl's
    // `CURLSH` so the session stays one session regardless of which handle
    // serves a given request — the §4 cookie semantics are preserved, not
    // approximated.
    //
    // Connections are deliberately NOT shared (`CURL_LOCK_DATA_CONNECT` is
    // not registered): a shared connection cache would put every handle back
    // behind one lock at acquisition time, reintroducing a smaller version of
    // the very contention this removes.
    // The transport's own jar: what a request with no HttpRequest::cookie_jar uses.
    std::shared_ptr<CookieJar> jar;
    // Whether the RUNTIME libcurl (not the headers this was compiled against)
    // has the race, so the window guard below costs nothing on a fixed one.
    bool cookie_list_race = false;

    std::mutex pool_mtx;
    std::condition_variable pool_cv;
    std::vector<CURL*> idle;      // handles available for reuse
    std::vector<CURL*> all;       // every handle ever created, for cleanup
    unsigned in_use = 0;

    // Handles with NO cookie engine and no share object, for the requests that must neither
    // read nor write the jar (`no_stored_cookies`, `sessionless`: §24.1, §28.12.2, §6.1 rule 11).
    // Pooled like the others so such a request keeps a hot connection, and bounded by
    // `max_concurrent_requests` as they are (C163-20): they are a separate pool, so a cap of n
    // holds n pooled handles and n cookie-less ones at most -- never an unbounded number of
    // connections -- and a burst of /oauth2/* calls waits for a handle exactly as any other
    // request does. Two pools, not one shared count, so neither can starve the other.
    // §6.2 rule 5: the group the most recent completed exchange negotiated.
    mutable std::mutex group_mtx;
    std::string last_group;

    std::mutex plain_mtx;
    std::condition_variable plain_cv;
    std::vector<CURL*> plain_idle;
    std::vector<CURL*> plain_all;

    explicit Impl(TlsConfig c) : cfg(std::move(c)) {
        ensure_curl_global_init();
        if (cfg.max_concurrent_requests == 0) cfg.max_concurrent_requests = 1;
        if (const curl_version_info_data* v = curl_version_info(CURLVERSION_NOW)) {
            cookie_list_race = v->version_num >= 0x080b00 && v->version_num < 0x081000;
        }
        jar = std::make_shared<CookieJar>();
    }

    ~Impl() {
        // Easy handles first; `jar` goes after them.
        for (CURL* h : all) curl_easy_cleanup(h);
        for (CURL* h : plain_all) curl_easy_cleanup(h);
    }

    /// Take a handle from the pool, creating one if the pool is below its
    /// cap, otherwise waiting for a busy handle to come back. Blocking rather
    /// than growing without bound keeps a burst of callers from opening an
    /// unbounded number of connections to the server.
    CURL* acquire() {
        std::unique_lock<std::mutex> lock(pool_mtx);
        for (;;) {
            if (!idle.empty()) {
                CURL* h = idle.back();
                idle.pop_back();
                ++in_use;
                return h;
            }
            if (all.size() < cfg.max_concurrent_requests) {
                CURL* h = new_tls13_handle();
                if (h == nullptr) return nullptr;
                configure_new_handle(h);
                all.push_back(h);
                ++in_use;
                return h;
            }
            pool_cv.wait(lock);
        }
    }

    CURL* acquire_plain() {
        std::unique_lock<std::mutex> lock(plain_mtx);
        for (;;) {
            if (!plain_idle.empty()) {
                CURL* h = plain_idle.back();
                plain_idle.pop_back();
                return h;
            }
            if (plain_all.size() < cfg.max_concurrent_requests) {
                CURL* h = new_tls13_handle();
                if (h == nullptr) return nullptr;
                apply_connection_reuse_options(h);  // connection-scoped only; no cookie/share option here.
                plain_all.push_back(h);
                return h;
            }
            plain_cv.wait(lock);
        }
    }

    void release_plain(CURL* h) {
        if (h == nullptr) return;
        {
            std::lock_guard<std::mutex> lock(plain_mtx);
            plain_idle.push_back(h);
        }
        plain_cv.notify_one();
    }

    void release(CURL* h) {
        if (h == nullptr) return;
        {
            std::lock_guard<std::mutex> lock(pool_mtx);
            idle.push_back(h);
            --in_use;
        }
        pool_cv.notify_one();
    }

    /// Per-handle setup that never changes between requests.
    void configure_new_handle(CURL* h) {
        // Enable the in-memory cookie engine for this handle (§4). An empty
        // filename turns the engine on without reading/writing any file; the
        // jar itself is lent to the handle per transfer (JarLease).
        curl_easy_setopt(h, CURLOPT_COOKIEFILE, "");
        apply_connection_reuse_options(h);
    }

    // ---- I11: keep the connection hot for the handle's whole lifetime. ----
    //
    // Each pooled handle should keep its own TCP+TLS connection hot for the
    // client's lifetime, and the ~3 ms p50 shows that it does. These options
    // undo libcurl *defaults* that periodically throw that connection away and
    // then make re-establishing it expensive:
    //
    //   * `CURLOPT_MAXAGE_CONN` defaults to 118 s — libcurl refuses to reuse a
    //     connection older than that and opens a fresh one instead. For a
    //     long-lived benchmark worker that is exactly "one reconnect per worker
    //     per interval", and it is invisible in p50 but owns the tail.
    //   * a fresh connect to a dual-stack name pays the Happy-Eyeballs timer
    //     (`CURLOPT_HAPPY_EYEBALLS_TIMEOUT_MS`, default 200 ms) before the IPv4
    //     attempt starts whenever AAAA resolves but IPv6 is not routable — the
    //     usual case inside a container network, and the ~200 ms floor under the
    //     observed ~280 ms tail.
    //   * `CURLOPT_DNS_CACHE_TIMEOUT` defaults to 60 s, so that reconnect also
    //     re-resolves the name.
    //   * without TCP keepalive an idle connection can be dropped silently by a
    //     NAT/load balancer, and the next write stalls for a TCP RTO (200 ms
    //     minimum on Linux) before libcurl notices and retries on a new socket.
    //
    // These are all connection-scoped, so they are set once per handle.
    // `FORBID_REUSE`/`FRESH_CONNECT` start OFF here and are then set per request in
    // transfer(): ON for a write the SDK never retries (§34.2 P11), OFF for everything
    // else, so keep-alive still serves every GET and every request the SDK repeats.
    static void apply_connection_reuse_options(CURL* h) {
        if (h == nullptr) return;

        // Issue #83 audit: a multi-threaded libcurl user MUST set NOSIGNAL
        // (libcurl's own docs). Without it every transfer, on every thread,
        // saves, replaces and restores the PROCESS-WIDE SIGPIPE disposition
        // (lib/sigpipe.h), so concurrent transfers race on it and can leave
        // SIGPIPE at SIG_DFL while another thread is mid-transfer -- or at
        // SIG_IGN forever, behind the application's back. It also enables the
        // SIGALRM + siglongjmp DNS timeout on a build with the synchronous
        // resolver, which is undefined behaviour with more than one thread.
        // libcurl does not need signals to avoid SIGPIPE itself: it sends with
        // MSG_NOSIGNAL (or SO_NOSIGPIPE), TLS included. Not the cause of #83's
        // crash (that is the cookie race above), but a real defect of the same
        // kind.
        curl_easy_setopt(h, CURLOPT_NOSIGNAL, 1L);

        curl_easy_setopt(h, CURLOPT_FORBID_REUSE, 0L);
        curl_easy_setopt(h, CURLOPT_FRESH_CONNECT, 0L);

        // Room for the JWKS host alongside the API host without evicting either.
        curl_easy_setopt(h, CURLOPT_MAXCONNECTS, 8L);

        // Do not retire a healthy pooled connection on a timer. libcurl still
        // probes the socket for a server-side FIN before reuse, and the TCP
        // keepalive below detects a silently-dropped path, so age alone is not a
        // useful liveness signal here.
#if LIBCURL_VERSION_NUM >= 0x074100  // 7.65.0
        curl_easy_setopt(h, CURLOPT_MAXAGE_CONN, 3600L);
#endif

        // Cap the dual-stack fallback stall. IPv6 is still tried first; the IPv4
        // attempt just starts 50 ms later instead of 200 ms later.
#if LIBCURL_VERSION_NUM >= 0x073b00  // 7.59.0
        curl_easy_setopt(h, CURLOPT_HAPPY_EYEBALLS_TIMEOUT_MS, 50L);
#endif

        // Re-resolving every 60s buys nothing for a pinned API endpoint.
        curl_easy_setopt(h, CURLOPT_DNS_CACHE_TIMEOUT, 300L);

        curl_easy_setopt(h, CURLOPT_TCP_KEEPALIVE, 1L);
        curl_easy_setopt(h, CURLOPT_TCP_KEEPIDLE, 30L);
        curl_easy_setopt(h, CURLOPT_TCP_KEEPINTVL, 15L);
        curl_easy_setopt(h, CURLOPT_TCP_NODELAY, 1L);
    }
};

CurlTransport::CurlTransport(TlsConfig cfg) : impl_(std::make_unique<Impl>(std::move(cfg))) {}
CurlTransport::~CurlTransport() = default;

void CurlTransport::clear_cookies() { impl_->jar->write({"ALL"}); }

std::shared_ptr<void> CurlTransport::make_cookie_jar(const std::shared_ptr<void>& from) {
    auto made = std::make_shared<CookieJar>();
    if (from != nullptr) {
        std::vector<std::string> kept;
        for (const auto& line : static_cast<CookieJar*>(from.get())->lines()) {
            const std::string name = cookie_field(line, 5);
            if (name != "axiam_access" && name != "axiam_refresh" && name != "axiam_csrf") {
                kept.push_back(line);
            }
        }
        made->write(kept);
    }
    return made;
}

bool CurlTransport::has_cookie(const std::shared_ptr<void>& jar, const std::string& name) const {
    CookieJar& from = jar != nullptr ? *static_cast<CookieJar*>(jar.get()) : *impl_->jar;
    const auto now = static_cast<long long>(std::time(nullptr));
    for (const auto& line : from.lines()) {
        if (cookie_field(line, 5) != name) continue;
        const long long expires = std::strtoll(cookie_field(line, 4).c_str(), nullptr, 10);
        if (expires == 0 || expires > now) return true;
    }
    return false;
}

namespace {

/// Lowercase copy, for case-insensitive attribute-name comparison only (never
/// applied to a cookie's actual name/value).
std::string ascii_lower(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

/// The host (no scheme, no port, no path) a URL was addressed to. Used only to
/// scope a manually-injected cookie (see merge_into_jar below) to the
/// host that actually set it — the same host `req.url` already names.
std::string host_from_url(const std::string& url) {
    std::size_t start = url.find("://");
    start = (start == std::string::npos) ? 0 : start + 3;
    std::size_t end = url.find_first_of("/:?", start);
    if (end == std::string::npos) end = url.size();
    return url.substr(start, end - start);
}

/// One `Set-Cookie` response header value, as a Netscape-format line
/// `domain\tincludeSubdomains\tpath\tsecure\texpires\tname\tvalue` — the form
/// `CURLOPT_COOKIELIST` reliably parses with no ambient URL to infer a domain
/// from (an out-of-band "Set-Cookie: ..." string with no explicit `Domain=`
/// attribute is silently dropped; verified against libcurl 8.5). `request_host`
/// stands in for the (absent) `Domain` attribute exactly as a browser would
/// infer it: the host the response came from, no subdomains implied — unless
/// the cookie itself names a `Domain`, which per RFC 6265 DOES imply
/// subdomains.
///
/// Returns empty for a value with no `name=value` at all, and for a `Max-Age` of
/// zero or less. Other attributes (`HttpOnly`, `SameSite`, `Expires`) are not
/// modeled.
std::string set_cookie_to_netscape_line(const std::string& request_host,
                                        const std::string& raw_set_cookie) {
    const auto first_semi = raw_set_cookie.find(';');
    const std::string name_value = raw_set_cookie.substr(0, first_semi);
    const auto eq = name_value.find('=');
    if (eq == std::string::npos) return {};
    std::string name = name_value.substr(0, eq);
    std::string value = name_value.substr(eq + 1);
    // Trim incidental whitespace around the pair.
    auto trim = [](std::string& s) {
        std::size_t b = s.find_first_not_of(" \t");
        std::size_t e = s.find_last_not_of(" \t");
        s = (b == std::string::npos) ? std::string{} : s.substr(b, e - b + 1);
    };
    trim(name);
    trim(value);
    if (name.empty()) return {};

    std::string domain = request_host;
    bool include_subdomains = false;
    std::string path = "/";
    bool secure = false;
    long long expires = 0;  // 0: a session cookie

    if (first_semi != std::string::npos) {
        std::string rest = raw_set_cookie.substr(first_semi + 1);
        std::size_t pos = 0;
        while (pos < rest.size()) {
            std::size_t next_semi = rest.find(';', pos);
            std::string attr = rest.substr(pos, next_semi == std::string::npos
                                                     ? std::string::npos
                                                     : next_semi - pos);
            trim(attr);
            std::string attr_lower = ascii_lower(attr);
            if (attr_lower.rfind("domain=", 0) == 0) {
                domain = attr.substr(7);
                trim(domain);
                include_subdomains = true;  // RFC 6265: an explicit Domain matches subdomains too.
            } else if (attr_lower.rfind("path=", 0) == 0) {
                path = attr.substr(5);
                trim(path);
                if (path.empty()) path = "/";
            } else if (attr_lower == "secure") {
                secure = true;
            } else if (attr_lower.rfind("max-age=", 0) == 0) {
                const long long age = std::strtoll(attr.c_str() + 8, nullptr, 10);
                if (age <= 0) return {};  // already expired: nothing to store
                // Capped (400 days, the RFC 6265bis limit) so that the sum cannot
                // overflow whatever the header says.
                expires = static_cast<long long>(std::time(nullptr)) +
                          std::min(age, 400LL * 24 * 3600);
            }
            if (next_semi == std::string::npos) break;
            pos = next_semi + 1;
        }
    }
    if (domain.empty()) return {};

    std::string line = domain;
    line += '\t';
    line += include_subdomains ? "TRUE" : "FALSE";
    line += '\t';
    line += path;
    line += '\t';
    line += secure ? "TRUE" : "FALSE";
    line += '\t';
    line += std::to_string(expires);
    line += '\t';
    line += name;
    line += '\t';
    line += value;
    return line;
}

}  // namespace

/// Everything about ONE exchange that does not depend on which handle carries
/// it: URL, method/body, headers, TLS material, timeouts, the transfer itself.
/// Shared by the pooled path (perform()) and the isolated one
/// (perform_isolated()) so §6's TLS policy applies identically to both —
/// isolation from the cookie jar must never mean isolation from strict
/// verification too.
HttpResponse CurlTransport::transfer(void* curl_handle, const HttpRequest& req) {
    CURL* h = static_cast<CURL*>(curl_handle);
    HttpResponse resp;
    curl_easy_setopt(h, CURLOPT_URL, req.url.c_str());

    // Method + body. The handle is reused across requests, so every method-shaped
    // option MUST be reset on each call: CURLOPT_CUSTOMREQUEST is sticky and would
    // otherwise keep overriding the request line of a later GET with the verb of
    // the previous POST (silently turning the JWKS fetch into `POST /oauth2/jwks`).
    if (req.method == "GET") {
        curl_easy_setopt(h, CURLOPT_CUSTOMREQUEST, nullptr);
        curl_easy_setopt(h, CURLOPT_POSTFIELDS, nullptr);
        curl_easy_setopt(h, CURLOPT_POSTFIELDSIZE, -1L);
        curl_easy_setopt(h, CURLOPT_HTTPGET, 1L);
    } else {
        curl_easy_setopt(h, CURLOPT_CUSTOMREQUEST, req.method.c_str());
        curl_easy_setopt(h, CURLOPT_POSTFIELDS, req.body.c_str());
        curl_easy_setopt(h, CURLOPT_POSTFIELDSIZE, static_cast<long>(req.body.size()));
    }

    // Request headers.
    struct curl_slist* header_list = nullptr;
    for (const auto& kv : req.headers) {
        std::string h_line = kv.first + ": " + kv.second;
        header_list = curl_slist_append(header_list, h_line.c_str());
    }
    // I11: suppress `Expect: 100-continue`. libcurl adds it automatically once a
    // request body crosses EXPECT_100_THRESHOLD and then waits up to
    // CURLOPT_EXPECT_100_TIMEOUT_MS (1 s by default) for an interim response the
    // server may never send. Measured against libcurl 8.5 that threshold is 1 MiB
    // — so it is NOT the source of the observed ~280 ms tail, whose bodies are far
    // smaller — but older libcurl builds use 1 KiB, and a large enough batch-check
    // payload crosses even 1 MiB. Suppressing it is free: the body is fully in
    // memory, so sending it optimistically always wins over a round trip.
    header_list = curl_slist_append(header_list, "Expect:");
    // CONTRACT.md §6.1 rule 6: `authenticate_device()` (and anything else that builds
    // a body-less non-GET request) sends NO Content-Type. Setting CURLOPT_POSTFIELDS
    // -- even to an empty string, which the POSTFIELDSIZE=0 branch above always does
    // for a non-GET -- makes libcurl default CONTENT-TYPE to
    // `application/x-www-form-urlencoded` on its own unless told otherwise (verified
    // against libcurl 8.5: an empty POSTFIELDS buffer still triggers the default). A
    // caller that wants a real Content-Type sends one in `req.headers`, which is
    // already in `header_list` above and so is untouched by this; this only fires
    // when NEITHER the caller declared one NOR there is a body to describe.
    if (req.method != "GET" && req.body.empty() &&
        req.headers.find("Content-Type") == req.headers.end()) {
        header_list = curl_slist_append(header_list, "Content-Type:");
    }
    curl_easy_setopt(h, CURLOPT_HTTPHEADER, header_list);

    // Response capture.
    curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, detail::curl_write_body);
    curl_easy_setopt(h, CURLOPT_WRITEDATA, &resp.body);
    detail::HeaderSink sink;
    sink.resp = &resp;
    sink.handle = h;
    curl_easy_setopt(h, CURLOPT_HEADERFUNCTION, detail::curl_header);
    curl_easy_setopt(h, CURLOPT_HEADERDATA, &sink);

    // ---- §6 strict TLS: ALWAYS verify peer + host. Never disabled. ----
    // (The §6.3 TLS 1.3 floor is set once, when the handle is created: new_tls13_handle().)
    curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(h, CURLOPT_SSL_VERIFYHOST, 2L);

    // §6.2 (contract 1.70): offer X25519MLKEM768 first where the loaded stack can
    // (see kPostQuantumGroups). A per-handle option, applied to the SSL_CTX libcurl
    // builds for this connection only -- no OPENSSL_CONF, no global OpenSSL state
    // (rule 3). Never a requirement (rule 2): a server without the hybrid group is
    // answered over X25519 or a NIST curve.
#if LIBCURL_VERSION_NUM >= 0x074900  // 7.73.0: CURLOPT_SSL_EC_CURVES
    if (offers_post_quantum_kex()) {
        curl_easy_setopt(h, CURLOPT_SSL_EC_CURVES,
                         impl_->cfg.prefer_strongest_kex ? kStrongestGroups : kPostQuantumGroups);
    }
#endif

    // Optional custom CA added to the trust chain (in-memory blob; §6).
    if (impl_->cfg.has_custom_ca()) {
        struct curl_blob ca_blob;
        ca_blob.data = const_cast<char*>(impl_->cfg.custom_ca_pem.data());
        ca_blob.len = impl_->cfg.custom_ca_pem.size();
        ca_blob.flags = CURL_BLOB_COPY;
        curl_easy_setopt(h, CURLOPT_CAINFO_BLOB, &ca_blob);
    }

    // Optional mTLS client identity (in-memory blobs, no temp files; §6.1).
    if (impl_->cfg.has_client_cert()) {
        struct curl_blob cert_blob;
        cert_blob.data = const_cast<char*>(impl_->cfg.client_cert_pem.data());
        cert_blob.len = impl_->cfg.client_cert_pem.size();
        cert_blob.flags = CURL_BLOB_COPY;
        curl_easy_setopt(h, CURLOPT_SSLCERT_BLOB, &cert_blob);
        curl_easy_setopt(h, CURLOPT_SSLCERTTYPE, "PEM");

        const std::string& key_pem = detail::reveal(impl_->cfg.client_key_pem);
        struct curl_blob key_blob;
        key_blob.data = const_cast<char*>(key_pem.data());
        key_blob.len = key_pem.size();
        key_blob.flags = CURL_BLOB_COPY;
        curl_easy_setopt(h, CURLOPT_SSLKEY_BLOB, &key_blob);
        curl_easy_setopt(h, CURLOPT_SSLKEYTYPE, "PEM");
    }

    // ---- §34.2 P11 (contract 1.60, A6; R-17): a write the SDK never retries arrives once. ----
    //
    // libcurl re-sends a request by itself when a REUSED connection turns out dead before
    // any byte of the reply (the server closed an idle keep-alive connection, or read the
    // write and dropped it): a second delivery of a write that may already have been
    // applied, and no §16 switch controls it. The remedy where the library has no switch is
    // a fresh connection that nothing reuses afterwards: FRESH_CONNECT forbids picking up a
    // pooled connection (so there is no stale one to fail on and be re-sent over) and
    // FORBID_REUSE closes this one when the transfer ends (so the next write does not
    // inherit it either). A GET, and a request the SDK itself repeats (`replayable`), keep
    // the pool -- and since the handle is reused, the options are set BOTH ways on every
    // request rather than once, or one write would leave the next GET on a closed pool.
    const bool never_resent = (req.method != "GET" || req.single_use) && !req.replayable;
    curl_easy_setopt(h, CURLOPT_FRESH_CONNECT, never_resent ? 1L : 0L);
    curl_easy_setopt(h, CURLOPT_FORBID_REUSE, never_resent ? 1L : 0L);

    curl_easy_setopt(h, CURLOPT_CONNECTTIMEOUT_MS, impl_->cfg.connect_timeout_ms);
    curl_easy_setopt(h, CURLOPT_TIMEOUT_MS,
                     req.timeout_ms > 0 ? req.timeout_ms : impl_->cfg.request_timeout_ms);
    curl_easy_setopt(h, CURLOPT_FOLLOWLOCATION, 0L);

    // libcurl's detail for a failed transfer -- for a refused TLS 1.2 peer (§6.3 rule 3), the
    // TLS stack's own "protocol version" reason, which curl_easy_strerror() alone does not
    // carry. Detached after the transfer, like `sink`, so the pooled handle keeps no pointer.
    char error_detail[CURL_ERROR_SIZE] = {};
    curl_easy_setopt(h, CURLOPT_ERRORBUFFER, error_detail);

    // Issue #83: see CookieWindow. Declared before perform and reset right
    // after it, so no handle ever keeps a pointer to this stack object -- a
    // later curl_easy_cleanup() that reports "closing connection" through the
    // debug callback must not reach a dead CookieWindow.
    CookieWindow window;
#if LIBCURL_VERSION_NUM >= 0x075000  // 7.80.0: CURLOPT_PREREQFUNCTION
    const bool guard_cookie_window = impl_->cookie_list_race;
    if (guard_cookie_window) {
        window.lock = req.cookie_jar != nullptr
                          ? &static_cast<CookieJar*>(req.cookie_jar.get())->cookie_lock
                          : &impl_->jar->cookie_lock;
        curl_easy_setopt(h, CURLOPT_PREREQFUNCTION, &CookieWindow::prereq_cb);
        curl_easy_setopt(h, CURLOPT_PREREQDATA, &window);
        curl_easy_setopt(h, CURLOPT_DEBUGFUNCTION, &CookieWindow::debug_cb);
        curl_easy_setopt(h, CURLOPT_DEBUGDATA, &window);
        curl_easy_setopt(h, CURLOPT_VERBOSE, 1L);
    }
#endif

    const CURLcode rc = curl_easy_perform(h);

#if LIBCURL_VERSION_NUM >= 0x075000
    if (guard_cookie_window) {
        curl_easy_setopt(h, CURLOPT_VERBOSE, 0L);
        curl_easy_setopt(h, CURLOPT_DEBUGFUNCTION, nullptr);
        curl_easy_setopt(h, CURLOPT_DEBUGDATA, nullptr);
        curl_easy_setopt(h, CURLOPT_PREREQFUNCTION, nullptr);
        curl_easy_setopt(h, CURLOPT_PREREQDATA, nullptr);
    }
#endif
    window.leave();

    // `sink` dies with this frame; detach it so the pooled handle keeps no pointer to it.
    curl_easy_setopt(h, CURLOPT_HEADERDATA, nullptr);
    curl_easy_setopt(h, CURLOPT_ERRORBUFFER, nullptr);
    if (!sink.group.empty()) {
        std::lock_guard<std::mutex> lock(impl_->group_mtx);
        impl_->last_group = sink.group;
    }

    if (rc == CURLE_OK) {
        long status = 0;
        curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &status);
        resp.status = status;
    } else {
        resp.transport_error = curl_easy_strerror(rc);
        if (error_detail[0] != '\0') {
            resp.transport_error += ": ";
            resp.transport_error += error_detail;
        }
    }

    if (header_list != nullptr) curl_slist_free_all(header_list);
    return resp;
}

/// RAII borrow of a pooled handle, so every return path — including one taken
/// by an exception out of a callback — puts the handle back.
struct CurlTransport::HandleLease {
    Impl* impl;
    CURL* h;
    ~HandleLease() { impl->release(h); }
};

/// Inject the cookies a §24.1 isolated exchange received into the SHARED jar
/// every pooled handle reads from, so a later request through the ordinary
/// `perform()` path adopts them — the merge `perform_isolated()` needs after a
/// successful `webauthn_setup_register_finish` (§24.8: "adopts credentials
/// exactly as mfa_setup_confirm does").
///
/// Borrows a pooled handle purely to reach the shared `CURLSH`; no transfer
/// happens on it; `CURLOPT_COOKIELIST` writes straight into the store the
/// share object backs; §24.4's `CURL_LOCK_DATA_COOKIE` registration is what
/// makes that write visible to every other handle.
void CurlTransport::merge_into_jar(const HttpRequest& req,
                                   const std::vector<std::string>& set_cookies) {
    const std::string host = host_from_url(req.url);
    if (host.empty()) return;
    std::vector<std::string> lines;
    for (const auto& raw : set_cookies) {
        std::string line = set_cookie_to_netscape_line(host, raw);
        if (!line.empty()) lines.push_back(std::move(line));
    }
    CookieJar& into = req.cookie_jar != nullptr ? *static_cast<CookieJar*>(req.cookie_jar.get())
                                                : *impl_->jar;
    into.write(lines);
}

/// Whether `url`'s path is under `/oauth2/` (§6.1 rule 11): the backstop for a call site that
/// builds its own request and forgets `sessionless`.
static bool is_oauth2_url(const std::string& url) {
    std::size_t start = url.find("://");
    start = (start == std::string::npos) ? 0 : start + 3;
    const std::size_t slash = url.find('/', start);
    return slash != std::string::npos && url.compare(slash, 8, "/oauth2/") == 0;
}

HttpResponse CurlTransport::perform(const HttpRequest& req) {
    // §24.1 (contract 1.45): a request that must not replay the shared jar's
    // cookies is routed off the pool entirely — see perform_isolated().
    // §6.1 rule 11 (contract 1.63): so is every /oauth2/* request, flagged or not.
    if (req.no_stored_cookies || req.sessionless || is_oauth2_url(req.url)) {
        if (!req.sessionless && is_oauth2_url(req.url)) {
            HttpRequest flagged = req;
            flagged.sessionless = true;
            return perform_isolated(flagged);
        }
        return perform_isolated(req);
    }

    HandleLease lease{impl_.get(), impl_->acquire()};
    CURL* h = lease.h;
    if (h == nullptr) {
        HttpResponse resp;
        resp.transport_error = "could not allocate a libcurl handle";
        return resp;
    }
    const JarLease jar(h, req.cookie_jar != nullptr
                              ? *static_cast<CookieJar*>(req.cookie_jar.get())
                              : *impl_->jar);
    return transfer(h, req);
}

/// The §24.1 path for `webauthn_setup_register_start` / `_finish`: a
/// handle from the cookie-less pool (no share object, NO cookie engine at all), so it can neither
/// read the shared jar (the property §24.8's test asserts) nor quietly gain
/// one of its own that would need disabling again before the handle could
/// safely return to the pool. TLS policy (§6/§6.1) is unaffected — transfer()
/// applies it the same way regardless of which handle carries the exchange.
///
/// A `Set-Cookie` the response sets IS still wanted (setup/register/finish
/// adopts a session on success) — merge_into_jar() carries it into the
/// pool's jar explicitly, rather than letting this handle's own (absent)
/// engine capture it implicitly.
HttpResponse CurlTransport::perform_isolated(const HttpRequest& req) {
    CURL* h = impl_->acquire_plain();
    if (h == nullptr) {
        HttpResponse resp;
        resp.transport_error = "could not allocate a libcurl handle";
        return resp;
    }

    HttpResponse resp = transfer(h, req);
    impl_->release_plain(h);

    // A sessionless request (§28.12.2 rule 3, §32.7) adopts nothing either.
    if (!req.sessionless && resp.transport_error.empty() && !resp.set_cookies.empty()) {
        merge_into_jar(req, resp.set_cookies);
    }
    return resp;
}

bool CurlTransport::offers_post_quantum_kex() {
    static const bool offered = [] {
#if LIBCURL_VERSION_NUM >= 0x074900
        // The RUNTIME libraries, not the headers: libcurl must have CURLOPT_SSL_EC_CURVES
        // and run on OpenSSL, and that OpenSSL must be the one linked here, 3.5 or later
        // (the first release with ML-KEM in its default provider).
        ensure_curl_global_init();
        const curl_version_info_data* v = curl_version_info(CURLVERSION_NOW);
        if (v == nullptr || v->version_num < 0x074900) return false;
        if (!curl_uses_linked_openssl()) return false;
        if (OpenSSL_version_num() < 0x30500000L) return false;
        // And that this OpenSSL, as configured, accepts the group on a client context:
        // a FIPS-only provider set, say, may not offer ML-KEM. The probe touches a
        // context of its own, freed at once -- nothing global.
        SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
        if (ctx == nullptr || SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1) {
            SSL_CTX_free(ctx);
            ERR_clear_error();
            return false;
        }
        const bool ok = SSL_CTX_set1_groups_list(ctx, kPostQuantumGroups) == 1;
        SSL_CTX_free(ctx);
        ERR_clear_error();
        return ok;
#else
        // Built against headers older than libcurl 7.73.0: this build has no way to name
        // the groups, whatever is loaded at run time.
        return false;
#endif
    }();
    return offered;
}

std::string CurlTransport::negotiated_key_exchange_group() const {
    std::lock_guard<std::mutex> lock(impl_->group_mtx);
    return impl_->last_group;
}

PostQuantumKexAvailability post_quantum_kex_available() {
    PostQuantumKexAvailability out;
    out.rest = CurlTransport::offers_post_quantum_kex();
    return out;
}

Transport CurlTransport::make_transport(TlsConfig cfg) {
    auto shared = std::make_shared<CurlTransport>(std::move(cfg));
    return [shared](const HttpRequest& req) -> HttpResponse { return shared->perform(req); };
}

}  // namespace axiam
