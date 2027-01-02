// The one §27 wire path -- see management_transport.hpp.

#include "management_transport.hpp"
#include "json_safe.hpp"

#include <cctype>
#include <chrono>
#include <cstdio>
#include <sstream>
#include <stdexcept>

#include "uri_text.hpp"

namespace axiam::management {
namespace {

using ::axiam::detail::percent_encode;

std::string substitute(const std::string& tmpl, const std::vector<PathValue>& values) {
    std::string path = tmpl;
    for (const auto& v : values) {
        const std::string placeholder = "{" + v.name + "}";
        const auto at = path.find(placeholder);
        if (at == std::string::npos) continue;
        path.replace(at, placeholder.size(), percent_encode(v.value));
    }
    return path;
}

std::string with_query(std::string path, const std::vector<QueryValue>& query) {
    bool first = true;
    for (const auto& q : query) {
        if (!q.value) continue;  // an unset optional query parameter is OMITTED
        path += first ? '?' : '&';
        path += q.name;
        path += '=';
        path += percent_encode(*q.value);
        first = false;
    }
    return path;
}

// Resolution order: the per-call scope, then the client's configured id, then the one
// resolved from the access-token claims at login (D-14). Throwing rather than returning
// an empty string is deliberate: `/api/v1/organizations//tenants` is not a 404 anybody
// can act on, it is a route that does not exist reported as a missing object.
bool first_nonempty(const std::optional<std::string>& a, const std::optional<std::string>& b,
                    std::string& out) {
    for (const auto* id : {&a, &b}) {
        if (*id && !(*id)->empty()) {
            out = **id;
            return true;
        }
    }
    return false;
}

const std::string& session_id(const std::optional<std::string>& id, const char* what) {
    if (id && !id->empty()) return *id;
    throw NetworkError(std::string("this operation needs ") + what +
                       ": construct the client with one, or scope the handle with "
                       "in_org()/for_tenant() (CONTRACT.md §27.4 rule 3)");
}

/// Whether the call carries something that must not be presented twice (§5.2 rule 4): the
/// caller's password, a second-factor or ceremony proof, or a one-time token.
bool is_single_use(const std::string& operation, const std::optional<nlohmann::json>& body) {
    if (operation == "federation.oidc_callback" || operation == "privacy.cancel_delete") {
        return true;
    }
    if (!body || !body->is_object()) return false;
    for (const char* field : {"current_password", "totp_code", "state_token"}) {
        const auto it = body->find(field);
        if (it != body->end() && !it->is_null()) return true;
    }
    return false;
}

/// Whether `text` shows the URL or the token of a call that carries one.
bool names_secret(const std::string& text, const std::vector<PathValue>& values,
                  const std::vector<QueryValue>& query) {
    if (text.find("?token=") != std::string::npos || text.find("/export/") != std::string::npos) {
        return true;
    }
    for (const auto& v : values) {
        if (v.name == "token" && text.find(v.value) != std::string::npos) return true;
    }
    for (const auto& q : query) {
        if (std::string(q.name) == "token" && q.value && !q.value->empty() &&
            text.find(*q.value) != std::string::npos) {
            return true;
        }
    }
    return false;
}

}  // namespace

PageRequest PageRequest::next() const {
    PageRequest out;
    out.limit = limit < 1 ? 50 : limit;
    out.offset = (offset < 0 ? 0 : offset) + out.limit;
    // §27.4 rule 4: the term is part of WHICH PAGE this is, so it travels with the walk.
    // Dropping it here would return the matches followed by the unfiltered tail, which
    // reads as a server bug from the caller's side.
    out.search = search;
    out.site = site;
    return out;
}

PageRequest PageRequest::matching(std::string term) const {
    PageRequest out = *this;
    out.search = std::move(term);
    return out;
}

std::string PageRequest::normalize_search(const std::string& term) {
    const auto is_space = [](unsigned char c) { return std::isspace(c) != 0; };
    auto begin = term.begin();
    while (begin != term.end() && is_space(static_cast<unsigned char>(*begin))) ++begin;
    auto end = term.end();
    while (end != begin && is_space(static_cast<unsigned char>(*(end - 1)))) --end;
    return std::string(begin, end);
}

std::vector<QueryValue> Transport::paging(const PageRequest& page) {
    const std::int64_t offset = page.offset < 0 ? 0 : page.offset;
    const std::int64_t limit = page.limit < 1 ? 50 : page.limit;
    std::vector<QueryValue> query{{"offset", std::to_string(offset)},
                                  {"limit", std::to_string(limit)}};
    // Absent and blank are the SAME request (§27.4 rule 4), so a term that normalises away
    // adds no key at all rather than an empty one: `?search=` is a filter matching nothing,
    // which is a different question from not filtering.
    if (auto term = PageRequest::normalize_search(page.search); !term.empty()) {
        query.push_back({"search", std::move(term)});
    }
    return query;
}

// Under the lock, and as a copy: a sign-in or logout on another thread replaces the resolved ids.
// An id of the session is taken together with the session it belongs to.
PathValue Transport::org_id(const CallScope& scope) const {
    PathValue out{"org_id", {}};
    {
        std::lock_guard<std::mutex> lock(impl_->state_mtx);
        if (!first_nonempty(scope.org_id, impl_->org_id, out.value)) {
            out.value = session_id(impl_->resolved_org_id, "an organization id");
            out.of = impl_->current;
        }
    }
    if (::axiam::detail::scope_id_hook()) ::axiam::detail::scope_id_hook()();
    return out;
}

PathValue Transport::tenant_id(const CallScope& scope) const {
    PathValue out{"tenant_id", {}};
    {
        std::lock_guard<std::mutex> lock(impl_->state_mtx);
        if (!first_nonempty(scope.tenant_id, impl_->tenant_id, out.value)) {
            out.value = session_id(impl_->resolved_tenant_id, "a tenant id");
            out.of = impl_->current;
        }
    }
    if (::axiam::detail::scope_id_hook()) ::axiam::detail::scope_id_hook()();
    return out;
}

std::shared_ptr<Transport> Transport::pinned() const {
    auto out = std::make_shared<Transport>(*this);
    if (!out->pin_) out->pin_ = impl_->mark();
    return out;
}

nlohmann::json Transport::send(const std::string& operation,
                               const std::string& http_method,
                               const std::string& path_template,
                               const std::vector<PathValue>& values,
                               const std::vector<QueryValue>& query,
                               const std::optional<nlohmann::json>& body,
                               bool needs_session) const {
    const HttpResponse resp = exchange(operation, http_method, path_template, values, query,
                                       body, false, needs_session);
    if (resp.status == 204 || resp.body.empty()) return nlohmann::json();
    try {
        return nlohmann::json::parse(resp.body);
    } catch (const nlohmann::json::exception&) {
        throw NetworkError(operation + ": expected a JSON object or array in the response body");
    }
}

std::string Transport::send_bytes(const std::string& operation,
                                  const std::string& http_method,
                                  const std::string& path_template,
                                  const std::vector<PathValue>& values,
                                  const std::vector<QueryValue>& query) const {
    return std::move(exchange(operation, http_method, path_template, values, query,
                              std::nullopt, true, true)
                         .body);
}

HttpResponse Transport::exchange(const std::string& operation,
                                 const std::string& http_method,
                                 const std::string& path_template,
                                 const std::vector<PathValue>& values,
                                 const std::vector<QueryValue>& query,
                                 const std::optional<nlohmann::json>& body,
                                 bool raw,
                                 bool needs_session) const {
    // The session this request belongs to: the operation's, or the one in place now. Checked
    // first, so a pinned operation overtaken by close() fails with the authentication error.
    // Before anything else: a refused path value sends nothing.
    for (const auto& v : values) {
        if (::axiam::detail::is_bad_segment(v.value)) {
            throw std::invalid_argument(operation + ": the path value `" + v.name +
                                        "` must not be empty, \".\" or \"..\"");
        }
        // §27.4 rule 2: every id is a UUID but the ones openapi.json declares as text.
        const std::string name = v.name;
        const bool is_id = name == "id" || (name.size() > 3 && name.compare(name.size() - 3, 3, "_id") == 0);
        if (is_id && name != "client_id" && name != "method_id" &&
            !::axiam::detail::is_uuid(v.value)) {
            throw std::invalid_argument(operation + ": the path value `" + name + "` must be a UUID");
        }
    }

    const Client::Impl::Mark sent_under = pin_ ? *pin_ : impl_->mark();
    impl_->ensure_same_session(sent_under);
    // §27.4 rule 3: an id of the session goes out under that session or not at all. From here on
    // `sent_under` is that session, checked again in the step that builds the request.
    for (const auto& v : values) {
        if (v.of && v.of != sent_under.session) Client::Impl::overtaken();
    }
    impl_->ensure_open();

    // Rule 1: no session, no wire call. Checked before the request is built rather than
    // left to the server's 401 -- it costs the caller nothing, cannot be counted against
    // a rate limit, and the message names the operation.
    //
    // CONTRACT 1.52 N4.7 (C-12): "§27.4 rule 1's session check accepts a bearer
    // credential. An SDK MUST NOT refuse a management call client-side for lack of
    // a cookie session while it holds a device ... credential." Before this fix,
    // this checked ONLY `session` (the cookie-session flag) -- a client that had
    // called authenticate_device() and adopted a device credential, with no cookie
    // session at all, was refused every management call client-side even though
    // build_request() (client_impl.hpp) presents that credential as
    // `Authorization: Bearer` on exactly this request. Same condition
    // Client::has_session() already uses.
    // An operation that needs no session is sent without one too, and then with no credential
    // at all. With a session it is an operation like any other.
    bool anonymous = false;
    {
        std::lock_guard<std::mutex> lock(impl_->state_mtx);
        anonymous = !needs_session && !impl_->session && !impl_->device_session;
        if (needs_session && !impl_->session && !impl_->device_session) {
            throw AuthError(operation +
                            ": no active session -- management operations require an "
                            "authenticated caller (CONTRACT.md §27.4 rule 1)");
        }
    }

    const std::string path = with_query(substitute(path_template, values), query);
    const std::string payload = body ? detail::to_body(*body) : std::string{};

    // Rule 8: a GET is the only method §16 may replay. Everything else may already have
    // been applied server-side, and no client can tell from a transport failure. A 4xx
    // other than 408 and 429 is never replayed either: it is a decisive answer, and
    // re-sending it just spends the caller's rate limit to be told the same thing again.
    // The GET of an export is single-use (`privacy.download_export`): a retry after a broken
    // transfer would report the 404 of a spent link in place of the cause (§27.8).
    // §16.2: two GETs spend a single-use token -- download_export (in the path) and
    // cancel_delete (`?token=`). Neither is retried, and each goes on a fresh connection.
    const bool spends_token =
        http_method == "GET" && (raw || operation == "privacy.cancel_delete");
    const bool retryable = http_method == "GET" && !spends_token;
    const int budget = (retryable && impl_->retry_enabled) ? 3 : 1;

    bool refreshed = false;
    for (int attempt = 1;; ++attempt) {
        impl_->ensure_same_session(sent_under);
        // Rule 11: the TEMPLATE, never the substituted path. A metrics label carrying a
        // user id is an unbounded-cardinality series and, on this surface, a slow
        // identifier leak into whatever consumes the telemetry.
        impl_->emit(RequestStartEvent{operation, http_method, path_template, attempt});
        const auto started = std::chrono::steady_clock::now();

        std::optional<HttpResponse> resp;
        std::exception_ptr thrown;
        std::optional<long> status;
        const std::uint64_t sent_with = sent_under.session->refreshes.load();
        try {
            HttpRequest req = impl_->build_checked(sent_under, http_method, path, payload);
            if (raw) req.headers["Accept"] = "*/*";  // NDJSON too: no media type is refused
            req.single_use = spends_token;
            if (anonymous) {
                // No stored cookie goes out, none that comes back is kept.
                req.sessionless = true;
                req.no_stored_cookies = true;
                req.cookie_jar.reset();
                req.headers.erase("Authorization");
                req.headers.erase("X-CSRF-Token");
            }
            resp = impl_->send_raw(req, anonymous ? nullptr : sent_under.session.get());
            status = resp->status;
        } catch (const NetworkError& e) {
            thrown = std::current_exception();
            // §12.1 rule 3: the URL holds a token, which no error may show, and a transport
            // may quote the URL, or the token, in its own message.
            if (spends_token && names_secret(e.what(), values, query)) {
                thrown = std::make_exception_ptr(NetworkError(
                    operation + ": transport failure (its message named the request URL)"));
            }
        }

        const bool ok = status && *status >= 200 && *status < 300;
        impl_->emit(RequestEndEvent{operation, http_method, path_template, attempt, status,
                                    std::chrono::duration_cast<std::chrono::milliseconds>(
                                        std::chrono::steady_clock::now() - started),
                                    ok ? Outcome::kSuccess : Outcome::kFailure});

        if (ok) return std::move(*resp);

        // §16.3 (contract 1.59 R-30): a transport failure, 408, 429 and 5xx -- the
        // classification every other §16 path in this SDK uses -- and the server's
        // `Retry-After` hint, which may lengthen the wait but never shorten it.
        const bool worth_retrying = attempt < budget && detail::retry_should_retry(status);
        if (worth_retrying) {
            std::optional<std::chrono::milliseconds> hint;
            if (resp) {
                const auto it = resp->headers.find("Retry-After");
                if (it != resp->headers.end()) hint = detail::retry_after_from_header(it->second);
            }
            const auto wait = detail::retry_delay(attempt, hint, impl_->jitter());
            impl_->emit(RetryEvent{operation, attempt, wait,
                                   status ? "HTTP " + std::to_string(*status)
                                          : std::string("transport failure")});
            impl_->sleeper(wait);
            continue;
        }

        if (thrown) std::rethrow_exception(thrown);
        // §9 rule 1: a 401 refreshes once and sends the request again -- the server refused
        // it, so sending a write again repeats nothing. §6.1 rule 6: a device token has no
        // refresh token.
        // §5.2 rule 4: a password or a single-use proof is not presented twice.
        if (resp->status == 401 && !anonymous && !refreshed && !is_single_use(operation, body)) {
            impl_->ensure_same_session(sent_under);
            bool have_session;
            {
                std::lock_guard<std::mutex> lock(impl_->state_mtx);
                have_session = impl_->session && !impl_->device_session;
            }
            if (have_session) {
                impl_->refresh_unless_done(sent_under.session, sent_with);
                refreshed = true;
                continue;
            }
        }
        raise_management_status(operation, *resp);
    }
}

void Transport::drop_account_token(const std::string& account_id) const {
    impl_->drop_account_token(account_id);
}

std::string Transport::encode_segment(const std::string& value) { return percent_encode(value); }

void Transport::raise_management_status(const std::string& operation, const HttpResponse& resp) {
    // Rule 7's classification. Three statuses get a sub-type INSIDE the §2 taxonomy;
    // everything else falls through to §2's own mapping, so the management surface
    // cannot drift from the rest of the SDK on 401, 403 or 5xx.
    const std::string where = operation + ": ";
    switch (resp.status) {
        case 404: {
            const auto j = nlohmann::json::parse(resp.body, nullptr, false);
            if (j.is_object() && j.contains("error") && j["error"] == "not_found") {
                throw AxiamNotFoundError(where + "not found (HTTP 404)");
            }
            throw NotFoundError(where + "not found (HTTP 404)");
        }
        case 409: {
            // §36.4 (contract 1.62): a `409` body may name WHICH conflict in `reason_code`,
            // beside `error` and a `message` for a human. Surfaced verbatim and never
            // parsed out of the message; absent (a server before 1.1.0, or an operation
            // that names none) stays absent. The message is carried only to be read.
            std::string text = where + "conflict (HTTP 409)";
            std::optional<std::string> reason_code;
            const auto j = nlohmann::json::parse(resp.body, nullptr, false);
            if (j.is_object()) {
                if (j.contains("message") && j["message"].is_string()) {
                    text += ": " + j["message"].get<std::string>();
                }
                if (j.contains("reason_code") && j["reason_code"].is_string()) {
                    reason_code = j["reason_code"].get<std::string>();
                }
            }
            throw ConflictError(text, std::move(reason_code));
        }
        case 400:
        case 422: {
            // The server's `message` names the field and the rule (§29.4, §30.4,
            // §31.4) — carried for a human, never parsed here. The server never
            // echoes a secret into it (§30.3 rule 1, §31.3 rule 1).
            std::string text = where + "invalid request (HTTP " + std::to_string(resp.status) + ")";
            const auto j = nlohmann::json::parse(resp.body, nullptr, false);
            if (j.is_object() && j.contains("message") && j["message"].is_string()) {
                text += ": " + j["message"].get<std::string>();
            }
            throw ValidationError(text);
        }
        default: break;
    }
    Client::Impl::raise_for_status(resp);
}

}  // namespace axiam::management
