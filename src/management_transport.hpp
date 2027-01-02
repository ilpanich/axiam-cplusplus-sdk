// The one wire path every §27 management operation goes through (CONTRACT.md §27.8).
//
// Not installed; not part of the public ABI. The generated handles hold a
// shared_ptr<Transport> and nothing else, so §27.8's "the generated layer sits on the
// SDK's existing request path" is a property of the type rather than of 147 call sites
// each remembering to use it.

#ifndef AXIAM_MANAGEMENT_TRANSPORT_HPP
#define AXIAM_MANAGEMENT_TRANSPORT_HPP

#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "numeric_date.hpp"
#include "axiam/client.hpp"
#include "axiam/management.hpp"
#include "client_impl.hpp"

namespace axiam::management {

/// A `404` whose body is AXIAM's own: a JSON object whose `error` is `not_found`. A private
/// subtype, so the public class and its layout stay as they are.
class AxiamNotFoundError final : public NotFoundError {
public:
    explicit AxiamNotFoundError(const std::string& message) : NotFoundError(message) {}
};

/// One `{name}` -> value substitution for a path template.
struct PathValue {
    std::string name;
    std::string value;
    /// The session `value` was taken from, or null when it was given by the caller, the handle
    /// or the configuration. The request is sent under that session only (§27.4 rule 3).
    std::shared_ptr<::axiam::detail::Session> of = nullptr;
};

/// One query parameter. A disengaged `value` is OMITTED, never sent empty.
struct QueryValue {
    std::string name;
    std::optional<std::string> value;
};

class Transport {
public:
    explicit Transport(std::shared_ptr<Client::Impl> impl) : impl_(std::move(impl)) {}

    /// The same transport, bound to the session in place now: for an operation of several
    /// requests, which stops with an error before its next one once the session has
    /// changed (§9 rule 10). A transport that is already bound stays bound.
    std::shared_ptr<Transport> pinned() const;

    /// The client's `{org_id}`, resolved through the scope (§27.4 rule 3).
    ///
    /// Throws when neither the scope nor the client has one: sending an empty path
    /// segment produces `/api/v1/organizations//tenants`, which is not a 404 anybody can
    /// act on but a route that does not exist, reported as if the object were missing.
    PathValue org_id(const CallScope& scope) const;

    /// The client's `{tenant_id}`, resolved through the scope. This is the UUID, never
    /// the §5 tenant SLUG -- the two are not interchangeable in a path segment.
    PathValue tenant_id(const CallScope& scope) const;

    /// Issue one management operation and return its decoded body.
    ///
    /// `path_template` is the `{placeholder}` form and is what telemetry sees;
    /// `values` are substituted into it and URL-encoded. Passing one string for both
    /// would compile and quietly put identifiers into metrics labels, so the template is
    /// never reconstructed from the concrete path.
    ///
    /// Adds exactly what §27 asks for on top of the shared request path:
    ///   rule 1  -- no session, no wire call, checked before the request is built;
    ///   rule 7  -- the status classification;
    ///   rule 8  -- only GET is retried, and never a rejected body;
    ///   rule 10 -- nothing is cached;
    ///   rule 11 -- telemetry carries the path TEMPLATE.
    /// `needs_session` is false for an operation the registry marks `authenticated: false`: with
    /// no session it is then sent with no credential instead of being refused (rule 1).
    nlohmann::json send(const std::string& operation,
                        const std::string& http_method,
                        const std::string& path_template,
                        const std::vector<PathValue>& values,
                        const std::vector<QueryValue>& query,
                        const std::optional<nlohmann::json>& body,
                        bool needs_session = true) const;

    /// send() for an operation whose answer is data for the caller, not a model (§27.8 "Raw
    /// bodies"): the body exactly as received. A GET sent this way is single-use: it is never
    /// retried and never put on a pooled connection.
    std::string send_bytes(const std::string& operation,
                           const std::string& http_method,
                           const std::string& path_template,
                           const std::vector<PathValue>& values,
                           const std::vector<QueryValue>& query) const;

    /// CONTRACT.md §12.1: forget the device token this client holds when `account_id` is the
    /// account it was minted for. Rotating that account's secret ends it.
    void drop_account_token(const std::string& account_id) const;

    /// Decode a response body into `T`, reporting a malformed one as an SDK error.
    ///
    /// nlohmann throws its own exception type when a field openapi.json marks required is
    /// absent. Left alone that escapes the §2 taxonomy entirely: a caller who wrote
    /// `catch (const AxiamError&)` around a management call would not catch it, and the
    /// message names neither the operation nor the fact that the SERVER sent something
    /// short. This is where that class of failure becomes a NetworkError -- which is
    /// accurate, since a truncated body IS a transport-level problem.
    template <typename T>
    static T decode(const nlohmann::json& j, const std::string& operation) {
        try {
            return j.get<T>();
        } catch (const nlohmann::json::exception& e) {
            throw NetworkError(operation + ": the server's response did not match the "
                               "expected shape (" + e.what() + ")");
        }
    }

    /// Decode a page envelope. `total` comes from the server's own count, never from
    /// `items.size()` -- the two differ on every page but the last (§27.4 rule 4).
    template <typename T>
    static Page<T> to_page(const nlohmann::json& j, const PageRequest& request,
                           const std::string& operation) {
        Page<T> page;
        page.request = request;
        const auto items = j.contains("items") ? j.at("items")
                         : (j.contains("data") ? j.at("data") : nlohmann::json::array());
        if (items.is_array()) {
            for (const auto& item : items) page.items.push_back(decode<T>(item, operation));
        }
        const auto size = static_cast<std::int64_t>(page.items.size());
        page.total = detail::wire_int_or(j, j.contains("total") ? "total" : "total_count", size);
        return page;
    }

    /// The paging pair as query values.
    static std::vector<QueryValue> paging(const PageRequest& page);

    /// Percent-encode one path segment (RFC 3986 unreserved set kept). An
    /// identifier is caller-supplied, and a raw '/' or '?' in one would silently
    /// retarget the request at a different route.
    static std::string encode_segment(const std::string& value);

    /// Rule 7's classification of a non-2xx answer, shared with the §32.7 poll:
    /// 404 NotFoundError, 409 ConflictError, 400/422 ValidationError carrying the
    /// server's `message` (§29.4, §30.4, §31.4: it names the rule; an SDK MUST NOT
    /// parse it), everything else §2's own mapping.
    [[noreturn]] static void raise_management_status(const std::string& operation,
                                                     const HttpResponse& resp);

private:
    /// The one request loop of send() and send_bytes(): the 2xx response.
    HttpResponse exchange(const std::string& operation,
                          const std::string& http_method,
                          const std::string& path_template,
                          const std::vector<PathValue>& values,
                          const std::vector<QueryValue>& query,
                          const std::optional<nlohmann::json>& body,
                          bool raw,
                          bool needs_session) const;

private:
    std::shared_ptr<Client::Impl> impl_;
    std::optional<Client::Impl::Mark> pin_;
};

}  // namespace axiam::management

#endif  // AXIAM_MANAGEMENT_TRANSPORT_HPP
