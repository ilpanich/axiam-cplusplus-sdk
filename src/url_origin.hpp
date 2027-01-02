// The (scheme, host, port) of an absolute URL — what "the same origin" compares.
//
// Internal; not installed. origin_of() is what the §28.12 registration helpers
// compare (rule 1: the registration URI must be at the configured AXIAM), and
// is_secure_or_loopback() is §6's `https` only rule for every address this SDK
// sends a request to.
//
// origin_of() is deliberately a split, not a parser: nothing in it decodes,
// normalises a path or resolves a relative reference. A URL it cannot split is
// refused by its caller.

#ifndef AXIAM_URL_ORIGIN_HPP
#define AXIAM_URL_ORIGIN_HPP

#include <optional>
#include <stdexcept>
#include <string>

#include <arpa/inet.h>
#include <curl/curl.h>

#include "axiam/transport.hpp"

namespace axiam::detail {

struct Origin {
    std::string scheme;  ///< lower-cased
    std::string host;    ///< lower-cased, IPv6 without brackets
    int port = 0;        ///< explicit, or the scheme's default (443 / 80)

    bool operator==(const Origin& o) const {
        return scheme == o.scheme && host == o.host && port == o.port;
    }
};

/// The origin of `url`, or nullopt when it is not `scheme://host[:port]...` with
/// a non-empty host, no userinfo, and a port that is all digits.
inline std::optional<Origin> origin_of(const std::string& url) {
    const auto sep = url.find("://");
    if (sep == std::string::npos || sep == 0) return std::nullopt;
    Origin out;
    out.scheme = CaseInsensitiveLess::lower(url.substr(0, sep));
    std::string authority = url.substr(sep + 3);
    const auto end = authority.find_first_of("/?#");
    if (end != std::string::npos) authority.erase(end);
    // Userinfo in a URL that is about to carry a bearer is refused outright: the
    // part before '@' is what a confusable URL hides its real host behind.
    if (authority.find('@') != std::string::npos) return std::nullopt;

    std::string port;
    if (!authority.empty() && authority.front() == '[') {
        const auto close = authority.find(']');
        if (close == std::string::npos) return std::nullopt;
        out.host = authority.substr(1, close - 1);
        const std::string rest = authority.substr(close + 1);
        if (!rest.empty()) {
            if (rest.front() != ':') return std::nullopt;
            port = rest.substr(1);
        }
    } else {
        const auto colon = authority.find(':');
        out.host = authority.substr(0, colon);
        if (colon != std::string::npos) port = authority.substr(colon + 1);
    }
    if (out.host.empty()) return std::nullopt;
    out.host = CaseInsensitiveLess::lower(out.host);

    if (port.empty()) {
        if (out.scheme == "https") out.port = 443;
        else if (out.scheme == "http") out.port = 80;
        return out;
    }
    if (port.size() > 5) return std::nullopt;
    int value = 0;
    for (char c : port) {
        if (c < '0' || c > '9') return std::nullopt;
        value = value * 10 + (c - '0');
    }
    out.port = value;
    return out;
}

/// §6's loopback hosts: `localhost` (any case), an IPv4 address in 127.0.0.0/8, `[::1]`.
/// Nothing that merely looks like one: no name under or containing them, no `0.0.0.0`.
inline bool is_loopback_host(const std::string& host) {
    const std::string name = CaseInsensitiveLess::lower(host);
    if (name == "localhost" || name == "::1" || name == "[::1]") return true;
    in_addr address{};
    return ::inet_pton(AF_INET, name.c_str(), &address) == 1 &&
           (ntohl(address.s_addr) >> 24) == 127;
}

/// The same rule over an origin already split out.
inline bool is_secure_or_loopback(const Origin& o) {
    return o.scheme == "https" || (o.scheme == "http" && is_loopback_host(o.host));
}

/// CONTRACT.md §6 (contract 1.77): `https`, or `http` on a loopback host, with no opt-out. The
/// host is the one libcurl's own parser reads, so userinfo never counts as it; a value that
/// does not parse, or has no host, is refused.
inline bool is_secure_or_loopback(const std::string& url) {
    // curl forgives a missing or extra slash; require the authority to be where it is written.
    const auto sep = url.find("://");
    if (sep == std::string::npos || sep == 0 || url.find('\0') != std::string::npos) return false;
    if (url.size() <= sep + 3 || url[sep + 3] == '/') return false;

    CURLU* parsed = ::curl_url();
    if (parsed == nullptr) return false;
    const auto part = [parsed](CURLUPart which) {
        char* value = nullptr;
        std::string out;
        if (::curl_url_get(parsed, which, &value, 0) == CURLUE_OK && value != nullptr) out = value;
        ::curl_free(value);
        return out;
    };
    bool ok = false;
    if (::curl_url_set(parsed, CURLUPART_URL, url.c_str(), 0) == CURLUE_OK) {
        const std::string scheme = CaseInsensitiveLess::lower(part(CURLUPART_SCHEME));
        const std::string host = part(CURLUPART_HOST);
        ok = !host.empty() && (scheme == "https" || (scheme == "http" && is_loopback_host(host)));
    }
    ::curl_url_cleanup(parsed);
    return ok;
}

/// The refusal of an address the application configured; `option` names it.
inline void require_https(const std::string& url, const char* option) {
    if (!is_secure_or_loopback(url)) {
        throw std::invalid_argument(std::string(option) +
                                    " must be an https URL (http only for a loopback host: "
                                    "localhost, 127.0.0.0/8 or [::1]) (CONTRACT.md §6)");
    }
}

}  // namespace axiam::detail

#endif  // AXIAM_URL_ORIGIN_HPP
