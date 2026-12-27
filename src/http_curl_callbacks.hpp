// The libcurl data callbacks of the bundled transport, declared here so that
// tests can call them. Not part of the installed API.
#pragma once

#include <cstddef>
#include <string>

#include "axiam/transport.hpp"

typedef void CURL;

namespace axiam::detail {

/// What the header callback writes to: the response, plus the negotiated group, read
/// while the connection is live. Re-read on every header line and the last non-empty
/// answer kept, so the headers of a proxy's CONNECT reply (before the origin handshake)
/// cannot leave it empty or pointing at the proxy's session.
struct HeaderSink {
    HttpResponse* resp = nullptr;
    CURL* handle = nullptr;
    std::string group;
};

/// CONTRACT.md §6.2 rule 5: what to report for a TLS connection, given the name the TLS
/// library has for the negotiated group (null where it has none).
std::string negotiated_group_label(const char* name);

/// CURLOPT_WRITEFUNCTION; `userdata` is the body's std::string.
std::size_t curl_write_body(char* ptr, std::size_t size, std::size_t nmemb, void* userdata) noexcept;

/// CURLOPT_HEADERFUNCTION; `userdata` is a HeaderSink.
std::size_t curl_header(char* buffer, std::size_t size, std::size_t nitems, void* userdata) noexcept;

}  // namespace axiam::detail
