// No exception may unwind through libcurl's C frames: a callback that cannot take
// the bytes returns a short count, which makes curl abort the transfer and the
// transport report it.
#include <cstddef>
#include <limits>
#include <string>

#include "assert.hpp"
#include "http_curl_callbacks.hpp"

using namespace axiam;

namespace {
// More than a std::string can hold: appending it throws before a byte is read.
constexpr std::size_t kTooMuch = std::numeric_limits<std::size_t>::max() / 2;
}  // namespace

AXIAM_TEST("the curl callbacks abort the transfer instead of throwing") {
    char byte = 'x';
    std::string body;
    std::size_t taken = 1;
    AXIAM_REQUIRE_NOTHROW(taken = detail::curl_write_body(&byte, 1, kTooMuch, &body));
    AXIAM_CHECK(taken == 0);

    HttpResponse resp;
    detail::HeaderSink sink;
    sink.resp = &resp;
    taken = 1;
    AXIAM_REQUIRE_NOTHROW(taken = detail::curl_header(&byte, 1, kTooMuch, &sink));
    AXIAM_CHECK(taken == 0);
}

AXIAM_TEST("§6.2 rule 5: a group the TLS library cannot name is reported as unknown") {
    AXIAM_CHECK(axiam::detail::negotiated_group_label(nullptr) == "unknown");
    AXIAM_CHECK(axiam::detail::negotiated_group_label("x25519") == "x25519");
}
