#include "axiam/webhook.hpp"

#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>

#include <nlohmann/json.hpp>

#include <climits>
#include <cstddef>
#include <limits>
#include <vector>

namespace axiam {
namespace webhook {

namespace {

constexpr std::size_t kV1MacLen = 32;  // SHA-256
constexpr std::size_t kV2MacLen = 64;  // SHA-512

/// The longest delivery id and event type a v2 signature may cover, in bytes.
constexpr std::size_t kMaxDeliveryId = 128;
constexpr std::size_t kMaxEventType = 255;

std::int64_t system_now_seconds() {
    return static_cast<std::int64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                         std::chrono::system_clock::now().time_since_epoch())
                                         .count());
}

std::string trim(const std::string& s) {
    const auto first = s.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    const auto last = s.find_last_not_of(" \t\r\n");
    return s.substr(first, last - first + 1);
}

/// Strict non-negative decimal parse. No sign, no whitespace, no overflow.
bool parse_unix_seconds(const std::string& text, std::int64_t& out) {
    if (text.empty()) return false;
    std::int64_t value = 0;
    for (const char c : text) {
        if (c < '0' || c > '9') return false;
        const int digit = c - '0';
        if (value > (std::numeric_limits<std::int64_t>::max() - digit) / 10) return false;
        value = value * 10 + digit;
    }
    out = value;
    return true;
}

/// Strict hex decode (either case). Fails closed on odd length or any non-hex
/// character, so a corrupted signature can never be silently treated as a short match.
bool hex_decode(const std::string& hex, std::vector<unsigned char>& out) {
    if (hex.empty() || (hex.size() % 2) != 0) return false;
    out.clear();
    out.reserve(hex.size() / 2);
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        const int hi = nibble(hex[i]);
        const int lo = nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<unsigned char>((hi << 4) | lo));
    }
    return true;
}

/// Parsed `t=...,v1=...,v2=...` header. Unknown keys are ignored for forward
/// compatibility; no `v1` and no `v2` is a failure, never a pass.
struct ParsedHeader {
    bool ok = false;
    VerifyError error = VerifyError::kNone;
    std::string timestamp_text;
    std::vector<std::string> v1_hex;
    std::vector<std::string> v2_hex;
};

ParsedHeader parse_signature_header(const std::string& header) {
    ParsedHeader parsed;
    int t_count = 0;
    std::size_t pos = 0;
    bool saw_element = false;

    while (pos <= header.size()) {
        const auto end = header.find(',', pos);
        const std::string element = trim(
            header.substr(pos, end == std::string::npos ? std::string::npos : end - pos));
        if (!element.empty()) {
            saw_element = true;
            const auto eq = element.find('=');
            if (eq == std::string::npos) {
                parsed.error = VerifyError::kMalformedHeader;
                return parsed;
            }
            const std::string key = trim(element.substr(0, eq));
            const std::string value = trim(element.substr(eq + 1));
            if (key == "t") {
                ++t_count;
                parsed.timestamp_text = value;
            } else if (key == "v1" || key == "v2") {
                if (value.empty()) {
                    parsed.error = VerifyError::kMalformedHeader;
                    return parsed;
                }
                (key == "v1" ? parsed.v1_hex : parsed.v2_hex).push_back(value);
            }
            // Any other key (a future v3, an unknown attribute) is ignored.
        }
        if (end == std::string::npos) break;
        pos = end + 1;
    }

    if (!saw_element || t_count != 1) {
        parsed.error = VerifyError::kMalformedHeader;
        return parsed;
    }
    if (parsed.v1_hex.empty() && parsed.v2_hex.empty()) {
        // "Nothing to verify" is never success.
        parsed.error = VerifyError::kMissingSignature;
        return parsed;
    }
    parsed.ok = true;
    return parsed;
}

/// 1 to `limit` bytes of visible ASCII.
bool is_signable(const std::string& value, std::size_t limit) {
    if (value.empty() || value.size() > limit) return false;
    for (const char c : value) {
        const auto byte = static_cast<unsigned char>(c);
        if (byte < 0x21 || byte > 0x7e) return false;
    }
    return true;
}

/// Compare the MAC of `payload` with every candidate in constant time over the
/// DECODED bytes. No early return: the loop always runs to completion and the
/// result is accumulated, so neither the matching candidate's position nor the
/// first differing byte is observable in the timing.
bool any_matches(const EVP_MD* digest, std::size_t mac_len, const std::string& key,
                 const std::string& payload, const std::vector<std::string>& candidates) {
    if (key.size() > static_cast<std::size_t>(INT_MAX)) return false;  // HMAC() takes an int
    unsigned char expected[EVP_MAX_MD_SIZE];
    unsigned int expected_len = 0;
    if (HMAC(digest, key.data(), static_cast<int>(key.size()),
             reinterpret_cast<const unsigned char*>(payload.data()), payload.size(), expected,
             &expected_len) == nullptr ||
        expected_len != mac_len) {
        return false;
    }
    volatile unsigned int matched = 0;
    for (const std::string& candidate_hex : candidates) {
        std::vector<unsigned char> candidate;
        if (!hex_decode(candidate_hex, candidate)) continue;  // fail closed on bad hex
        if (candidate.size() != mac_len) continue;
        const int diff = CRYPTO_memcmp(candidate.data(), expected, mac_len);
        matched = matched | static_cast<unsigned int>(diff == 0 ? 1u : 0u);
    }
    OPENSSL_cleanse(expected, sizeof(expected));
    return matched != 0u;
}

/// The string member `event` of a verified body, or empty.
std::string body_event(const std::string& body) {
    const auto parsed = nlohmann::json::parse(body, nullptr, /*allow_exceptions=*/false);
    if (!parsed.is_object()) return {};
    const auto event = parsed.find("event");
    if (event == parsed.end() || !event->is_string()) return {};
    return event->get<std::string>();
}

Result fail(VerifyError error) {
    Result r;
    r.ok = false;
    r.error = error;
    return r;
}

}  // namespace

const char* to_string(VerifyError error) noexcept {
    switch (error) {
        case VerifyError::kNone:
            return "ok";
        case VerifyError::kEmptySecret:
            return "webhook_verify_failed: no signing secret configured";
        case VerifyError::kMalformedHeader:
            return "webhook_verify_failed: malformed X-Axiam-Signature header";
        case VerifyError::kMissingSignature:
            return "webhook_verify_failed: X-Axiam-Signature carried no signature that can be "
                   "checked";
        case VerifyError::kMalformedTimestamp:
            return "webhook_verify_failed: X-Axiam-Signature timestamp is not a unix-seconds integer";
        case VerifyError::kTimestampHeaderMismatch:
            return "webhook_verify_failed: X-Axiam-Timestamp does not match the signed timestamp";
        case VerifyError::kSignatureMismatch:
            return "webhook_verify_failed: signature does not match";
        case VerifyError::kTimestampOutOfTolerance:
            return "webhook_verify_failed: timestamp is outside the freshness window";
    }
    return "webhook_verify_failed";
}

Result verify(const Sensitive<std::string>& secret, const std::string& signature_header,
              const std::string& body, const Options& options) {
    const std::string& secret_bytes = detail::reveal(secret);
    if (secret_bytes.empty()) return fail(VerifyError::kEmptySecret);
    if (options.tolerance.count() < 0) return fail(VerifyError::kTimestampOutOfTolerance);

    // 1. Parse the header. Exactly one `t`, at least one `v1` or `v2`.
    const ParsedHeader parsed = parse_signature_header(signature_header);
    if (!parsed.ok) return fail(parsed.error);

    // 2. `t` must be a plain non-negative decimal integer.
    std::int64_t timestamp = 0;
    if (!parse_unix_seconds(parsed.timestamp_text, timestamp)) {
        return fail(VerifyError::kMalformedTimestamp);
    }
    // The redundant header, when read, must agree with the value under the MAC.
    if (options.timestamp_header.has_value() &&
        trim(*options.timestamp_header) != parsed.timestamp_text) {
        return fail(VerifyError::kTimestampHeaderMismatch);
    }

    // 3. Two-sided freshness: future-dated timestamps are rejected too.
    //    Unsigned, so that no pair of values overflows.
    const std::int64_t now = options.now ? options.now() : system_now_seconds();
    const std::uint64_t delta =
        timestamp > now ? static_cast<std::uint64_t>(timestamp) - static_cast<std::uint64_t>(now)
                        : static_cast<std::uint64_t>(now) - static_cast<std::uint64_t>(timestamp);
    if (delta > static_cast<std::uint64_t>(options.tolerance.count())) {
        return fail(VerifyError::kTimestampOutOfTolerance);
    }

    Result result;
    if (!parsed.v2_hex.empty() && !options.delivery_id.empty() && !options.event_type.empty()) {
        // 4. v2 decides. A wrong v2 is final: falling back to v1 would let a good
        //    old v1 carry a changed delivery id or event type.
        if (!is_signable(options.delivery_id, kMaxDeliveryId) ||
            !is_signable(options.event_type, kMaxEventType)) {
            return fail(VerifyError::kMalformedHeader);
        }
        const std::string payload = "axiam-webhook-v2\n" + parsed.timestamp_text + "\n" +
                                    options.delivery_id + "\n" + options.event_type + "\n" + body;
        if (!any_matches(EVP_sha512(), kV2MacLen, secret_bytes, payload, parsed.v2_hex)) {
            return fail(VerifyError::kSignatureMismatch);
        }
        result.event.event_type = options.event_type;
        result.event.delivery_id = options.delivery_id;
        result.event.signature_version = SignatureVersion::kV2;
    } else {
        // 5. v1, which covers neither header: nothing unsigned is returned.
        if (options.require_v2) return fail(VerifyError::kSignatureMismatch);
        if (parsed.v1_hex.empty()) return fail(VerifyError::kMissingSignature);
        if (!any_matches(EVP_sha256(), kV1MacLen, secret_bytes, parsed.timestamp_text + "." + body,
                         parsed.v1_hex)) {
            return fail(VerifyError::kSignatureMismatch);
        }
        result.event.event_type = body_event(body);
        result.event.signature_version = SignatureVersion::kV1;
    }

    result.ok = true;
    result.error = VerifyError::kNone;
    result.event.timestamp = timestamp;
    result.event.body = body;
    return result;
}

Result verify(const std::string& secret, const std::string& signature_header,
              const std::string& body, const Options& options) {
    return verify(Sensitive<std::string>(secret), signature_header, body, options);
}

Event verify_or_throw(const Sensitive<std::string>& secret, const std::string& signature_header,
                      const std::string& body, const Options& options) {
    Result result = verify(secret, signature_header, body, options);
    if (!result.ok) {
        throw VerifyException(result.error, to_string(result.error));
    }
    return result.event;
}

}  // namespace webhook
}  // namespace axiam
