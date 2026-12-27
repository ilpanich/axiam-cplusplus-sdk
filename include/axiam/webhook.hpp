// §13 Webhook signature verification (T-145).
//
// AXIAM signs every webhook delivery with a Stripe-style signed timestamp:
//
//   X-Axiam-Timestamp : <unix seconds, decimal ASCII>
//   X-Axiam-Signature : t=<unix seconds>,v1=<hex>[,v1=<hex>],v2=<hex>[,v2=<hex>]
//   X-Axiam-Event     : <event type>
//   X-Axiam-Delivery  : <delivery UUID>
//
// where `v1 = HMAC-SHA256(secret, "<t>.<raw_body>")` and (contract 1.75)
// `v2 = HMAC-SHA-512(secret, "axiam-webhook-v2\n<t>\n<X-Axiam-Delivery>\n
// <X-Axiam-Event>\n<raw_body>")`. v2 covers the delivery id and the event type;
// v1 covers neither. A version occurs twice while a rotated secret is in its
// grace window.
//
// Pass both headers in Options. When your server is AXIAM 1.8.0 or later, set
// `require_v2`: without it, somebody who captured a delivery can strip the new
// signature and replay the body for up to five minutes under another delivery
// id.
//
// !! The body MUST be the exact raw bytes received off the wire. !!
// Never re-serialize parsed JSON before verifying — a change in key order or
// whitespace changes the MAC and the signature will not match. Capture the body
// before your framework's JSON parser touches it.
//
// Dedup is the receiver's job; the SDK ships no store. The key is the webhook
// plus Event::delivery_id, only from a result verified with v2; keep it at least
// as long as the webhook retries and never less than 24 hours. Claim it
// atomically with a short lease (set-if-absent), do the work, then extend it;
// release it on failure. Never key on the signature, `t` or the body. With a v1
// result there is no safe key.
#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>

#include "axiam/errors.hpp"
#include "axiam/sensitive.hpp"

namespace axiam {
namespace webhook {

/// Why verification failed. Deliberately coarse: nothing here, and nothing in
/// the matching message, discloses the expected signature.
enum class VerifyError {
    kNone = 0,
    kEmptySecret,             ///< no secret configured — fail closed, never skip
    kMalformedHeader,         ///< unparseable, empty, or no/duplicate `t=`
    kMissingSignature,        ///< no signature that can be checked: neither `v1=` nor
                              ///< `v2=`, or only `v2=` without both delivery headers
    kMalformedTimestamp,      ///< `t=` was not a non-negative decimal integer
    kTimestampHeaderMismatch, ///< X-Axiam-Timestamp disagreed with `t=`
    kSignatureMismatch,       ///< no value of the checked version matched, or
                              ///< Options::require_v2 was not met
    kTimestampOutOfTolerance, ///< |now - t| exceeded the freshness window
};

/// Stable, secret-free description of a VerifyError.
const char* to_string(VerifyError error) noexcept;

/// Which signature a delivery was verified with.
enum class SignatureVersion {
    kNone = 0,  ///< nothing was verified
    kV1 = 1,    ///< the timestamp and the body only
    kV2 = 2,    ///< also the delivery id and the event type
};

/// A verified delivery. Only signed data is in it.
struct Event {
    /// The `t=` value covered by the MAC.
    std::int64_t timestamp = 0;
    /// After v2 the signed X-Axiam-Event; after v1 the string member "event" of
    /// the body, or empty (AXIAM's user events have no such member).
    std::string event_type;
    /// After v2 the signed X-Axiam-Delivery, the at-least-once dedup key; empty
    /// after v1.
    std::string delivery_id;
    /// The raw body that was verified.
    std::string body;
    /// Which signature was checked.
    SignatureVersion signature_version = SignatureVersion::kNone;
};

/// Optional inputs to verify().
struct Options {
    /// Two-sided freshness window. A delivery is rejected when
    /// `abs(now - t) > tolerance`, so a future-dated timestamp is rejected just
    /// like a stale one.
    std::chrono::seconds tolerance{300};

    /// Time source in unix seconds. Empty => the system clock. Injection seam
    /// for tests.
    std::function<std::int64_t()> now;

    /// The separate `X-Axiam-Timestamp` header, if the receiver read it. It is
    /// redundant with `t=` (only `t=` is covered by the MAC), but when supplied
    /// it MUST match `t=` exactly or verification fails.
    std::optional<std::string> timestamp_header;

    /// X-Axiam-Event as received; empty means not given. Covered by v2.
    std::string event_type;

    /// X-Axiam-Delivery as received; empty means not given. Covered by v2.
    std::string delivery_id;

    /// Refuse what cannot be checked with v2.
    bool require_v2 = false;
};

/// Outcome of verify(). Contextually convertible to bool; falsy means rejected.
struct Result {
    bool ok = false;
    VerifyError error = VerifyError::kNone;
    Event event;

    explicit operator bool() const noexcept { return ok; }
    const char* error_message() const noexcept { return to_string(error); }
};

/// Thrown by verify_or_throw() when a delivery does not verify.
class VerifyException : public AxiamError {
public:
    VerifyException(VerifyError error, const std::string& message)
        : AxiamError(message), error_(error) {}
    VerifyError error() const noexcept { return error_; }

private:
    VerifyError error_;
};

/// Verify a webhook delivery. Never throws; fails closed on anything unexpected.
///
/// With a `v2` in the header and both delivery values given, `v2` alone decides
/// (a mismatch is a failure even where `v1` matches); the values must be visible
/// ASCII (0x21-0x7E), at most 128 and 255 bytes. Otherwise `v1` is checked,
/// unless Options::require_v2 is set.
///
/// @param secret           the webhook's plaintext secret (§7 Sensitive).
/// @param signature_header the raw `X-Axiam-Signature` value.
/// @param body             the RAW request body bytes, exactly as received.
/// @param options          freshness window, clock seam, optional headers.
Result verify(const Sensitive<std::string>& secret, const std::string& signature_header,
              const std::string& body, const Options& options = Options{});

/// Overload for a secret that is not already wrapped. Prefer the Sensitive form.
Result verify(const std::string& secret, const std::string& signature_header,
              const std::string& body, const Options& options = Options{});

/// Throwing twin of verify(), for handlers that prefer an exception.
/// @throws VerifyException — the message names the failure class only, never the
///         expected signature.
Event verify_or_throw(const Sensitive<std::string>& secret, const std::string& signature_header,
                      const std::string& body, const Options& options = Options{});

}  // namespace webhook
}  // namespace axiam
