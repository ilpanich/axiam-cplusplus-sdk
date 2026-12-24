// Numbers from the wire, range checked before they are converted: converting a double no
// int64 holds is undefined behaviour. numeric_date is the one check every time claim goes
// through. Internal; not installed.
#ifndef AXIAM_NUMERIC_DATE_HPP
#define AXIAM_NUMERIC_DATE_HPP

#include <cmath>
#include <cstdint>
#include <optional>

#include <nlohmann/json.hpp>

namespace axiam::detail {

/// 9999-12-31T23:59:59Z. Below this, adding a leeway or a replay window to a time
/// cannot overflow.
inline constexpr std::int64_t kMaxNumericDate = 253402300799;

/// `value` as an int64, or nullopt when it is not a number an int64 holds.
inline std::optional<std::int64_t> wire_int(const nlohmann::json& value) {
    if (!value.is_number()) return std::nullopt;
    // 2^63, exactly representable; a NaN fails both comparisons.
    const double number = value.get<double>();
    if (!(number >= -9223372036854775808.0 && number < 9223372036854775808.0)) {
        return std::nullopt;
    }
    return value.get<std::int64_t>();
}

/// The member `name` as an int64, or `fallback` when there is none wire_int can read.
inline std::int64_t wire_int_or(const nlohmann::json& object, const char* name,
                                std::int64_t fallback) {
    const auto member = object.find(name);
    if (member == object.end()) return fallback;
    return wire_int(*member).value_or(fallback);
}

/// A required integer member of a model: what `get<std::int64_t>()` takes, except that a
/// number out of range throws as a wrong type does.
inline std::int64_t require_int(const nlohmann::json& value) {
    if (value.is_number() && !wire_int(value)) {
        throw nlohmann::json::out_of_range::create(406, "number out of int64 range", &value);
    }
    return value.get<std::int64_t>();
}

/// Which way a fraction of a second goes, so that a token never lives longer than it says:
/// an end (`exp`) down, a start (`nbf`, `iat`) up.
enum class Round { kDown, kUp };

/// `value` in whole seconds, or nullopt when it is not a number in [0, kMaxNumericDate].
/// Fractions are times too (RFC 7519). The range is tested on the double: converting an
/// out-of-range one to an integer is undefined behaviour.
inline std::optional<std::int64_t> numeric_date(const nlohmann::json& value, Round round) {
    if (!value.is_number()) return std::nullopt;
    const double seconds = value.get<double>();
    if (!(seconds >= 0 && seconds <= static_cast<double>(kMaxNumericDate))) return std::nullopt;
    return static_cast<std::int64_t>(round == Round::kUp ? std::ceil(seconds)
                                                         : std::floor(seconds));
}

}  // namespace axiam::detail

#endif  // AXIAM_NUMERIC_DATE_HPP
