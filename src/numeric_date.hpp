// A signed NumericDate, the one check every time claim goes through before it is converted
// or compared. Internal; not installed.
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

/// `value` in seconds, or nullopt when it is not an integer-valued number (5.0 and 1e10
/// are) in [0, kMaxNumericDate]. Both are tested on the double: converting an
/// out-of-range one to an integer is undefined behaviour.
inline std::optional<std::int64_t> numeric_date(const nlohmann::json& value) {
    if (!value.is_number()) return std::nullopt;
    const double seconds = value.get<double>();
    if (!(seconds >= 0 && seconds <= static_cast<double>(kMaxNumericDate)) ||
        seconds != std::floor(seconds)) {
        return std::nullopt;
    }
    return static_cast<std::int64_t>(seconds);
}

}  // namespace axiam::detail

#endif  // AXIAM_NUMERIC_DATE_HPP
