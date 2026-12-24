// A signed NumericDate, range checked before it is converted. Internal; not installed.
#ifndef AXIAM_NUMERIC_DATE_HPP
#define AXIAM_NUMERIC_DATE_HPP

#include <cstdint>
#include <optional>

#include <nlohmann/json.hpp>

namespace axiam::detail {

/// 9999-12-31T23:59:59Z. Below this, adding a leeway or a replay window to a time
/// cannot overflow.
inline constexpr std::int64_t kMaxNumericDate = 253402300799;

/// `value` in whole seconds, or nullopt when it is not a number in
/// [0, kMaxNumericDate]. The range is tested as a double first: converting an
/// out-of-range double to an integer is undefined behaviour.
inline std::optional<std::int64_t> numeric_date(const nlohmann::json& value) {
    if (!value.is_number()) return std::nullopt;
    const double seconds = value.get<double>();
    if (!(seconds >= 0 && seconds <= static_cast<double>(kMaxNumericDate))) return std::nullopt;
    return static_cast<std::int64_t>(seconds);
}

}  // namespace axiam::detail

#endif  // AXIAM_NUMERIC_DATE_HPP
