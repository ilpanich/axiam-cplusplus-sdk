// Internal; not installed. The two places where the vendored JSON library would
// otherwise throw its own exception type past this SDK's error types: writing a
// request body from caller strings, and reading a member of an answer.
#pragma once

#include <string>

#include <nlohmann/json.hpp>

#include "axiam/errors.hpp"

namespace axiam::detail {

/// `value.dump()`, for a value holding caller strings: one that is not valid UTF-8 is an
/// AxiamError, and nothing is sent. The message never carries the value.
inline std::string to_body(const nlohmann::json& value) {
    try {
        return value.dump();
    } catch (const nlohmann::json::exception&) {
        throw NetworkError("malformed request: a value is not valid UTF-8", "invalid_argument");
    }
}

/// `object[key]` when it is a string, else `fallback`. A member of another type reads as
/// absent, and so does every member of a value that is not an object.
inline std::string str_or(const nlohmann::json& object, const char* key,
                          const std::string& fallback = {}) {
    const auto it = object.find(key);
    return it != object.end() && it->is_string() ? it->get<std::string>() : fallback;
}

/// str_or() for a boolean.
inline bool bool_or(const nlohmann::json& object, const char* key, bool fallback = false) {
    const auto it = object.find(key);
    return it != object.end() && it->is_boolean() ? it->get<bool>() : fallback;
}

}  // namespace axiam::detail
