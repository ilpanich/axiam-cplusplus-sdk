// Percent-encoding and the UUID shape check. Internal (not installed).
//
// Shared by every translation unit that splices a caller's value into a URL or a
// form body, and by the two that must tell a tenant UUID from a slug, so neither
// rule can drift between them.
#pragma once

#include <cstddef>
#include <string>

namespace axiam::detail {

/// RFC 3986 percent-encoding: every byte outside the unreserved set
/// (`A-Z a-z 0-9 - . _ ~`) becomes `%XX`, upper-case hex. Used for path segments,
/// query-parameter values and `application/x-www-form-urlencoded` values alike.
inline std::string percent_encode(const std::string& in) {
    static const char* kHex = "0123456789ABCDEF";
    std::string out;
    out.reserve(in.size());
    for (unsigned char ch : in) {
        const bool unreserved = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                                (ch >= '0' && ch <= '9') || ch == '-' || ch == '.' ||
                                ch == '_' || ch == '~';
        if (unreserved) {
            out.push_back(static_cast<char>(ch));
        } else {
            out.push_back('%');
            out.push_back(kHex[ch >> 4]);
            out.push_back(kHex[ch & 0xF]);
        }
    }
    return out;
}

/// Whether `value` cannot be sent as one path segment: empty, or a dot segment, which the
/// HTTP stack resolves (`%2E` included), so the request would reach another route.
inline bool is_bad_segment(const std::string& value) {
    return value.empty() || value == "." || value == "..";
}

/// §27.4 rule 2 (contract 1.77): the whole value is a hyphenated UUID, `8-4-4-4-12` hex digits in
/// either case. Nothing is trimmed or repaired.
inline bool is_uuid(const std::string& value) {
    if (value.size() != 36) return false;
    for (std::size_t i = 0; i < value.size(); ++i) {
        const char c = value[i];
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (i == 8 || i == 13 || i == 18 || i == 23 ? c != '-' : !hex) return false;
    }
    return true;
}

/// Looks like a UUID: 8-4-4-4-12 hex, either case. A tenant SLUG is not one, and
/// §12.3 rule 4 forbids substituting it.
inline bool looks_like_uuid(const std::string& s) {
    static const int kGroups[] = {8, 4, 4, 4, 12};
    std::size_t at = 0;
    for (int g = 0; g < 5; ++g) {
        for (int i = 0; i < kGroups[g]; ++i) {
            if (at >= s.size()) return false;
            const char ch = s[at++];
            const bool hex = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') ||
                             (ch >= 'A' && ch <= 'F');
            if (!hex) return false;
        }
        if (g < 4) {
            if (at >= s.size() || s[at] != '-') return false;
            ++at;
        }
    }
    return at == s.size();
}

}  // namespace axiam::detail
