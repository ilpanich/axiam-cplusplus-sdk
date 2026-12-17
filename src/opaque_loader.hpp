// Which file the OPAQUE loader may hand to dlopen (SB-31, audit lead N27).
//
// Internal, not installed. Separated from src/opaque.cpp so a Linux test can
// drive the macOS rule: no runner of this repository is macOS, and the rule
// only exists because dyld's leaf-name search may consult the working
// directory, which glibc's never does.
#pragma once

#include <optional>
#include <string>

namespace axiam {
namespace opaque {
namespace detail {

/// The loader rule to apply. Injectable; production passes the host's.
enum class LoaderOs {
    Elf,    ///< glibc & co.: a bare name is searched without the working directory.
    Darwin  ///< dyld: a bare name may resolve from the working directory.
};

/// The exact string handed to dlopen, or `std::nullopt` when nothing may be
/// loaded at all:
///  - `override_path` (AXIAM_OPAQUE_LIBRARY) non-empty: used as given if
///    absolute, refused if relative;
///  - otherwise on Darwin: `<sdk_dir>/libaxiam_opaque_ffi.dylib` when `sdk_dir`
///    is absolute, else refused — never the bare name;
///  - otherwise on ELF: the bare `libaxiam_opaque_ffi.so`.
std::optional<std::string> library_path(LoaderOs os, const char* override_path,
                                        const std::string& sdk_dir);

/// The absolute directory of the image that holds this SDK (dladdr + realpath),
/// or an empty string when it cannot be determined.
std::string sdk_dir();

}  // namespace detail
}  // namespace opaque
}  // namespace axiam
