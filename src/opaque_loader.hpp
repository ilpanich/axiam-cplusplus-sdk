// Which file the OPAQUE loader may hand to dlopen (SB-31, audit lead N27).
//
// Internal, not installed. Separated from src/opaque.cpp so a Linux test can
// drive the macOS rule: no runner of this repository is macOS, and the rule
// only exists because dyld's leaf-name search may consult the working
// directory, which glibc's does not, unless LD_LIBRARY_PATH has an empty or
// relative element (or the host binary a relative DT_RUNPATH).
#pragma once

#include <optional>
#include <string>

namespace axiam {
namespace opaque {
namespace detail {

/// The loader rule to apply. Injectable; production passes the host's.
enum class LoaderOs {
    Elf,    ///< glibc & co.: the working directory is searched only via an empty/relative LD_LIBRARY_PATH element.
    Darwin  ///< dyld: a bare name may resolve from the working directory.
};

/// The exact string handed to dlopen, or `std::nullopt` when nothing may be
/// loaded at all:
///  - `override_path` (AXIAM_OPAQUE_LIBRARY) non-empty: used as given if
///    absolute, refused if relative;
///  - otherwise on Darwin: `<sdk_dir>/libaxiam_opaque_ffi.dylib` when `sdk_dir`
///    is absolute, else refused — never the bare name;
///  - otherwise on ELF: the bare `libaxiam_opaque_ffi.so`, unless
///    `ld_library_path` (the LD_LIBRARY_PATH value, read by the caller) has an
///    empty or non-absolute element — the loader would then search the working
///    directory — in which case refused.
std::optional<std::string> library_path(LoaderOs os, const char* override_path,
                                        const std::string& sdk_dir,
                                        const char* ld_library_path);

/// True when every element of an LD_LIBRARY_PATH value is absolute; null or
/// empty (no elements) is true. An empty element reads as the working directory.
bool ld_library_path_is_safe(const char* ld_library_path);

/// The absolute directory of the image that holds this SDK (dladdr + realpath),
/// or an empty string when it cannot be determined.
std::string sdk_dir();

}  // namespace detail
}  // namespace opaque
}  // namespace axiam
