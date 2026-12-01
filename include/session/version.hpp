#pragma once

#include <array>
#include <cstdint>
#include <string_view>

namespace session {

/// libsession-util version triplet (major, minor, patch)
extern const std::array<std::uint16_t, 3> LIBSESSION_UTIL_VERSION;

/// Printable full libsession-util name and version string, such as `libsession-util v0.1.2-release`
/// for a tagged release or `libsession-util v0.1.2-7f144eb5` for an untagged build.
extern const std::string_view LIBSESSION_UTIL_VERSION_FULL;

/// Just the version component as a string, e.g. `v0.1.2-release`.
extern const std::string_view LIBSESSION_UTIL_VERSION_STR;

}  // namespace session
