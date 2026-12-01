#pragma once

#include <string_view>

/// Display names for the channels a Session client build is distributed through.  libsession itself
/// uses none of them: it carries them so that every client names each channel the same way, from
/// one list that changes in one place.
namespace session::build_variant {

inline constexpr std::string_view apk = "APK";
inline constexpr std::string_view fdroid = "F-Droid Store";
inline constexpr std::string_view huawei = "Huawei App Gallery";
inline constexpr std::string_view ipa = "IPA";

}  // namespace session::build_variant
