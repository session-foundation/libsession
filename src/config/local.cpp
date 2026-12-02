#include "session/config/local.hpp"

#include "internal.hpp"
#include "session/types.hpp"

using namespace session::config;

Local::Local(
        const ed25519::PrivKeySpan& ed25519_secretkey,
        std::optional<std::span<const std::byte>> dumped) {
    init(dumped, std::nullopt, std::nullopt);
    load_key(ed25519_secretkey);
}

notify_content Local::get_notification_content() const {
    int notify_content_ = data["notify_content"].integer_or(0);
    if (notify_content_ >= static_cast<int>(notify_content::defaulted) &&
        notify_content_ <= static_cast<int>(notify_content::no_name_no_preview))
        return static_cast<notify_content>(notify_content_);
    else
        return notify_content::defaulted;
}

void Local::set_notification_content(notify_content value) {
    set_positive_int(data["notify_content"], static_cast<int>(value));
}

int64_t Local::get_ios_notification_sound() const {
    return data["notify_sound"].integer_or(0);
}

void Local::set_ios_notification_sound(int64_t value) {
    set_positive_int(data["notify_sound"], value);
}

theme Local::get_theme() const {
    int theme_ = data["theme"].integer_or(0);
    if (theme_ >= static_cast<int>(theme::defaulted) &&
        theme_ <= static_cast<int>(theme::ocean_light))
        return static_cast<theme>(theme_);
    else
        return theme::defaulted;
}

void Local::set_theme(theme value) {
    set_positive_int(data["theme"], static_cast<int>(value));
}

theme_primary_color Local::get_theme_primary_color() const {
    int theme_primary_color_ = data["theme_primary_color"].integer_or(0);
    if (theme_primary_color_ >= static_cast<int>(theme_primary_color::defaulted) &&
        theme_primary_color_ <= static_cast<int>(theme_primary_color::red))
        return static_cast<theme_primary_color>(theme_primary_color_);
    else
        return theme_primary_color::defaulted;
}

void Local::set_theme_primary_color(theme_primary_color value) {
    set_positive_int(data["theme_primary_color"], static_cast<int>(value));
}

std::optional<bool> Local::get_setting(std::string key) const {
    auto* settings_dict = data["settings"].dict();
    if (!settings_dict)
        return std::nullopt;

    if (auto it = maybe_int(*settings_dict, key.c_str()))
        return static_cast<bool>(*it);
    return std::nullopt;
}

void Local::set_setting(std::string key, std::optional<bool> enabled) {
    auto info = data["settings"];
    if (enabled) {
        set_flag(info[std::move(key)], *enabled);
    } else
        info[key].erase();
}

size_t Local::size_settings() const {
    if (auto* d = data["settings"].dict())
        return d->size();
    return 0;
}
