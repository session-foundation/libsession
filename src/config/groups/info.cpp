#include "session/config/groups/info.hpp"

#include <oxenc/hex.h>

#include <variant>

#include "../internal.hpp"
#include "session/types.hpp"
#include "session/util.hpp"

using namespace std::literals;

namespace session::config::groups {

Info::Info(
        std::span<const std::byte, 32> ed25519_pubkey,
        const ed25519::OptionalPrivKeySpan& ed25519_secretkey,
        std::optional<std::span<const std::byte>> dumped) :
        id{"03{:x}"_format(ed25519_pubkey)} {
    init(dumped, ed25519_pubkey, ed25519_secretkey);
}

std::optional<std::string_view> Info::get_name() const {
    if (auto* s = data["n"].string(); s && !s->empty())
        return *s;
    return std::nullopt;
}

void Info::set_name(std::string_view new_name) {
    if (new_name.size() > NAME_MAX_LENGTH)
        throw std::invalid_argument{"Invalid group name: exceeds maximum length"};
    set_nonempty_str(data["n"], new_name);
}

void Info::set_name_truncated(std::string new_name) {
    set_name(utf8_truncate(std::move(new_name), NAME_MAX_LENGTH));
}

std::optional<std::string_view> Info::get_description() const {
    if (auto* s = data["o"].string(); s && !s->empty())
        return *s;
    return std::nullopt;
}

void Info::set_description(std::string_view new_desc) {
    if (new_desc.size() > DESCRIPTION_MAX_LENGTH)
        throw std::invalid_argument{"Invalid group description: exceeds maximum length"};
    set_nonempty_str(data["o"], new_desc);
}

void Info::set_description_truncated(std::string new_desc) {
    set_description(utf8_truncate(std::move(new_desc), DESCRIPTION_MAX_LENGTH));
}

profile_pic Info::get_profile_pic() const {
    profile_pic pic{};
    if (auto* url = data["p"].string(); url && !url->empty())
        pic.url = *url;
    if (auto* key = data["q"].string(); key && key->size() == 32)
        pic.key.assign(
                reinterpret_cast<const std::byte*>(key->data()),
                reinterpret_cast<const std::byte*>(key->data()) + 32);
    return pic;
}

void Info::set_profile_pic(std::string_view url, std::span<const std::byte> key) {
    set_pair_if(!url.empty() && key.size() == 32, data["p"], url, data["q"], key);
}

void Info::set_profile_pic(profile_pic pic) {
    set_profile_pic(pic.url, pic.key);
}

std::optional<std::chrono::seconds> Info::get_expiry_timer() const {
    if (auto exp = data["E"].integer())
        return *exp * 1s;
    return std::nullopt;
}

void Info::set_expiry_timer(std::chrono::seconds expiration_timer) {
    set_positive_int(data["E"], expiration_timer.count());
}

void Info::set_created(std::chrono::sys_seconds timestamp) {
    set_ts(data["c"], timestamp);
}

std::optional<std::chrono::sys_seconds> Info::get_created() const {
    return maybe_ts(data["c"]);
}

void Info::set_delete_before(std::chrono::sys_seconds timestamp) {
    set_ts(data["d"], timestamp);
}

std::optional<std::chrono::sys_seconds> Info::get_delete_before() const {
    return maybe_ts(data["d"]);
}

void Info::set_delete_attach_before(std::chrono::sys_seconds timestamp) {
    set_ts(data["D"], timestamp);
}

std::optional<std::chrono::sys_seconds> Info::get_delete_attach_before() const {
    return maybe_ts(data["D"]);
}

void Info::destroy_group() {
    set_flag(data["!"], true);
}

bool Info::is_destroyed() const {
    if (auto* ts = data["!"].integer(); ts && *ts > 0)
        return true;
    return false;
}

}  // namespace session::config::groups
