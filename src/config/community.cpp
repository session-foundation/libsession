#include "session/config/community.hpp"

#include <oxenc/hex.h>

#include <charconv>
#include <optional>
#include <session/format.hpp>
#include <session/types.hpp>
#include <stdexcept>
#include <string_view>
#include <type_traits>

#include "internal.hpp"
#include "session/util.hpp"

namespace session::config {

community::community(std::string_view base_url_, std::string_view room_) {
    set_base_url(std::move(base_url_));
    set_room(std::move(room_));
}

community::community(
        std::string_view base_url, std::string_view room, std::span<const std::byte, 32> pubkey_) :
        community{base_url, room} {
    set_pubkey(pubkey_);
}

community::community(
        std::string_view base_url, std::string_view room, std::string_view pubkey_encoded) :
        community{base_url, room} {
    set_pubkey(pubkey_encoded);
}

void community::set_full_url(std::string_view full_url) {
    auto [b_url, r_token, s_pubkey] = parse_full_url(full_url);
    base_url_ = std::move(b_url);
    set_room(std::move(r_token));
    pubkey_ = std::move(s_pubkey);
}

void community::set_base_url(std::string_view new_url) {
    base_url_ = canonical_url(new_url);
}

void community::set_pubkey(std::span<const std::byte, 32> pubkey) {
    pubkey_.assign(pubkey.begin(), pubkey.end());
}
void community::set_pubkey(std::string_view pubkey) {
    pubkey_ = decode_pubkey(pubkey);
}

std::string community::pubkey_hex() const {
    return "{:x}"_format(pubkey());
}

std::string community::pubkey_b32z() const {
    return "{:a}"_format(pubkey());
}

std::string community::pubkey_b64() const {
    return "{:b}"_format(pubkey());
}

void community::set_room(std::string_view room) {
    room_ = canonical_room(room);  // Also validates and throws on error
    localized_room_ = room;
}

std::string community::full_url() const {
    return full_url(base_url(), room(), pubkey());
}

std::string community::full_url(
        std::string_view base_url, std::string_view room, std::span<const std::byte> pubkey) {
    return "{}/{}?public_key={:x}"_format(base_url, room, pubkey);
}

void community::canonicalize_url(std::string& url) {
    if (auto new_url = canonical_url(url); new_url != url)
        url = std::move(new_url);
}

void community::canonicalize_room(std::string& room) {
    for (auto& c : room)
        if (c >= 'A' && c <= 'Z')
            c += ('a' - 'A');
    if (room.size() > ROOM_MAX_LENGTH)
        throw std::invalid_argument{"Invalid community room: room token is too long"};
    if (room.empty())
        throw std::invalid_argument{"Invalid community room: room token cannot be empty"};
    if (room.find_first_not_of("-0123456789_abcdefghijklmnopqrstuvwxyz") != std::string_view::npos)
        throw std::invalid_argument{
                "Invalid community URL: room token contains invalid characters"};
}

std::string community::canonical_url(std::string_view url) {
    const auto& [proto, host, port, path] = parse_url(url);
    std::string result;
    result += proto;
    result += host;
    if (port)
        fmt::format_to(std::back_inserter(result), ":{}", *port);
    // We don't (currently) allow a /path in a community URL
    if (path)
        throw std::invalid_argument{"Invalid community URL: found unexpected trailing value"};
    if (result.size() > BASE_URL_MAX_LENGTH)
        throw std::invalid_argument{"Invalid community URL: base URL is too long"};
    return result;
}

std::string community::canonical_room(std::string_view room) {
    std::string r{room};
    canonicalize_room(r);
    return r;
}

std::tuple<std::string, std::string, std::optional<std::vector<std::byte>>>
community::parse_partial_url(std::string_view url) {
    std::tuple<std::string, std::string, std::optional<std::vector<std::byte>>> result;
    auto& [base_url, room_token, maybe_pubkey] = result;

    // Consume the URL from back to front; first the public key:
    if (auto pos = url.rfind(qs_pubkey); pos != std::string_view::npos) {
        auto pk = url.substr(pos + qs_pubkey.size());
        maybe_pubkey = decode_pubkey(pk);
        url = url.substr(0, pos);
    }

    // Now look for /r/TOKEN or /TOKEN:
    if (auto pos = url.rfind("/r/"); pos != std::string_view::npos) {
        room_token = url.substr(pos + 3);
        url = url.substr(0, pos);
    } else if (pos = url.rfind("/"); pos != std::string_view::npos) {
        room_token = url.substr(pos + 1);
        url = url.substr(0, pos);
    }

    base_url = canonical_url(url);

    return result;
}

std::tuple<std::string, std::string, std::vector<std::byte>> community::parse_full_url(
        std::string_view full_url) {
    auto [base, rm, maybe_pk] = parse_partial_url(full_url);
    if (!maybe_pk)
        throw std::invalid_argument{"Invalid community URL: no valid server pubkey"};

    return {std::move(base), std::move(rm), std::move(*maybe_pk)};
}

}  // namespace session::config
