#include "session/config/user_groups.hpp"

#include <oxenc/base32z.h>
#include <oxenc/base64.h>
#include <oxenc/hex.h>

#include <charconv>
#include <iterator>
#include <stdexcept>
#include <variant>

#include "internal.hpp"
#include "session/types.hpp"
#include "session/util.hpp"

using namespace std::literals;

namespace session::config {

group_info::group_info(std::string sid) : id{std::move(sid)} {
    check_session_id(id, "03");
}

legacy_group_info::legacy_group_info(std::string sid) : session_id{std::move(sid)} {
    check_session_id(session_id);
}

void base_group_info::load(const dict& info_dict) {
    priority = int_or_0(info_dict, "+");
    joined_at = ts_or_epoch(info_dict, "j");

    int notify = int_or_0(info_dict, "@");
    if (notify >= 0 && notify <= 3)
        notifications = static_cast<notify_mode>(notify);
    else
        notifications = notify_mode::defaulted;

    mute_until = ts_or_epoch(info_dict, "!");

    invited = int_or_0(info_dict, "i");
}

void legacy_group_info::load(const dict& info_dict) {
    base_group_info::load(info_dict);

    if (auto n = maybe_string(info_dict, "n"))
        name = std::move(*n);
    else
        name.clear();

    auto enc_pub = maybe_vector(info_dict, "k");
    auto enc_sec = maybe_vector(info_dict, "K");
    if (enc_pub && enc_sec && enc_pub->size() == 32 && enc_sec->size() == 32) {
        enc_pubkey = std::move(*enc_pub);
        enc_seckey = std::move(*enc_sec);
    } else {
        enc_pubkey.clear();
        enc_seckey.clear();
    }
    disappearing_timer = std::max(0s, std::chrono::seconds{int_or_0(info_dict, "E")});

    members_.clear();
    if (auto* members = maybe_set(info_dict, "m"))
        for (const auto& field : *members)
            if (auto* s = std::get_if<std::string>(&field))
                if (s->size() == 33 && (*s)[0] == 0x05)
                    members_.emplace_hint(members_.end(), oxenc::to_hex(*s), false);

    if (auto* members = maybe_set(info_dict, "a"))
        for (const auto& field : *members)
            if (auto* s = std::get_if<std::string>(&field))
                if (s->size() == 33 && (*s)[0] == 0x05)
                    members_.emplace(oxenc::to_hex(*s), true);
}

std::pair<size_t, size_t> legacy_group_info::counts() const {
    std::pair<size_t, size_t> counts{0, 0};
    auto& [admins, members] = counts;
    for (const auto& [sid, admin] : members_)
        ++(admin ? admins : members);
    return counts;
}

bool legacy_group_info::insert(std::string session_id, bool admin) {
    check_session_id(session_id);
    auto [it, inserted] = members_.emplace(std::move(session_id), admin);
    if (inserted)
        return true;
    if (it->second != admin) {
        it->second = admin;
        return true;
    }
    return false;
}

bool legacy_group_info::erase(const std::string& session_id) {
    return members_.erase(session_id);
}

void group_info::load(const dict& info_dict) {
    base_group_info::load(info_dict);

    if (auto n = maybe_string(info_dict, "n"))
        name = std::move(*n);
    else
        name.clear();

    if (auto seed = maybe_span(info_dict, "K"); seed && seed->size() == 32) {
        auto [pk, sk] = ed25519::keypair(std::span{*seed}.first<32>());
        if (id != "03{:x}"_format(pk))
            secretkey.clear();
        else
            secretkey.assign(sk.begin(), sk.end());
    }
    if (auto sig = maybe_vector(info_dict, "s"); sig && sig->size() == 100)
        auth_data = std::move(*sig);

    removed_status = int_or_0(info_dict, "r");
}

void group_info::mark_kicked() {
    secretkey.clear();
    auth_data.clear();
    if (removed_status != GROUP_DESTROYED) {
        removed_status = KICKED_FROM_GROUP;
    }
}

void group_info::mark_invited() {
    if (removed_status == KICKED_FROM_GROUP) {
        removed_status = NOT_REMOVED;
    }
}

bool group_info::kicked() const {
    return removed_status == KICKED_FROM_GROUP;
}

void group_info::mark_destroyed() {
    secretkey.clear();
    auth_data.clear();
    removed_status = GROUP_DESTROYED;
}

bool group_info::is_destroyed() const {
    return removed_status == GROUP_DESTROYED;
}

void community_info::load(const dict& info_dict) {
    base_group_info::load(info_dict);

    if (auto n = maybe_string(info_dict, "n"))
        set_room(std::move(*n));
}

UserGroups::UserGroups(
        const ed25519::PrivKeySpan& ed25519_secretkey,
        std::optional<std::span<const std::byte>> dumped) {
    init(dumped, std::nullopt, std::nullopt);
    load_key(ed25519_secretkey);
}

ConfigBase::DictFieldProxy UserGroups::community_field(
        const community_info& og, std::span<const std::byte>* get_pubkey) const {
    auto record = data["o"][og.base_url()];
    if (get_pubkey) {
        auto pkrec = record["#"];
        if (auto pk = pkrec.string_view_or(""); pk.size() == 32)
            *get_pubkey = std::span<const std::byte>{
                    reinterpret_cast<const std::byte*>(pk.data()), pk.size()};
    }
    return record["R"][og.room_norm()];
}

std::optional<community_info> UserGroups::get_community(
        std::string_view base_url, std::string_view room) const {
    community_info og{base_url, room};

    std::span<const std::byte> pubkey;
    if (auto* info_dict = community_field(og, &pubkey).dict()) {
        og.load(*info_dict);
        if (!pubkey.empty())
            og.set_pubkey(pubkey.first<32>());
        return og;
    }
    return std::nullopt;
}

std::optional<community_info> UserGroups::get_community(std::string_view partial_url) const {
    auto [base, room, pubkey] = community::parse_partial_url(partial_url);
    return get_community(base, room);
}

community_info UserGroups::get_or_construct_community(
        std::string_view base_url, std::string_view room, std::span<const std::byte> pubkey) const {
    community_info result{base_url, room, pubkey.first<32>()};

    if (auto* info_dict = community_field(result).dict())
        result.load(*info_dict);

    return result;
}

community_info UserGroups::get_or_construct_community(
        std::string_view base_url, std::string_view room, std::string_view pubkey_encoded) const {
    community_info result{base_url, room, pubkey_encoded};

    if (auto* info_dict = community_field(result).dict())
        result.load(*info_dict);

    return result;
}

community_info UserGroups::get_or_construct_community(std::string_view full_url) const {
    auto [base, room, pubkey] = community::parse_full_url(full_url);
    return get_or_construct_community(base, room, pubkey);
}

std::optional<legacy_group_info> UserGroups::get_legacy_group(std::string_view pubkey_hex) const {
    std::string pubkey = session_id_to_bytes(pubkey_hex);

    auto* info_dict = data["C"][pubkey].dict();
    if (!info_dict)
        return std::nullopt;

    auto result = std::make_optional<legacy_group_info>(std::string{pubkey_hex});
    result->load(*info_dict);
    return result;
}

legacy_group_info UserGroups::get_or_construct_legacy_group(std::string_view pubkey_hex) const {
    if (auto maybe = get_legacy_group(pubkey_hex))
        return *std::move(maybe);

    return legacy_group_info{std::string{pubkey_hex}};
}

std::optional<group_info> UserGroups::get_group(std::string_view pubkey_hex) const {
    std::string pubkey = session_id_to_bytes(pubkey_hex, "03");

    auto* info_dict = data["g"][pubkey].dict();
    if (!info_dict)
        return std::nullopt;

    auto result = std::make_optional<group_info>(std::string{pubkey_hex});
    result->load(*info_dict);
    return result;
}

group_info UserGroups::get_or_construct_group(std::string_view pubkey_hex) const {
    if (auto maybe = get_group(pubkey_hex))
        return *std::move(maybe);

    return group_info{std::string{pubkey_hex}};
}

group_info UserGroups::create_group() const {
    auto [pk, sk] = ed25519::keypair();

    group_info gr{"03{:x}"_format(pk)};
    gr.secretkey.assign(sk.begin(), sk.end());
    return gr;
}

void UserGroups::set(const community_info& c) {
    data["o"][c.base_url()]["#"] = c.pubkey();
    auto info = community_field(c);  // data["o"][base]["R"][lc_room]
    set_base(c, info);
    info["n"] = c.room();
}

void UserGroups::set_base(const base_group_info& bg, DictFieldProxy& info) const {
    set_nonzero_int(info["+"], bg.priority);
    set_ts(info["j"], bg.joined_at);
    set_positive_int(info["@"], static_cast<int>(bg.notifications));
    set_ts(info["!"], bg.mute_until);
    set_flag(info["i"], bg.invited);
    // We don't set n here because it's subtly different in the three group types
}

void UserGroups::set(const legacy_group_info& g) {
    auto info = data["C"][session_id_to_bytes(g.session_id)];
    set_base(g, info);
    info["n"] = std::string_view{g.name}.substr(0, legacy_group_info::NAME_MAX_LENGTH);

    set_pair_if(
            g.enc_pubkey.size() == 32 && g.enc_seckey.size() == 32,
            info["k"],
            g.enc_pubkey,
            info["K"],
            g.enc_seckey);

    config::set members, admins;
    for (const auto& [member, admin] : g.members_) {
        assert(oxenc::is_hex(member));
        (admin ? admins : members).emplace(oxenc::from_hex(member));
    }
    info["m"] = std::move(members);
    info["a"] = std::move(admins);
    set_positive_int(info["E"], g.disappearing_timer.count());
}

void UserGroups::set(const group_info& g) {
    auto pk_bytes = session_id_to_bytes(g.id, "03");
    auto info = data["g"][pk_bytes];
    set_base(g, info);

    set_nonempty_str(
            info["n"], std::string_view{g.name}.substr(0, legacy_group_info::NAME_MAX_LENGTH));
    set_positive_int(info["r"], g.removed_status);

    if (g.secretkey.size() == 64 &&
        // Make sure the secretkey's embedded pubkey matches the group id:
        to_string_view(std::span<const std::byte>{g.secretkey.data() + 32, 32}) ==
                to_string_view(std::span<const std::byte>{
                        reinterpret_cast<const std::byte*>(pk_bytes.data() + 1),
                        pk_bytes.size() - 1}))
        info["K"] = std::span<const std::byte>{g.secretkey.data(), 32};
    else {
        info["K"] = std::span<const std::byte>{};
        if (g.auth_data.size() == 100)
            info["s"] = g.auth_data;
        else
            info["s"].erase();
    }
}

template <typename Field>
static bool erase_impl(Field convo) {
    bool ret = convo.exists();
    convo.erase();
    return ret;
}

bool UserGroups::erase(const community_info& c) {
    bool gone = erase_impl(community_field(c));
    if (gone) {
        // If this was the last room on the server, also remove the server (otherwise it would
        // persist because of the "#" pubkey).
        auto server_info = data["o"][c.base_url()];
        auto rooms = server_info["R"];
        if (auto* rd = rooms.dict(); !rd || rd->empty()) {
            rooms.erase();
            server_info.erase();
        }
    }
    return gone;
}
bool UserGroups::erase(const group_info& c) {
    return erase_impl(data["g"][session_id_to_bytes(c.id, "03")]);
}
bool UserGroups::erase(const legacy_group_info& c) {
    return erase_impl(data["C"][session_id_to_bytes(c.session_id)]);
}

bool UserGroups::erase(const any_group_info& c) {
    return std::visit([this](const auto& c) { return erase(c); }, c);
}
bool UserGroups::erase_community(std::string_view base_url, std::string_view room) {
    return erase(community_info{base_url, room});
}
bool UserGroups::erase_legacy_group(std::string_view id) {
    return erase(legacy_group_info{std::string{id}});
}
bool UserGroups::erase_group(std::string_view id) {
    return erase(group_info{std::string{id}});
}

size_t UserGroups::size_communities() const {
    size_t count = 0;
    auto og = data["o"];
    if (auto* servers = og.dict()) {
        for (const auto& [baseurl, info] : *servers) {
            auto server = og[baseurl];
            if (!server["#"].exists<std::string>())
                continue;
            auto rooms = server["R"];
            if (auto* rd = rooms.dict())
                count += rd->size();
        }
    }
    return count;
}

size_t UserGroups::size_legacy_groups() const {
    if (auto* d = data["C"].dict())
        return d->size();
    return 0;
}

size_t UserGroups::size_groups() const {
    if (auto* d = data["g"].dict())
        return d->size();
    return 0;
}

size_t UserGroups::size() const {
    return size_communities() + size_legacy_groups() + size_groups();
}

UserGroups::iterator::iterator(
        const DictFieldRoot& data, bool groups, bool communities, bool legacy_groups) {
    if (groups)
        if (auto* d = data["g"].dict()) {
            _it_group = d->begin();
            _end_group = d->end();
        }
    if (communities)
        if (auto* d = data["o"].dict())
            _it_comm.emplace(d->begin(), d->end());
    if (legacy_groups)
        if (auto* d = data["C"].dict()) {
            _it_legacy = d->begin();
            _end_legacy = d->end();
        }
    _load_val();
}

template <typename GroupInfo>
bool UserGroups::iterator::check_it() {
    static_assert(
            std::is_same_v<GroupInfo, legacy_group_info> || std::is_same_v<GroupInfo, group_info>);
    constexpr bool legacy = std::is_same_v<GroupInfo, legacy_group_info>;
    auto& it = legacy ? _it_legacy : _it_group;
    auto& end = legacy ? _end_legacy : _end_group;

    constexpr char prefix = legacy ? 0x05 : 0x03;
    while (it) {
        if (*it == *end) {
            it.reset();
            end.reset();
            break;
        }

        auto& [k, v] = **it;

        if (k.size() == 33 && k[0] == prefix) {
            if (auto* info_dict = std::get_if<dict>(&v)) {
                _val = std::make_shared<any_group_info>(GroupInfo{oxenc::to_hex(k)});
                std::get<GroupInfo>(*_val).load(*info_dict);
                return true;
            }
        }
        ++*it;
    }
    return false;
}

/// Load _val from the current iterator position; if it is invalid, skip to the next key until
/// we find one that is valid (or hit the end).  We also span across three different iterators:
/// first we exhaust communities, then legacy groups.
///
/// We *always* call this after incrementing the iterators (and after iterator initialization),
/// and this is responsible for making sure that the the _it variables are set up as required.
void UserGroups::iterator::_load_val() {
    if (check_it<group_info>())
        return;

    if (_it_comm) {
        if (_it_comm->load<community_info>(_val))
            return;
        else
            _it_comm.reset();
    }

    if (check_it<legacy_group_info>())
        return;
}

bool UserGroups::iterator::operator==(const iterator& other) const {
    return _it_group == other._it_group && _it_comm == other._it_comm &&
           _it_legacy == other._it_legacy;
}

bool UserGroups::iterator::done() const {
    return !_it_group && !_it_comm && !_it_legacy;
}

UserGroups::iterator& UserGroups::iterator::operator++() {
    if (_it_group)
        ++*_it_group;
    else if (_it_comm)
        _it_comm->advance();
    else {
        assert(_it_legacy);
        ++*_it_legacy;
    }
    _load_val();
    return *this;
}

}  // namespace session::config
