#include "session/config/contacts.hpp"

#include <fmt/format.h>
#include <fmt/ranges.h>
#include <oxenc/hex.h>

#include <oxen/log.hpp>
#include <oxen/log/format.hpp>
#include <variant>

#include "internal.hpp"
#include "session/blinding.hpp"
#include "session/types.hpp"
#include "session/util.hpp"

using namespace std::literals;
using namespace session::config;
using namespace oxen::log::literals;

contact_info::contact_info(std::string sid) : session_id{std::move(sid)} {
    check_session_id(session_id);
}

std::optional<std::string> session::config::validate_contact_name(std::string_view name) {
    if (name.size() > contact_info::MAX_NAME_LENGTH)
        return "name is too long: {} bytes, and the maximum is {}"_format(
                name.size(), contact_info::MAX_NAME_LENGTH);
    return std::nullopt;
}

void session::config::fixup_contact_name(std::string& name) {
    if (name.size() > contact_info::MAX_NAME_LENGTH)
        name = session::utf8_truncate(std::move(name), contact_info::MAX_NAME_LENGTH);
}

void contact_info::set_name(std::string n) {
    fixup_contact_name(n);
    name = std::move(n);
}

void contact_info::set_nickname(std::string n) {
    if (n.size() > MAX_NAME_LENGTH)
        throw std::invalid_argument{"Invalid contact nickname: exceeds maximum length"};
    nickname = std::move(n);
}

void contact_info::set_nickname_truncated(std::string n) {
    set_nickname(utf8_truncate(std::move(n), MAX_NAME_LENGTH));
}

Contacts::Contacts(
        const ed25519::PrivKeySpan& ed25519_secretkey,
        std::optional<std::span<const std::byte>> dumped) {
    init(dumped, std::nullopt, std::nullopt);
    load_key(ed25519_secretkey);
}

void contact_info::load(const dict& info_dict) {
    name = string_or_empty(info_dict, "n");
    nickname = string_or_empty(info_dict, "N");

    auto url = maybe_string(info_dict, "p");
    auto key = maybe_vector(info_dict, "q");
    if (url && key && !url->empty() && key->size() == 32) {
        profile_picture.url = std::move(*url);
        profile_picture.key = std::move(*key);
    } else {
        profile_picture.clear();
    }

    profile_updated = ts_or_epoch(info_dict, "t");
    delete_before = ts_or_epoch(info_dict, "d");
    delete_attach_before = ts_or_epoch(info_dict, "D");
    approved = int_or_0(info_dict, "a");
    approved_me = int_or_0(info_dict, "A");
    blocked = int_or_0(info_dict, "b");

    priority = int_or_0(info_dict, "+");

    int notify = int_or_0(info_dict, "@");
    if (notify >= 0 && notify <= 3) {
        notifications = static_cast<notify_mode>(notify);
        if (notifications == notify_mode::mentions_only)
            notifications = notify_mode::all;
    } else {
        notifications = notify_mode::defaulted;
    }
    mute_until = ts_or_epoch(info_dict, "!");

    int exp_mode_ = int_or_0(info_dict, "e");
    if (exp_mode_ >= static_cast<int>(expiration_mode::none) &&
        exp_mode_ <= static_cast<int>(expiration_mode::after_read))
        exp_mode = static_cast<expiration_mode>(exp_mode_);
    else
        exp_mode = expiration_mode::none;

    if (exp_mode == expiration_mode::none)
        exp_timer = 0s;
    else {
        int secs = int_or_0(info_dict, "E");
        if (secs <= 0) {
            exp_mode = expiration_mode::none;
            exp_timer = 0s;
        } else {
            exp_timer = std::chrono::seconds{secs};
        }
    }

    created = ts_or_epoch(info_dict, "j");

    const session::config::set* profile_flags_set = maybe_set(info_dict, "f");
    if (profile_flags_set)
        profile_flags = to_flags<ProProfileFlags>(*profile_flags_set);
}

std::optional<contact_info> Contacts::get(std::string_view pubkey_hex) const {
    std::string pubkey = session_id_to_bytes(pubkey_hex);

    auto* info_dict = data["c"][pubkey].dict();
    if (!info_dict)
        return std::nullopt;

    auto result = std::make_optional<contact_info>(std::string{pubkey_hex});
    result->load(*info_dict);
    return result;
}

contact_info Contacts::get_or_construct(std::string_view pubkey_hex) const {
    if (auto maybe = get(pubkey_hex))
        return *std::move(maybe);

    return contact_info{std::string{pubkey_hex}};
}

void Contacts::set(const contact_info& contact) {
    std::string pk = session_id_to_bytes(contact.session_id);
    auto info = data["c"][pk];

    // Always set the name, even if empty, to keep the dict from getting pruned if there are no
    // other entries.
    info["n"] = contact.name.substr(0, contact_info::MAX_NAME_LENGTH);
    set_nonempty_str(info["N"], contact.nickname.substr(0, contact_info::MAX_NAME_LENGTH));

    set_pair_if(
            contact.profile_picture,
            info["p"],
            contact.profile_picture.url,
            info["q"],
            contact.profile_picture.key);

    set_ts(info["t"], contact.profile_updated);
    set_ts(info["d"], contact.delete_before);
    // Deleting the messages takes their attachments with them, so an attachment instruction at or
    // before that point says nothing further and is dropped rather than stored.
    set_ts(info["D"],
           contact.delete_attach_before <= contact.delete_before ? std::chrono::sys_seconds{}
                                                                 : contact.delete_attach_before);

    set_flag(info["a"], contact.approved);
    set_flag(info["A"], contact.approved_me);
    set_flag(info["b"], contact.blocked);

    set_nonzero_int(info["+"], contact.priority);

    auto notify = contact.notifications;
    if (notify == notify_mode::mentions_only)
        notify = notify_mode::all;
    set_positive_int(info["@"], static_cast<int>(notify));
    set_ts(info["!"], contact.mute_until);

    set_pair_if(
            contact.exp_mode != expiration_mode::none && contact.exp_timer > 0s,
            info["e"],
            static_cast<int8_t>(contact.exp_mode),
            info["E"],
            contact.exp_timer.count());

    set_ts(info["j"], contact.created);
    set_flags(info["f"], contact.profile_flags);
}

void Contacts::set_name(std::string_view session_id, std::string name) {
    auto c = get_or_construct(session_id);
    c.set_name(std::move(name));
    set(c);
}
void Contacts::set_nickname(std::string_view session_id, std::string nickname) {
    auto c = get_or_construct(session_id);
    c.set_nickname(std::move(nickname));
    set(c);
}
void Contacts::set_nickname_truncated(std::string_view session_id, std::string nickname) {
    auto c = get_or_construct(session_id);
    c.set_nickname_truncated(std::move(nickname));
    set(c);
}
void Contacts::set_profile_pic(std::string_view session_id, profile_pic pic) {
    auto c = get_or_construct(session_id);
    c.profile_picture = std::move(pic);
    set(c);
}
void Contacts::set_profile_updated(
        std::string_view session_id, std::chrono::sys_seconds profile_updated) {
    auto c = get_or_construct(session_id);
    c.profile_updated = profile_updated;
    set(c);
}
void Contacts::set_approved(std::string_view session_id, bool approved) {
    auto c = get_or_construct(session_id);
    c.approved = approved;
    set(c);
}
void Contacts::set_approved_me(std::string_view session_id, bool approved_me) {
    auto c = get_or_construct(session_id);
    c.approved_me = approved_me;
    set(c);
}
void Contacts::set_blocked(std::string_view session_id, bool blocked) {
    auto c = get_or_construct(session_id);
    c.blocked = blocked;
    set(c);
}

void Contacts::set_priority(std::string_view session_id, int priority) {
    auto c = get_or_construct(session_id);
    c.priority = priority;
    set(c);
}

void Contacts::set_notifications(std::string_view session_id, notify_mode notifications) {
    auto c = get_or_construct(session_id);
    c.notifications = notifications;
    set(c);
}

void Contacts::set_expiry(
        std::string_view session_id, expiration_mode mode, std::chrono::seconds timer) {
    auto c = get_or_construct(session_id);
    c.exp_mode = mode;
    c.exp_timer = c.exp_mode == expiration_mode::none ? 0s : timer;
    set(c);
}

void Contacts::set_created(std::string_view session_id, std::chrono::sys_seconds timestamp) {
    auto c = get_or_construct(session_id);
    c.created = timestamp;
    set(c);
}

void Contacts::set_pro_features(std::string_view session_id, ProProfileFlags features) {
    auto c = get_or_construct(session_id);
    c.profile_flags = features;
    set(c);
}

bool Contacts::erase(std::string_view session_id) {
    std::string pk = session_id_to_bytes(session_id);
    auto info = data["c"][pk];
    bool ret = info.exists();
    info.erase();
    return ret;
}

size_t Contacts::size() const {
    if (auto* c = data["c"].dict())
        return c->size();
    return 0;
}

blinded_contact_info::blinded_contact_info(
        std::string_view community_base_url,
        std::span<const std::byte, 32> community_pubkey,
        std::string_view blinded_id) :
        comm{community(
                std::move(community_base_url), blinded_id.substr(2), std::move(community_pubkey))} {
    auto prefix = get_session_id_prefix(blinded_id);
    legacy_blinding = (prefix == session::SessionIDPrefix::community_blinded_legacy);

    if (prefix != session::SessionIDPrefix::community_blinded &&
        prefix != session::SessionIDPrefix::community_blinded_legacy)
        throw std::invalid_argument{
                "Invalid blinded ID: Expected '15' or '25' prefix; got {}"_format(blinded_id)};
}

void blinded_contact_info::load(const dict& info_dict) {
    name = string_or_empty(info_dict, "n");

    auto url = maybe_string(info_dict, "p");
    auto key = maybe_vector(info_dict, "q");
    if (url && key && !url->empty() && key->size() == 32) {
        profile_picture.url = std::move(*url);
        profile_picture.key = std::move(*key);
    } else {
        profile_picture.clear();
    }
    profile_updated = ts_or_epoch(info_dict, "t");
    priority = int_or_0(info_dict, "+");
    legacy_blinding = int_or_0(info_dict, "y");
    created = ts_or_epoch(info_dict, "j");
    auto it = info_dict.find("f");
    if (it != info_dict.end()) {
        if (auto* set = std::get_if<session::config::set>(&it->second))
            profile_flags = to_flags<ProProfileFlags>(*set);
    }
}

const std::string blinded_contact_info::session_id() const {
    return "{}{}"_format(legacy_blinding ? "15" : "25", comm.room());
}

void blinded_contact_info::set_name(std::string n) {
    fixup_contact_name(n);
    name = std::move(n);
}

void blinded_contact_info::set_base_url(std::string_view base_url) {
    comm.set_base_url(base_url);
}

void blinded_contact_info::set_room(std::string_view room) {
    if (room.size() != 64 || !oxenc::is_hex(room))
        throw std::invalid_argument{
                fmt::format("Invalid room: expected 64 hex digits; got {}", room)};

    comm.set_room(room);
}

void blinded_contact_info::set_pubkey(std::span<const std::byte, 32> pubkey) {
    comm.set_pubkey(pubkey);
}

void blinded_contact_info::set_pubkey(std::string_view pubkey) {
    comm.set_pubkey(pubkey);
}

ConfigBase::DictFieldProxy Contacts::blinded_contact_field(
        const blinded_contact_info& bc, std::span<const std::byte>* get_pubkey) const {
    auto record = data["b"][bc.comm.base_url()];
    if (get_pubkey) {
        auto pkrec = record["#"];
        if (auto pk = pkrec.string_view_or(""); pk.size() == 32)
            *get_pubkey = std::span<const std::byte>{
                    reinterpret_cast<const std::byte*>(pk.data()), pk.size()};
    }
    return record["R"][bc.comm.room()];  // The `room` value is the blinded id without the prefix
}

using any_blinded_contact = std::variant<blinded_contact_info>;

std::optional<blinded_contact_info> Contacts::get_blinded(std::string_view blinded_id_hex) const {
    get_session_id_prefix(blinded_id_hex);

    if (auto* b = data["b"].dict()) {
        auto comm = comm_iterator_helper{b->begin(), b->end()};
        std::shared_ptr<any_blinded_contact> val;

        while (!comm.done()) {
            if (comm.load<blinded_contact_info>(val))
                if (auto* ptr = std::get_if<blinded_contact_info>(val.get());
                    ptr && ptr->session_id() == blinded_id_hex)
                    return *ptr;
            comm.advance();
        }
    }

    return std::nullopt;
}

blinded_contact_info Contacts::get_or_construct_blinded(
        std::string_view community_base_url,
        std::string_view community_pubkey_hex,
        std::string_view blinded_id_hex) {
    if (auto maybe = get_blinded(blinded_id_hex))
        return *std::move(maybe);

    auto pk = oxenc::from_hex(community_pubkey_hex);
    return blinded_contact_info{
            community_base_url,
            std::span<const std::byte, 32>{reinterpret_cast<const std::byte*>(pk.data()), 32},
            blinded_id_hex};
}

std::vector<blinded_contact_info> Contacts::blinded() const {
    std::vector<blinded_contact_info> ret;

    if (auto* b = data["b"].dict()) {
        auto comm = comm_iterator_helper{b->begin(), b->end()};
        std::shared_ptr<any_blinded_contact> val;

        while (!comm.done()) {
            if (comm.load<blinded_contact_info>(val))
                if (auto* ptr = std::get_if<blinded_contact_info>(val.get()))
                    ret.emplace_back(*ptr);
            comm.advance();
        }
    }

    return ret;
}

void Contacts::set_blinded(const blinded_contact_info& bc) {
    data["b"][bc.comm.base_url()]["#"] = bc.comm.pubkey();
    auto info = blinded_contact_field(bc);  // data["b"][base]["R"][bc_session_id_without_prefix]

    // Always set the name, even if empty, to keep the dict from getting pruned if there are no
    // other entries.
    info["n"] = bc.name.substr(0, contact_info::MAX_NAME_LENGTH);

    set_pair_if(
            bc.profile_picture,
            info["p"],
            bc.profile_picture.url,
            info["q"],
            bc.profile_picture.key);
    set_ts(info["t"], bc.profile_updated);
    set_nonzero_int(info["+"], bc.priority);
    set_positive_int(info["y"], bc.legacy_blinding);
    set_ts(info["j"], bc.created);
    set_flags(info["f"], bc.profile_flags);
}

bool Contacts::erase_blinded(std::string_view base_url_, std::string_view blinded_id) {
    auto prefix = get_session_id_prefix(blinded_id);

    if (prefix != session::SessionIDPrefix::community_blinded &&
        prefix != session::SessionIDPrefix::community_blinded_legacy)
        throw std::invalid_argument{
                "Invalid blinded ID: Expected '15' or '25' prefix; got {}"_format(blinded_id)};

    auto base_url = community::canonical_url(base_url_);
    auto pk = std::string(blinded_id.substr(2));
    auto info = data["b"][base_url]["R"][pk];
    bool ret = info.exists();
    info.erase();
    return ret;
}

/// Load _val from the current iterator position; if it is invalid, skip to the next key until we
/// find one that is valid (or hit the end).
void Contacts::iterator::_load_info() {
    while (_it != _contacts->end()) {
        if (_it->first.size() == 33) {
            if (auto* info_dict = std::get_if<dict>(&_it->second)) {
                _val = std::make_shared<contact_info>(oxenc::to_hex(_it->first));
                _val->load(*info_dict);
                return;
            }
        }

        // We found something we don't understand (wrong pubkey size, or not a dict value) so skip
        // it.
        ++_it;
    }
}

bool Contacts::iterator::operator==(const iterator& other) const {
    if (!_contacts && !other._contacts)
        return true;  // Both are end tombstones
    if (!other._contacts)
        // other is an "end" tombstone: return whether we are at the end
        return _it == _contacts->end();
    if (!_contacts)
        // we are an "end" tombstone: return whether the other one is at the end
        return other._it == other._contacts->end();
    return _it == other._it;
}

bool Contacts::iterator::done() const {
    return !_contacts || _it == _contacts->end();
}

Contacts::iterator& Contacts::iterator::operator++() {
    ++_it;
    _load_info();
    return *this;
}
