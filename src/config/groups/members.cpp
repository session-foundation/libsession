#include "session/config/groups/members.hpp"

#include <oxenc/hex.h>

#include "../internal.hpp"

namespace session::config::groups {

Members::Members(
        std::span<const std::byte, 32> ed25519_pubkey,
        const ed25519::OptionalPrivKeySpan& ed25519_secretkey,
        std::optional<std::span<const std::byte>> dumped) {
    init(dumped, ed25519_pubkey, ed25519_secretkey);
}

void Members::extra_data(oxenc::bt_dict_producer&& extra) const {
    if (pending_send_ids.empty())
        return;

    extra.append_list("pending_send_ids").extend(pending_send_ids.begin(), pending_send_ids.end());
}

void Members::load_extra_data(oxenc::bt_dict_consumer&& extra) {
    if (extra.skip_until("pending_send_ids")) {
        auto lst = extra.consume_list_consumer();
        while (!lst.is_finished())
            pending_send_ids.insert(lst.consume_string());
    }
}

std::optional<member> Members::get(std::string_view pubkey_hex) const {
    std::string pubkey = session_id_to_bytes(pubkey_hex);

    auto* info_dict = data["m"][pubkey].dict();
    if (!info_dict)
        return std::nullopt;

    auto sid = std::string{pubkey_hex};
    auto result = std::make_optional<member>(sid);
    result->load(*info_dict);

    return result;
}

member Members::get_or_construct(std::string_view pubkey_hex) const {
    if (auto maybe = get(pubkey_hex))
        return *std::move(maybe);

    return member{std::string{pubkey_hex}};
}

void Members::set(const member& mem) {

    std::string pk = session_id_to_bytes(mem.session_id);
    auto info = data["m"][pk];

    // Always set the name, even if empty, to keep the dict from getting pruned if there are no
    // other entries.
    info["n"] = mem.name.substr(0, member::MAX_NAME_LENGTH);

    set_pair_if(
            mem.profile_picture,
            info["p"],
            mem.profile_picture.url,
            info["q"],
            mem.profile_picture.key);

    set_ts(info["t"], mem.profile_updated);
    set_flag(info["A"], mem.admin);
    set_positive_int(info["P"], mem.promotion_status);
    set_positive_int(info["I"], mem.admin ? 0 : mem.invite_status);
    set_flag(info["s"], mem.supplement);
    set_positive_int(info["R"], mem.removed_status);

    // When adding a new member, if their `invite_status` is `STATUS_NOT_SENT` then we should
    // add them to the `pending_send_ids` until they are given a new status
    if ((!mem.admin && mem.invite_status == STATUS_NOT_SENT) ||
        (mem.admin && mem.promotion_status == STATUS_NOT_SENT))
        set_pending_send(mem.session_id, true);
    else if (
            (!mem.admin && mem.invite_status != STATUS_NOT_SENT) ||
            (mem.admin && mem.promotion_status != STATUS_NOT_SENT))
        set_pending_send(mem.session_id, false);
}

void member::load(const dict& info_dict) {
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
    admin = int_or_0(info_dict, "A");
    invite_status = admin ? 0 : int_or_0(info_dict, "I");
    promotion_status = int_or_0(info_dict, "P");
    removed_status = int_or_0(info_dict, "R");
    supplement =
            invite_status > 0 && !(admin || promotion_status > 0) ? int_or_0(info_dict, "s") : 0;
}

/// Load _val from the current iterator position; if it is invalid, skip to the next key until we
/// find one that is valid (or hit the end).
void Members::iterator::_load_info() {
    while (_it != _members->end()) {
        if (_it->first.size() == 33) {
            if (auto* info_dict = std::get_if<dict>(&_it->second)) {
                _val = std::make_shared<member>(oxenc::to_hex(_it->first));
                _val->load(*info_dict);
                return;
            }
        }

        // We found something we don't understand (wrong pubkey size, or not a dict value) so skip
        // it.
        ++_it;
    }
}

bool Members::iterator::operator==(const iterator& other) const {
    if (!_members && !other._members)
        return true;  // Both are end tombstones
    if (!other._members)
        // other is an "end" tombstone: return whether we are at the end
        return _it == _members->end();
    if (!_members)
        // we are an "end" tombstone: return whether the other one is at the end
        return other._it == other._members->end();
    return _it == other._it;
}

bool Members::iterator::done() const {
    return !_members || _it == _members->end();
}

Members::iterator& Members::iterator::operator++() {
    ++_it;
    _load_info();
    return *this;
}

bool Members::erase(std::string_view session_id) {
    std::string pk = session_id_to_bytes(session_id);
    auto info = data["m"][pk];
    bool ret = info.exists();
    info.erase();

    set_pending_send(std::string(session_id), false);

    return ret;
}

size_t Members::size() const {
    if (auto d = data["m"].dict())
        return d->size();
    return 0;
}

bool Members::has_pending_send(std::string pubkey_hex) const {
    return pending_send_ids.count(pubkey_hex);
}

void Members::set_pending_send(std::string pubkey_hex, bool pending) {
    bool changed = false;
    if (pending)
        changed = pending_send_ids.insert(pubkey_hex).second;
    else
        changed = pending_send_ids.erase(pubkey_hex);
    if (changed)
        _needs_dump = true;
}

member::member(std::string sid) : session_id{std::move(sid)} {
    check_session_id(session_id);
}

void member::set_name(std::string n) {
    if (n.size() > MAX_NAME_LENGTH)
        throw std::invalid_argument{"Invalid member name: exceeds maximum length"};
    name = std::move(n);
}

void member::set_name_truncated(std::string n) {
    set_name(utf8_truncate(std::move(n), MAX_NAME_LENGTH));
}

}  // namespace session::config::groups
