#include "session/config/convo_info_volatile.hpp"

#include <oxenc/base32z.h>
#include <oxenc/base64.h>
#include <oxenc/hex.h>

#include <charconv>
#include <chrono>
#include <iterator>
#include <session/format.hpp>
#include <stdexcept>
#include <variant>

#include "internal.hpp"
#include "session/clock.hpp"
#include "session/types.hpp"
#include "session/util.hpp"
using namespace std::literals;

namespace session::config {

namespace convo {

    one_to_one::one_to_one(std::string&& sid) : session_id{std::move(sid)} {
        check_session_id(session_id);
    }
    one_to_one::one_to_one(std::string_view sid) : session_id{sid} {
        check_session_id(session_id);
    }

    group::group(std::string&& cgid) : id{std::move(cgid)} {
        check_session_id(id, "03");
    }
    group::group(std::string_view cgid) : id{cgid} {
        check_session_id(id, "03");
    }

    legacy_group::legacy_group(std::string&& cgid) : id{std::move(cgid)} {
        check_session_id(id);
    }
    legacy_group::legacy_group(std::string_view cgid) : id{cgid} {
        check_session_id(id);
    }

    blinded_one_to_one::blinded_one_to_one(std::string&& sid) : blinded_session_id{std::move(sid)} {
        auto prefix = get_session_id_prefix(blinded_session_id);
        legacy_blinding = (prefix == session::SessionIDPrefix::community_blinded_legacy);

        if (prefix != session::SessionIDPrefix::community_blinded &&
            prefix != session::SessionIDPrefix::community_blinded_legacy)
            throw std::invalid_argument{
                    "Invalid blinded ID: Expected '15' or '25' prefix; got " + blinded_session_id};
    }
    blinded_one_to_one::blinded_one_to_one(std::string_view sid) : blinded_session_id{sid} {
        auto prefix = get_session_id_prefix(blinded_session_id);
        legacy_blinding = (prefix == session::SessionIDPrefix::community_blinded_legacy);

        if (prefix != session::SessionIDPrefix::community_blinded &&
            prefix != session::SessionIDPrefix::community_blinded_legacy)
            throw std::invalid_argument{
                    "Invalid blinded ID: Expected '15' or '25' prefix; got " + blinded_session_id};
    }

    void pro_base::load(const dict& info_dict) {
        base::load(info_dict);

        auto pro_expiry = ts_or_epoch(info_dict, "e");
        auto tag = maybe_span(info_dict, "g");
        if (pro_expiry > std::chrono::sys_seconds{} && tag && tag->size() == 32) {
            pro_expiry_at = pro_expiry;
            pro_revocation_tag.emplace();
            std::memcpy(pro_revocation_tag->data(), tag->data(), pro_revocation_tag->size());
        }
    }

    void base::load(const dict& info_dict) {
        last_read = from_epoch_ms(int_or_0(info_dict, "r"));
        unread = (bool)int_or_0(info_dict, "u");
    }

}  // namespace convo

ConvoInfoVolatile::ConvoInfoVolatile(
        const ed25519::PrivKeySpan& ed25519_secretkey,
        std::optional<std::span<const std::byte>> dumped) {
    init(dumped, std::nullopt, std::nullopt);
    load_key(ed25519_secretkey);
}

std::optional<convo::one_to_one> ConvoInfoVolatile::get_1to1(std::string_view pubkey_hex) const {
    std::string pubkey = session_id_to_bytes(pubkey_hex);

    auto* info_dict = data["1"][pubkey].dict();
    if (!info_dict)
        return std::nullopt;

    auto result = std::make_optional<convo::one_to_one>(std::string{pubkey_hex});
    result->load(*info_dict);
    return result;
}

convo::one_to_one ConvoInfoVolatile::get_or_construct_1to1(std::string_view pubkey_hex) const {
    if (auto maybe = get_1to1(pubkey_hex))
        return *std::move(maybe);

    return convo::one_to_one{std::string{pubkey_hex}};
}

ConfigBase::DictFieldProxy ConvoInfoVolatile::community_field(
        const convo::community& comm, std::span<const std::byte>* get_pubkey) const {
    auto record = data["o"][comm.base_url()];
    if (get_pubkey) {
        auto pkrec = record["#"];
        if (auto pk = pkrec.string_view_or(""); pk.size() == 32)
            *get_pubkey = to_span<std::byte>(pk);
    }
    return record["R"][comm.room_norm()];
}

std::optional<convo::community> ConvoInfoVolatile::get_community(
        std::string_view base_url, std::string_view room) const {
    convo::community og{base_url, community::canonical_room(room)};

    std::span<const std::byte> pubkey;
    if (auto* info_dict = community_field(og, &pubkey).dict()) {
        og.load(*info_dict);
        if (!pubkey.empty())
            og.set_pubkey(pubkey.first<32>());
        return og;
    }
    return std::nullopt;
}

std::optional<convo::community> ConvoInfoVolatile::get_community(
        std::string_view partial_url) const {
    auto [base, room, pubkey] = community::parse_partial_url(partial_url);
    return get_community(base, room);
}

convo::community ConvoInfoVolatile::get_or_construct_community(
        std::string_view base_url, std::string_view room, std::span<const std::byte> pubkey) const {
    convo::community result{base_url, community::canonical_room(room), pubkey.first<32>()};

    if (auto* info_dict = community_field(result).dict())
        result.load(*info_dict);

    return result;
}

convo::community ConvoInfoVolatile::get_or_construct_community(std::string_view full_url) const {
    auto [base, room, pubkey] = community::parse_full_url(full_url);
    return get_or_construct_community(base, room, pubkey);
}

convo::community ConvoInfoVolatile::get_or_construct_community(
        std::string_view base_url, std::string_view room, std::string_view pubkey_hex) const {
    convo::community result{base_url, room, pubkey_hex};

    if (auto* info_dict = community_field(result).dict())
        result.load(*info_dict);

    return result;
}

std::optional<convo::group> ConvoInfoVolatile::get_group(std::string_view pubkey_hex) const {
    std::string pubkey = session_id_to_bytes(pubkey_hex, "03");

    auto* info_dict = data["g"][pubkey].dict();
    if (!info_dict)
        return std::nullopt;

    auto result = std::make_optional<convo::group>(std::string{pubkey_hex});
    result->load(*info_dict);
    return result;
}

convo::group ConvoInfoVolatile::get_or_construct_group(std::string_view pubkey_hex) const {
    if (auto maybe = get_group(pubkey_hex))
        return *std::move(maybe);

    return convo::group{std::string{pubkey_hex}};
}

std::optional<convo::legacy_group> ConvoInfoVolatile::get_legacy_group(
        std::string_view pubkey_hex) const {
    std::string pubkey = session_id_to_bytes(pubkey_hex);

    auto* info_dict = data["C"][pubkey].dict();
    if (!info_dict)
        return std::nullopt;

    auto result = std::make_optional<convo::legacy_group>(std::string{pubkey_hex});
    result->load(*info_dict);
    return result;
}

convo::legacy_group ConvoInfoVolatile::get_or_construct_legacy_group(
        std::string_view pubkey_hex) const {
    if (auto maybe = get_legacy_group(pubkey_hex))
        return *std::move(maybe);

    return convo::legacy_group{std::string{pubkey_hex}};
}

std::optional<convo::blinded_one_to_one> ConvoInfoVolatile::get_blinded_1to1(
        std::string_view pubkey_hex) const {
    auto prefix = get_session_id_prefix(pubkey_hex);

    if (prefix != session::SessionIDPrefix::community_blinded &&
        prefix != session::SessionIDPrefix::community_blinded_legacy)
        throw std::invalid_argument{
                "Invalid blinded ID: Expected '15' or '25' prefix; got {}"_format(pubkey_hex)};

    std::string pubkey = session_id_to_bytes(pubkey_hex, to_string(prefix));

    auto* info_dict = data["b"][pubkey].dict();
    if (!info_dict)
        return std::nullopt;

    auto result = std::make_optional<convo::blinded_one_to_one>(std::string{pubkey_hex});
    result->load(*info_dict);
    return result;
}

convo::blinded_one_to_one ConvoInfoVolatile::get_or_construct_blinded_1to1(
        std::string_view pubkey_hex) const {
    if (auto maybe = get_blinded_1to1(pubkey_hex))
        return *std::move(maybe);

    return convo::blinded_one_to_one{std::string{pubkey_hex}};
}

static void set_pro(const convo::pro_base& c, const ConfigBase::DictFieldProxy& info) {
    if (c.pro_expiry_at > std::chrono::sys_seconds{} && c.pro_revocation_tag) {
        set_ts(info["e"], c.pro_expiry_at);
        info["g"] = to_span<std::byte>(*c.pro_revocation_tag);
    }
}

void ConvoInfoVolatile::set(const convo::one_to_one& c) {
    auto info = data["1"][session_id_to_bytes(c.session_id)];
    set_base(c, info);

    set_pro(c, info);
}

void ConvoInfoVolatile::set_base(const convo::base& c, DictFieldProxy& info) {
    auto r = info["r"];

    // If we're making the last_read value *older* for some reason then ignore the prune cutoff
    // (because we might be intentionally resetting the value after a deletion, for instance).
    if (auto* val = r.integer();
        (val && c.last_read < from_epoch_ms(*val)) || c.last_read > clock_now() - PRUNE_LOW)
        r = epoch_ms(c.last_read);

    set_flag(info["u"], c.unread);
}

template <std::derived_from<convo::base> C>
static bool is_stale(const C& c, std::chrono::system_clock::time_point cutoff) {
    if (c.unread)
        return false;
    if constexpr (std::derived_from<C, convo::pro_base>)
        if (c.pro_revocation_tag.has_value() && c.pro_expiry_at >= cutoff)
            return false;
    return c.last_read < cutoff;
}

void ConvoInfoVolatile::prune_stale(std::chrono::milliseconds prune) {
    const auto cutoff = clock_now() - prune;

    std::vector<std::string> stale;
    for (auto it = begin_1to1(); it != end(); ++it)
        if (is_stale(*it, cutoff))
            stale.push_back(it->session_id);

    for (const auto& sid : stale)
        erase_1to1(sid);

    stale.clear();
    for (auto it = begin_legacy_groups(); it != end(); ++it)
        if (is_stale(*it, cutoff))
            stale.push_back(it->id);
    for (const auto& id : stale)
        erase_legacy_group(id);

    stale.clear();
    for (auto it = begin_blinded_1to1(); it != end(); ++it)
        if (is_stale(*it, cutoff))
            stale.push_back(it->blinded_session_id);
    for (const auto& id : stale)
        erase_blinded_1to1(id);

    stale.clear();
    for (auto it = begin_groups(); it != end(); ++it)
        if (is_stale(*it, cutoff))
            stale.push_back(it->id);
    for (const auto& id : stale)
        erase_group(id);

    std::vector<std::pair<std::string, std::string>> stale_comms;
    for (auto it = begin_communities(); it != end(); ++it)
        if (is_stale(*it, cutoff))
            stale_comms.emplace_back(it->base_url(), it->room());
    for (const auto& [base, room] : stale_comms)
        erase_community(base, room);
}

std::tuple<seqno_t, std::vector<std::vector<std::byte>>, std::vector<std::string>>
ConvoInfoVolatile::push() {
    // Prune off any conversations with last_read timestamps more than PRUNE_HIGH ago (unless they
    // also have a `unread` flag set, in which case we keep them indefinitely).
    prune_stale();

    return ConfigBase::push();
}

void ConvoInfoVolatile::set(const convo::community& c) {
    auto info = community_field(c);
    data["o"][c.base_url()]["#"] = c.pubkey();
    set_base(c, info);
}

void ConvoInfoVolatile::set(const convo::group& c) {
    auto info = data["g"][session_id_to_bytes(c.id, "03")];
    set_base(c, info);
}

void ConvoInfoVolatile::set(const convo::legacy_group& c) {
    auto info = data["C"][session_id_to_bytes(c.id)];
    set_base(c, info);
}

void ConvoInfoVolatile::set(const convo::blinded_one_to_one& c) {
    std::string pubkey = session_id_to_bytes(c.blinded_session_id, c.legacy_blinding ? "15" : "25");

    auto info = data["b"][pubkey];
    set_base(c, info);

    set_nonzero_int(info["y"], c.legacy_blinding);

    set_pro(c, info);
}

template <typename Field>
static bool erase_impl(Field convo) {
    bool ret = convo.exists();
    convo.erase();
    return ret;
}

bool ConvoInfoVolatile::erase(const convo::one_to_one& c) {
    return erase_impl(data["1"][session_id_to_bytes(c.session_id)]);
}
bool ConvoInfoVolatile::erase(const convo::community& c) {
    bool gone = erase_impl(community_field(c));
    if (gone) {
        // If this was the last room on the server, also remove the server
        auto server_info = data["o"][c.base_url()];
        auto rooms = server_info["R"];
        if (auto* rd = rooms.dict(); !rd || rd->empty()) {
            rooms.erase();
            server_info.erase();
        }
    }
    return gone;
}
bool ConvoInfoVolatile::erase(const convo::group& c) {
    return erase_impl(data["g"][session_id_to_bytes(c.id, "03")]);
}
bool ConvoInfoVolatile::erase(const convo::legacy_group& c) {
    return erase_impl(data["C"][session_id_to_bytes(c.id)]);
}
bool ConvoInfoVolatile::erase(const convo::blinded_one_to_one& c) {
    std::string pubkey = session_id_to_bytes(c.blinded_session_id, c.legacy_blinding ? "15" : "25");

    return erase_impl(data["b"][pubkey]);
}

bool ConvoInfoVolatile::erase(const convo::any& c) {
    return std::visit([this](const auto& c) { return erase(c); }, c);
}
bool ConvoInfoVolatile::erase_1to1(std::string_view session_id) {
    return erase(convo::one_to_one{session_id});
}
bool ConvoInfoVolatile::erase_community(std::string_view base_url, std::string_view room) {
    return erase(convo::community{base_url, room});
}
bool ConvoInfoVolatile::erase_group(std::string_view id) {
    return erase(convo::group{id});
}
bool ConvoInfoVolatile::erase_legacy_group(std::string_view id) {
    return erase(convo::legacy_group{id});
}
bool ConvoInfoVolatile::erase_blinded_1to1(std::string_view blinded_session_id) {
    return erase(convo::blinded_one_to_one{blinded_session_id});
}

size_t ConvoInfoVolatile::size_1to1() const {
    if (auto* d = data["1"].dict())
        return d->size();
    return 0;
}

size_t ConvoInfoVolatile::size_communities() const {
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

size_t ConvoInfoVolatile::size_groups() const {
    if (auto* d = data["g"].dict())
        return d->size();
    return 0;
}

size_t ConvoInfoVolatile::size_legacy_groups() const {
    if (auto* d = data["C"].dict())
        return d->size();
    return 0;
}

size_t ConvoInfoVolatile::size_blinded_1to1() const {
    if (auto* d = data["b"].dict())
        return d->size();
    return 0;
}

size_t ConvoInfoVolatile::size() const {
    return size_1to1() + size_communities() + size_legacy_groups() + size_groups() +
           size_blinded_1to1();
}

ConvoInfoVolatile::iterator::iterator(
        const DictFieldRoot& data,
        bool oneto1,
        bool communities,
        bool groups,
        bool legacy_groups,
        bool blinded_1to1) {
    if (oneto1)
        if (auto* d = data["1"].dict()) {
            _it_11 = d->begin();
            _end_11 = d->end();
        }
    if (communities)
        if (auto* d = data["o"].dict())
            _it_comm.emplace(d->begin(), d->end());
    if (groups)
        if (auto* d = data["g"].dict()) {
            _it_group = d->begin();
            _end_group = d->end();
        }
    if (legacy_groups)
        if (auto* d = data["C"].dict()) {
            _it_lgroup = d->begin();
            _end_lgroup = d->end();
        }
    if (blinded_1to1)
        if (auto* d = data["b"].dict()) {
            _it_b11 = d->begin();
            _end_b11 = d->end();
        }
    _load_val();
}

class val_loader {
  public:
    template <typename ConvoType>
    static bool load(
            std::shared_ptr<convo::any>& val,
            std::optional<dict::const_iterator>& it,
            std::optional<dict::const_iterator>& end,
            char prefix,
            std::optional<char> legacy_prefix = std::nullopt) {
        while (it) {
            if (*it == *end) {
                it.reset();
                end.reset();
                return false;
            }

            auto& [k, v] = **it;

            if (k.size() == 33 && (k[0] == prefix || (legacy_prefix && k[0] == *legacy_prefix))) {
                if (auto* info_dict = std::get_if<dict>(&v)) {
                    val = std::make_shared<convo::any>(ConvoType{oxenc::to_hex(k)});
                    std::get<ConvoType>(*val).load(*info_dict);
                    return true;
                }
            }
            ++*it;
        }
        return false;
    }
};

/// Load _val from the current iterator position; if it is invalid, skip to the next key until we
/// find one that is valid (or hit the end).  We also span across four different iterators: we
/// exhaust, in order: _it_11, _it_group, _it_comm, _it_lgroup, _it_b11.
///
/// We *always* call this after incrementing the iterator (and after iterator initialization), and
/// this is responsible for making sure that _it_11, _it_group, etc. are only set to non-nullopt if
/// the respective sub-iterator is *not* at the end (and resetting them when we hit the end).  Thus,
/// after calling this, our "end" condition will be simply that all of the three iterators are
/// nullopt.
void ConvoInfoVolatile::iterator::_load_val() {
    if (val_loader::load<convo::one_to_one>(_val, _it_11, _end_11, 0x05))
        return;

    if (val_loader::load<convo::group>(_val, _it_group, _end_group, 0x03))
        return;

    if (_it_comm) {
        if (_it_comm->load<convo::community>(_val))
            return;
        else
            _it_comm.reset();
    }

    if (val_loader::load<convo::legacy_group>(_val, _it_lgroup, _end_lgroup, 0x05))
        return;

    if (val_loader::load<convo::blinded_one_to_one>(_val, _it_b11, _end_b11, 0x25, 0x15))
        return;
}

bool ConvoInfoVolatile::iterator::operator==(const iterator& other) const {
    return _it_11 == other._it_11 && _it_group == other._it_group && _it_comm == other._it_comm &&
           _it_lgroup == other._it_lgroup && _it_b11 == other._it_b11;
}

bool ConvoInfoVolatile::iterator::done() const {
    return !_it_11 && !_it_group && (!_it_comm || _it_comm->done()) && !_it_lgroup && !_it_b11;
}

ConvoInfoVolatile::iterator& ConvoInfoVolatile::iterator::operator++() {
    if (_it_11)
        ++*_it_11;
    else if (_it_group)
        ++*_it_group;
    else if (_it_comm && !_it_comm->done())
        _it_comm->advance();
    else if (_it_lgroup)
        ++*_it_lgroup;
    else {
        assert(_it_b11);
        ++*_it_b11;
    }
    _load_val();
    return *this;
}

}  // namespace session::config
