#include "session/config/groups/info.hpp"

#include <oxenc/bt_producer.h>
#include <oxenc/bt_serialize.h>
#include <oxenc/hex.h>
#include <sodium/crypto_generichash_blake2b.h>
#include <sodium/crypto_sign_ed25519.h>

#include <variant>

#include "../../pro_message.hpp"
#include "../internal.hpp"
#include "session/config/error.h"
#include "session/config/groups/info.h"
#include "session/export.h"
#include "session/types.hpp"
#include "session/util.hpp"

using namespace std::literals;

namespace session::config::groups {

Info::Info(
        std::span<const unsigned char> ed25519_pubkey,
        std::optional<std::span<const unsigned char>> ed25519_secretkey,
        std::optional<std::span<const unsigned char>> dumped) :
        id{"03" + oxenc::to_hex(ed25519_pubkey.begin(), ed25519_pubkey.end())} {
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
                reinterpret_cast<const unsigned char*>(key->data()),
                reinterpret_cast<const unsigned char*>(key->data()) + 32);
    return pic;
}

void Info::set_profile_pic(std::string_view url, std::span<const unsigned char> key) {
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

void Info::set_created(int64_t timestamp) {
    set_positive_int(data["c"], to_epoch_seconds(timestamp));
}

std::optional<int64_t> Info::get_created() const {
    if (auto* ts = data["c"].integer())
        return to_epoch_seconds(*ts);
    return std::nullopt;
}

void Info::set_delete_before(int64_t timestamp) {
    set_positive_int(data["d"], to_epoch_seconds(timestamp));
}

std::optional<int64_t> Info::get_delete_before() const {
    if (auto* ts = data["d"].integer())
        return to_epoch_seconds(*ts);
    return std::nullopt;
}

void Info::set_delete_attach_before(int64_t timestamp) {
    set_positive_int(data["D"], to_epoch_seconds(timestamp));
}

std::optional<int64_t> Info::get_delete_attach_before() const {
    if (auto* ts = data["D"].integer())
        return to_epoch_seconds(*ts);
    return std::nullopt;
}

void Info::destroy_group() {
    set_flag(data["!"], true);
}

bool Info::is_destroyed() const {
    if (auto* ts = data["!"].integer(); ts && *ts > 0)
        return true;
    return false;
}

std::vector<unsigned char> admin_pro_proof::group_binding_message(
        std::span<const unsigned char> group_ed25519_pubkey, std::string_view admin_session_id) {
    if (group_ed25519_pubkey.size() != crypto_sign_ed25519_PUBLICKEYBYTES)
        throw std::invalid_argument{"Invalid group pubkey: expected 32 bytes"};
    auto sid = session_id_to_bytes(admin_session_id);
    return pro::signed_message(
            PRO_GROUP_ADMIN_DOMAIN, group_ed25519_pubkey, to_span<unsigned char>(sid));
}

bool admin_pro_proof::verify(
        std::span<const unsigned char> group_ed25519_pubkey,
        std::span<const unsigned char> backend_pubkey) const {
    return proof.verify_signature(backend_pubkey) &&
           proof.verify_message(group_sig, group_binding_message(group_ed25519_pubkey, session_id));
}

namespace {

    std::optional<admin_pro_proof> parse_admin_pro_proof(
            std::string session_id, const std::string& encoded) {
        try {
            admin_pro_proof result{std::move(session_id)};
            // Keys must be consumed in sorted order: b, e, g, k, s.
            oxenc::bt_dict_consumer d{encoded};
            auto group_sig = d.require_span<unsigned char, 64>("b");
            auto expiry = d.require<int64_t>("e");
            auto tag = d.require_span<unsigned char, 32>("g");
            auto rotating_pk = d.require_span<unsigned char, 32>("k");
            auto sig = d.require_span<unsigned char, 64>("s");
            std::copy(group_sig.begin(), group_sig.end(), result.group_sig.begin());
            result.proof.expiry_at = std::chrono::sys_seconds{std::chrono::seconds{expiry}};
            std::copy(tag.begin(), tag.end(), result.proof.revocation_tag.begin());
            std::copy(rotating_pk.begin(), rotating_pk.end(), result.proof.rotating_pubkey.begin());
            std::copy(sig.begin(), sig.end(), result.proof.sig.begin());
            return result;
        } catch (const std::exception&) {
            return std::nullopt;
        }
    }

}  // namespace

void Info::set_admin_pro_proof(
        std::string_view admin_session_id,
        const ProProof& proof,
        std::span<const unsigned char> rotating_privkey) {
    if (rotating_privkey.size() != crypto_sign_ed25519_SECRETKEYBYTES)
        throw std::invalid_argument{"Invalid rotating private key: expected 64 bytes"};
    // A libsodium Ed25519 secret key holds the seed followed by the public key.
    if (!std::equal(
                proof.rotating_pubkey.begin(),
                proof.rotating_pubkey.end(),
                rotating_privkey.begin() + 32))
        throw std::invalid_argument{
                "Invalid rotating private key: it is not the key for the proof's rotating pubkey"};

    std::array<unsigned char, 32> group_pk;
    oxenc::from_hex(id.begin() + 2, id.end(), group_pk.begin());
    auto msg = admin_pro_proof::group_binding_message(group_pk, admin_session_id);
    array_uc64 group_sig;
    crypto_sign_ed25519_detached(
            group_sig.data(), nullptr, msg.data(), msg.size(), rotating_privkey.data());

    oxenc::bt_dict_producer d;
    // bt dict keys must be appended in sorted order: b, e, g, k, s.
    d.append("b", group_sig);
    d.append("e", epoch_seconds(proof.expiry_at));
    d.append("g", proof.revocation_tag);
    d.append("k", proof.rotating_pubkey);
    d.append("s", proof.sig);
    data["P"][session_id_to_bytes(admin_session_id)] = std::string{d.view()};
}

bool Info::erase_admin_pro_proof(std::string_view admin_session_id) {
    auto entry = data["P"][session_id_to_bytes(admin_session_id)];
    if (!entry.exists())
        return false;
    entry.erase();
    return true;
}

std::optional<admin_pro_proof> Info::get_admin_pro_proof(std::string_view admin_session_id) const {
    if (auto* encoded = data["P"][session_id_to_bytes(admin_session_id)].string())
        return parse_admin_pro_proof(std::string{admin_session_id}, *encoded);
    return std::nullopt;
}

std::vector<admin_pro_proof> Info::admin_pro_proofs() const {
    std::vector<admin_pro_proof> result;
    auto* proofs = data["P"].dict();
    if (!proofs)
        return result;
    for (const auto& [key, value] : *proofs) {
        auto* sc = std::get_if<scalar>(&unwrap(value));
        auto* encoded = sc ? std::get_if<std::string>(sc) : nullptr;
        if (key.size() != 33 || key[0] != 0x05 || !encoded)
            continue;
        if (auto entry = parse_admin_pro_proof(oxenc::to_hex(key), *encoded))
            result.push_back(*std::move(entry));
    }
    return result;
}

}  // namespace session::config::groups

using namespace session;
using namespace session::config;

LIBSESSION_C_API const size_t GROUP_INFO_NAME_MAX_LENGTH = groups::Info::NAME_MAX_LENGTH;
LIBSESSION_C_API const size_t GROUP_INFO_DESCRIPTION_MAX_LENGTH =
        groups::Info::DESCRIPTION_MAX_LENGTH;

LIBSESSION_C_API int groups_info_init(
        config_object** conf,
        const unsigned char* ed25519_pubkey,
        const unsigned char* ed25519_secretkey,
        const unsigned char* dump,
        size_t dumplen,
        char* error) {
    return c_group_wrapper_init<groups::Info>(
            conf, ed25519_pubkey, ed25519_secretkey, dump, dumplen, error);
}

/// API: groups_info/groups_info_get_name
///
/// Returns a pointer to the currently-set name (null-terminated), or NULL if there is no name at
/// all.  Should be copied right away as the pointer may not remain valid beyond other API calls.
///
/// Inputs:
/// - `conf` -- [in] Pointer to the config object
///
/// Outputs:
/// - `char*` -- Pointer to the currently-set name as a null-terminated string, or NULL if there is
/// no name
LIBSESSION_C_API const char* groups_info_get_name(const config_object* conf) {
    if (auto s = unbox<groups::Info>(conf)->get_name())
        return s->data();
    return nullptr;
}

/// API: groups_info/groups_info_set_name
///
/// Sets the group's name to the null-terminated C string.  Returns 0 on success, non-zero on
/// error (and sets the config_object's error string).
///
/// Inputs:
/// - `conf` -- [in] Pointer to the config object
/// - `name` -- [in] Pointer to the name as a null-terminated C string
///
/// Outputs:
/// - `int` -- Returns 0 on success, non-zero on error
LIBSESSION_C_API int groups_info_set_name(config_object* conf, const char* name) {
    return wrap_exceptions(
            conf,
            [&] {
                unbox<groups::Info>(conf)->set_name(name);
                return 0;
            },
            static_cast<int>(SESSION_ERR_BAD_VALUE));
}

/// API: groups_info/groups_info_get_description
///
/// Returns a pointer to the currently-set description (null-terminated), or NULL if there is
/// no description at all.  Should be copied right away as the pointer may not remain valid
/// beyond other API calls.
///
/// Inputs:
/// - `conf` -- [in] Pointer to the config object
///
/// Outputs:
/// - `char*` -- Pointer to the currently-set description as a null-terminated string, or NULL
/// if there is no description
LIBSESSION_C_API const char* groups_info_get_description(const config_object* conf) {
    if (auto s = unbox<groups::Info>(conf)->get_description())
        return s->data();
    return nullptr;
}

/// API: groups_info/groups_info_set_description
///
/// Sets the group's description to the null-terminated C string.  Returns 0 on success, non-zero on
/// error (and sets the config_object's error string).
///
/// Inputs:
/// - `conf` -- [in] Pointer to the config object
/// - `description` -- [in] Pointer to the description as a null-terminated C string
///
/// Outputs:
/// - `int` -- Returns 0 on success, non-zero on error
LIBSESSION_C_API int groups_info_set_description(config_object* conf, const char* description) {
    return wrap_exceptions(
            conf,
            [&] {
                unbox<groups::Info>(conf)->set_description(description);
                return 0;
            },
            static_cast<int>(SESSION_ERR_BAD_VALUE));
}

/// API: groups_info/groups_info_get_pic
///
/// Obtains the current profile pic.  The pointers in the returned struct will be NULL if a profile
/// pic is not currently set, and otherwise should be copied right away (they will not be valid
/// beyond other API calls on this config object).
///
/// Inputs:
/// - `conf` -- [in] Pointer to the config object
///
/// Outputs:
/// - `user_profile_pic` -- Pointer to the currently-set profile pic (despite the "user_profile" in
///   the struct name, this is the group's profile pic).
LIBSESSION_C_API user_profile_pic groups_info_get_pic(const config_object* conf) {
    user_profile_pic p;
    if (auto pic = unbox<groups::Info>(conf)->get_profile_pic()) {
        copy_c_str(p.url, pic.url);
        std::memcpy(p.key, pic.key.data(), 32);
    } else {
        p.url[0] = 0;
    }
    return p;
}

/// API: groups_info/groups_info_set_pic
///
/// Sets a user profile
///
/// Inputs:
/// - `conf` -- [in] Pointer to the config object
/// - `pic` -- [in] Pointer to the pic
///
/// Outputs:
/// - `int` -- Returns 0 on success, non-zero on error
LIBSESSION_C_API int groups_info_set_pic(config_object* conf, user_profile_pic pic) {
    std::string_view url{pic.url};
    std::span<const unsigned char> key;
    if (!url.empty())
        key = {pic.key, 32};

    return wrap_exceptions(
            conf,
            [&] {
                unbox<groups::Info>(conf)->set_profile_pic(url, key);
                return 0;
            },
            static_cast<int>(SESSION_ERR_BAD_VALUE));
}

/// API: groups_info/groups_info_get_expiry_timer
///
/// Gets the group's message expiry timer (seconds).  Returns 0 if not set.
///
/// Inputs:
/// - `conf` -- [in] Pointer to the config object
///
/// Outputs:
/// - `int` -- Returns the expiry timer in seconds. Returns 0 if not set
LIBSESSION_C_API int groups_info_get_expiry_timer(const config_object* conf) {
    if (auto t = unbox<groups::Info>(conf)->get_expiry_timer(); t && *t > 0s)
        return t->count();
    return 0;
}

/// API: groups_info/groups_info_set_expiry_timer
///
/// Sets the group's message expiry timer (seconds).  Setting 0 (or negative) will clear the current
/// timer.
///
/// Inputs:
/// - `conf` -- [in] Pointer to the config object
/// - `expiry` -- [in] Integer of the expiry timer in seconds
LIBSESSION_C_API void groups_info_set_expiry_timer(config_object* conf, int expiry) {
    unbox<groups::Info>(conf)->set_expiry_timer(std::max(0, expiry) * 1s);
}

/// API: groups_info/groups_info_get_created
///
/// Returns the timestamp (unix time, in seconds) when the group was created.  Returns 0 if unset.
///
/// Inputs:
/// - `conf` -- [in] Pointer to the config object
///
/// Outputs:
/// - `int64_t` -- Unix timestamp when the group was created (if set by an admin).
LIBSESSION_C_API int64_t groups_info_get_created(const config_object* conf) {
    return unbox<groups::Info>(conf)->get_created().value_or(0);
}

/// API: groups_info/groups_info_set_created
///
/// Sets the creation time (unix timestamp, in seconds) when the group was created.  Setting 0
/// clears the value.
///
/// Inputs:
/// - `conf` -- [in] Pointer to the config object
/// - `ts` -- [in] the unix timestamp, or 0 to clear a current value.
LIBSESSION_C_API void groups_info_set_created(config_object* conf, int64_t ts) {
    unbox<groups::Info>(conf)->set_created(std::max<int64_t>(0, ts));
}

/// API: groups_info/groups_info_get_delete_before
///
/// Returns the delete-before timestamp (unix time, in seconds); clients should deleted all messages
/// from the group with timestamps earlier than this value, if set.
///
/// Inputs:
/// - `conf` -- [in] Pointer to the config object
///
/// Outputs:
/// - `int64_t` -- Unix timestamp before which messages should be deleted.  Returns 0 if not set.
LIBSESSION_C_API int64_t groups_info_get_delete_before(const config_object* conf) {
    return unbox<groups::Info>(conf)->get_delete_before().value_or(0);
}

/// API: groups_info/groups_info_set_delete_before
///
/// Sets the delete-before time (unix timestamp, in seconds) before which messages should be delete.
/// Setting 0 clears the value.
///
/// Inputs:
/// - `conf` -- [in] Pointer to the config object
/// - `ts` -- [in] the unix timestamp, or 0 to clear a current value.
LIBSESSION_C_API void groups_info_set_delete_before(config_object* conf, int64_t ts) {
    unbox<groups::Info>(conf)->set_delete_before(std::max<int64_t>(0, ts));
}

/// API: groups_info/groups_info_get_attach_delete_before
///
/// Returns the delete-before timestamp (unix time, in seconds) for attachments; clients should drop
/// all attachments from messages from the group with timestamps earlier than this value, if set.
///
/// Inputs:
/// - `conf` -- [in] Pointer to the config object
///
/// Outputs:
/// - `int64_t` -- Unix timestamp before which messages should be deleted.  Returns 0 if not set.
LIBSESSION_C_API int64_t groups_info_get_attach_delete_before(const config_object* conf) {
    return unbox<groups::Info>(conf)->get_delete_attach_before().value_or(0);
}

/// API: groups_info/groups_info_set_attach_delete_before
///
/// Sets the delete-before time (unix timestamp, in seconds) for attachments; attachments should be
/// dropped from messages older than this value.  Setting 0 clears the value.
///
/// Inputs:
/// - `conf` -- [in] Pointer to the config object
/// - `ts` -- [in] the unix timestamp, or 0 to clear a current value.
LIBSESSION_C_API void groups_info_set_attach_delete_before(config_object* conf, int64_t ts) {
    unbox<groups::Info>(conf)->set_delete_attach_before(std::max<int64_t>(0, ts));
}

/// API: groups_info/groups_info_is_destroyed(const config_object* conf);
///
/// Returns true if this group has been marked destroyed by an admin, which indicates to a receiving
/// client that they should destroy it locally.
///
/// Inputs:
/// - `conf` -- [in] Pointer to the config object
///
/// Outputs:
/// - `true` if the group has been nuked, `false` otherwise.
LIBSESSION_C_API bool groups_info_is_destroyed(const config_object* conf) {
    return unbox<groups::Info>(conf)->is_destroyed();
}

/// API: groups_info/groups_info_destroy_group(const config_object* conf);
///
/// Nukes a group from orbit.  This is permanent (i.e. there is no removing this setting once set).
///
/// Inputs:
/// - `conf` -- [in] Pointer to the config object
LIBSESSION_C_API void groups_info_destroy_group(config_object* conf) {
    unbox<groups::Info>(conf)->destroy_group();
}

LIBSESSION_C_API bool groups_info_set_admin_pro_proof(
        config_object* conf,
        const char* admin_session_id,
        const session_protocol_pro_proof* proof,
        const unsigned char* rotating_privkey) {
    return wrap_exceptions(
            conf,
            [&] {
                ProProof p;
                std::memcpy(p.revocation_tag.data(), proof->revocation_tag.data, 32);
                std::memcpy(p.rotating_pubkey.data(), proof->rotating_pubkey.data, 32);
                p.expiry_at = std::chrono::sys_seconds{std::chrono::seconds{proof->expiry_ts}};
                std::memcpy(p.sig.data(), proof->sig.data, 64);
                unbox<groups::Info>(conf)->set_admin_pro_proof(
                        admin_session_id, p, {rotating_privkey, 64});
                return true;
            },
            false);
}

LIBSESSION_C_API bool groups_info_erase_admin_pro_proof(
        config_object* conf, const char* admin_session_id) {
    return wrap_exceptions(
            conf,
            [&] { return unbox<groups::Info>(conf)->erase_admin_pro_proof(admin_session_id); },
            false);
}

LIBSESSION_C_API bool groups_info_get_admin_pro_proof(
        const config_object* conf, const char* admin_session_id, groups_info_admin_pro_proof* out) {
    try {
        auto entry = unbox<groups::Info>(conf)->get_admin_pro_proof(admin_session_id);
        if (!entry)
            return false;
        copy_c_str(out->session_id, entry->session_id);
        std::memcpy(out->proof.revocation_tag.data, entry->proof.revocation_tag.data(), 32);
        std::memcpy(out->proof.rotating_pubkey.data, entry->proof.rotating_pubkey.data(), 32);
        out->proof.expiry_ts = epoch_seconds(entry->proof.expiry_at);
        std::memcpy(out->proof.sig.data, entry->proof.sig.data(), 64);
        std::memcpy(out->group_sig.data, entry->group_sig.data(), 64);
        return true;
    } catch (const std::exception&) {
        return false;
    }
}
