#pragma once

#include <oxenc/bt_producer.h>

#include <cassert>
#include <chrono>
#include <memory>
#include <string_view>
#include <type_traits>
#include <variant>

#include "../internal-util.hpp"
#include "session/clock.hpp"
#include "session/config/base.h"
#include "session/config/base.hpp"
#include "session/config/error.h"
#include "session/session_protocol.hpp"
#include "session/types.hpp"

namespace session {

inline constexpr std::string_view to_string(session::SessionIDPrefix prefix) {
    switch (prefix) {
        case session::SessionIDPrefix::unblinded: return "00"sv;
        case session::SessionIDPrefix::group: return "03"sv;
        case session::SessionIDPrefix::standard: return "05"sv;
        case session::SessionIDPrefix::community_blinded_legacy: return "15"sv;
        case session::SessionIDPrefix::community_blinded: return "25"sv;
        case session::SessionIDPrefix::version_blinded: return "07"sv;
    }

    return "05"sv;  // Fallback to standard, shouldn't occur
};

};  // namespace session

namespace session::config {

template <typename ConfigT, typename... Args>
[[nodiscard]] int c_wrapper_init_generic(config_object** conf, char* error, Args&&... args) {
    auto c = std::make_unique<internals<ConfigT>>();
    auto c_conf = std::make_unique<config_object>();

    try {
        c->config = std::make_unique<ConfigT>(std::forward<Args>(args)...);
    } catch (const std::exception& e) {
        if (error) {
            std::string msg = e.what();
            if (msg.size() > 255)
                msg.resize(255);
            std::memcpy(error, msg.c_str(), msg.size() + 1);
        }
        return SESSION_ERR_INVALID_DUMP;
    }

    c_conf->internals = c.release();
    c_conf->last_error = nullptr;
    *conf = c_conf.release();
    return SESSION_ERR_NONE;
}

template <typename ConfigT>
[[nodiscard]] int c_wrapper_init(
        config_object** conf,
        const unsigned char* ed25519_secretkey_bytes,
        const unsigned char* dumpstr,
        size_t dumplen,
        char* error) {
    assert(ed25519_secretkey_bytes);
    ed25519::PrivKeySpan ed25519_secretkey{ed25519_secretkey_bytes, 64};
    std::optional<std::span<const std::byte>> dump;
    if (dumpstr && dumplen)
        dump.emplace(reinterpret_cast<const std::byte*>(dumpstr), dumplen);
    return c_wrapper_init_generic<ConfigT>(conf, error, ed25519_secretkey, dump);
}

template <typename ConfigT>
[[nodiscard]] int c_group_wrapper_init(
        config_object** conf,
        const unsigned char* ed25519_pubkey_bytes,
        const unsigned char* ed25519_secretkey_bytes,
        const unsigned char* dump_bytes,
        size_t dumplen,
        char* error) {

    assert(ed25519_pubkey_bytes);

    std::span<const std::byte, 32> ed25519_pubkey{
            reinterpret_cast<const std::byte*>(ed25519_pubkey_bytes), 32};
    ed25519::OptionalPrivKeySpan ed25519_secretkey{
            ed25519_secretkey_bytes, ed25519_secretkey_bytes ? 64u : 0u};
    std::optional<std::span<const std::byte>> dump;
    if (dump_bytes && dumplen)
        dump.emplace(reinterpret_cast<const std::byte*>(dump_bytes), dumplen);

    return c_wrapper_init_generic<ConfigT>(conf, error, ed25519_pubkey, ed25519_secretkey, dump);
}

// Copies a container of std::strings into a self-contained malloc'ed config_string_list for
// returning to C code with the strings and pointers of the string list in the same malloced space,
// hanging off the end (so that everything, including string values, is freed by a single `free()`).
template <
        typename Container,
        typename = std::enable_if_t<std::is_same_v<typename Container::value_type, std::string>>>
config_string_list* make_string_list(Container vals) {
    // We malloc space for the config_string_list struct itself, plus the required number of string
    // pointers to store its strings, and the space to actually contain a copy of the string data.
    // When we're done, the malloced memory we grab is going to look like this:
    //
    // {config_string_list}
    // {pointer1}{pointer2}...
    // {string data 1\0}{string data 2\0}...
    //
    // where config_string_list.value points at the beginning of {pointer1}, and each pointerN
    // points at the beginning of the {string data N\0} c string.
    //
    // Since we malloc it all at once, when the user frees it, they also free the entire thing.
    size_t sz = sizeof(config_string_list) + vals.size() * sizeof(char*);
    // plus, for each string, the space to store it (including the null)
    for (auto& v : vals)
        sz += v.size() + 1;

    auto* ret = static_cast<config_string_list*>(std::malloc(sz));
    ret->len = vals.size();

    static_assert(alignof(config_string_list) >= alignof(char*));

    // value points at the space immediately after the struct itself, which is the first element in
    // the array of c string pointers.
    ret->value = reinterpret_cast<char**>(ret + 1);
    char** next_ptr = ret->value;
    char* next_str = reinterpret_cast<char*>(next_ptr + ret->len);

    for (const auto& v : vals) {
        *(next_ptr++) = next_str;
        std::memcpy(next_str, v.c_str(), v.size() + 1);
        next_str += v.size() + 1;
    }

    return ret;
}

// Throws std::invalid_argument if session_id doesn't look valid.  Can optionally be passed a prefix
// byte for id's that aren't starting with 0x05 (e.g. 0x03 for non-legacy group ids).
void check_session_id(std::string_view session_id, std::string_view prefix = "05");

// Throws std::invalid_argument if id doesn't look valid.
SessionIDPrefix get_session_id_prefix(std::string_view id);

// Checks the session_id (throwing if invalid) then returns it as bytes
std::string session_id_to_bytes(std::string_view session_id, std::string_view prefix = "05");

// Checks the session_id (throwing if invalid) then returns it as bytes, omitting the 05 (or
// whatever) prefix, which is a pubkey (x25519 for 05 session_ids, ed25519 for other prefixes).
std::array<std::byte, 32> session_id_pk(
        std::string_view session_id, std::string_view prefix = "05");

// Validates a community pubkey; we accept it in hex, base32z, or base64 (padded or unpadded).
// Throws std::invalid_argument if invalid.
void check_encoded_pubkey(std::string_view pk);

// Takes a 32-byte pubkey value encoded as hex, base32z, or base64 and returns the decoded 32 bytes.
// Throws if invalid.
std::vector<std::byte> decode_pubkey(std::string_view pk);

// Modifies a string to be (ascii) lowercase.
void make_lc(std::string& s);

// Digs into a config `dict` to get out a config::set; nullptr if not there (or not set)
const config::set* maybe_set(const session::config::dict& d, const char* key);

// Digs into a config `dict` to get out an int64_t; nullopt if not there (or not int)
std::optional<int64_t> maybe_int(const session::config::dict& d, const char* key);

// Digs into a config `dict` to get out an int64_t; returns 0 if the value is not there or not an
// int.  Equivalent to `maybe_int(d, key).value_or(0)`.
int64_t int_or_0(const session::config::dict& d, const char* key);

// Reads a stored unix timestamp (seconds) out of a config `dict` (or the field a proxy refers to);
// nullopt if not there (or not int).
//
// Every stored seconds timestamp goes through `to_sys_seconds`'s magnitude guess, because older
// clients sometimes wrote milliseconds or microseconds into these fields and the value still has to
// mean the right time.  Reading never rewrites the stored value: a config must serialize the same
// way after loading as before, so a damaged value is only replaced when the field is next set.
std::optional<std::chrono::sys_seconds> maybe_ts(const session::config::dict& d, const char* key);
std::optional<std::chrono::sys_seconds> maybe_ts(const ConfigBase::DictFieldProxy& field);

// As maybe_ts, but returns the epoch if the value is absent or not positive: the epoch is what
// fields stored with `set_ts` use for "not set", since `set_ts` drops a value <= 0.
std::chrono::sys_seconds ts_or_epoch(const session::config::dict& d, const char* key);
std::chrono::sys_seconds ts_or_epoch(const ConfigBase::DictFieldProxy& field);

// Digs into a config `dict` to get out a string; nullopt if not there (or not string)
std::optional<std::string> maybe_string(const session::config::dict& d, const char* key);

// A feature flag enum (ProProfileFlags/ProMessageFlags) is stored in a config as the *set of bit
// positions* that are set (e.g. the flags 0b101 are stored as the set {0, 2}) rather than as a
// single packed integer, so that the CRDT merges concurrent per-flag changes as a set union instead
// of clobbering the whole value. These two helpers convert between that stored set and the enum.

// Converts a config set of bit positions into flags of type `E`. Set elements that aren't int64s or
// fall outside [0, 64) are ignored; an empty or absent set yields no flags.
template <session::detail::ProFlags E>
E to_flags(const session::config::set& positions) {
    uint64_t mask = 0;
    for (const auto& v : positions)
        if (auto* pos = std::get_if<int64_t>(&v); pos && *pos >= 0 && *pos < 64)
            mask |= 1ULL << *pos;
    return static_cast<E>(mask);
}

// Inverse of to_flags(): writes `f` into `field` as the set of its set bit positions (inserting the
// position of each set flag, erasing that of each unset one).
template <session::detail::ProFlags E>
void set_flags(ConfigBase::DictFieldProxy&& field, E f) {
    auto mask = static_cast<uint64_t>(f);
    for (int64_t pos = 0; pos < 64; pos++) {
        if (mask & (1ULL << pos))
            field.set_insert(pos);
        else
            field.set_erase(pos);
    }
}

// Digs into a config `dict` to get out a string; ""s if not there (or not string)
std::string string_or_empty(const session::config::dict& d, const char* key);

// Digs into a config `dict` to get out a string view; nullopt if not there (or not string).  The
// string view is only valid as long as the dict stays unchanged.
std::optional<std::string_view> maybe_sv(const session::config::dict& d, const char* key);

// Digs into a config `dict` to get out a string view; ""sv if not there (or not string).  The
// string view is only valid as long as the dict stays unchanged.
std::string_view sv_or_empty(const session::config::dict& d, const char* key);

// Digs into a config `dict` to get out a std::span<const std::byte>; nullopt if not there (or
// not string)
std::optional<std::span<const std::byte>> maybe_span(
        const session::config::dict& d, const char* key);

// Digs into a config `dict` to get out a std::vector<std::byte>; nullopt if not there (or not
// string)
std::optional<std::vector<std::byte>> maybe_vector(const session::config::dict& d, const char* key);

/// Sets a value to 1 if true, removes it if false.
void set_flag(ConfigBase::DictFieldProxy&& field, bool val);

/// Sets a string value if non-empty, clears it if empty.
void set_nonempty_str(ConfigBase::DictFieldProxy&& field, std::string val);
void set_nonempty_str(ConfigBase::DictFieldProxy&& field, std::string_view val);

/// Sets an integer value, if non-zero; removes it if 0.
void set_nonzero_int(ConfigBase::DictFieldProxy&& field, int64_t val);

/// Sets an integer value, if positive; removes it if <= 0.
void set_positive_int(ConfigBase::DictFieldProxy&& field, int64_t val);

/// Sets a unix timestamp as an integer, if positive; removes it if <= 0.
inline void set_ts(ConfigBase::DictFieldProxy&& field, std::chrono::sys_seconds val) {
    set_positive_int(std::move(field), epoch_seconds(val));
}

/// Sets a pair of values if the given condition is satisfied, clears both values otherwise.
template <typename Condition, typename T1, typename T2>
void set_pair_if(
        Condition&& condition,
        ConfigBase::DictFieldProxy&& f1,
        T1&& v1,
        ConfigBase::DictFieldProxy&& f2,
        T2&& v2) {
    if (condition) {
        f1 = std::forward<T1>(v1);
        f2 = std::forward<T2>(v2);
    } else {
        f1.erase();
        f2.erase();
    }
}

oxenc::bt_dict::iterator append_unknown(
        oxenc::bt_dict_producer& out,
        oxenc::bt_dict::iterator it,
        oxenc::bt_dict::iterator end,
        std::string_view until);

/// Extracts and unknown keys in the top-level dict into `unknown` that have keys (strictly)
/// between previous and until.
void load_unknowns(
        oxenc::bt_dict& unknown,
        oxenc::bt_dict_consumer& in,
        std::string_view previous,
        std::string_view until);
template <typename T = ConfigBase, std::enable_if_t<std::is_base_of_v<ConfigBase, T>, int> = 0>
inline internals<T>& unbox(config_object* conf) {
    return *static_cast<internals<T>*>(conf->internals);
}
template <typename T = ConfigBase, std::enable_if_t<std::is_base_of_v<ConfigBase, T>, int> = 0>
inline const internals<T>& unbox(const config_object* conf) {
    return *static_cast<const internals<T>*>(conf->internals);
}

// Wraps a lambda and, if an exception is thrown, sets an error message in the config_object's
// error buffer and updates the last_error pointer.
template <std::invocable Call>
decltype(auto) wrap_exceptions(config_object* conf, Call&& f) {
    using Ret = std::invoke_result_t<Call>;

    try {
        conf->last_error = nullptr;
        return std::invoke(std::forward<Call>(f));
    } catch (const std::exception& e) {
        session::copy_c_str(conf->_error_buf, e.what());
        conf->last_error = conf->_error_buf;
    }
    if constexpr (std::is_pointer_v<Ret>)
        return static_cast<Ret>(nullptr);
    else
        static_assert(std::is_void_v<Ret>, "Don't know how to return an error value!");
}

// Same as above but accepts callbacks with value returns on errors
template <std::invocable Call, typename Ret>
Ret wrap_exceptions(config_object* conf, Call&& f, Ret error_return) {
    try {
        conf->last_error = nullptr;
        return std::invoke(std::forward<Call>(f));
    } catch (const std::exception& e) {
        session::copy_c_str(conf->_error_buf, e.what());
        conf->last_error = conf->_error_buf;
    }
    return error_return;
}

}  // namespace session::config

namespace fmt {

template <>
struct formatter<session::SessionIDPrefix, char> : formatter<std::string_view> {
    auto format(const session::SessionIDPrefix& val, fmt::format_context& ctx) const {
        return formatter<std::string_view>::format(to_string(val), ctx);
    }
};

}  // namespace fmt
