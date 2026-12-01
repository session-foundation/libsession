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
#include "session/config/base.hpp"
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
}  // namespace session::config

namespace fmt {

template <>
struct formatter<session::SessionIDPrefix, char> : formatter<std::string_view> {
    auto format(const session::SessionIDPrefix& val, fmt::format_context& ctx) const {
        return formatter<std::string_view>::format(to_string(val), ctx);
    }
};

}  // namespace fmt
