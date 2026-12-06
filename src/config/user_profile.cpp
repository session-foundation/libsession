#include "session/config/user_profile.hpp"

#include <oxenc/bt_serialize.h>
#include <sodium/crypto_sign_ed25519.h>

#include <bit>

#include "internal.hpp"
#include "session/config/contacts.hpp"
#include "session/config/pro.hpp"
#include "session/types.hpp"

using namespace session::config;

namespace {

// What `B` says, or nothing when it is absent or not two integers.
struct ReuploadSource {
    int64_t t;
    int64_t T;
};

std::optional<ReuploadSource> reupload_source(std::string_view b) {
    if (b.empty())
        return std::nullopt;
    try {
        oxenc::bt_list_consumer in{b};
        ReuploadSource src;
        src.t = in.consume_integer<int64_t>();
        src.T = in.consume_integer<int64_t>();
        if (!in.is_finished())
            return std::nullopt;
        return src;
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

std::string encode_reupload_source(int64_t t, int64_t T) {
    return oxenc::bt_serialize(std::vector<int64_t>{t, T});
}

}  // namespace

UserProfile::UserProfile(
        const ed25519::PrivKeySpan& ed25519_secretkey,
        std::optional<std::span<const std::byte>> dumped) {
    init(dumped, std::nullopt, std::nullopt);
    load_key(ed25519_secretkey);
}

bool UserProfile::primary_profile_is_newer() const {
    return ts_or_epoch(data["t"]) >= ts_or_epoch(data["T"]);
}

bool UserProfile::reupload_current() const {
    if (primary_profile_is_newer())
        return false;
    auto src = reupload_source(data["B"].string_view_or(""));
    return !(src && src->T == data["T"].integer_or(0) && src->t != data["t"].integer_or(0));
}

void UserProfile::stamp_profile_updated() {
    auto now = epoch_seconds(clock_now_s());
    if (!reupload_current()) {
        // Also settles a re-upload of a replaced picture: `t` is now the newer for everyone.
        data["t"] = now;
        return;
    }
    auto src = reupload_source(data["B"].string_view_or(""));
    bool describes = src && src->T == data["T"].integer_or(0);
    data["T"] = now;
    if (describes)
        data["B"] = encode_reupload_source(src->t, now);
}

bool UserProfile::settle_profile_pic() {
    if (primary_profile_is_newer() || reupload_current())
        return false;
    data["t"] = epoch_seconds(clock_now_s());
    return true;
}

std::optional<std::string_view> UserProfile::get_name() const {
    if (auto* s = data["n"].string(); s && !s->empty())
        return *s;
    return std::nullopt;
}

void UserProfile::set_name(std::string_view new_name) {
    if (new_name.size() > contact_info::MAX_NAME_LENGTH)
        throw std::invalid_argument{"Invalid profile name: exceeds maximum length"};

    auto current_name = get_name();
    if (current_name && *current_name == new_name)
        return;

    set_nonempty_str(data["n"], new_name);

    stamp_profile_updated();
}
void UserProfile::set_name_truncated(std::string new_name) {
    set_name(utf8_truncate(std::move(new_name), contact_info::MAX_NAME_LENGTH));
}

profile_pic UserProfile::get_profile_pic() const {
    profile_pic pic{};

    const bool use_primary_keys = !reupload_current();
    const auto url_key = (use_primary_keys ? "p" : "P");
    const auto key_key = (use_primary_keys ? "q" : "Q");

    if (auto* url = data[url_key].string(); url && !url->empty())
        pic.url = *url;
    if (auto* key = data[key_key].string(); key && key->size() == 32)
        pic.key.assign(
                reinterpret_cast<const std::byte*>(key->data()),
                reinterpret_cast<const std::byte*>(key->data()) + 32);
    return pic;
}

void UserProfile::set_profile_pic(std::string_view url, std::span<const std::byte> key) {
    auto current_url = data["p"].string_view_or("");
    auto current_key_str = data["q"].string_view_or("");
    std::string_view new_key_str{reinterpret_cast<const char*>(key.data()), key.size()};
    bool changed = (current_url != url) || (current_key_str != new_key_str);

    if (!changed)
        return;

    set_pair_if(!url.empty() && key.size() == 32, data["p"], url, data["q"], key);

    // If the profile was removed then we should remove the "reupload" version as well
    if (url.empty() || key.size() != 32)
        set_reupload_profile_pic({});

    data["t"] = clock_now_s();
}

void UserProfile::set_profile_pic(profile_pic pic) {
    set_profile_pic(pic.url, pic.key);
}

void UserProfile::set_reupload_profile_pic(std::string_view url, std::span<const std::byte> key) {
    auto current_url = data["P"].string_view_or("");
    auto current_key_str = data["Q"].string_view_or("");
    std::string_view new_key_str{reinterpret_cast<const char*>(key.data()), key.size()};
    bool changed = (current_url != url) || (current_key_str != new_key_str);

    if (!changed)
        return;

    bool set = !url.empty() && key.size() == 32;
    set_pair_if(set, data["P"], url, data["Q"], key);
    auto now = epoch_seconds(clock_now_s());
    data["T"] = now;
    if (set)
        data["B"] = encode_reupload_source(data["t"].integer_or(0), now);
    else
        data["B"].erase();
}

void UserProfile::set_reupload_profile_pic(profile_pic pic) {
    set_reupload_profile_pic(pic.url, pic.key);
}

void UserProfile::set_nts_priority(int priority) {
    set_nonzero_int(data["+"], priority);
}

int UserProfile::get_nts_priority() const {
    return data["+"].integer_or(0);
}

void UserProfile::set_nts_expiry(std::chrono::seconds expiry) {
    set_positive_int(data["e"], expiry.count());
}

std::optional<std::chrono::seconds> UserProfile::get_nts_expiry() const {
    if (auto* e = data["e"].integer(); e && *e > 0)
        return std::chrono::seconds{*e};
    return std::nullopt;
}

void UserProfile::set_nts_delete_before(std::chrono::sys_seconds before) {
    set_ts(data["d"], before);

    // Deleting the messages takes their attachments with them, so an attachment instruction at or
    // before this point no longer says anything and is cleared rather than left to linger.
    if (get_nts_delete_attach_before() <= before)
        set_ts(data["D"], std::chrono::sys_seconds{});
}

std::chrono::sys_seconds UserProfile::get_nts_delete_before() const {
    return ts_or_epoch(data["d"]);
}

void UserProfile::set_nts_delete_attach_before(std::chrono::sys_seconds before) {
    // The same redundancy from the other side: an attachment instruction already covered by the
    // message one adds nothing, so it is not recorded.
    set_ts(data["D"], before <= get_nts_delete_before() ? std::chrono::sys_seconds{} : before);
}

std::chrono::sys_seconds UserProfile::get_nts_delete_attach_before() const {
    return ts_or_epoch(data["D"]);
}

void UserProfile::set_blinded_msgreqs(std::optional<bool> value) {
    std::optional<bool> current_value;
    if (data["M"].exists())
        current_value = static_cast<bool>(data["M"].integer_or(0));

    if (current_value == value)
        return;

    if (!value)
        data["M"].erase();
    else
        data["M"] = static_cast<int>(*value);

    stamp_profile_updated();
}

std::optional<bool> UserProfile::get_blinded_msgreqs() const {
    if (auto* M = data["M"].integer())
        return static_cast<bool>(*M);
    return std::nullopt;
}

// `x` is inverted -- it means *do not* notify -- so that the default is an absent key rather than a
// value in every push.
bool UserProfile::get_notify_media_saved() const {
    return data["x"].integer_or(0) == 0;
}

void UserProfile::set_notify_media_saved(bool notify) {
    set_flag(data["x"], !notify);
}

std::chrono::sys_seconds UserProfile::get_profile_updated() const {
    if (auto t = maybe_ts(data["t"])) {
        if (auto T = maybe_ts(data["T"]); T && *T > *t)
            return *T;
        return *t;
    }
    return std::chrono::sys_seconds{};
}

std::optional<ProConfig> UserProfile::get_pro_config() const {
    std::optional<ProConfig> result = {};
    if (auto* s = data["s"].string()) {
        ProConfig pro = {};
        if (pro.load(*s))
            result = std::move(pro);
    }
    return result;
}

void UserProfile::set_pro_config(const ProConfig& pro) {
    std::optional<ProConfig> curr = get_pro_config();
    if (!curr || *curr != pro) {
        // Store the whole credential as one opaque, bt-encoded value so it merges atomically: a
        // proof split across sibling config keys could have its signature stitched onto a different
        // update's fields (see ProConfig). A single string swap can't slice.
        data["s"] = pro.serialize();

        stamp_profile_updated();
    }

    // A live proof means any in-flight purchase has resolved: clear the prepaid marker.
    if (pro.proof.expiry_at > clock_now_s() && data["I"].exists())
        data["I"].erase();
}

bool UserProfile::remove_pro_config() {
    bool result = data["s"].exists();
    data["s"].erase();
    return result;
}

session::ProProfileFlags UserProfile::get_profile_flags() const {
    ProProfileFlags result = ProProfileFlags::None;
    if (const config::set* set = data["f"].set())
        result = to_flags<ProProfileFlags>(*set);
    return result;
}

void UserProfile::set_profile_feature(ProProfileFlags flag, bool enabled) {
    // The "f" set stores feature bit *positions*, so deflate the single-bit mask to its position.
    assert(std::has_single_bit(static_cast<uint64_t>(flag)));
    auto position = std::countr_zero(static_cast<uint64_t>(flag));
    bool dirtied = enabled ? data["f"].set_insert(position) : data["f"].set_erase(position);
    if (dirtied) {
        stamp_profile_updated();
    }
}

void UserProfile::set_pro_badge(bool enabled) {
    set_profile_feature(ProProfileFlags::ProBadge, enabled);
}

void UserProfile::set_animated_avatar(bool enabled) {
    set_profile_feature(ProProfileFlags::AnimatedAvatar, enabled);
}

std::optional<std::chrono::sys_seconds> UserProfile::get_pro_access_expiry() const {
    return maybe_ts(data["E"]);
}

void UserProfile::set_pro_access_expiry(std::optional<std::chrono::sys_seconds> access_expiry_ts) {
    if (access_expiry_ts)
        data["E"] = epoch_seconds(*access_expiry_ts);
    else {
        data["E"].erase();
        // `G` is only meaningful as `E + G`, so it must never outlive the `E` it was paired with:
        // a stranded `G` would silently pair with whatever the *next* `E` write happens to be, and
        // that next write is usually a proof outcome, which carries no grace of its own to correct
        // it with.  Enforced here rather than left to callers because clearing `E` is the common
        // case (the proof-outcome clears), and a rule spread across every call site is one a new
        // call site inherits wrongly.
        data["G"].erase();
        // `A` describes the subscription `E` denotes, so the same argument applies: a renewing flag
        // with no expiry beside it describes a subscription that is not there.  Every caller that
        // clears `E` is handling an account with no entitlement -- a proof cleared, a proof
        // revoked, or a non-positive `expiry_ts` -- and none of those is auto-renewing, so there is
        // no state in which the flag should survive its expiry.
        //
        // Without this the three keys are only coherent because every *consumer* happens to test
        // `E` before reading `A`.  That is true today on all three clients and it is not a property
        // anything enforces; making the write side maintain the invariant is what stops the next
        // consumer inheriting the obligation without knowing it has one.
        data["A"].erase();
    }

    // Confirming a live entitlement means any in-flight purchase resolved, and any long-stale
    // refund request is moot -- opportunistically clear both (we're already writing E anyway).
    if (access_expiry_ts && *access_expiry_ts > clock_now_s()) {
        if (data["I"].exists())
            data["I"].erase();
        if (auto R = maybe_ts(data["R"]); R && *R < clock_now_s() - std::chrono::weeks{1})
            data["R"].erase();
    }
}

bool UserProfile::get_pro_auto_renewing() const {
    return data["A"].integer_or(0) != 0;
}

void UserProfile::set_pro_auto_renewing(bool auto_renewing) {
    // Presence-only: store 1 when auto-renewing, erase otherwise (absent == terminal/unknown). No
    // t/T bump -- this is backend-derived pro state (like E/I/R), not a user-initiated profile
    // edit.
    set_nonzero_int(data["A"], auto_renewing);
}

std::chrono::seconds UserProfile::get_pro_grace_period() const {
    return std::chrono::seconds{data["G"].integer_or(0)};
}

void UserProfile::set_pro_grace_period(std::chrono::seconds grace) {
    // Omitted when zero: the backend sends 0 whenever the subscription isn't auto-renewing, and
    // `E + 0 == E`, so an absent key and a stored zero describe the same account.  Set alongside
    // `E`; no t/T bump -- backend-derived pro state, like E/I/R/A.
    set_nonzero_int(data["G"], grace.count() > 0 ? grace.count() : 0);
}

std::optional<std::chrono::sys_seconds> UserProfile::get_refund_requested() const {
    if (auto when = maybe_ts(data["R"])) {
        // Ignore stale values: a request more than a week old is treated as absent, so a flag some
        // client forgot to clear cannot linger indefinitely across the account's devices.
        if (*when >= clock_now_s() - std::chrono::weeks{1})
            return when;
    }
    return std::nullopt;
}

void UserProfile::set_refund_requested(std::optional<std::chrono::sys_seconds> when) {
    if (when)
        data["R"] = epoch_seconds(*when);
    else
        data["R"].erase();

    // Stamp the profile-updated timestamp so the change is time-ordered across devices.
    stamp_profile_updated();
}

std::optional<std::chrono::sys_seconds> UserProfile::get_pro_prepaid() const {
    if (auto when = maybe_ts(data["I"])) {
        // Ignore a stale marker (a purchase that never propagated) so devices don't poll forever.
        if (*when >= clock_now_s() - std::chrono::weeks{1})
            return when;
    }
    return std::nullopt;
}

void UserProfile::set_pro_prepaid(std::optional<std::chrono::sys_seconds> when) {
    bool changed = false;
    if (!when) {
        if (data["I"].exists()) {
            data["I"].erase();
            changed = true;
        }
    } else {
        // Only mark a purchase pending if the account isn't already entitled to Pro (a live proof
        // or a still-future access expiry); otherwise there's nothing to poll for.
        bool already_pro = get_pro_config().has_value();
        if (!already_pro)
            if (auto e = get_pro_access_expiry(); e && *e > clock_now_s())
                already_pro = true;
        if (!already_pro) {
            data["I"] = epoch_seconds(*when);
            changed = true;
        }
    }
    if (changed) {
        stamp_profile_updated();
    }
}

std::optional<std::chrono::sys_seconds> UserProfile::pro_renewal_target(
        std::chrono::sys_seconds now) const {
    auto pro_config = get_pro_config();
    if (!pro_config) {
        // No proof credential to renew, but still (re)fetch if entitlement is signalled another
        // way:
        //  - a purchase in flight (the prepaid marker), or
        //  - a still-future cached access expiry: we're entitled yet hold no proof to attach. `s`
        //    (the credential) and `E` (the access horizon) are independent config keys, so `s` can
        //    be dropped or merge-lost while `E` still carries a live horizon.
        // Otherwise the account simply isn't Pro. Both signals self-terminate the acquire loop: the
        // prepaid marker ages out via its 1-week read gate; a stale-but-future `E` resolves when a
        // fetch returns not_subscribed and the client clears `E` (which does not self-age).
        if (get_pro_prepaid())
            return now;
        if (auto access = get_pro_access_expiry(); access && *access > now)
            return now;
        return std::nullopt;
    }
    auto expiry = pro_config->proof.expiry_at;
    if (expiry <= now)
        // Expired proof: always re-check with the backend. The subscription may have auto-renewed
        // (possibly without this device's knowledge -- our cached access expiry can't be trusted to
        // reflect a renewal we were offline for), so E is not a reliable gate here. If the backend
        // authoritatively reports the account is not Pro, the client clears the config credential
        // and pushes that, ending the loop (next evaluation: no proof, no prepaid -> nullopt).
        return now;

    // Otherwise renew preemptively PRO_RENEWAL_LEAD before the proof expires, but only while
    // entitlement clearly continues (access expiry at least that far ahead); a still-valid proof
    // with no continuing entitlement is left to ride out.
    auto access = get_pro_access_expiry();
    if (!access || *access - now <= PRO_RENEWAL_LEAD)
        return std::nullopt;

    // The nudges below are best-effort: they only make it *less likely* that two devices near a
    // rotating-seed period boundary race on the same renewal. A genuine collision is still resolved
    // by config resolution, so none of this needs to be airtight.
    //
    // TODO: investigate adding renewal-time jitter here, skewed per device using the account's
    // device count (the same multi-device-account information that drives PFS key rotation) so that
    // the first-order statistic -- the earliest device's renewal time, which is what an observer
    // actually sees -- is uniformly distributed regardless of N. Naive per-device i.i.d. jitter
    // would instead publicly leak N, since the min of N jitters has an N-dependent distribution.
    // dev cannot do this (device count unknown there) and deliberately accepts the lesser,
    // backend-only leak instead of a public one.
    auto near_boundary = [](std::chrono::sys_seconds t) {
        auto off = t.time_since_epoch() % PRO_ROTATING_SEED_PERIOD;
        return off <= 15s || off >= PRO_ROTATING_SEED_PERIOD - 15s;
    };

    auto target = expiry - PRO_RENEWAL_LEAD;
    // The scheduled target is shared (derived from the proof's expiry), so nudging it off a
    // boundary keeps every device on the same side of it when the renewal comes due.
    if (near_boundary(target))
        target -= 30s;

    // If the renewal is already due but *now* sits right at a boundary, defer it instead of
    // renewing at the ambiguous instant, so a device cleanly on one side can renew and propagate
    // its config first; failing that we re-poll past the boundary. Only while the deferred time
    // still leaves enough of the current proof's validity.
    if (target <= now && near_boundary(now) &&
        expiry - (now + PRO_RENEWAL_BOUNDARY_DEFER) >= PRO_RENEWAL_BOUNDARY_MIN_VALIDITY)
        return now + PRO_RENEWAL_BOUNDARY_DEFER;

    return target;
}
