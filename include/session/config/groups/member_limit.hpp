#pragma once

#include <chrono>
#include <cstddef>
#include <optional>
#include <session/pro_backend.hpp>
#include <span>

#include "info.hpp"
#include "members.hpp"

namespace session::config::groups {

/// API: groups/counts_toward_member_limit
///
/// Returns true if the member counts toward the group's member limit.
///
/// Every member counts, including admins and members whose invite is pending or failed, except
/// members marked for removal (`removed_status > 0`).  Those members are already on their way out,
/// and counting them would stop an admin from adding someone in place of a member they have just
/// removed until the removal had been completed.
///
/// Inputs:
/// - `m` -- the member to check
///
/// Outputs:
/// - `bool` -- true if the member counts toward the limit
bool counts_toward_member_limit(const member& m);

/// The size of a group and how many members it may have, as returned by `member_limit`.
struct member_limit_status {
    /// The number of members that count toward the limit (see `counts_toward_member_limit`).
    size_t count = 0;

    /// The most members the group may have.  A group can be over its limit (for example after its
    /// last Pro admin's proof expired); it then keeps its members but cannot add more.
    size_t limit = 0;

    /// True if at least one admin of the group has a valid Session Pro proof stored in the group.
    bool pro = false;

    /// The last moment at which the group is still Pro, given the inputs to `member_limit`: the
    /// latest end of all valid admin proofs, where a proof ends at its expiry or, if it is on the
    /// revocation list, one second before the revocation takes effect, whichever is earlier.  This
    /// is nullopt when `pro` is false.
    std::optional<std::chrono::sys_seconds> pro_until;

    /// API: groups/member_limit_status::room
    ///
    /// Returns how many more members can be added before the group reaches its limit, or 0 if the
    /// group is at or over its limit.
    size_t room() const { return count >= limit ? 0 : limit - count; }

    /// API: groups/member_limit_status::can_add
    ///
    /// Returns true if `n` more members can be added without exceeding the limit.  Clients should
    /// check this before adding members and refuse the whole addition if it returns false.
    ///
    /// Inputs:
    /// - `n` -- the number of members about to be added.  This must count every session id that
    ///   will count toward the limit after the addition but does not now, which includes a member
    ///   marked for removal who is being added back, and must leave out members that already count.
    bool can_add(size_t n) const { return n <= room(); }
};

/// API: groups/member_limit
///
/// Returns the group's member count, its member limit, and whether it is Pro.
///
/// The limit is `PRE_PRO_GROUP_MEMBER_LIMIT` when `pro_enabled` is false.  When it is true, the
/// limit is `PRO_GROUP_MEMBER_LIMIT` if the group is Pro and `STANDARD_GROUP_MEMBER_LIMIT`
/// otherwise.  `pro` and `pro_until` are reported whatever `pro_enabled` is.
///
/// The group is Pro when at least one entry stored with `Info::set_admin_pro_proof` passes every
/// one of these checks:
/// - the proof is signed by `backend_pubkey`;
/// - the entry's group signature is a valid signature by the proof's rotating key over this group
///   and the entry's session id;
/// - the session id is an admin in `members` (including an admin whose promotion is still pending)
///   and is not marked for removal;
/// - the proof has not expired at `now`;
/// - the proof's revocation tag is not in `revocations` with an `effective_at` at or before `now`.
///
/// The result depends only on the configs and the other arguments, so every device with the same
/// configs, clock and revocation list reaches the same answer.  libsession keeps no revocation list
/// and does not know whether the client has enabled Session Pro, so the caller provides both.
///
/// Inputs:
/// - `info` -- the group's info config
/// - `members` -- the group's members config
/// - `pro_enabled` -- whether Session Pro is enabled in the client
/// - `now` -- the current time
/// - `revocations` -- the client's current Session Pro revocation list
/// - `backend_pubkey` -- the Session Pro backend's Ed25519 public key; defaults to
///   `pro_backend::PUBKEY` and only needs to be given in tests
///
/// Outputs:
/// - `member_limit_status` -- the group's count, limit and Pro status.  Throws
///   std::invalid_argument if `backend_pubkey` is not 32 bytes.
member_limit_status member_limit(
        const Info& info,
        const Members& members,
        bool pro_enabled,
        std::chrono::sys_seconds now,
        std::span<const pro_backend::ProRevocationItem> revocations,
        std::span<const unsigned char> backend_pubkey = pro_backend::PUBKEY);

}  // namespace session::config::groups
