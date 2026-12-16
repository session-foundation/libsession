#pragma once

#ifdef __cplusplus
extern "C" {
#endif

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../../pro_backend.h"
#include "../base.h"

/// The size of a group and how many members it may have; see the C++
/// `groups::member_limit_status`.
typedef struct groups_member_limit_status {
    /// The number of members that count toward the limit.  Members marked for removal don't count.
    size_t count;
    /// The most members the group may have.  A group can be over its limit.
    size_t limit;
    /// True if at least one admin has a valid Session Pro proof stored in the group.
    bool pro;
    /// The last unix timestamp (seconds) at which the group is still Pro, or 0 if `pro` is false.
    int64_t pro_until_ts;
} groups_member_limit_status;

/// API: groups/groups_member_limit
///
/// Gets the group's member count, its member limit, and whether it is Pro.  See the C++
/// `groups::member_limit` for which admin proofs count and how the limit is chosen.
///
/// Inputs:
/// - `info` -- [in] the group's info config object
/// - `members` -- [in] the group's members config object
/// - `pro_enabled` -- [in] whether Session Pro is enabled in the client
/// - `now_ts` -- [in] the current unix timestamp (seconds)
/// - `revocations` -- [in] the client's current Session Pro revocation list; may be NULL if
///   `revocations_len` is 0
/// - `revocations_len` -- [in] the number of entries in `revocations`
/// - `backend_pubkey` -- [in] the Session Pro backend's 32-byte Ed25519 pubkey; pass
///   `SESSION_PRO_BACKEND_PUBKEY`
/// - `out` -- [out] filled with the group's status when this returns true
///
/// Outputs:
/// - `bool` -- true on success; false if an argument is invalid
LIBSESSION_EXPORT bool groups_member_limit(
        const config_object* info,
        const config_object* members,
        bool pro_enabled,
        int64_t now_ts,
        const session_pro_backend_pro_revocation_item* revocations,
        size_t revocations_len,
        const unsigned char* backend_pubkey,
        groups_member_limit_status* out);

/// API: groups/groups_member_limit_can_add
///
/// Returns true if `n` more members can be added to the group without exceeding its limit.  Clients
/// should check this before adding members and refuse the whole addition if it returns false.
///
/// Inputs:
/// - `status` -- [in] the group's status from `groups_member_limit`
/// - `n` -- [in] the number of members about to be added.  This must count every session id that
///   will count toward the limit after the addition but does not now, which includes a member
///   marked for removal who is being added back, and must leave out members that already count.
LIBSESSION_EXPORT bool groups_member_limit_can_add(
        const groups_member_limit_status* status, size_t n);

#ifdef __cplusplus
}  // extern "C"
#endif
