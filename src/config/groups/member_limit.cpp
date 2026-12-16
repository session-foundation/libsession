#include "session/config/groups/member_limit.hpp"

#include <oxenc/hex.h>

#include <algorithm>
#include <cstring>
#include <stdexcept>
#include <vector>

#include "../internal.hpp"
#include "session/config/groups/member_limit.h"
#include "session/session_protocol.hpp"
#include "session/util.hpp"

namespace session::config::groups {

bool counts_toward_member_limit(const member& m) {
    return m.removed_status == 0;
}

member_limit_status member_limit(
        const Info& info,
        const Members& members,
        bool pro_enabled,
        std::chrono::sys_seconds now,
        std::span<const pro_backend::ProRevocationItem> revocations,
        std::span<const unsigned char> backend_pubkey) {
    if (backend_pubkey.size() != 32)
        throw std::invalid_argument{"Invalid backend pubkey: expected 32 bytes"};

    member_limit_status status;
    for (const auto& m : members)
        if (counts_toward_member_limit(m))
            status.count++;

    std::array<unsigned char, 32> group_pk;
    oxenc::from_hex(info.id.begin() + 2, info.id.end(), group_pk.begin());

    for (const auto& entry : info.admin_pro_proofs()) {
        auto m = members.get(entry.session_id);
        if (!m || !m->admin || !counts_toward_member_limit(*m))
            continue;
        if (!entry.verify(group_pk, backend_pubkey))
            continue;

        auto end = entry.proof.expiry_at;
        for (const auto& r : revocations)
            if (r.revocation_tag == entry.proof.revocation_tag)
                end = std::min(end, r.effective_at - 1s);
        if (now > end)
            continue;

        status.pro = true;
        status.pro_until = std::max(status.pro_until.value_or(end), end);
    }

    if (!pro_enabled)
        status.limit = PRE_PRO_GROUP_MEMBER_LIMIT;
    else if (status.pro)
        status.limit = PRO_GROUP_MEMBER_LIMIT;
    else
        status.limit = STANDARD_GROUP_MEMBER_LIMIT;

    return status;
}

}  // namespace session::config::groups

using namespace session;
using namespace session::config;

LIBSESSION_C_API bool groups_member_limit(
        const config_object* info,
        const config_object* members,
        bool pro_enabled,
        int64_t now_ts,
        const session_pro_backend_pro_revocation_item* revocations,
        size_t revocations_len,
        const unsigned char* backend_pubkey,
        groups_member_limit_status* out) {
    try {
        std::vector<pro_backend::ProRevocationItem> revoked;
        revoked.reserve(revocations_len);
        for (size_t i = 0; i < revocations_len; i++) {
            auto& r = revoked.emplace_back();
            std::memcpy(r.revocation_tag.data(), revocations[i].revocation_tag, 32);
            r.effective_at =
                    std::chrono::sys_seconds{std::chrono::seconds{revocations[i].effective_ts}};
        }
        auto status = groups::member_limit(
                *unbox<groups::Info>(info),
                *unbox<groups::Members>(members),
                pro_enabled,
                std::chrono::sys_seconds{std::chrono::seconds{now_ts}},
                revoked,
                {backend_pubkey, 32});
        out->count = status.count;
        out->limit = status.limit;
        out->pro = status.pro;
        out->pro_until_ts = status.pro_until ? epoch_seconds(*status.pro_until) : 0;
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

LIBSESSION_C_API bool groups_member_limit_can_add(
        const groups_member_limit_status* status, size_t n) {
    return groups::member_limit_status{.count = status->count, .limit = status->limit}.can_add(n);
}
