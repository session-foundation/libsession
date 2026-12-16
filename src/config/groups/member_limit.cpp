#include "session/config/groups/member_limit.hpp"

#include <oxenc/hex.h>

#include <algorithm>
#include <stdexcept>

#include "session/session_protocol.hpp"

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
