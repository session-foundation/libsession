#include <oxenc/bt_producer.h>
#include <oxenc/hex.h>
#include <session/config/groups/info.h>
#include <session/config/groups/member_limit.h>
#include <session/config/groups/members.h>
#include <sodium/crypto_sign_ed25519.h>

#include <catch2/catch_test_macros.hpp>
#include <session/config/groups/info.hpp>
#include <session/config/groups/member_limit.hpp>
#include <session/config/groups/members.hpp>
#include <session/session_protocol.hpp>
#include <session/util.hpp>

#include "utils.hpp"

using namespace std::literals;
using namespace oxenc::literals;
using namespace session;
using namespace session::config;

namespace {

struct test_keypair {
    std::array<unsigned char, 32> pk;
    cleared_uc64 sk;
    test_keypair() { crypto_sign_ed25519_keypair(pk.data(), sk.data()); }
};

// Session ids are normally 05 followed by an X25519 pubkey, but any 33 bytes starting with 0x05
// are valid here, so the tests use the Ed25519 pubkey of a fresh keypair to get distinct ids.
std::string test_session_id(const test_keypair& k) {
    return "05" + oxenc::to_hex(k.pk.begin(), k.pk.end());
}

ProProof make_proof(
        const test_keypair& rotating,
        const test_keypair& backend,
        std::chrono::sys_seconds expiry,
        unsigned char tag_byte) {
    ProProof proof{};
    proof.rotating_pubkey = rotating.pk;
    proof.expiry_at = expiry;
    proof.revocation_tag.fill(tag_byte);
    auto msg = proof.signed_message();
    crypto_sign_ed25519_detached(
            proof.sig.data(), nullptr, msg.data(), msg.size(), backend.sk.data());
    return proof;
}

// Encodes a `P` entry the way Info stores it, so that tests can write entries that
// `Info::set_admin_pro_proof` refuses to produce.
std::string encode_entry(const ProProof& proof, std::span<const unsigned char> group_sig) {
    oxenc::bt_dict_producer d;
    d.append("b", group_sig);
    d.append("e", epoch_seconds(proof.expiry_at));
    d.append("g", proof.revocation_tag);
    d.append("k", proof.rotating_pubkey);
    d.append("s", proof.sig);
    return std::string{d.view()};
}

struct test_group {
    test_keypair keys;
    groups::Info info{keys.pk, keys.sk, std::nullopt};
    test_group() {
        info.add_key("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_hexbytes);
    }
};

const auto expiry = std::chrono::sys_seconds{1'800'000'000s};

}  // namespace

TEST_CASE("Group Info admin Pro proofs", "[config][groups][info][pro]") {
    test_keypair backend, rotating, admin;
    test_group group;
    auto& info = group.info;
    auto sid = test_session_id(admin);
    auto proof = make_proof(rotating, backend, expiry, 0x11);

    CHECK(info.admin_pro_proofs().empty());
    CHECK_FALSE(info.get_admin_pro_proof(sid));

    info.set_admin_pro_proof(sid, proof, rotating.sk);
    CHECK(info.needs_push());

    auto stored = info.get_admin_pro_proof(sid);
    REQUIRE(stored);
    CHECK(stored->session_id == sid);
    CHECK(stored->proof == proof);
    CHECK(stored->verify(group.keys.pk, backend.pk));
    CHECK_FALSE(stored->verify(group.keys.pk, rotating.pk));
    CHECK(info.admin_pro_proofs().size() == 1);

    auto [seqno, msgs, obs] = info.push();
    info.confirm_pushed(seqno, {"hash1"});
    CHECK_FALSE(info.needs_push());

    SECTION("an identical entry does not change the config") {
        info.set_admin_pro_proof(sid, proof, rotating.sk);
        CHECK_FALSE(info.is_dirty());
        CHECK_FALSE(info.needs_push());
    }

    SECTION("a renewed proof replaces the stored one") {
        auto renewed = make_proof(rotating, backend, expiry + 30 * 24h, 0x11);
        info.set_admin_pro_proof(sid, renewed, rotating.sk);
        CHECK(info.needs_push());
        CHECK(info.get_admin_pro_proof(sid)->proof == renewed);
        CHECK(info.admin_pro_proofs().size() == 1);
    }

    SECTION("entries sync to other admins and to read-only members") {
        groups::Info admin2{group.keys.pk, group.keys.sk, std::nullopt};
        groups::Info member{group.keys.pk, std::nullopt, std::nullopt};
        for (auto* other : {&admin2, &member}) {
            other->add_key(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_hexbytes);
            CHECK(other->merge(std::vector<std::pair<std::string, std::span<const unsigned char>>>{
                          {"hash1", msgs.at(0)}}) == std::unordered_set{{"hash1"s}});
            auto got = other->get_admin_pro_proof(sid);
            REQUIRE(got);
            CHECK(got->proof == proof);
            CHECK(got->group_sig == stored->group_sig);
        }

        // Two admins writing their own entries at the same time both keep their entries.
        test_keypair rotating2, other_admin;
        auto sid2 = test_session_id(other_admin);
        admin2.set_admin_pro_proof(
                sid2, make_proof(rotating2, backend, expiry, 0x22), rotating2.sk);
        info.set_name("renamed");
        auto [s1, m1, o1] = info.push();
        auto [s2, m2, o2] = admin2.push();
        info.merge(std::vector<std::pair<std::string, std::span<const unsigned char>>>{
                {"hash2", m2.at(0)}});
        admin2.merge(std::vector<std::pair<std::string, std::span<const unsigned char>>>{
                {"hash3", m1.at(0)}});
        for (auto* conf : {&info, &admin2}) {
            CHECK(conf->get_name() == "renamed");
            CHECK(conf->admin_pro_proofs().size() == 2);
            CHECK(conf->get_admin_pro_proof(sid));
            CHECK(conf->get_admin_pro_proof(sid2));
        }
    }

    SECTION("the profile pic key `p` and the proofs key `P` are independent") {
        info.set_profile_pic(
                "http://example.com/pic",
                "abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd"_hexbytes);
        CHECK(info.get_admin_pro_proof(sid)->proof == proof);
        info.erase_admin_pro_proof(sid);
        CHECK(info.get_profile_pic().url == "http://example.com/pic");
    }

    SECTION("erasing an entry") {
        CHECK(info.erase_admin_pro_proof(sid));
        CHECK(info.needs_push());
        CHECK_FALSE(info.get_admin_pro_proof(sid));
        CHECK(info.admin_pro_proofs().empty());
        CHECK_FALSE(info.erase_admin_pro_proof(sid));
    }

    SECTION("invalid input is refused") {
        test_keypair other;
        CHECK_THROWS_AS(info.set_admin_pro_proof(sid, proof, other.sk), std::invalid_argument);
        CHECK_THROWS_AS(
                info.set_admin_pro_proof(
                        sid, proof, std::span<const unsigned char>{rotating.sk}.first(32)),
                std::invalid_argument);
        CHECK_THROWS_AS(
                info.set_admin_pro_proof("05abcd", proof, rotating.sk), std::invalid_argument);
        CHECK_THROWS_AS(
                info.set_admin_pro_proof("03" + sid.substr(2), proof, rotating.sk),
                std::invalid_argument);
        CHECK_FALSE(info.is_dirty());
    }

    SECTION("malformed entries are skipped") {
        test_keypair someone;
        info.data["P"][oxenc::from_hex(test_session_id(someone))] = "not a bt dict"s;
        info.data["P"]["short key"] = encode_entry(proof, stored->group_sig);
        CHECK(info.admin_pro_proofs().size() == 1);
        CHECK_FALSE(info.get_admin_pro_proof(test_session_id(someone)));
    }
}

TEST_CASE("Group Info admin Pro proof binding", "[config][groups][info][pro]") {
    test_keypair backend, rotating, admin, other_admin;
    test_group group, other_group;
    auto sid = test_session_id(admin);
    auto proof = make_proof(rotating, backend, expiry, 0x11);
    group.info.set_admin_pro_proof(sid, proof, rotating.sk);
    auto stored = group.info.get_admin_pro_proof(sid);
    REQUIRE(stored);
    REQUIRE(stored->verify(group.keys.pk, backend.pk));

    // The binding covers the group, so an entry copied into another group fails.
    CHECK_FALSE(stored->verify(other_group.keys.pk, backend.pk));

    // The binding covers the session id, so the same entry under another admin's id fails.
    auto copied = *stored;
    copied.session_id = test_session_id(other_admin);
    CHECK_FALSE(copied.verify(group.keys.pk, backend.pk));

    // Someone who has seen the proof but doesn't hold its rotating key can't make a binding.
    test_keypair forger;
    std::array<unsigned char, 64> forged_sig;
    auto msg = groups::admin_pro_proof::group_binding_message(group.keys.pk, sid);
    crypto_sign_ed25519_detached(
            forged_sig.data(), nullptr, msg.data(), msg.size(), forger.sk.data());
    group.info.data["P"][oxenc::from_hex(sid)] = encode_entry(proof, forged_sig);
    auto forged = group.info.get_admin_pro_proof(sid);
    REQUIRE(forged);
    CHECK_FALSE(forged->verify(group.keys.pk, backend.pk));

    // A proof that the backend didn't sign fails even with a correct binding.
    auto unsigned_proof = make_proof(rotating, forger, expiry, 0x11);
    group.info.set_admin_pro_proof(sid, unsigned_proof, rotating.sk);
    CHECK_FALSE(group.info.get_admin_pro_proof(sid)->verify(group.keys.pk, backend.pk));

    // The binding message is the domain, the group pubkey and the session id, in that order.
    CHECK(msg.size() == 16 + 32 + 33);
    CHECK(std::string_view{reinterpret_cast<const char*>(msg.data()), 16} == "ProGroupAdmin_v0");
    CHECK(oxenc::to_hex(msg.begin() + 16, msg.begin() + 48) ==
          oxenc::to_hex(group.keys.pk.begin(), group.keys.pk.end()));
    CHECK(oxenc::to_hex(msg.begin() + 48, msg.end()) == sid);
}

namespace {

struct limit_fixture {
    test_keypair backend, rotating, admin;
    test_group group;
    groups::Members members{group.keys.pk, group.keys.sk, std::nullopt};
    std::string admin_sid = test_session_id(admin);
    ProProof proof = make_proof(rotating, backend, expiry, 0x11);
    std::vector<pro_backend::ProRevocationItem> revocations;
    std::vector<std::string> added;

    limit_fixture() {
        members.add_key(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_hexbytes);
        auto m = members.get_or_construct(admin_sid);
        m.admin = true;
        members.set(m);
    }

    // Adds plain members until the group has `n` members, counting the admin.
    void fill_to(size_t n) {
        while (members.size() < n) {
            test_keypair k;
            auto m = members.get_or_construct(test_session_id(k));
            m.set_invite_sent();
            members.set(m);
            added.push_back(m.session_id);
        }
    }

    groups::member_limit_status status(
            std::chrono::sys_seconds now = expiry - 1h, bool pro_enabled = true) {
        return groups::member_limit(group.info, members, pro_enabled, now, revocations, backend.pk);
    }
};

}  // namespace

TEST_CASE("Group member limit constants", "[config][groups][pro]") {
    CHECK(PRE_PRO_GROUP_MEMBER_LIMIT == 100);
    CHECK(STANDARD_GROUP_MEMBER_LIMIT == 50);
    CHECK(PRO_GROUP_MEMBER_LIMIT == 300);
}

TEST_CASE("Group member limit", "[config][groups][pro]") {
    limit_fixture f;

    SECTION("a group without proofs") {
        CHECK_THROWS_AS(
                groups::member_limit(
                        f.group.info,
                        f.members,
                        true,
                        expiry,
                        f.revocations,
                        std::span{f.backend.pk}.first(31)),
                std::invalid_argument);

        auto s = f.status();
        CHECK(s.count == 1);
        CHECK(s.limit == STANDARD_GROUP_MEMBER_LIMIT);
        CHECK_FALSE(s.pro);
        CHECK_FALSE(s.pro_until);
        CHECK(f.status(expiry, false).limit == PRE_PRO_GROUP_MEMBER_LIMIT);
    }

    SECTION("a valid admin proof makes the group Pro") {
        f.group.info.set_admin_pro_proof(f.admin_sid, f.proof, f.rotating.sk);
        auto s = f.status();
        CHECK(s.pro);
        CHECK(s.pro_until == expiry);
        CHECK(s.limit == PRO_GROUP_MEMBER_LIMIT);

        // With Pro disabled the client gets the pre-Pro limit but still sees the Pro status.
        s = f.status(expiry - 1h, false);
        CHECK(s.limit == PRE_PRO_GROUP_MEMBER_LIMIT);
        CHECK(s.pro);
    }

    SECTION("a proof counts up to and including its expiry") {
        f.group.info.set_admin_pro_proof(f.admin_sid, f.proof, f.rotating.sk);
        CHECK(f.status(expiry).pro);
        auto s = f.status(expiry + 1s);
        CHECK_FALSE(s.pro);
        CHECK_FALSE(s.pro_until);
        CHECK(s.limit == STANDARD_GROUP_MEMBER_LIMIT);
    }

    SECTION("a revoked proof stops counting when the revocation takes effect") {
        f.group.info.set_admin_pro_proof(f.admin_sid, f.proof, f.rotating.sk);
        auto revoke_at = expiry - 10h;
        f.revocations.push_back({f.proof.revocation_tag, revoke_at});

        auto s = f.status(revoke_at - 1s);
        CHECK(s.pro);
        CHECK(s.pro_until == revoke_at - 1s);
        CHECK_FALSE(f.status(revoke_at).pro);

        // A revocation of some other proof changes nothing.
        f.revocations.front().revocation_tag.fill(0x99);
        CHECK(f.status(revoke_at).pro);
        CHECK(f.status(revoke_at).pro_until == expiry);
    }

    SECTION("an entry counts only for a current admin") {
        test_keypair rotating2, member_kp, stranger_kp;
        auto member_sid = test_session_id(member_kp);
        auto stranger_sid = test_session_id(stranger_kp);
        auto m = f.members.get_or_construct(member_sid);
        m.set_invite_accepted();
        f.members.set(m);

        f.group.info.set_admin_pro_proof(
                member_sid, make_proof(rotating2, f.backend, expiry, 0x22), rotating2.sk);
        f.group.info.set_admin_pro_proof(stranger_sid, f.proof, f.rotating.sk);
        CHECK_FALSE(f.status().pro);

        // Promotion counts as soon as the member is marked as an admin.
        m.set_promoted();
        f.members.set(m);
        CHECK(f.status().pro);

        // An admin marked for removal no longer counts.
        m.set_removed();
        f.members.set(m);
        CHECK_FALSE(f.status().pro);
    }

    SECTION("an entry that doesn't verify does not count") {
        // Unsigned by the backend.
        test_keypair not_backend;
        f.group.info.set_admin_pro_proof(
                f.admin_sid, make_proof(f.rotating, not_backend, expiry, 0x11), f.rotating.sk);
        CHECK_FALSE(f.status().pro);

        // Copied from another group, where the same admin stored it legitimately.
        test_group other;
        other.info.set_admin_pro_proof(f.admin_sid, f.proof, f.rotating.sk);
        auto raw = other.info.data["P"][oxenc::from_hex(f.admin_sid)].string();
        REQUIRE(raw);
        f.group.info.data["P"][oxenc::from_hex(f.admin_sid)] = std::string{*raw};
        CHECK_FALSE(f.status().pro);

        // Copied from another admin of this group to this admin's id.
        test_keypair admin2, rotating2;
        auto admin2_sid = test_session_id(admin2);
        f.group.info.set_admin_pro_proof(
                admin2_sid, make_proof(rotating2, f.backend, expiry, 0x22), rotating2.sk);
        raw = f.group.info.data["P"][oxenc::from_hex(admin2_sid)].string();
        REQUIRE(raw);
        f.group.info.data["P"][oxenc::from_hex(f.admin_sid)] = std::string{*raw};
        f.group.info.erase_admin_pro_proof(admin2_sid);
        CHECK_FALSE(f.status().pro);

        // The real entry counts.
        f.group.info.set_admin_pro_proof(f.admin_sid, f.proof, f.rotating.sk);
        CHECK(f.status().pro);
    }

    SECTION("the group stays Pro until the last admin's proof ends") {
        test_keypair admin2, rotating2;
        auto admin2_sid = test_session_id(admin2);
        auto m = f.members.get_or_construct(admin2_sid);
        m.admin = true;
        f.members.set(m);

        f.group.info.set_admin_pro_proof(f.admin_sid, f.proof, f.rotating.sk);
        f.group.info.set_admin_pro_proof(
                admin2_sid, make_proof(rotating2, f.backend, expiry + 5h, 0x22), rotating2.sk);
        CHECK(f.status().pro_until == expiry + 5h);
        CHECK(f.status(expiry + 1s).pro);
        CHECK(f.status(expiry + 1s).pro_until == expiry + 5h);
        CHECK_FALSE(f.status(expiry + 5h + 1s).pro);
    }

    SECTION("members marked for removal don't count") {
        f.fill_to(10);
        CHECK(f.status().count == 10);
        auto m = *f.members.get(f.added[0]);
        m.set_removed(true);
        f.members.set(m);
        m = *f.members.get(f.added[1]);
        m.set_invite_failed();
        f.members.set(m);
        CHECK(f.members.size() == 10);
        CHECK(f.status().count == 9);
        CHECK(f.status().room() == STANDARD_GROUP_MEMBER_LIMIT - 9);
    }
}

TEST_CASE("Group member limit when adding", "[config][groups][pro]") {
    limit_fixture f;

    auto check_at = [&](size_t limit, auto&& status) {
        f.fill_to(limit - 1);
        auto s = status();
        CHECK(s.limit == limit);
        CHECK(s.room() == 1);
        CHECK(s.can_add(1));
        CHECK_FALSE(s.can_add(2));

        f.fill_to(limit);
        s = status();
        CHECK(s.room() == 0);
        CHECK(s.can_add(0));
        CHECK_FALSE(s.can_add(1));

        f.fill_to(limit + 1);
        s = status();
        CHECK(s.count == limit + 1);
        CHECK(s.room() == 0);
        CHECK_FALSE(s.can_add(1));
    };

    SECTION("non-Pro") {
        check_at(STANDARD_GROUP_MEMBER_LIMIT, [&] { return f.status(); });
    }
    SECTION("Pro disabled") {
        check_at(PRE_PRO_GROUP_MEMBER_LIMIT, [&] { return f.status(expiry, false); });
    }
    SECTION("Pro") {
        f.group.info.set_admin_pro_proof(f.admin_sid, f.proof, f.rotating.sk);
        check_at(PRO_GROUP_MEMBER_LIMIT, [&] { return f.status(); });
    }

    SECTION("a group over its limit after Pro ends keeps its members and can still remove them") {
        f.group.info.set_admin_pro_proof(f.admin_sid, f.proof, f.rotating.sk);
        f.fill_to(127);
        CHECK(f.status().can_add(1));

        auto after = expiry + 1s;
        auto s = f.status(after);
        CHECK(s.count == 127);
        CHECK(s.limit == STANDARD_GROUP_MEMBER_LIMIT);
        CHECK_FALSE(s.can_add(1));

        for (size_t i = 0; i < 77; i++) {
            auto m = *f.members.get(f.added[i]);
            m.set_removed();
            f.members.set(m);
        }
        s = f.status(after);
        CHECK(s.count == 50);
        CHECK_FALSE(s.can_add(1));

        auto m = *f.members.get(f.added[77]);
        m.set_removed();
        f.members.set(m);
        CHECK(f.status(after).count == 49);
        CHECK(f.status(after).can_add(1));

        // Erasing members already marked for removal doesn't change the count.
        for (size_t i = 0; i < 78; i++)
            CHECK(f.members.erase(f.added[i]));
        CHECK(f.status(after).count == 49);
    }
}

TEST_CASE("Group Info admin Pro proofs (C API)", "[config][groups][info][pro]") {
    test_keypair backend, rotating, admin, group_keys;
    auto sid = test_session_id(admin);
    auto proof = make_proof(rotating, backend, expiry, 0x11);

    session_protocol_pro_proof c_proof;
    std::memcpy(c_proof.revocation_tag.data, proof.revocation_tag.data(), 32);
    std::memcpy(c_proof.rotating_pubkey.data, proof.rotating_pubkey.data(), 32);
    c_proof.expiry_ts = epoch_seconds(proof.expiry_at);
    std::memcpy(c_proof.sig.data, proof.sig.data(), 64);

    config_object* conf;
    REQUIRE(groups_info_init(
                    &conf, group_keys.pk.data(), group_keys.sk.data(), nullptr, 0, nullptr) == 0);

    groups_info_admin_pro_proof out;
    CHECK_FALSE(groups_info_get_admin_pro_proof(conf, sid.c_str(), &out));

    test_keypair other;
    CHECK_FALSE(groups_info_set_admin_pro_proof(conf, sid.c_str(), &c_proof, other.sk.data()));
    CHECK(conf->last_error != nullptr);
    CHECK_FALSE(config_needs_push(conf));

    REQUIRE(groups_info_set_admin_pro_proof(conf, sid.c_str(), &c_proof, rotating.sk.data()));
    CHECK(config_needs_push(conf));
    REQUIRE(groups_info_get_admin_pro_proof(conf, sid.c_str(), &out));
    CHECK(std::string_view{out.session_id} == sid);
    CHECK(out.proof.expiry_ts == c_proof.expiry_ts);
    CHECK(std::memcmp(out.proof.revocation_tag.data, c_proof.revocation_tag.data, 32) == 0);
    CHECK(std::memcmp(out.proof.rotating_pubkey.data, c_proof.rotating_pubkey.data, 32) == 0);
    CHECK(std::memcmp(out.proof.sig.data, c_proof.sig.data, 64) == 0);

    // The C API stores exactly what the C++ API would.
    auto cpp = unbox<groups::Info>(conf)->get_admin_pro_proof(sid);
    REQUIRE(cpp);
    CHECK(cpp->proof == proof);
    CHECK(std::memcmp(out.group_sig.data, cpp->group_sig.data(), 64) == 0);
    CHECK(cpp->verify(group_keys.pk, backend.pk));

    CHECK(groups_info_erase_admin_pro_proof(conf, sid.c_str()));
    CHECK_FALSE(groups_info_get_admin_pro_proof(conf, sid.c_str(), &out));
    CHECK_FALSE(groups_info_erase_admin_pro_proof(conf, sid.c_str()));

    config_free(conf);
}

TEST_CASE("Group member limit (C API)", "[config][groups][pro]") {
    CHECK(SESSION_PROTOCOL_PRE_PRO_GROUP_MEMBER_LIMIT == PRE_PRO_GROUP_MEMBER_LIMIT);
    CHECK(SESSION_PROTOCOL_STANDARD_GROUP_MEMBER_LIMIT == STANDARD_GROUP_MEMBER_LIMIT);
    CHECK(SESSION_PROTOCOL_PRO_GROUP_MEMBER_LIMIT == PRO_GROUP_MEMBER_LIMIT);

    test_keypair backend, rotating, admin, group_keys;
    auto sid = test_session_id(admin);
    auto proof = make_proof(rotating, backend, expiry, 0x11);

    config_object *info, *members;
    REQUIRE(groups_info_init(
                    &info, group_keys.pk.data(), group_keys.sk.data(), nullptr, 0, nullptr) == 0);
    REQUIRE(groups_members_init(
                    &members, group_keys.pk.data(), group_keys.sk.data(), nullptr, 0, nullptr) ==
            0);

    config_group_member m;
    REQUIRE(groups_members_get_or_construct(members, &m, sid.c_str()));
    m.admin = true;
    REQUIRE(groups_members_set(members, &m));
    for (int i = 0; i < 2; i++) {
        test_keypair k;
        REQUIRE(groups_members_get_or_construct(members, &m, test_session_id(k).c_str()));
        m.removed = i == 0 ? 0 : REMOVED_MEMBER;
        REQUIRE(groups_members_set(members, &m));
    }

    auto now = epoch_seconds(expiry) - 3600;
    groups_member_limit_status status;
    REQUIRE(groups_member_limit(info, members, true, now, nullptr, 0, backend.pk.data(), &status));
    CHECK(status.count == 2);
    CHECK(status.limit == STANDARD_GROUP_MEMBER_LIMIT);
    CHECK_FALSE(status.pro);
    CHECK(status.pro_until_ts == 0);
    CHECK(groups_member_limit_can_add(&status, STANDARD_GROUP_MEMBER_LIMIT - 2));
    CHECK_FALSE(groups_member_limit_can_add(&status, STANDARD_GROUP_MEMBER_LIMIT - 1));

    REQUIRE(groups_member_limit(info, members, false, now, nullptr, 0, backend.pk.data(), &status));
    CHECK(status.limit == PRE_PRO_GROUP_MEMBER_LIMIT);

    unbox<groups::Info>(info)->set_admin_pro_proof(sid, proof, rotating.sk);
    REQUIRE(groups_member_limit(info, members, true, now, nullptr, 0, backend.pk.data(), &status));
    CHECK(status.pro);
    CHECK(status.pro_until_ts == epoch_seconds(expiry));
    CHECK(status.limit == PRO_GROUP_MEMBER_LIMIT);

    // A revocation that has taken effect removes the group's Pro status.
    session_pro_backend_pro_revocation_item revoked{proof.revocation_tag.data(), now};
    REQUIRE(groups_member_limit(info, members, true, now, &revoked, 1, backend.pk.data(), &status));
    CHECK_FALSE(status.pro);
    CHECK(status.limit == STANDARD_GROUP_MEMBER_LIMIT);

    // The production backend key didn't sign the test proof.
    REQUIRE(groups_member_limit(
            info, members, true, now, nullptr, 0, SESSION_PRO_BACKEND_PUBKEY, &status));
    CHECK_FALSE(status.pro);

    config_free(info);
    config_free(members);
}
