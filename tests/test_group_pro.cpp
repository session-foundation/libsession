#include <oxenc/bt_producer.h>
#include <oxenc/hex.h>
#include <sodium/crypto_sign_ed25519.h>

#include <catch2/catch_test_macros.hpp>
#include <session/config/groups/info.hpp>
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
