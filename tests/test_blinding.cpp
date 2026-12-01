
#include <oxenc/hex.h>
#include <sodium.h>

#include <catch2/catch_test_macros.hpp>

#include "session/blinding.h"
#include "session/blinding.hpp"
#include "session/hash.hpp"
#include "session/util.hpp"
#include "utils.hpp"

using namespace session;

constexpr auto seed1 =
        "fecd9a6034bc9aba273925dee7062b123334587c3c6257341afae2d7fe85e122"
        "f4ef873908f6a5377ba3853f0e2fa326eed9e741edf9f7d0311a3ecc66a57b32"_hex_b;
constexpr auto seed2 =
        "8659efdcbe0949e0f81141e6d397e8be75f45d09262f209d5950e97989eb43c7"
        "3570b69a47dc094544c1c5089c40414bbda1ffdde8aab2617fe937ee74a5ee81"_hex_b;

constexpr auto sid1 = "05fe94b7ad4b7f1cc1bb92671f1f0d243f226e115b33770465e82b503fc3e96e1f"_hex_b;
constexpr auto sid2 = "0505c9a9bf178fa644d44bebf628716dc7f2df3d0842e97881962c723699152073"_hex_b;
constexpr auto xpub1 = sid1.last<32>();
constexpr auto xpub2 = sid2.last<32>();
const std::string session_id1 = oxenc::to_hex(sid1);
const std::string session_id2 = oxenc::to_hex(sid2);

TEST_CASE("Communities 25xxx-blinded pubkey derivation", "[blinding25][pubkey]") {
    REQUIRE(sodium_init() >= 0);

    CHECK(blind25_id(
                  session_id1,
                  "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789") ==
          "253b991dcbba44cfdb45d5b38880d95cff723309e3ece6fd01415ad5fa1dccc7ac");
    CHECK(blind25_id(
                  session_id1,
                  "00cdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789") ==
          "2598589c7885b56cbeae6ab7b4224f202815520a54995872cb1833b44db6401c8d");
    CHECK(blind25_id(
                  session_id2,
                  "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789") ==
          "25a69cc6884530bf8498d22892e563716c4742f2845a7eb608de2aecbe7b6b5996");

    CHECK(to_hex(blind25_id(
                  sid1,
                  "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"_hex_b)) ==
          "253b991dcbba44cfdb45d5b38880d95cff723309e3ece6fd01415ad5fa1dccc7ac");
    CHECK(to_hex(blind25_id(
                  xpub1,
                  "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"_hex_b)) ==
          "253b991dcbba44cfdb45d5b38880d95cff723309e3ece6fd01415ad5fa1dccc7ac");
}

TEST_CASE("Communities 25xxx-blinded signing", "[blinding25][sign]") {
    constexpr std::array server_pks = {
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"_hex_b,
            "00cdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"_hex_b,
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"_hex_b,
            "999def0123456789abcdef0123456789abcdef0123456789abcdef0123456789"_hex_b,
            "888def0123456789abcdef0123456789abcdef0123456789abcdef0123456789"_hex_b,
            "777def0123456789abcdef0123456789abcdef0123456789abcdef0123456789"_hex_b};
    auto b25_1 = blind25_id(sid1, server_pks[0]);
    auto b25_2 = blind25_id(sid1, server_pks[1]);
    auto b25_3 = blind25_id(sid2, server_pks[2]);
    auto b25_4 = blind25_id(sid2, server_pks[3]);
    auto b25_5 = blind25_id(sid2, server_pks[4]);
    auto b25_6 = blind25_id(sid1, server_pks[5]);

    auto sig1 = blind25_sign(seed1, server_pks[0], "hello"_bytes);
    CHECK(to_hex(sig1) ==
          "e6c57de4ac0cd278abbeef815bd88b163a037085deae789ecaaf4805884c4c3d3db25f3afa856241366cb341"
          "a3a4c9bbaa2cda81d028079c956fab16a7fe6206");
    CHECK(ed25519::verify(sig1, std::span{b25_1}.last<32>(), "hello"_bytes));

    auto sig2 = blind25_sign(seed1, server_pks[1], "world"_bytes);
    CHECK(to_hex(sig2) ==
          "4460b606e9f55a7cba0bbe24207fe2859c3422783373788b6b070b2fa62ceba4f2a50749a6cee68e095747a3"
          "69927f9f4afa86edaf055cad68110e35e8b06607");
    CHECK(ed25519::verify(sig2, std::span{b25_2}.last<32>(), "world"_bytes));

    auto sig3 = blind25_sign(seed2, server_pks[2], "this"_bytes);
    CHECK(to_hex(sig3) ==
          "57bb2f80c88ce2f677902ee58e02cbd83e4e1ec9e06e1c72a34b4ab76d0f5219cfd141ac5ce7016c73c8382d"
          "b99df9f317f2bc0af6ca68edac2a9a7670938902");
    CHECK(ed25519::verify(sig3, std::span{b25_3}.last<32>(), "this"_bytes));

    auto sig4 = blind25_sign(seed2, server_pks[3], "is"_bytes);
    CHECK(to_hex(sig4) ==
          "ecce032b27b09d2d3d6df4ebab8cae86656c64fd1e3e70d6f020cd7e1a8058c57e3df7b6b01e90ccd592ac4a"
          "845dde7a2fdceb1a328a6690686851583133ea0c");
    CHECK(ed25519::verify(sig4, std::span{b25_4}.last<32>(), "is"_bytes));

    auto sig5 = blind25_sign(seed2, server_pks[4], ""_bytes);
    CHECK(to_hex(sig5) ==
          "bf2fb9a511adbf5827e2e3bcf09f0a1cff80f85556fb76d8001aa8483b5f22e14539b170eaa0dbfa1489d1b8"
          "618ce8b48d7512cb5602c7eb8a05ce330a68350b");
    CHECK(ed25519::verify(sig5, std::span{b25_5}.last<32>(), ""_bytes));

    auto sig6 = blind25_sign(seed1, server_pks[5], "omg!"_bytes);
    CHECK(to_hex(sig6) ==
          "322e280fbc3547c6b6512dbea4d60563d32acaa2df10d665c40a336c99fc3b8e4b13a7109dfdeadab2ab58b2"
          "cb314eb0510b947f43e5dfb6e0ce5bf1499d240f");
    CHECK(ed25519::verify(sig6, std::span{b25_6}.last<32>(), "omg!"_bytes));

    // Test that it works when given just the seed instead of the whole sk:
    auto sig6b = blind25_sign(seed1.first<32>(), server_pks[5], "omg!"_bytes);
    CHECK(to_hex(sig6b) ==
          "322e280fbc3547c6b6512dbea4d60563d32acaa2df10d665c40a336c99fc3b8e4b13a7109dfdeadab2ab58b2"
          "cb314eb0510b947f43e5dfb6e0ce5bf1499d240f");
    CHECK(ed25519::verify(sig6b, std::span{b25_6}.last<32>(), "omg!"_bytes));
}

TEST_CASE("Communities 15xxx-blinded pubkey derivation", "[blinding15][pubkey]") {
    REQUIRE(sodium_init() >= 0);

    CHECK(to_hex(blind15_id(
                  sid1,
                  "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"_hex_b)) ==
          "15b74ed205f1f931e1bb1291183778a9456b835937d923b0f2e248aa3a44c07844");
    CHECK(to_hex(blind15_id(
                  sid2,
                  "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"_hex_b)) ==
          "1561e070286ff7a71f167e92b18c709882b148d8238c8872caf414b301ba0564fd");
    CHECK(to_hex(blind15_id(
                  xpub1,
                  "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"_hex_b)) ==
          "15b74ed205f1f931e1bb1291183778a9456b835937d923b0f2e248aa3a44c07844");
}

TEST_CASE("Communities 15xxx-blinded signing", "[blinding15][sign]") {
    REQUIRE(sodium_init() >= 0);

    constexpr std::array server_pks = {
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"_hex_b,
            "00cdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"_hex_b,
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"_hex_b,
            "999def0123456789abcdef0123456789abcdef0123456789abcdef0123456789"_hex_b,
            "888def0123456789abcdef0123456789abcdef0123456789abcdef0123456789"_hex_b,
            "777def0123456789abcdef0123456789abcdef0123456789abcdef0123456789"_hex_b};
    // Use blind15_key_pair for pubkeys: avoids the sign ambiguity of blind15_id
    auto [b15_1_pk, _1] = blind15_key_pair(seed1, server_pks[0]);
    auto [b15_2_pk, _2] = blind15_key_pair(seed1, server_pks[1]);
    auto [b15_3_pk, _3] = blind15_key_pair(seed2, server_pks[2]);
    auto [b15_4_pk, _4] = blind15_key_pair(seed2, server_pks[3]);
    auto [b15_5_pk, _5] = blind15_key_pair(seed2, server_pks[4]);
    auto [b15_6_pk, _6] = blind15_key_pair(seed1, server_pks[5]);

    auto sig1 = blind15_sign(seed1, server_pks[0], "hello"_bytes);
    CHECK(to_hex(sig1) ==
          "1a5ade20b43af0e16b3e591d6f86303938d7557c0ac54469dd4f5aea759f82d22cafa42587251756e133acdd"
          "dd8cbec2f707a9ce09a49f2193f46a91502c5006");
    CHECK(ed25519::verify(sig1, b15_1_pk, "hello"_bytes));

    auto sig2 = blind15_sign(seed1, server_pks[1], "world"_bytes);
    CHECK(to_hex(sig2) ==
          "d357f74c5ec5536840aec575051f71fdb22d70f35ef31db1715f5f694842de3b39aa647c84aa8e28ec56eb76"
          "2d237c9e030639c83f429826d419ac719cd4df03");
    CHECK(ed25519::verify(sig2, b15_2_pk, "world"_bytes));

    auto sig3 = blind15_sign(seed2, server_pks[2], "this"_bytes);
    CHECK(to_hex(sig3) ==
          "dacf91dfb411e99cd8ef4cb07b195b49289cf1a724fef122c73462818560bc29832a98d870ec4feb79dedca5"
          "b59aba6a466d3ce8f3e35adf25a1813f6989fd0a");
    CHECK(ed25519::verify(sig3, b15_3_pk, "this"_bytes));

    auto sig4 = blind15_sign(seed2, server_pks[3], "is"_bytes);
    CHECK(to_hex(sig4) ==
          "8339ea9887d3e44131e33403df160539cdc7a0a8107772172c311e95773660a0d39ed0a6c2b2c794dde1fdc6"
          "40943e403497aa02c4d1a21a7d9030742beabb05");
    CHECK(ed25519::verify(sig4, b15_4_pk, "is"_bytes));

    auto sig5 = blind15_sign(seed2, server_pks[4], ""_bytes);
    CHECK(to_hex(sig5) ==
          "8b0d6447decff3a21ec1809141580139c4a51e24977b0605fe7984439993f5377ebc9681e4962593108d03cc"
          "8b6873c5c5ba8c30287188137d2dee9ab10afd0f");
    CHECK(ed25519::verify(sig5, b15_5_pk, ""_bytes));

    auto sig6 = blind15_sign(seed1, server_pks[5], "omg!"_bytes);
    CHECK(to_hex(sig6) ==
          "946725055399376ecebb605c79f845fbf689a47f98507c2a1f239516fd9c9104e19fe533631c27ba4e744457"
          "4f0e4f0f0d422b7256ed63681a3ab2fe7e040601");
    CHECK(ed25519::verify(sig6, b15_6_pk, "omg!"_bytes));

    // Test that it works when given just the seed instead of the whole sk:
    auto sig6b = blind15_sign(seed1.first<32>(), server_pks[5], "omg!"_bytes);
    CHECK(to_hex(sig6b) ==
          "946725055399376ecebb605c79f845fbf689a47f98507c2a1f239516fd9c9104e19fe533631c27ba4e744457"
          "4f0e4f0f0d422b7256ed63681a3ab2fe7e040601");
    CHECK(ed25519::verify(sig6b, b15_6_pk, "omg!"_bytes));
}

TEST_CASE("Version 07xxx-blinded pubkey derivation", "[blinding07][key_pair]") {
    REQUIRE(sodium_init() >= 0);

    auto [pubkey, seckey] = blind_version_key_pair(seed1);
    CHECK(oxenc::to_hex(pubkey.begin(), pubkey.end()) ==
          "88e8adb27e7b8ce776fcc25bc1501fb2888fcac0308e52fb10044f789ae1a8fa");

    CHECK(oxenc::to_hex(seckey.begin() + 32, seckey.end()) ==
          oxenc::to_hex(pubkey.begin(), pubkey.end()));

    // Hash ourselves just to make sure we get what we expect for the seed part of the secret key:
    cleared_b32 expect_seed;
    hash::blake2b_key(expect_seed, "VersionCheckKey_sig"sv, seed1.first<32>());

    CHECK(oxenc::to_hex(seckey.begin(), seckey.begin() + 32) ==
          oxenc::to_hex(expect_seed.begin(), expect_seed.end()));

    CHECK(oxenc::to_hex(seckey.begin(), seckey.end()) ==
          "91faddc2c36da4f7bcf24fd977d9ca5346ae7489cfd43c58cad9eaaa6ed60f69"
          "88e8adb27e7b8ce776fcc25bc1501fb2888fcac0308e52fb10044f789ae1a8fa");
}

TEST_CASE("Version 07xxx-blinded signing", "[blinding07][sign]") {
    REQUIRE(sodium_init() >= 0);

    auto signature =
            blind_version_sign(seed1, Platform::desktop, std::chrono::sys_seconds{1234567890s});
    CHECK(oxenc::to_hex(signature.begin(), signature.end()) ==
          "143c2c9828f7680ee81e6247bc7aa4777c4991add87cd724149b00452bed4e92"
          "0fa57daf4627c68f43fcbddb2d465d5ea11def523f3befb2bbee39c769676305");

    auto [pk, sk] = blind_version_key_pair(seed1);
    auto method = "GET"sv;
    auto path = "/path/to/somewhere"sv;
    auto body = to_span("some body (once told me)");

    constexpr std::chrono::sys_seconds timestamp{1234567890s};
    std::vector<std::byte> full_message = to_vector("{}{}{}"_format(1234567890, method, path));

    auto req_sig_no_body = blind_version_sign_request(seed1, timestamp, method, path, std::nullopt);
    CHECK(ed25519::verify(req_sig_no_body, pk, full_message));

    full_message.insert(full_message.end(), body.begin(), body.end());
    auto req_sig = blind_version_sign_request(seed1, timestamp, method, path, body);
    CHECK(ed25519::verify(req_sig, pk, full_message));

    // The C API signs exactly the number it is given: a millisecond value is not taken for seconds,
    // because the caller sends that same number in the request beside the signature.
    std::array<unsigned char, 64> c_sig;
    REQUIRE(session_blind_version_sign(
            to_unsigned(seed1.data()), CLIENT_PLATFORM_DESKTOP, 1234567890, c_sig.data()));
    CHECK(oxenc::to_hex(c_sig.begin(), c_sig.end()) ==
          oxenc::to_hex(signature.begin(), signature.end()));
    REQUIRE(session_blind_version_sign(
            to_unsigned(seed1.data()), CLIENT_PLATFORM_DESKTOP, 1234567890000, c_sig.data()));
    CHECK(oxenc::to_hex(c_sig.begin(), c_sig.end()) !=
          oxenc::to_hex(signature.begin(), signature.end()));

    REQUIRE(session_blind_version_sign_request(
            to_unsigned(seed1.data()),
            1234567890,
            "GET",
            "/path/to/somewhere",
            to_unsigned(body.data()),
            body.size(),
            c_sig.data()));
    CHECK(oxenc::to_hex(c_sig.begin(), c_sig.end()) ==
          oxenc::to_hex(req_sig.begin(), req_sig.end()));
}

TEST_CASE("Communities session id blinded id matching", "[blinding][matching]") {
    std::array server_pks = {
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"sv,
            "00cdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"sv,
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"sv,
            "999def0123456789abcdef0123456789abcdef0123456789abcdef0123456789"sv,
            "888def0123456789abcdef0123456789abcdef0123456789abcdef0123456789"sv,
            "777def0123456789abcdef0123456789abcdef0123456789abcdef0123456789"sv};
    auto b15_1 = blind15_id(session_id1, server_pks[0])[0];
    auto b15_2 = blind15_id(session_id1, server_pks[1])[0];
    auto b15_3 = blind15_id(session_id2, server_pks[2])[1];
    auto b15_4 = blind15_id(session_id2, server_pks[3])[1];
    auto b15_5 = blind15_id(session_id2, server_pks[4])[1];
    auto b15_6 = blind15_id(session_id1, server_pks[5])[0];
    auto b25_1 = blind25_id(session_id1, server_pks[0]);
    auto b25_2 = blind25_id(session_id1, server_pks[1]);
    auto b25_3 = blind25_id(session_id2, server_pks[2]);
    auto b25_4 = blind25_id(session_id2, server_pks[3]);
    auto b25_5 = blind25_id(session_id2, server_pks[4]);
    auto b25_6 = blind25_id(session_id1, server_pks[5]);

    CHECK(session_id_matches_blinded_id(session_id1, b15_1, server_pks[0]));
    CHECK(session_id_matches_blinded_id(session_id1, b15_2, server_pks[1]));
    CHECK(session_id_matches_blinded_id(session_id2, b15_3, server_pks[2]));
    CHECK(session_id_matches_blinded_id(session_id2, b15_4, server_pks[3]));
    CHECK(session_id_matches_blinded_id(session_id2, b15_5, server_pks[4]));
    CHECK(session_id_matches_blinded_id(session_id1, b15_6, server_pks[5]));
    CHECK(session_id_matches_blinded_id(session_id1, b25_1, server_pks[0]));
    CHECK(session_id_matches_blinded_id(session_id1, b25_2, server_pks[1]));
    CHECK(session_id_matches_blinded_id(session_id2, b25_3, server_pks[2]));
    CHECK(session_id_matches_blinded_id(session_id2, b25_4, server_pks[3]));
    CHECK(session_id_matches_blinded_id(session_id2, b25_5, server_pks[4]));
    CHECK(session_id_matches_blinded_id(session_id1, b25_6, server_pks[5]));

    auto invalid_session_id = "9"s + session_id1.substr(1);
    auto invalid_blinded_prefix = "9"s + b15_1.substr(1);
    auto invalid_blinded_hex = b15_1;
    invalid_blinded_hex.back() = 'g';
    auto invalid_server_pk = server_pks[0].substr(0, 60);
    CHECK_THROWS_AS(
            session_id_matches_blinded_id(invalid_session_id, b15_1, server_pks[0]),
            std::invalid_argument);
    CHECK_THROWS_AS(
            session_id_matches_blinded_id(session_id1, invalid_blinded_prefix, server_pks[0]),
            std::invalid_argument);
    CHECK_THROWS_AS(
            session_id_matches_blinded_id(session_id1, ""sv, server_pks[0]), std::invalid_argument);
    CHECK_THROWS_AS(
            session_id_matches_blinded_id(session_id1, b15_1.substr(0, 65), server_pks[0]),
            std::invalid_argument);
    CHECK_THROWS_AS(
            session_id_matches_blinded_id(session_id1, invalid_blinded_hex, server_pks[0]),
            std::invalid_argument);
    CHECK_THROWS_AS(
            session_id_matches_blinded_id(session_id1, b15_1, invalid_server_pk),
            std::invalid_argument);

    auto invalid_b25_prefix = "9"s + b25_1.substr(1);
    auto invalid_b25_hex = b25_1;
    invalid_b25_hex.back() = 'g';
    CHECK_THROWS_AS(
            session_id_matches_blinded_id(session_id1, invalid_b25_prefix, server_pks[0]),
            std::invalid_argument);
    CHECK_THROWS_AS(
            session_id_matches_blinded_id(session_id1, b25_1.substr(0, 65), server_pks[0]),
            std::invalid_argument);
    CHECK_THROWS_AS(
            session_id_matches_blinded_id(session_id1, invalid_b25_hex, server_pks[0]),
            std::invalid_argument);

    // Regression: a standard (05-prefixed) session id has '5' at index 1, which the old prefix
    // check erroneously accepted; it must now be rejected as a blinded id:
    CHECK_THROWS_AS(
            session_id_matches_blinded_id(session_id1, session_id1, server_pks[0]),
            std::invalid_argument);

    // A well-formed blinded id that simply doesn't match must return false, not throw (covers both
    // the 15 and 25 branches actually running the comparison rather than being rejected up front):
    CHECK_FALSE(session_id_matches_blinded_id(session_id1, b25_2, server_pks[0]));
    CHECK_FALSE(session_id_matches_blinded_id(session_id1, b15_2, server_pks[0]));
}
