#include <oxenc/hex.h>

#include <catch2/catch_test_macros.hpp>
#include <cstring>
#include <session/config/base.hpp>
#include <session/config/user_profile.hpp>
#include <session/crypto/ed25519.hpp>
#include <session/util.hpp>
#include <string_view>
#include <thread>

#include "../src/config/internal.hpp"
#include "config_utils.hpp"
#include "utils.hpp"

using namespace session;
using namespace std::literals;

namespace {
struct UserProfileTester {
    static std::chrono::sys_seconds get_profile_updated_value(
            const session::config::UserProfile& profile) {
        return std::chrono::sys_seconds{std::chrono::seconds{profile.data["t"].integer_or(0)}};
    }

    static void set_profile_updated(
            session::config::UserProfile& profile, std::chrono::sys_seconds value) {
        profile.data["t"] = static_cast<int>(value.time_since_epoch().count());
    }

    static std::chrono::sys_seconds get_reupload_profile_updated_value(
            const session::config::UserProfile& profile) {
        return std::chrono::sys_seconds{std::chrono::seconds{profile.data["T"].integer_or(0)}};
    }

    static void set_reupload_profile_updated(
            session::config::UserProfile& profile, std::chrono::sys_seconds value) {
        profile.data["T"] = static_cast<int>(value.time_since_epoch().count());
    }

    static int64_t get_raw_profile_updated_value(const session::config::UserProfile& profile) {
        return profile.data["t"].integer_or(0);
    }

    // The url a client that does not read `B` shows: the re-upload whenever `T > t`.
    static std::string legacy_pic_url(const session::config::UserProfile& profile) {
        bool reupload = profile.data["T"].integer_or(0) > profile.data["t"].integer_or(0);
        return std::string{profile.data[reupload ? "P" : "p"].string_view_or("")};
    }

    static std::string raw_reupload_source(const session::config::UserProfile& profile) {
        return std::string{profile.data["B"].string_view_or("")};
    }

    static void set_raw_reupload_source(session::config::UserProfile& profile, std::string b) {
        profile.data["B"] = std::move(b);
    }
};

session::config::profile_pic test_pic(std::string url, unsigned char k) {
    return {std::move(url), std::vector<std::byte>(32, std::byte{k})};
}

// Pushes what each of two devices holds and merges it into the other, as each polling the
// account's swarm would.
void exchange(session::config::UserProfile& a, session::config::UserProfile& b) {
    static int n = 0;
    n++;
    auto [seqno_a, push_a, obs_a] = a.push();
    auto [seqno_b, push_b, obs_b] = b.push();
    REQUIRE(push_a.size() == 1);
    REQUIRE(push_b.size() == 1);
    auto hash_a = "hash{}a"_format(n), hash_b = "hash{}b"_format(n);
    a.confirm_pushed(seqno_a, {hash_a});
    b.confirm_pushed(seqno_b, {hash_b});
    std::vector<std::pair<std::string, std::span<const std::byte>>> to_a{{hash_b, push_b[0]}},
            to_b{{hash_a, push_a[0]}};
    a.merge(to_a);
    b.merge(to_b);
}
}  // namespace

TEST_CASE("UserProfile", "[config][user_profile]") {

    const auto seed = "0123456789abcdef0123456789abcdef00000000000000000000000000000000"_hex_b;
    auto [ed_pk, ed_sk] = ed25519::keypair(seed);
    auto curve_pk = ed25519::pk_to_x25519(ed_pk);

    REQUIRE(oxenc::to_hex(ed_pk.begin(), ed_pk.end()) ==
            "4cb76fdc6d32278e3f83dbf608360ecc6b65727934b85d2fb86862ff98c46ab7");
    REQUIRE(oxenc::to_hex(curve_pk.begin(), curve_pk.end()) ==
            "d2ad010eeb72d72e561d9de7bd7b6989af77dcabffa03a5111a6c859ae5c3a72");
    CHECK(oxenc::to_hex(seed.begin(), seed.end()) ==
          oxenc::to_hex(ed_sk.begin(), ed_sk.begin() + 32));

    session::config::UserProfile profile{seed, std::nullopt};

    CHECK_THROWS(
            profile.set_name("123456789012345678901234567890123456789012345678901234567890123456789"
                             "0123456789012345678901234567890A"));
    CHECK_NOTHROW(
            profile.set_name_truncated("12345678901234567890123456789012345678901234567890123456789"
                                       "01234567890123456789012345678901234567890A"));
    CHECK(profile.get_name() ==
          "1234567890123456789012345678901234567890123456789012345678901234567890123456789012345678"
          "901234567890");
    CHECK_NOTHROW(
            profile.set_name_truncated("12345678901234567890123456789012345678901234567890123456789"
                                       "01234567890123456789012345678901234567🎂"));
    CHECK(profile.get_name() ==
          "1234567890123456789012345678901234567890123456789012345678901234567890123456789012345678"
          "901234567");
    CHECK_NOTHROW(
            profile.set_name_truncated("12345678901234567890123456789012345678901234567890123456789"
                                       "012345678901234567890123456789012345🎂🎂"));
    CHECK(profile.get_name() ==
          "1234567890123456789012345678901234567890123456789012345678901234567890123456789012345678"
          "9012345🎂");
}

TEST_CASE("UserProfile push, dump, merge and conflicts", "[config][user_profile]") {

    const auto seed = "0123456789abcdef0123456789abcdef00000000000000000000000000000000"_hex_b;
    auto [ed_pk, ed_sk] = ed25519::keypair(seed);
    auto curve_pk = ed25519::pk_to_x25519(ed_pk);

    REQUIRE(oxenc::to_hex(ed_pk.begin(), ed_pk.end()) ==
            "4cb76fdc6d32278e3f83dbf608360ecc6b65727934b85d2fb86862ff98c46ab7");
    REQUIRE(oxenc::to_hex(curve_pk.begin(), curve_pk.end()) ==
            "d2ad010eeb72d72e561d9de7bd7b6989af77dcabffa03a5111a6c859ae5c3a72");

    // Initialize a brand new, empty config because we have no dump data to deal with.
    session::config::UserProfile conf{ed_sk, std::nullopt};

    // We don't need to push anything, since this is an empty config
    CHECK_FALSE(conf.needs_push());
    // And we haven't changed anything so don't need to dump to db
    CHECK_FALSE(conf.needs_dump());

    // Since it's empty there shouldn't be a name.
    CHECK_FALSE(conf.get_name());

    // We don't need to push since we haven't changed anything, so this call is mainly just for
    // testing:
    auto [seqno0, to_push0, obs0] = conf.push();
    CHECK(seqno0 == 0);
    REQUIRE(to_push0.size() == 1);
    CHECK(to_push0[0].size() == 256 + 176);  // 176 = protobuf overhead
    CHECK(conf.encryption_domain() == "UserProfile"sv);

    // There's nothing particularly profound about this value (it is multiple layers of nested
    // protobuf with some encryption and padding halfway through); this test is just here to ensure
    // that our pushed messages are deterministic:
    CHECK(oxenc::to_hex(to_push0[0]) ==
          "080112ab030a0012001aa20308062801429b0326ec9746282053eb119228e6c36012966e7d2642163169ba39"
          "98af44ca65f967768dd78ee80fffab6f809f6cef49c73a36c82a89622ff0de2ceee06b8c638e2c876fa9047f"
          "449dbe24b1fc89281a264fe90abdeffcdd44f797bd4572a6c5ae8d88bf372c3c717943ebd570222206fabf0e"
          "e9f3c6756f5d71a32616b1df53d12887961f5c129207a79622ccc1a4bba976886d9a6ddf0fe5d570e5075d01"
          "ecd627f656e95f27b4c40d5661b5664cedd3e568206effa1308b0ccd663ca61a6d39c0731891804a8cf5edcf"
          "8b98eaa5580c3d436e22156e38455e403869700956c3c1dd0b4470b663e75c98c5b859b53ccef6559215d804"
          "9f755be9c2d6b3f4a310f97c496fc392f65b6431dd87788ac61074fd8cd409702e1b839b3f774d38cf8b28f0"
          "226c4efa5220ac6ae060793e36e7ef278d42d042f15b21291f3bb29e3158f09d154b93f83fd8a319811a26cb"
          "5240d90cbb360fafec0b7eff4c676ae598540813d062dc9468365c73b4cfa2ffd02d48cdcd8f0c71324c6d0a"
          "60346a7a0e50af3be64684b37f9e6c831115bf112ddd18acde08eaec376f0872a3952000");

    // These should also be unset:
    CHECK(conf.get_profile_pic().empty());
    CHECK(conf.get_nts_priority() == 0);
    CHECK_FALSE(conf.get_nts_expiry());

    // Now let's go set them:
    conf.set_name("Kallie");
    conf.set_profile_pic(
            "http://example.org/omg-pic-123.bmp", "secret78901234567890123456789012"_bytes);
    conf.set_nts_priority(9);
    UserProfileTester::set_profile_updated(conf, std::chrono::sys_seconds{123s});

    // Retrieve them just to make sure they set properly:
    CHECK(conf.get_name() == "Kallie"sv);

    auto pic = conf.get_profile_pic();
    REQUIRE_FALSE(pic.empty());
    CHECK(pic.url == "http://example.org/omg-pic-123.bmp");
    CHECK(std::ranges::equal(pic.key, "secret78901234567890123456789012"_bytes));

    CHECK(conf.get_nts_priority() == 9);

    // Since we've made changes, we should need to push new config to the swarm, *and* should need
    // to dump the updated state:
    CHECK(conf.needs_push());
    CHECK(conf.needs_dump());
    auto [seqno, to_push, obs] = conf.push();
    CHECK(seqno == 1);  // incremented since we made changes (this only increments once between
                        // dumps; even though we changed two fields here).

    // The hash of a completely empty, initial seqno=0 message:
    auto exp_hash0 = "ea173b57beca8af18c3519a7bbf69c3e7a05d1c049fa9558341d8ebb48b0c965"_hex_b;

    // The data to be actually pushed, expanded like this to make it somewhat human-readable:
    // clang-format off
    auto exp_push1_decrypted = session::to_vector(
        "d"
          "1:#" "i1e"
          "1:&" "d"
            "1:+" "i9e"
            "1:n" "6:Kallie"
            "1:p" "34:http://example.org/omg-pic-123.bmp"
            "1:q" "32:secret78901234567890123456789012"
            "1:t" "i123e"
          "e"
          "1:<" "l"
            "l" "i0e" "32:" + session::to_string(exp_hash0) + "de" "e"
          "e"
          "1:=" "d"
            "1:+" "0:"
            "1:n" "0:"
            "1:p" "0:"
            "1:q" "0:"
            "1:t" "0:"
          "e"
        "e");
    // clang-format on
    auto exp_push1_encrypted =
            "9693a69686da3055f1ecdfb239c3bf8e746951a36d888c2fb7c02e856a5c2091b24e39a7e1af828f"
            "1fa09fe8bf7d274afde0a0847ba143c43ffb8722301b5ae32e2f078b9a5e19097403336e50b18c84"
            "aade446cd2823b011f97d6ad2116a53feb814efecc086bc172d31f4214b4d7c630b63bbe575b0868"
            "2d146da44915063a07a78556ab5eff4f67f6aa26211e8d330b53d28567a931028c393709a325425d"
            "e7486ccde24416a7fd4a8ba5fa73899c65f4276dfaddd5b2100adcf0f793104fb235b31ce32ec656"
            "056009a9ebf58d45d7d696b74e0c7ff0499c4d23204976f19561dc0dba6dc53a2497d28ce03498ea"
            "49bf122762d7bc1d6d9c02f6d54f8384"_hex_b;

    // We haven't dumped, so still need to dump:
    CHECK(conf.needs_dump());
    // We did call push, but we haven't confirmed it as stored yet, so this will still return true:
    CHECK(conf.needs_push());

    auto dump1 = conf.dump();
    // (in a real client we'd now store this to disk)

    CHECK_FALSE(conf.needs_dump());

    // clang-format off
    CHECK(printable(dump1) == printable(
        "d"
          "1:!" "i2e"
          "1:${}:{}"
          "1:(" "le"
          "1:)" "le"
          "1:*" "de"
          "1:+" "de"
        "e"_format(exp_push1_decrypted.size(), session::to_string(exp_push1_decrypted))));
    // clang-format on

    // So now imagine we got back confirmation from the swarm that the push has been stored:
    conf.confirm_pushed(seqno, {"fakehash1"});

    CHECK_FALSE(conf.needs_push());
    CHECK(conf.needs_dump());  // The confirmation changes state, so this makes us need a dump
                               // again.
    dump1 = conf.dump();

    // clang-format off
    CHECK(printable(dump1) == printable(
        "d"
          "1:!" "i0e"
          "1:${}:{}"
          "1:(" "l" "9:fakehash1" "e"
          "1:)" "le"
          "1:*" "de"
          "1:+" "de"
        "e"_format(exp_push1_decrypted.size(), session::to_string(exp_push1_decrypted))));
    // clang-format on

    CHECK_FALSE(conf.needs_dump());

    // Now we're going to set up a second, competing config object (in the real world this would be
    // another Session client somewhere).

    // Start with an empty config, as above:
    session::config::UserProfile conf2{ed_sk, std::nullopt};
    CHECK_FALSE(conf2.needs_dump());

    // Now imagine we just pulled down the encrypted string from the swarm; we merge it into conf2:
    std::vector<std::pair<std::string, std::span<const std::byte>>> merge_configs;
    merge_configs.emplace_back("fakehash1", exp_push1_encrypted);
    CHECK(conf2.merge(merge_configs) == std::unordered_set{{"fakehash1"s}});

    // Our state has changed, so we need to dump:
    CHECK(conf2.needs_dump());
    conf2.dump();
    // (store in db)
    CHECK_FALSE(conf2.needs_dump());

    // We *don't* need to push: even though we updated, all we did is update to the merged data (and
    // didn't have any sort of merge conflict needed):
    REQUIRE_FALSE(conf2.needs_push());

    // Now let's create a conflicting update:

    // Change the name on both clients:
    conf.set_name("Nibbler");
    UserProfileTester::set_profile_updated(conf, std::chrono::sys_seconds{123s});

    conf2.set_name("Raz");

    // And, on conf2, we're also going to change some other things:
    conf2.set_profile_pic("http://new.example.com/pic", "qwert\0yuio1234567890123456789012"_bytes);

    conf2.set_nts_expiry(86400s);
    CHECK(conf2.get_nts_expiry() == 86400s);

    // Note-to-self's own delete-before pair: it needs them here because it has no contacts entry to
    // carry them, unlike every other conversation.
    constexpr std::chrono::sys_seconds unset{};
    constexpr std::chrono::sys_seconds t0{1700000000s};
    CHECK(conf2.get_nts_delete_before() == unset);
    CHECK(conf2.get_nts_delete_attach_before() == unset);
    conf2.set_nts_delete_before(t0);
    conf2.set_nts_delete_attach_before(t0 + 500s);
    CHECK(conf2.get_nts_delete_before() == t0);
    CHECK(conf2.get_nts_delete_attach_before() == t0 + 500s);
    // The epoch clears, rather than being stored as a time.
    conf2.set_nts_delete_before(unset);
    CHECK(conf2.get_nts_delete_before() == unset);
    CHECK(conf2.get_nts_delete_attach_before() == t0 + 500s);

    // Deleting the messages takes their attachments too, so an attachment instruction the message
    // one already covers is dropped rather than kept saying nothing.
    conf2.set_nts_delete_before(t0 + 500s);
    CHECK(conf2.get_nts_delete_attach_before() == unset);

    // And from the other side: one that arrives already covered is not recorded at all.
    conf2.set_nts_delete_attach_before(t0 + 400s);
    CHECK(conf2.get_nts_delete_attach_before() == unset);

    // A later one still means something, and is kept.
    conf2.set_nts_delete_attach_before(t0 + 900s);
    CHECK(conf2.get_nts_delete_attach_before() == t0 + 900s);
    CHECK(conf2.get_nts_delete_before() == t0 + 500s);

    CHECK_FALSE(conf2.get_blinded_msgreqs());
    conf2.set_blinded_msgreqs(false);
    CHECK(conf2.get_blinded_msgreqs() == false);
    conf2.set_blinded_msgreqs(std::nullopt);
    CHECK_FALSE(conf2.get_blinded_msgreqs());
    conf2.set_blinded_msgreqs(true);
    CHECK(conf2.get_blinded_msgreqs() == true);

    CHECK_FALSE(conf2.get_pro_auto_renewing());
    conf2.set_pro_auto_renewing(true);
    CHECK(conf2.get_pro_auto_renewing());
    conf2.set_pro_auto_renewing(false);
    CHECK_FALSE(conf2.get_pro_auto_renewing());

    CHECK(conf2.get_pro_grace_period() == 0s);
    conf2.set_pro_grace_period(1h);
    CHECK(conf2.get_pro_grace_period() == 1h);
    // Zero erases and reads back as 0 -- unset and zero are the same account state here, which is
    // why there is deliberately no presence check to go with it.
    conf2.set_pro_grace_period(0s);
    CHECK(conf2.get_pro_grace_period() == 0s);
    // Negative clears rather than storing a negative duration.
    conf2.set_pro_grace_period(-5s);
    CHECK(conf2.get_pro_grace_period() == 0s);

    UserProfileTester::set_profile_updated(conf2, std::chrono::sys_seconds{124s});

    // Both have changes, so push need a push
    CHECK(conf.needs_push());
    CHECK(conf2.needs_push());
    std::tie(seqno, to_push, obs) = conf.push();
    CHECK(seqno == 2);  // incremented, since we made a field change
    conf.confirm_pushed(seqno, {"fakehash2"});

    auto [seqno2, to_push2, obs2] = conf2.push();
    CHECK(seqno2 == 2);  // incremented, since we made a field change
    conf2.confirm_pushed(seqno2, {"fakehash3"});

    conf.dump();
    conf2.dump();
    // (store in db)

    // Since we set different things, we're going to get back different serialized data to be
    // pushed:
    REQUIRE(to_push.size() == 1);
    REQUIRE(to_push2.size() == 1);
    CHECK(printable(to_push[0]) != printable(to_push2[0]));

    // Now imagine that each client pushed its `seqno=2` config to the swarm, but then each client
    // also fetches new messages and pulls down the other client's `seqno=2` value.

    // Feed the new config into each other.  (This array could hold multiple configs if we pulled
    // down more than one).
    merge_configs.clear();
    merge_configs.emplace_back("fakehash2", to_push[0]);
    CHECK(conf2.merge(merge_configs) == std::unordered_set{{"fakehash2"s}});
    merge_configs.clear();
    merge_configs.emplace_back("fakehash3", to_push2[0]);
    CHECK(conf.merge(merge_configs) == std::unordered_set{{"fakehash3"s}});

    // Now after the merge we *will* want to push from both client, since both will have generated a
    // merge conflict update (with seqno = 3).
    std::tie(seqno, to_push, obs) = conf.push();
    std::tie(seqno2, to_push2, obs2) = conf2.push();

    REQUIRE(seqno == 3);
    REQUIRE(seqno2 == 3);
    REQUIRE(conf.needs_push());
    REQUIRE(conf2.needs_push());

    // They should have resolved the conflict to the same thing:
    CHECK(conf.get_name() == "Nibbler"sv);
    CHECK(conf2.get_name() == "Nibbler"sv);
    // (Note that they could have also both resolved to "Raz" here, but the hash of the serialized
    // message just happens to have a higher hash -- and thus gets priority -- for this particular
    // test).

    // Since only one of them set a profile pic there should be no conflict there:
    for (auto* c : {&conf, &conf2}) {
        pic = c->get_profile_pic();
        REQUIRE_FALSE(pic.empty());
        CHECK(pic.url == "http://new.example.com/pic");
        CHECK(oxenc::to_hex(pic.key) ==
              "7177657274007975696f31323334353637383930313233343536373839303132");

        CHECK(c->get_nts_priority() == 9);
        CHECK(c->get_nts_expiry() == 86400s);
        CHECK(c->get_blinded_msgreqs() == true);
    }

    conf.confirm_pushed(seqno, {"fakehash4"});
    conf2.confirm_pushed(seqno2, {"fakehash4"});

    conf.dump();
    conf2.dump();
    // (store in db)

    CHECK_FALSE(conf.needs_dump());
    CHECK_FALSE(conf2.needs_dump());
    CHECK_FALSE(conf.needs_push());
    CHECK_FALSE(conf2.needs_push());

    // Check the current pic
    pic = conf.get_profile_pic();
    REQUIRE_FALSE(pic.empty());
    CHECK(pic.url == "http://new.example.com/pic");
    CHECK(std::ranges::equal(pic.key, "qwert\0yuio1234567890123456789012"_bytes));

    // Reupload the "current" pic and confirm it gets returned
    conf.set_reupload_profile_pic("testUrl", "secret78901234567890123456789000"_bytes);

    pic = conf.get_profile_pic();
    REQUIRE_FALSE(pic.empty());
    CHECK(pic.url == "testUrl");
    CHECK(std::ranges::equal(pic.key, "secret78901234567890123456789000"_bytes));

    // Upload a "new" pic and it now gets returned
    const auto new_key = "secret78901234567890123456789111"_bytes;
    conf.set_profile_pic("testNewUrl", new_key);
    pic = conf.get_profile_pic();
    REQUIRE_FALSE(pic.empty());
    CHECK(pic.url == "testNewUrl");
    CHECK(std::ranges::equal(pic.key, new_key));

    // Ensure the timestamp for the last modified pic gets updated correctly when the name gets set
    UserProfileTester::set_profile_updated(conf, std::chrono::sys_seconds{0s});
    UserProfileTester::set_reupload_profile_updated(conf, std::chrono::sys_seconds{0s});

    conf.set_profile_pic("testNewUrl", new_key);
    UserProfileTester::set_profile_updated(conf, std::chrono::sys_seconds{123s});
    conf.set_name("test1");
    CHECK(UserProfileTester::get_profile_updated_value(conf) != std::chrono::sys_seconds{123s});
    UserProfileTester::set_profile_updated(conf, std::chrono::sys_seconds{0s});

    UserProfileTester::set_reupload_profile_updated(conf, std::chrono::sys_seconds{124s});
    conf.set_reupload_profile_pic("testNewUrl", new_key);
    conf.set_name("test2");
    CHECK(UserProfileTester::get_reupload_profile_updated_value(conf) !=
          std::chrono::sys_seconds{124s});

    // Ensure the timestamp for the last modified pic gets updated correctly when the blinded msgreq
    // is set
    UserProfileTester::set_profile_updated(conf, std::chrono::sys_seconds{0s});
    UserProfileTester::set_reupload_profile_updated(conf, std::chrono::sys_seconds{0s});

    conf.set_profile_pic("http://example.org/omg-pic-124.bmp", new_key);
    UserProfileTester::set_profile_updated(conf, std::chrono::sys_seconds{123s});
    conf.set_blinded_msgreqs(false);
    CHECK(UserProfileTester::get_profile_updated_value(conf) != std::chrono::sys_seconds{123s});
    UserProfileTester::set_profile_updated(conf, std::chrono::sys_seconds{0s});

    UserProfileTester::set_reupload_profile_updated(conf, std::chrono::sys_seconds{124s});
    conf.set_reupload_profile_pic("http://example.org/omg-pic-124.bmp", new_key);
    conf.set_blinded_msgreqs(true);
    CHECK(UserProfileTester::get_reupload_profile_updated_value(conf) !=
          std::chrono::sys_seconds{124s});

    // Ensure the timestamp is stored in seconds (was incorrectly stored as microseconds)
    auto before_seconds =
            std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
    conf.set_profile_pic("http://example.org/omg-pic-125.bmp", new_key);
    auto after_seconds = std::chrono::ceil<std::chrono::seconds>(std::chrono::system_clock::now());

    auto raw_value = UserProfileTester::get_raw_profile_updated_value(conf);
    INFO("Checking if raw_value " << raw_value << " is within the range ["
                                  << before_seconds.time_since_epoch().count() << ", "
                                  << after_seconds.time_since_epoch().count() << "]");
    CHECK(raw_value >= before_seconds.time_since_epoch().count());
    CHECK(raw_value <= after_seconds.time_since_epoch().count());
}

TEST_CASE("UserProfile media-saved notifications", "[config][user_profile]") {
    const auto seed = "0123456789abcdef0123456789abcdef00000000000000000000000000000000"_hex_b;
    session::config::UserProfile profile{seed, std::nullopt};

    // The default is to tell them, and it costs nothing to carry: an account that has never touched
    // this has no key for it, which is the whole reason the key is stored the other way up.
    CHECK(profile.get_notify_media_saved());
    CHECK_FALSE(profile.needs_push());

    profile.set_notify_media_saved(false);
    CHECK_FALSE(profile.get_notify_media_saved());
    CHECK(profile.needs_push());

    // Setting it back removes the key rather than storing a 0.
    profile.set_notify_media_saved(true);
    CHECK(profile.get_notify_media_saved());

    // Whether the key is really gone is not something the accessor can tell us, since absent and
    // false answer the same; a config built from the dump carries only what was stored.
    auto [seqno, push, obs] = profile.push();
    profile.confirm_pushed(seqno, {"fakehash"});
    session::config::UserProfile reloaded{seed, profile.make_dump()};
    CHECK(reloaded.get_notify_media_saved());
    reloaded.set_notify_media_saved(true);
    CHECK_FALSE(reloaded.needs_push());
}

TEST_CASE("UserProfile media-saved does not age the profile", "[config][user_profile]") {
    const auto seed = "0123456789abcdef0123456789abcdef00000000000000000000000000000000"_hex_b;
    session::config::UserProfile profile{seed, std::nullopt};

    profile.set_name("Leela");
    auto stamped = profile.get_profile_updated();
    REQUIRE(stamped > std::chrono::sys_seconds{});

    // `t`/`T` say when the *profile* last changed, and a client uses that to decide whose name and
    // picture win.  This is not the profile, so advancing it would claim ours is fresher than it is
    // and could make a stale name beat a newer one from another device.
    profile.set_notify_media_saved(false);
    CHECK(profile.get_profile_updated() == stamped);
}

TEST_CASE("user profile timestamp update bug", "[config][user_profile]") {

    const auto seed = "0123456789abcdef0123456789abcdef00000000000000000000000000000000"_hex_b;

    session::config::UserProfile profile{seed, std::nullopt};

    // Initially the code would update `profile_updated` even if the data hadn't changed, this test
    // verifies that no longer happens
    auto key = to_vector("qwerty78901234567890123456789012"_bytes);
    std::string url = "http://example.com/huge.bmp";
    profile.set_name("Nibbler");
    profile.set_blinded_msgreqs(true);
    profile.set_profile_pic(url, key);
    auto seconds_before_call = profile.get_profile_updated();
    ScopedClockOffset later{2s};
    profile.set_name("Nibbler");
    profile.set_blinded_msgreqs(true);
    profile.set_profile_pic(url, key);
    auto seconds_after_call = profile.get_profile_updated();
    CHECK(profile.get_profile_updated() == seconds_before_call);

    // Also make sure it does change
    profile.set_name("Nibbler1");
    CHECK(profile.get_profile_updated() != seconds_before_call);
}

TEST_CASE("UserProfile Pro Storage", "[config][user_profile][pro]") {

    const auto seed = "0123456789abcdef0123456789abcdef00000000000000000000000000000000"_hex_b;

    session::config::UserProfile profile{seed, std::nullopt};

    // Ensure the bitset is being updated correctly
    CHECK(profile.get_profile_flags() == ProProfileFlags::None);

    profile.set_pro_badge(true);
    CHECK(contains(profile.get_profile_flags(), ProProfileFlags::ProBadge));

    profile.set_pro_badge(false);
    CHECK(profile.get_profile_flags() == ProProfileFlags::None);

    profile.set_animated_avatar(true);
    CHECK(contains(profile.get_profile_flags(), ProProfileFlags::AnimatedAvatar));

    profile.set_animated_avatar(false);
    CHECK(profile.get_profile_flags() == ProProfileFlags::None);

    profile.set_pro_badge(true);
    profile.set_animated_avatar(true);
    CHECK(contains(profile.get_profile_flags(), ProProfileFlags::ProBadge));
    CHECK(contains(profile.get_profile_flags(), ProProfileFlags::AnimatedAvatar));

    profile.set_animated_avatar(false);
    CHECK(contains(profile.get_profile_flags(), ProProfileFlags::ProBadge));
    CHECK_FALSE(contains(profile.get_profile_flags(), ProProfileFlags::AnimatedAvatar));

    {
        session::config::UserProfile profile2{seed, profile.dump()};
        CHECK(contains(profile2.get_profile_flags(), ProProfileFlags::ProBadge));
        CHECK_FALSE(contains(profile2.get_profile_flags(), ProProfileFlags::AnimatedAvatar));
    }

    // Ensure the pro config is being stored correctly
    auto [rotating_pk, rotating_sk] = ed25519::keypair();
    auto [signing_pk, signing_sk] = ed25519::keypair();

    session::config::ProConfig pro_cpp = {};
    {
        pro_cpp.rotating_privkey = rotating_sk;
        pro_cpp.proof.rotating_pubkey = rotating_pk;
        pro_cpp.proof.expiry_at = std::chrono::sys_seconds(1s);
        constexpr auto revocation_tag =
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"_hex_b;
        static_assert(pro_cpp.proof.revocation_tag.max_size() == revocation_tag.size());
        std::memcpy(
                pro_cpp.proof.revocation_tag.data(), revocation_tag.data(), revocation_tag.size());
    }

    UserProfileTester::set_profile_updated(profile, std::chrono::sys_seconds{123s});
    CHECK(profile.get_profile_updated().time_since_epoch().count() == 123);
    CHECK_FALSE(profile.get_pro_config().has_value());
    profile.set_pro_config(pro_cpp);
    CHECK(profile.get_pro_config() == pro_cpp);
    CHECK(profile.get_profile_updated().time_since_epoch().count() != 123);

    {
        session::config::UserProfile profile2{seed, profile.dump()};
        CHECK(profile.get_pro_config() == pro_cpp);
    }

    profile.remove_pro_config();
    CHECK_FALSE(profile.get_pro_config().has_value());

    auto access_expiry = std::chrono::sys_seconds{std::chrono::seconds{500}};
    profile.set_pro_access_expiry(access_expiry);
    CHECK(profile.get_pro_access_expiry() == access_expiry);

    // Pro auto-renewing flag: presence-only, defaults to false, and (backend-derived state, not a
    // user edit) does not stamp the profile-updated timestamp.
    CHECK_FALSE(profile.get_pro_auto_renewing());
    UserProfileTester::set_profile_updated(profile, std::chrono::sys_seconds{456s});
    profile.set_pro_auto_renewing(true);
    CHECK(profile.get_pro_auto_renewing());
    CHECK(profile.get_profile_updated().time_since_epoch().count() == 456);
    profile.set_pro_auto_renewing(false);
    CHECK_FALSE(profile.get_pro_auto_renewing());

    // Grace period: synced so any device can compute when coverage actually ends, at `E + G`. `E`
    // is the payment-due date -- the instant the term was paid through -- and `G` is how much
    // longer the backend keeps serving past it (the store's dunning window plus its renewal-latency
    // allowance). Carrying `G` is the whole reason this key exists: `E` alone cannot answer it.
    CHECK(profile.get_pro_grace_period() == 0s);
    UserProfileTester::set_profile_updated(profile, std::chrono::sys_seconds{456s});
    profile.set_pro_grace_period(1h);
    CHECK(profile.get_pro_grace_period() == 1h);
    // Backend-derived, like E/I/R/A: no profile-updated bump.
    CHECK(profile.get_profile_updated().time_since_epoch().count() == 456);
    // The property the key exists for: expiry plus grace is the instant coverage ends.
    profile.set_pro_access_expiry(std::chrono::sys_seconds{5000s});
    CHECK(*profile.get_pro_access_expiry() + profile.get_pro_grace_period() ==
          std::chrono::sys_seconds{5000s} + 1h);
    // Zero clears; unset and zero are indistinguishable *and* equivalent (coverage ends at `E`).
    profile.set_pro_grace_period(0s);
    CHECK(profile.get_pro_grace_period() == 0s);
    CHECK(*profile.get_pro_access_expiry() + profile.get_pro_grace_period() ==
          std::chrono::sys_seconds{5000s});

    // Clearing `E` clears the renewing flag with it, for the same reason it clears `G`: `A`
    // describes the subscription `E` denotes, and a renewing flag with no expiry beside it
    // describes a subscription that is not there. Pinned because the alternative -- every consumer
    // testing `E` before reading `A` -- is a convention nothing enforces.
    profile.set_pro_auto_renewing(true);
    profile.set_pro_access_expiry(std::chrono::sys_seconds{9000s});
    CHECK(profile.get_pro_auto_renewing());
    profile.set_pro_access_expiry(std::nullopt);
    CHECK_FALSE(profile.get_pro_auto_renewing());
    CHECK(profile.get_pro_grace_period() == 0s);
    CHECK_FALSE(profile.get_pro_access_expiry().has_value());

    // Clearing `E` also clears `G`: the pair is only meaningful as `E + G`, so a `G` that outlived
    // its `E` would silently pair with the NEXT `E` write -- and that write is typically a proof
    // outcome, which carries no grace to correct it with. Enforced in the setter, not at call
    // sites.
    profile.set_pro_grace_period(1h);
    CHECK(profile.get_pro_grace_period() == 1h);
    profile.set_pro_access_expiry(std::nullopt);
    CHECK_FALSE(profile.get_pro_access_expiry().has_value());
    CHECK(profile.get_pro_grace_period() == 0s);
    // ...and a later `E` write therefore cannot inherit the stale grace.
    profile.set_pro_access_expiry(std::chrono::sys_seconds{9000s});
    CHECK(*profile.get_pro_access_expiry() + profile.get_pro_grace_period() ==
          std::chrono::sys_seconds{9000s});

    // Refund-requested flag (synced via config, not the Pro backend)
    CHECK_FALSE(profile.get_refund_requested().has_value());

    const auto now = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());

    // A recent request is returned as-is, and stamps the profile-updated timestamp so it
    // time-orders across devices.
    UserProfileTester::set_profile_updated(profile, std::chrono::sys_seconds{456s});
    auto refund_at = now - 1h;
    profile.set_refund_requested(refund_at);
    CHECK(profile.get_refund_requested() == refund_at);
    CHECK(profile.get_profile_updated().time_since_epoch().count() != 456);

    {
        // Round-trips through a dump/reload.
        session::config::UserProfile profile2{seed, profile.dump()};
        CHECK(profile2.get_refund_requested() == refund_at);
    }

    // A stored value more than a week old is ignored on read (treated as absent).
    profile.set_refund_requested(now - std::chrono::weeks{2});
    CHECK_FALSE(profile.get_refund_requested().has_value());

    // Clearing removes it entirely.
    profile.set_refund_requested(std::nullopt);
    CHECK_FALSE(profile.get_refund_requested().has_value());

    // Pro-prepaid ("purchase in flight") marker: insert-only-if-not-pro, 1-week read gate, and
    // auto-clear when entitlement lands. (No proof, access expiry in the past -> not currently
    // pro.)
    CHECK_FALSE(profile.get_pro_prepaid().has_value());

    auto prepaid_at = now - 1h;
    profile.set_pro_prepaid(prepaid_at);
    CHECK(profile.get_pro_prepaid() == prepaid_at);

    // A stale (>1wk) marker is ignored on read.
    profile.set_pro_prepaid(now - std::chrono::weeks{2});
    CHECK_FALSE(profile.get_pro_prepaid().has_value());

    // Confirming a live access expiry clears the marker (entitlement arrived).
    profile.set_pro_prepaid(prepaid_at);
    REQUIRE(profile.get_pro_prepaid().has_value());
    profile.set_pro_access_expiry(now + 1h);
    CHECK_FALSE(profile.get_pro_prepaid().has_value());

    // While pro (live access expiry), setting the marker is a no-op.
    profile.set_pro_prepaid(prepaid_at);
    CHECK_FALSE(profile.get_pro_prepaid().has_value());

    // A landed (still-valid) proof also clears it: back to not-pro, mark pending, store a proof.
    profile.set_pro_access_expiry(std::nullopt);
    profile.set_pro_prepaid(prepaid_at);
    REQUIRE(profile.get_pro_prepaid().has_value());
    pro_cpp.proof.expiry_at = now + 1h;
    profile.set_pro_config(pro_cpp);
    CHECK_FALSE(profile.get_pro_prepaid().has_value());

    // Explicit clear via nullopt.
    profile.remove_pro_config();
    profile.set_pro_prepaid(prepaid_at);
    REQUIRE(profile.get_pro_prepaid().has_value());
    profile.set_pro_prepaid(std::nullopt);
    CHECK_FALSE(profile.get_pro_prepaid().has_value());

    // pro_renewal_target: centralised "when to renew" decision.
    {
        session::config::UserProfile pr{seed, std::nullopt};

        // No proof and no purchase in flight -> not Pro, nothing to fetch.
        CHECK_FALSE(pr.pro_renewal_target(now).has_value());

        // No proof but a purchase in flight (prepaid) -> fetch immediately.
        pr.set_pro_prepaid(now - 1h);
        REQUIRE(pr.get_pro_prepaid().has_value());
        CHECK(pr.pro_renewal_target(now) == now);
        pr.set_pro_prepaid(std::nullopt);

        auto store_proof = [&](std::chrono::sys_seconds expiry) {
            session::config::ProConfig pc = {};
            pc.rotating_privkey = rotating_sk;  // any valid 64-byte key (only sizes matter here)
            pc.proof.rotating_pubkey = rotating_pk;
            pc.proof.expiry_at = expiry;
            pr.set_pro_config(pc);
        };

        // Valid proof (10 days out), entitlement a month out -> preemptive ~1h before expiry.
        auto expiry = now + 10 * 24h;
        store_proof(expiry);
        pr.set_pro_access_expiry(now + 30 * 24h);
        auto target = pr.pro_renewal_target(now);
        REQUIRE(target.has_value());
        CHECK(*target <= expiry - 59min);
        CHECK(*target >= expiry - 61min);

        // Same proof but entitlement ending within the hour -> don't renew.
        pr.set_pro_access_expiry(now + 30min);
        CHECK_FALSE(pr.pro_renewal_target(now).has_value());

        // No access expiry at all -> don't preemptively renew.
        pr.set_pro_access_expiry(std::nullopt);
        CHECK_FALSE(pr.pro_renewal_target(now).has_value());

        // Expired proof -> renew immediately, regardless of entitlement.
        store_proof(now - 1h);
        CHECK(pr.pro_renewal_target(now) == now);

        // Near-boundary deferral: when renewal is already due and `now` sits at a rotating-seed
        // period boundary, defer by PRO_RENEWAL_BOUNDARY_DEFER as long as that leaves at least
        // PRO_RENEWAL_BOUNDARY_MIN_VALIDITY of proof validity; otherwise just renew now.
        auto at_boundary = now - now.time_since_epoch() % session::PRO_ROTATING_SEED_PERIOD;
        pr.set_pro_access_expiry(at_boundary + 30 * 24h);
        store_proof(at_boundary + 30min);  // due (within lead), plenty of validity left
        CHECK(pr.pro_renewal_target(at_boundary) ==
              at_boundary + session::PRO_RENEWAL_BOUNDARY_DEFER);

        // Expiry only MIN_VALIDITY out: after any defer, < MIN_VALIDITY remains -> renew now.
        store_proof(at_boundary + session::PRO_RENEWAL_BOUNDARY_MIN_VALIDITY);
        auto r = pr.pro_renewal_target(at_boundary);
        REQUIRE(r.has_value());
        CHECK(*r <= at_boundary);
    }
}

TEST_CASE("UserProfile timestamps stored in ms or µs", "[config][user_profile][timestamps]") {
    const auto seed = "0123456789abcdef0123456789abcdef00000000000000000000000000000000"_hex_b;
    constexpr std::chrono::sys_seconds t{1'700'000'000s};

    session::config::UserProfile profile{seed, std::nullopt};
    profile.set_name("Hermes");

    // The right times in the wrong units, as some old clients wrote them:
    profile.data["t"] = epoch_seconds(t) * 1'000;
    profile.data["d"] = epoch_seconds(t + 1s) * 1'000'000;
    profile.data["D"] = epoch_seconds(t + 2s) * 1'000;
    profile.data["E"] = epoch_seconds(t + 3s) * 1'000'000;

    auto [seqno, to_push, obs] = profile.push();
    profile.confirm_pushed(seqno, {"fakehash1"});
    auto dump = profile.dump();

    session::config::UserProfile loaded{seed, dump};
    check_loaded_clean(loaded, dump);
    CHECK(loaded.get_profile_updated() == t);
    CHECK(loaded.get_nts_delete_before() == t + 1s);
    CHECK(loaded.get_nts_delete_attach_before() == t + 2s);
    CHECK(loaded.get_pro_access_expiry() == t + 3s);
}

TEST_CASE("UserProfile picks the newer of t/T across units", "[config][user_profile][timestamps]") {
    const auto seed = "0123456789abcdef0123456789abcdef00000000000000000000000000000000"_hex_b;
    const auto key1 = to_vector("qwerty78901234567890123456789012"_bytes);
    const auto key2 = to_vector("asdfgh78901234567890123456789012"_bytes);
    const auto older = clock_now_s() - 1h;
    const auto newer = older + 10s;

    // The newer stamp is in seconds, the older one in the wrong unit: compared as raw integers the
    // older one would win.
    auto planted = [&](int64_t t, int64_t T) {
        session::config::UserProfile profile{seed, std::nullopt};
        profile.set_profile_pic("http://example.com/t.png", key1);
        profile.set_reupload_profile_pic("http://example.com/T.png", key2);
        profile.data["t"] = t;
        profile.data["T"] = T;
        auto [seqno, to_push, obs] = profile.push();
        profile.confirm_pushed(seqno, {"fakehash1"});
        return profile.dump();
    };

    SECTION("T newer, t in ms") {
        auto dump = planted(epoch_seconds(older) * 1'000, epoch_seconds(newer));
        session::config::UserProfile loaded{seed, dump};
        check_loaded_clean(loaded, dump);
        CHECK(loaded.get_profile_pic().url == "http://example.com/T.png");
        CHECK(loaded.get_profile_updated() == newer);

        loaded.set_name("Zoidberg");
        CHECK(loaded.data["t"].integer_or(0) == epoch_seconds(older) * 1'000);
        CHECK(loaded.get_profile_updated() > newer);
    }

    SECTION("t newer, T in µs") {
        auto dump = planted(epoch_seconds(newer), epoch_seconds(older) * 1'000'000);
        session::config::UserProfile loaded{seed, dump};
        check_loaded_clean(loaded, dump);
        CHECK(loaded.get_profile_pic().url == "http://example.com/t.png");
        CHECK(loaded.get_profile_updated() == newer);

        loaded.set_name("Zoidberg");
        CHECK(loaded.data["T"].integer_or(0) == epoch_seconds(older) * 1'000'000);
        CHECK(loaded.get_profile_updated() > newer);
    }
}

TEST_CASE("UserProfile: a re-upload of a replaced picture does not win", "[config][user_profile]") {
    const auto seed = "0123456789abcdef0123456789abcdef00000000000000000000000000000000"_hex_b;
    session::config::UserProfile a{seed, std::nullopt}, b{seed, std::nullopt};
    ScopedClockOffset clock{0s};

    auto first = test_pic("http://example.com/first", 1);
    auto first_again = test_pic("http://example.com/first-again", 1);
    auto second = test_pic("http://example.com/second", 2);
    a.set_profile_pic(first);
    exchange(a, b);
    REQUIRE(b.get_profile_pic().url == first.url);

    SECTION("a new picture set while another device re-uploads the old one") {
        clock.advance(10s);
        a.set_profile_pic(second);
        // The other device has not seen it, and its re-upload finishes later.
        clock.advance(10s);
        b.set_reupload_profile_pic(first_again);
        exchange(a, b);

        CHECK(a.get_profile_pic().url == second.url);
        CHECK(b.get_profile_pic().url == second.url);
        // Until settled, a client that does not read `B` would show the old picture.
        CHECK(UserProfileTester::legacy_pic_url(a) == first_again.url);

        SECTION("settled after the merge") {
            clock.advance(1s);
            CHECK(a.settle_profile_pic());
            CHECK_FALSE(a.settle_profile_pic());
            CHECK(UserProfileTester::legacy_pic_url(a) == second.url);
            // Each settles after every merge, as a client does.  Two pushes at one seqno merge in
            // an order their hashes decide, so a restamp can lose to the other device's older `t`
            // and has to be made again; once both have settled, either `t` will do.
            for (int round = 0; round < 2; round++) {
                exchange(a, b);
                a.settle_profile_pic();
                b.settle_profile_pic();
            }
            exchange(a, b);
            for (auto* p : {&a, &b}) {
                CHECK(p->get_profile_pic().url == second.url);
                CHECK(UserProfileTester::legacy_pic_url(*p) == second.url);
                CHECK_FALSE(p->settle_profile_pic());
            }
        }

        SECTION("settled by any other profile change") {
            clock.advance(1s);
            a.set_name("Fry");
            CHECK(a.get_profile_pic().url == second.url);
            CHECK(UserProfileTester::legacy_pic_url(a) == second.url);
            CHECK_FALSE(a.settle_profile_pic());
        }
    }

    SECTION("a removal while another device re-uploads") {
        clock.advance(10s);
        a.set_profile_pic(session::config::profile_pic{});
        clock.advance(10s);
        b.set_reupload_profile_pic(first_again);
        exchange(a, b);

        CHECK(a.get_profile_pic().empty());
        CHECK(b.get_profile_pic().empty());
        clock.advance(1s);
        a.settle_profile_pic();
        CHECK(UserProfileTester::legacy_pic_url(a).empty());
    }

    SECTION("a re-upload of the current picture wins as before") {
        clock.advance(10s);
        b.set_reupload_profile_pic(first_again);
        exchange(a, b);
        CHECK(a.get_profile_pic().url == first_again.url);
        CHECK(UserProfileTester::legacy_pic_url(a) == first_again.url);
        CHECK_FALSE(a.settle_profile_pic());

        SECTION("and a profile change keeps it, with `B` moving along") {
            // A picture set on the other device, then, before that is seen here, a name change
            // here: the change moves `T` past the new picture's `t`, and `B` with it, so the
            // re-upload is still known to copy the picture the new one replaced.
            clock.advance(10s);
            b.set_profile_pic(second);
            clock.advance(10s);
            a.set_name("Leela");
            CHECK(a.get_profile_pic().url == first_again.url);
            CHECK_FALSE(a.settle_profile_pic());

            exchange(a, b);
            CHECK(a.get_profile_pic().url == second.url);
            CHECK(b.get_profile_pic().url == second.url);
        }

        SECTION("and a client that does not write `B` re-uploading leaves it describing ours") {
            clock.advance(10s);
            a.set_profile_pic(second);
            auto earlier = UserProfileTester::raw_reupload_source(a);
            REQUIRE_FALSE(earlier.empty());
            clock.advance(10s);
            auto second_again = test_pic("http://example.com/second-again", 2);
            a.set_reupload_profile_pic(second_again);
            UserProfileTester::set_raw_reupload_source(a, earlier);

            CHECK(a.get_profile_pic().url == second_again.url);
            CHECK_FALSE(a.settle_profile_pic());
        }
    }
}
