#include <oxenc/hex.h>

#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers.hpp>
#include <chrono>
#include <session/config/convo_info_volatile.hpp>
#include <session/types.hpp>
#include <string_view>
#include <variant>

#include "../src/config/internal.hpp"
#include "config_utils.hpp"
#include "utils.hpp"

TEST_CASE("Conversations", "[config][conversations]") {

    const auto seed = "0123456789abcdef0123456789abcdef00000000000000000000000000000000"_hex_b;
    auto [ed_pk, ed_sk] = ed25519::keypair(seed);
    auto curve_pk = ed25519::pk_to_x25519(ed_pk);

    REQUIRE(oxenc::to_hex(ed_pk.begin(), ed_pk.end()) ==
            "4cb76fdc6d32278e3f83dbf608360ecc6b65727934b85d2fb86862ff98c46ab7");
    REQUIRE(oxenc::to_hex(curve_pk.begin(), curve_pk.end()) ==
            "d2ad010eeb72d72e561d9de7bd7b6989af77dcabffa03a5111a6c859ae5c3a72");
    CHECK(oxenc::to_hex(seed.begin(), seed.end()) ==
          oxenc::to_hex(ed_sk.begin(), ed_sk.begin() + 32));

    session::config::ConvoInfoVolatile convos{seed, std::nullopt};

    constexpr auto definitely_real_id =
            "055000000000000000000000000000000000000000000000000000000000000000"sv;

    constexpr auto benders_nightmare_group =
            "030111101001001000101010011011010010101010111010000110100001210000"sv;

    constexpr auto legacy_blinded_id =
            "150000000000000000000000000000000000101010111010000110100001210000"sv;
    constexpr auto blinded_id =
            "255000000000000000000000000000000000101010111010000110100001210000"sv;

    CHECK_FALSE(convos.get_1to1(definitely_real_id));

    CHECK(convos.empty());
    CHECK(convos.size() == 0);

    auto c = convos.get_or_construct_1to1(definitely_real_id);

    CHECK(c.session_id == definitely_real_id);
    CHECK(c.last_read == session::sys_ms{});

    CHECK_FALSE(convos.needs_push());
    CHECK_FALSE(convos.needs_dump());
    CHECK(std::get<session::config::seqno_t>(convos.push()) == 0);

    const auto now_ms = session::clock_now_ms();

    c.last_read = now_ms;

    // The new data doesn't get stored until we call this:
    convos.set(c);

    REQUIRE_FALSE(convos.get_legacy_group(definitely_real_id).has_value());
    REQUIRE(convos.get_1to1(definitely_real_id).has_value());
    CHECK(convos.get_1to1(definitely_real_id)->last_read == now_ms);

    CHECK(convos.needs_push());
    CHECK(convos.needs_dump());

    const auto community_pubkey =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"_hex_b;

    auto og = convos.get_or_construct_community(
            "http://Example.ORG:5678", "SudokuRoom", community_pubkey);
    CHECK(og.base_url() == "http://example.org:5678");  // Note: lower-case
    CHECK(og.room() == "sudokuroom");                   // Note: lower-case
    CHECK(og.pubkey().size() == 32);
    CHECK(og.pubkey_hex() == "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    og.unread = true;

    // The new data doesn't get stored until we call this:
    convos.set(og);

    CHECK_FALSE(convos.get_group(benders_nightmare_group));

    auto g = convos.get_or_construct_group(benders_nightmare_group);
    CHECK(g.id == benders_nightmare_group);
    CHECK(g.last_read == session::sys_ms{});
    CHECK_FALSE(g.unread);

    g.last_read = now_ms;
    g.unread = true;
    convos.set(g);

    CHECK_FALSE(convos.get_blinded_1to1(legacy_blinded_id));
    CHECK_FALSE(convos.get_blinded_1to1(blinded_id));

    auto lb = convos.get_or_construct_blinded_1to1(legacy_blinded_id);
    CHECK(lb.blinded_session_id == legacy_blinded_id);
    CHECK(lb.last_read == session::sys_ms{});
    CHECK_FALSE(lb.unread);

    lb.last_read = now_ms;
    lb.unread = true;
    convos.set(lb);

    auto b = convos.get_or_construct_blinded_1to1(blinded_id);
    CHECK(b.blinded_session_id == blinded_id);
    CHECK(b.last_read == session::sys_ms{});
    CHECK_FALSE(b.unread);

    b.last_read = now_ms;
    b.unread = true;
    convos.set(b);

    auto [seqno, to_push, obs] = convos.push();

    CHECK(seqno == 1);

    // Pretend we uploaded it
    convos.confirm_pushed(seqno, {"hash1"});
    CHECK(convos.needs_dump());
    CHECK_FALSE(convos.needs_push());

    // NB: Not going to check encrypted data and decryption here because that's general (not
    // specific to convos) and is covered already in the user profile tests.

    session::config::ConvoInfoVolatile convos2{seed, convos.dump()};
    CHECK_FALSE(convos.needs_push());
    CHECK_FALSE(convos.needs_dump());
    CHECK(std::get<session::config::seqno_t>(convos.push()) == 1);
    CHECK_FALSE(convos.needs_dump());  // Because we just called dump() above, to load up
                                       // convos2.

    auto x1 = convos2.get_1to1(definitely_real_id);
    REQUIRE(x1);
    CHECK(x1->last_read == now_ms);
    CHECK(x1->session_id == definitely_real_id);
    CHECK_FALSE(x1->unread);

    auto x2 = convos2.get_community("http://EXAMPLE.org:5678", "sudokuRoom");
    REQUIRE(x2);
    CHECK(x2->base_url() == "http://example.org:5678");
    CHECK(x2->room() == "sudokuroom");
    CHECK(x2->pubkey_hex() == to_hex(community_pubkey));
    CHECK(x2->unread);

    auto x3 = convos2.get_group(benders_nightmare_group);
    REQUIRE(x3);
    CHECK(x3->last_read == now_ms);
    CHECK(x3->unread);

    auto x4 = convos2.get_blinded_1to1(legacy_blinded_id);
    REQUIRE(x4);
    CHECK(x4->blinded_session_id ==
          "150000000000000000000000000000000000101010111010000110100001210000");
    CHECK(x4->last_read == now_ms);
    CHECK(x4->unread);

    auto x5 = convos2.get_blinded_1to1(blinded_id);
    REQUIRE(x5);
    CHECK(x5->blinded_session_id ==
          "255000000000000000000000000000000000101010111010000110100001210000");
    CHECK(x5->last_read == now_ms);
    CHECK(x5->unread);

    auto another_id = "051111111111111111111111111111111111111111111111111111111111111111"sv;
    auto c2 = convos.get_or_construct_1to1(another_id);
    c2.unread = true;
    convos2.set(c2);

    auto c3 = convos2.get_or_construct_legacy_group(
            "05cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc");
    c3.last_read = now_ms - 50ms;
    convos2.set(c3);

    auto c4 = convos2.get_or_construct_blinded_1to1(
            "2512345ccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc");
    c4.unread = true;
    convos2.set(c4);

    CHECK(convos2.needs_push());

    std::tie(seqno, to_push, obs) = convos2.push();

    CHECK(seqno == 2);

    REQUIRE(to_push.size() == 1);
    std::vector<std::pair<std::string, std::span<const std::byte>>> merge_configs;
    merge_configs.emplace_back("hash2", to_push[0]);
    convos.merge(merge_configs);
    convos2.confirm_pushed(seqno, {"hash2"});

    CHECK_FALSE(convos.needs_push());
    CHECK(std::get<session::config::seqno_t>(convos.push()) == seqno);

    using session::config::convo::blinded_one_to_one;
    using session::config::convo::community;
    using session::config::convo::group;
    using session::config::convo::legacy_group;
    using session::config::convo::one_to_one;

    std::vector<std::string> seen, expected;
    for (const auto& e :
         {"1-to-1: 051111111111111111111111111111111111111111111111111111111111111111",
          "1-to-1: 055000000000000000000000000000000000000000000000000000000000000000",
          "gr: 030111101001001000101010011011010010101010111010000110100001210000",
          "comm: http://example.org:5678/r/sudokuroom",
          "lgr: 05cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
          "lb: 150000000000000000000000000000000000101010111010000110100001210000",
          "b: 2512345ccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
          "b: 255000000000000000000000000000000000101010111010000110100001210000"})
        expected.emplace_back(e);

    for (auto* conv : {&convos, &convos2}) {
        // Iterate through and make sure we got everything we expected
        seen.clear();
        CHECK(conv->size() == 8);
        CHECK(conv->size_1to1() == 2);
        CHECK(conv->size_communities() == 1);
        CHECK(conv->size_legacy_groups() == 1);
        CHECK(conv->size_groups() == 1);
        CHECK(conv->size_blinded_1to1() == 3);
        CHECK_FALSE(conv->empty());
        for (const auto& convo : *conv) {
            if (auto* c = std::get_if<one_to_one>(&convo))
                seen.push_back("1-to-1: "s + c->session_id);
            else if (auto* c = std::get_if<group>(&convo))
                seen.push_back("gr: " + c->id);
            else if (auto* c = std::get_if<community>(&convo))
                seen.push_back(
                        "comm: " + std::string{c->base_url()} + "/r/" + std::string{c->room()});
            else if (auto* c = std::get_if<legacy_group>(&convo))
                seen.push_back("lgr: " + c->id);
            else if (auto* c = std::get_if<blinded_one_to_one>(&convo); c->legacy_blinding)
                seen.push_back("lb: " + c->blinded_session_id);
            else if (auto* c = std::get_if<blinded_one_to_one>(&convo); !c->legacy_blinding)
                seen.push_back("b: " + c->blinded_session_id);
            else
                seen.push_back("unknown convo type!");
        }

        CHECK(seen == expected);
    }

    CHECK_FALSE(convos.needs_push());
    convos.erase_1to1("052000000000000000000000000000000000000000000000000000000000000000");
    CHECK_FALSE(convos.needs_push());
    convos.erase_1to1("055000000000000000000000000000000000000000000000000000000000000000");
    convos.erase_blinded_1to1("255000000000000000000000000000000000101010111010000110100001210000");
    CHECK(convos.needs_push());
    CHECK(convos.size() == 6);
    CHECK(convos.size_1to1() == 1);
    CHECK(convos.size_groups() == 1);
    CHECK(convos.size_blinded_1to1() == 2);

    // Check the single-type iterators:
    seen.clear();
    for (auto it = convos.begin_1to1(); it != convos.end(); ++it)
        seen.push_back(it->session_id);
    CHECK(seen == std::vector<std::string>{
                          "051111111111111111111111111111111111111111111111111111111111111111",
                  });

    seen.clear();
    for (auto it = convos.begin_communities(); it != convos.end(); ++it)
        seen.emplace_back(it->base_url());
    CHECK(seen == std::vector<std::string>{
                          "http://example.org:5678",
                  });

    seen.clear();
    for (auto it = convos.begin_legacy_groups(); it != convos.end(); ++it)
        seen.emplace_back(it->id);
    CHECK(seen == std::vector<std::string>{
                          "05cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                  });

    seen.clear();
    for (auto it = convos.begin_blinded_1to1(); it != convos.end(); ++it)
        seen.emplace_back(it->blinded_session_id);
    CHECK(seen == std::vector<std::string>{
                          "150000000000000000000000000000000000101010111010000110100001210000",
                          "2512345ccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                  });

    // Ensure that we throw correctly when giving invalid blinded ids
    auto invalid_id_1 = "072222222222222222222222222222222222222222222222222222222222222222"sv;
    auto invalid_id_2 = "992222222222222222222222222222222222222222222222222222222222222222"sv;
    CHECK_THROWS(convos.get_or_construct_blinded_1to1(invalid_id_1));
    CHECK_THROWS(convos.get_or_construct_blinded_1to1(invalid_id_2));
}

TEST_CASE("Conversation id and URL validation", "[config][conversations]") {
    const auto seed = "0123456789abcdef0123456789abcdef00000000000000000000000000000000"_hex_b;
    session::config::ConvoInfoVolatile convos{seed, std::nullopt};

    CHECK_FALSE(
            convos.get_1to1("055000000000000000000000000000000000000000000000000000000000000000"));
    CHECK_THROWS_WITH(
            convos.get_1to1("05123456"),
            "Invalid session ID: expected 66 hex digits starting with 05; got 05123456");

    const auto zero_pk = "0000000000000000000000000000000000000000000000000000000000000000"_hex_b;
    CHECK_THROWS_WITH(
            convos.get_or_construct_community("bad-url", "room", zero_pk),
            "Invalid URL: invalid/missing protocol://");
    CHECK_THROWS_WITH(
            convos.get_or_construct_community("https://example.com", "bad room name", zero_pk),
            "Invalid community URL: room token contains invalid characters");
}

TEST_CASE("Conversation pruning", "[config][conversations][pruning]") {

    const auto seed = "0123456789abcdef0123456789abcdef00000000000000000000000000000000"_hex_b;
    auto [ed_pk, ed_sk] = ed25519::keypair(seed);
    auto curve_pk = ed25519::pk_to_x25519(ed_pk);

    REQUIRE(oxenc::to_hex(ed_pk.begin(), ed_pk.end()) ==
            "4cb76fdc6d32278e3f83dbf608360ecc6b65727934b85d2fb86862ff98c46ab7");
    REQUIRE(oxenc::to_hex(curve_pk.begin(), curve_pk.end()) ==
            "d2ad010eeb72d72e561d9de7bd7b6989af77dcabffa03a5111a6c859ae5c3a72");
    CHECK(oxenc::to_hex(seed.begin(), seed.end()) ==
          oxenc::to_hex(ed_sk.begin(), ed_sk.begin() + 32));

    session::config::ConvoInfoVolatile convos{seed, std::nullopt};

    auto some_pubkey = [](unsigned char x) -> std::vector<std::byte> {
        std::vector<std::byte> s;
        s.resize(32);
        s[31] = static_cast<std::byte>(x);
        return s;
    };
    auto some_session_id = [&](unsigned char x) -> std::string {
        auto pk = some_pubkey(x);
        return "05" + oxenc::to_hex(pk.begin(), pk.end());
    };
    const auto now = session::clock_now_ms() - 1ms;
    auto days_ago = [&now](int days) { return now - days * 24h; };

    for (int i = 0; i <= 65; i++) {
        if (i % 3 == 0) {
            auto c = convos.get_or_construct_1to1(some_session_id(i));
            c.last_read = days_ago(i);
            if (i % 5 == 0)
                c.unread = true;

            if (i % 7 == 0) {
                c.pro_expiry_at = std::chrono::floor<std::chrono::seconds>(days_ago(i));

                auto& hash = c.pro_revocation_tag.emplace();
                std::fill(hash.begin(), hash.end(), static_cast<std::byte>(i % 256));
            }

            convos.set(c);
        } else if (i % 3 == 1) {
            auto c = convos.get_or_construct_legacy_group(some_session_id(i));
            c.last_read = days_ago(i);
            if (i % 5 == 0)
                c.unread = true;
            convos.set(c);
        } else {
            auto c = convos.get_or_construct_community(
                    "https://example.org", "room{}"_format(i), some_pubkey(i));
            c.last_read = days_ago(i);
            if (i % 5 == 0)
                c.unread = true;
            convos.set(c);
        }
    }

    // (15, 30, 45, 60) == 4 have `unread` set.
    // (21, 42, 63) == 3 have pro proof.
    // (0) == 1 has both unread and pro proof.
    // (3, 6, 9, 12, 18, 24, 27) == 7 are recent enough.
    CHECK(convos.size_1to1() == 4 + 3 + 1 + 7);
    // 1, 4, 7, ..., 28 == 10 last_read's
    // 40, 55 = 2 unread flags
    CHECK(convos.size_legacy_groups() == 10 + 2);
    // 2, 5, 8, ..., 29 == 10 last_read's
    // 35, 50, 65 = 3 unread flags
    CHECK(convos.size_communities() == 10 + 3);
    // 31 (0-30) were recent enough to be kept
    // 6 more (35, 40, 45, 50, 55, 60) have `unread` set.
    // 3 more (21, 42, 63) have pro proof.
    CHECK(convos.size() == 40);

    // Now we deliberately set some values in the internals that are too old to see that they get
    // properly pruned when we push.  (This is only for testing, clients should never touch the
    // internals like this!)

    // These ones wouldn't be stored by the normal `set()` interface, but won't get pruned either:
    convos.data["1"][oxenc::from_hex(some_session_id(80))]["r"] = epoch_ms(days_ago(33));
    convos.data["1"][oxenc::from_hex(some_session_id(81))]["r"] = epoch_ms(days_ago(40));
    convos.data["1"][oxenc::from_hex(some_session_id(82))]["r"] = epoch_ms(days_ago(44));
    // These ones should get pruned as soon as we push:
    convos.data["1"][oxenc::from_hex(some_session_id(83))]["r"] = epoch_ms(days_ago(45));
    convos.data["1"][oxenc::from_hex(some_session_id(84))]["r"] = epoch_ms(days_ago(46));
    convos.data["1"][oxenc::from_hex(some_session_id(85))]["r"] = epoch_ms(days_ago(1000));

    // 6 additional 1-to-1s got added unconditionally
    CHECK(convos.size_1to1() == 21);
    int count = 0;
    for (auto it = convos.begin_1to1(); it != convos.end(); it++) {
        count++;
    }
    CHECK(count == 21);

    CHECK(convos.size() == 46);

    // Push and confirm the pruned
    auto [seqno, push_data, obs] = convos.push();

    // The push should have pruned these:
    // 63 - where pro proof is too old
    // 83, 84, 85 - where last_read is too old
    CHECK(convos.size_1to1() == 17);
    CHECK(convos.size() == 42);
}

TEST_CASE("Conversation dump/load state bug", "[config][conversations][dump-load]") {
    const auto seed = "0123456789abcdef0123456789abcdef00000000000000000000000000000000"_hex_b;
    session::config::ConvoInfoVolatile conf{seed, std::nullopt};

    auto c = conf.get_or_construct_1to1(
            "050123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    c.last_read = session::clock_now_ms();
    conf.set(c);

    auto [seqno, to_push, obs] = conf.push();
    CHECK(seqno == 1);
    REQUIRE(to_push.size() == 1);
    conf.confirm_pushed(seqno, {"somehash"});
    CHECK(conf.needs_dump());

    session::config::ConvoInfoVolatile conf2{seed, conf.dump()};

    // Change the original again, then push it for conf2:
    c = conf.get_or_construct_1to1(
            "051111111111111111111111111111111111111111111111111111111111111111");
    c.last_read = session::clock_now_ms();
    conf.set(c);

    auto [seqno2, to_push2, obs2] = conf.push();
    CHECK(seqno2 == 2);
    REQUIRE(to_push2.size() == 1);
    conf.confirm_pushed(seqno2, {"hash5235"});

    // But *before* we load the push make a dirtying change to conf2 that we *don't* push (so that
    // we'll be merging into a dirty-state config):
    c = conf2.get_or_construct_1to1(
            "052222111111111111111111111111111111111111111111111111111111111111");
    c.last_read = session::clock_now_ms();
    conf2.set(c);

    // And now, *before* we push the dirty config, also merge the incoming push from `conf`:
    std::vector<std::pair<std::string, std::span<const std::byte>>> merge_configs;
    merge_configs.emplace_back("hash5235", to_push2[0]);
    CHECK(conf2.merge(merge_configs) == std::unordered_set{{"hash5235"s}});
    CHECK(conf2.needs_push());

    auto c1 = conf2.get_or_construct_1to1(
            "051111111111111111111111111111111111111111111111111111111111111111");
    c1.last_read += 10ms;
    // Prior to the commit that added this test case (and fix), this call would fail with:
    //     Internal error: unexpected dirty but non-mutable ConfigMessage
    // because of the above dirty->merge->dirty (without an intermediate push) pattern.
    REQUIRE_NOTHROW(conf2.set(c1));

    CHECK(conf2.needs_push());
    auto [seqno3, to_push3, obs3] = conf2.push();
    CHECK(seqno3 == 3);
    REQUIRE(to_push3.size() == 1);
    conf2.confirm_pushed(seqno3, {"hashz"});
    CHECK_FALSE(conf2.needs_push());

    conf2.dump();
    CHECK_FALSE(conf2.needs_dump());
}

TEST_CASE("Conversation timestamps load as stored", "[config][conversations][timestamps]") {
    const auto seed = "0123456789abcdef0123456789abcdef00000000000000000000000000000000"_hex_b;
    constexpr auto sid = "05aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"sv;
    const auto read = session::clock_now_ms() - 1h - 234ms;
    const auto pro_expiry = std::chrono::floor<std::chrono::seconds>(read) + 7 * 24h;

    session::config::ConvoInfoVolatile convos{seed, std::nullopt};
    auto c = convos.get_or_construct_1to1(sid);
    c.last_read = read;
    c.pro_expiry_at = pro_expiry;
    c.pro_revocation_tag.emplace().fill(std::byte{0x42});
    convos.set(c);

    // An old client's Pro expiry in µs, which has to load as the right time; last_read has always
    // been milliseconds and must load as exactly what was stored.
    convos.data["1"][oxenc::from_hex(sid)]["e"] = epoch_seconds(pro_expiry) * 1'000'000;

    auto [seqno, to_push, obs] = convos.push();
    convos.confirm_pushed(seqno, {"fakehash1"});
    auto dump = convos.dump();

    session::config::ConvoInfoVolatile loaded{seed, dump};
    check_loaded_clean(loaded, dump);
    auto l = loaded.get_1to1(sid);
    REQUIRE(l);
    CHECK(l->last_read == read);
    CHECK(l->pro_expiry_at == pro_expiry);
    std::array<std::byte, 32> tag;
    tag.fill(std::byte{0x42});
    CHECK(l->pro_revocation_tag == tag);
}

TEST_CASE("Conversation blinded 1-to-1 pro data", "[config][conversations][pro]") {
    const auto seed = "0123456789abcdef0123456789abcdef00000000000000000000000000000000"_hex_b;
    session::config::ConvoInfoVolatile convos{seed, std::nullopt};

    const auto expiry = std::chrono::floor<std::chrono::seconds>(session::clock_now_ms()) + 7 * 24h;
    std::array<std::byte, 32> tag;
    tag.fill(std::byte{2});

    constexpr auto bid = "25bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"sv;
    auto b = convos.get_or_construct_blinded_1to1(bid);
    b.last_read = session::clock_now_ms();
    b.pro_expiry_at = expiry;
    b.pro_revocation_tag = tag;
    convos.set(b);

    CHECK(convos.data["b"][oxenc::from_hex(bid)]["e"].integer_or(0) == epoch_seconds(expiry));

    auto got = convos.get_blinded_1to1(bid);
    REQUIRE(got);
    CHECK(got->pro_expiry_at == expiry);
    CHECK(got->pro_revocation_tag == tag);

    auto [seqno, to_push, obs] = convos.push();
    convos.confirm_pushed(seqno, {"fakehash1"});
    auto dump = convos.dump();

    session::config::ConvoInfoVolatile loaded{seed, dump};
    check_loaded_clean(loaded, dump);
    auto l = loaded.get_blinded_1to1(bid);
    REQUIRE(l);
    CHECK(l->pro_expiry_at == expiry);
    CHECK(l->pro_revocation_tag == tag);
}
