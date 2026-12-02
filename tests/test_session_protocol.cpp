#include <oxenc/hex.h>
#include <sodium/crypto_sign_ed25519.h>

#include <catch2/catch_test_macros.hpp>
#include <session/blinding.hpp>
#include <session/pro_backend.hpp>
#include <session/random.hpp>
#include <session/session_encrypt.hpp>
#include <session/session_protocol.hpp>

#include "SessionProtos.pb.h"
#include "utils.hpp"

using namespace session;

struct SerialisedProtobufContentWithProForTesting {
    ProProof proof;
    std::string plaintext;
    b64 sig_over_plaintext_with_user_pro_key;
};

static SerialisedProtobufContentWithProForTesting build_protobuf_content_with_session_pro(
        std::string_view data_body,
        const ed25519::PrivKeySpan& user_rotating_privkey,
        const ed25519::PrivKeySpan& pro_backend_privkey,
        std::chrono::sys_seconds content_at,
        std::chrono::sys_seconds pro_expiry_at,
        uint64_t msg_bitset,
        uint64_t profile_bitset,
        bool omit_proof = false) {
    SerialisedProtobufContentWithProForTesting result = {};

    // Create protobuf `Content.dataMessage`
    SessionProtos::Content content = {};
    content.set_sigtimestamp(
            std::chrono::duration_cast<std::chrono::milliseconds>(content_at.time_since_epoch())
                    .count());

    SessionProtos::DataMessage* data = content.mutable_datamessage();
    data->set_body(std::string(data_body));

    // Generate a dummy proof
    std::ranges::copy(user_rotating_privkey.pubkey(), result.proof.rotating_pubkey.begin());
    result.proof.expiry_at = pro_expiry_at;

    // Sign the proof by the dummy "Session Pro Backend" key (Ed25519 over the message directly)
    result.proof.sig = ed25519::sign(pro_backend_privkey, result.proof.signed_message());

    // Create protobuf `Content.proMessage`
    SessionProtos::ProMessage* pro = content.mutable_promessage();
    pro->set_profilebitset(profile_bitset);
    pro->set_msgbitset(msg_bitset);

    // Create protobuf `Content.proMessage.proof`.
    //
    // `omit_proof` leaves it out entirely, which is what a proof this client cannot read looks like
    // from here: a new proof format arrives as its own field rather than as a version bump on this
    // one, so an old client simply finds no `proof`. Everything below (serialise, pad, sign) is
    // deliberately shared with the normal case -- the message itself is unchanged.
    if (!omit_proof) {
        SessionProtos::ProProof* proto_proof = pro->mutable_proof();
        proto_proof->set_revocationtag(
                result.proof.revocation_tag.data(), result.proof.revocation_tag.size());
        proto_proof->set_rotatingpublickey(
                result.proof.rotating_pubkey.data(), result.proof.rotating_pubkey.size());
        proto_proof->set_expiryunixts(session::epoch_seconds(result.proof.expiry_at));
        proto_proof->set_sig(result.proof.sig.data(), result.proof.sig.size());
    }

    // Generate the plaintext
    result.plaintext = content.SerializeAsString();
    REQUIRE(result.plaintext.size() > data_body.size());

    // Sign the plaintext with the user's pro key
    result.sig_over_plaintext_with_user_pro_key =
            ed25519::sign(user_rotating_privkey, to_span(result.plaintext));
    return result;
}

// Parses `content` as a protobuf `Content` and returns its data message body.
static std::string content_body(std::span<const std::byte> content) {
    SessionProtos::Content decoded = {};
    REQUIRE(decoded.ParseFromArray(content.data(), content.size()));
    REQUIRE(decoded.has_datamessage());
    return decoded.datamessage().body();
}

TEST_CASE("Session protocol helpers", "[session-protocol][helpers]") {

    // Do tests that require no setup
    SECTION("Ensure get pro features detects large message") {
        // Below the size threshold
        auto pro_msg = pro_features_for_message(STANDARD_CHARACTER_LIMIT);
        CHECK(pro_msg.status == ProFeaturesForMsgStatus::Success);
        CHECK(pro_msg.flags == ProMessageFlags::None);

        // Exceeding the standard size threshold
        pro_msg = pro_features_for_message(STANDARD_CHARACTER_LIMIT + 1);
        CHECK(pro_msg.status == ProFeaturesForMsgStatus::Success);
        CHECK(contains(pro_msg.flags, ProMessageFlags::CharLimit10k));

        // At the max size threshold
        pro_msg = pro_features_for_message(PRO_HIGHER_CHARACTER_LIMIT);
        CHECK(pro_msg.status == ProFeaturesForMsgStatus::Success);
        CHECK(contains(pro_msg.flags, ProMessageFlags::CharLimit10k));

        // Over the max size threshold
        pro_msg = pro_features_for_message(PRO_HIGHER_CHARACTER_LIMIT + 1);
        CHECK(pro_msg.status == ProFeaturesForMsgStatus::ExceedsCharacterLimit);
        CHECK(pro_msg.flags == ProMessageFlags::None);
        CHECK_FALSE(pro_msg.error.empty());
    }

    // Tests that require some setup code
    TestKeys keys = get_deterministic_test_keys();
    const auto recipient_pubkey = std::as_bytes(std::span{keys.session_pk1});
    // We reuse test key 1 as the "Session Pro" backend key that signs the proofs as it doesn't
    // matter what key really, just that we have one available for signing.
    const auto pro_backend_pubkey = std::as_bytes(std::span{keys.ed_pk1});

    // Tuesday, 12 August 2025 03:58:21 UTC
    const std::chrono::sys_seconds timestamp_s{1754971101s};
    const sys_ms timestamp_ms = timestamp_s;
    const std::string_view data_body = "hello";

    // Generate the user's Session Pro rotating key for testing encrypted payloads with Session
    // Pro metadata
    const auto user_pro_seed =
            "0123456789abcdef0123456789abcdeff00baa00000000000000000000000000"_hex_b;
    auto [user_pro_ed_pk, user_pro_ed_sk] = ed25519::keypair(user_pro_seed);

    SECTION("Encrypt with and w/o pro sig produce same payload size") {
        // Same payload size because the encrypt function should put in a dummy signature if one
        // wasn't specific to make pro and non-pro envelopes indistinguishable.
        auto without_pro_sig = encode_dm_v1(
                to_span(data_body), keys.ed_sk0, timestamp_ms, recipient_pubkey, std::nullopt);
        // Use random key, doesn't matter, we're checking size
        auto with_pro_sig = encode_dm_v1(
                to_span(data_body), keys.ed_sk0, timestamp_ms, recipient_pubkey, keys.ed_sk0);
        CHECK(without_pro_sig.size() == with_pro_sig.size());
    }

    SECTION("Encrypt/decrypt for contact in default namespace w/o pro attached") {
        // Build content without pro attached
        SessionProtos::Content content = {};
        content.set_sigtimestamp(epoch_ms(timestamp_ms));
        content.mutable_datamessage()->set_body(std::string(data_body));
        std::string plaintext = content.SerializeAsString();
        REQUIRE(plaintext.size() > data_body.size());

        auto encoded = encode_dm_v1(
                to_span(plaintext), keys.ed_sk0, timestamp_ms, recipient_pubkey, std::nullopt);
        auto decoded = decode_dm_v1(keys.ed_sk1, encoded, pro_backend_pubkey);

        CHECK_FALSE(decoded.pro);
        CHECK_FALSE(decoded.pro_sig);
        CHECK(content_body(decoded.content) == data_body);
    }

    // Build protobuf `Content` message, serialise to `plaintext` and get it signed by the user's
    // "Session Pro" key into `sig_over_plaintext_with_user_pro_key`
    SerialisedProtobufContentWithProForTesting protobuf_content =
            build_protobuf_content_with_session_pro(
                    /*data_body*/ data_body,
                    /*user_rotating_privkey*/ user_pro_ed_sk,
                    /*pro_backend_privkey*/ keys.ed_sk1,
                    /*content_at=*/timestamp_s,
                    /*pro_expiry_at*/ timestamp_s,
                    /*msg_bitset*/ {},
                    /*profile_bitset*/ {});
    const auto plaintext = to_span(protobuf_content.plaintext);

    SECTION("Encoding to a community inbox with a Pro key") {
        auto [blind15_pk, blind15_sk] = session::blind15_key_pair(
                keys.ed_sk1, to_byte_span<32>(keys.ed_pk1.data()), /*blind factor*/ nullptr);
        b33 blind15_recipient;
        blind15_recipient[0] = std::byte{0x15};
        std::ranges::copy(blind15_pk, blind15_recipient.begin() + 1);
        b32 community_pubkey{};

        std::vector<std::byte> encoded;
        REQUIRE_NOTHROW(
                encoded = encode_for_community_inbox(
                        plaintext,
                        keys.ed_sk0,
                        blind15_recipient,
                        community_pubkey,
                        user_pro_ed_sk));
        CHECK_FALSE(encoded.empty());
    }

    SECTION("Encrypt/decrypt for contact in default namespace with Pro") {
        auto encoded = encode_dm_v1(
                plaintext, keys.ed_sk0, timestamp_ms, recipient_pubkey, user_pro_ed_sk);
        auto decoded = decode_dm_v1(keys.ed_sk1, encoded, pro_backend_pubkey);

        // The proof's expiry is the content's signing time, which still counts as active.
        REQUIRE(decoded.pro);
        CHECK(decoded.pro->status == ProStatus::Valid);
        CHECK(decoded.pro_sig);
        // The proof survived the encode/decode round-trip: its authenticating signature is
        // unchanged (Ed25519 is deterministic over the canonical message).
        CHECK(decoded.pro->proof.sig == protobuf_content.proof.sig);
        CHECK(decoded.pro->msg_flags == ProMessageFlags::None);      // No features requested
        CHECK(decoded.pro->profile_flags == ProProfileFlags::None);  // No features requested
        CHECK(content_body(decoded.content) == data_body);
    }

    SECTION("A proof we cannot read degrades to non-pro, not a dropped message") {
        // Same message, but with no proof this client can read -- what a future proof format looks
        // like from here, since a new format is a new field rather than a version bump.
        SerialisedProtobufContentWithProForTesting future_content =
                build_protobuf_content_with_session_pro(
                        /*data_body*/ data_body,
                        /*user_rotating_privkey*/ user_pro_ed_sk,
                        /*pro_backend_privkey*/ keys.ed_sk1,
                        /*content_at=*/timestamp_s,
                        /*pro_expiry_at*/ timestamp_s,
                        /*msg_bitset*/ {},
                        /*profile_bitset*/ {},
                        /*omit_proof*/ true);

        auto encoded = encode_dm_v1(
                to_span(future_content.plaintext),
                keys.ed_sk0,
                timestamp_ms,
                recipient_pubkey,
                user_pro_ed_sk);

        // The message is delivered rather than silently swallowed by the unreadable proof...
        auto decoded = decode_dm_v1(keys.ed_sk1, encoded, pro_backend_pubkey);

        // ...but with nothing to evaluate the proof is flagged invalid, i.e. non-pro.
        REQUIRE(decoded.pro);
        CHECK(decoded.pro->status == ProStatus::Invalid);

        // The underlying message content survives intact.
        CHECK(content_body(decoded.content) == data_body);
    }

    SECTION("Encrypt/decrypt for contact in default namespace with Pro + features") {
        std::string large_message;
        large_message.resize(STANDARD_CHARACTER_LIMIT + 1);

        auto pro_msg = pro_features_for_message(large_message.size());
        REQUIRE(contains(pro_msg.flags, ProMessageFlags::CharLimit10k));

        SerialisedProtobufContentWithProForTesting protobuf_content_with_pro_and_features =
                build_protobuf_content_with_session_pro(
                        /*data_body*/ large_message,
                        /*user_rotating_privkey*/ user_pro_ed_sk,
                        /*pro_backend_privkey*/ keys.ed_sk1,
                        /*content_at*/ timestamp_s,
                        /*pro_expiry_at*/ timestamp_s,
                        /*msg_bitset*/ static_cast<uint64_t>(pro_msg.flags),
                        /*profile_bitset*/ static_cast<uint64_t>(ProProfileFlags::ProBadge));

        auto encoded = encode_dm_v1(
                to_span(protobuf_content_with_pro_and_features.plaintext),
                keys.ed_sk0,
                timestamp_ms,
                recipient_pubkey,
                user_pro_ed_sk);
        auto decoded = decode_dm_v1(keys.ed_sk1, encoded, pro_backend_pubkey);
        CHECK(decoded.sent_timestamp == timestamp_ms);

        REQUIRE(decoded.pro);
        CHECK(decoded.pro->status == ProStatus::Valid);
        // The proof survived the encode/decode round-trip: its authenticating signature is
        // unchanged (Ed25519 is deterministic over the canonical message).
        CHECK(decoded.pro->proof.sig == protobuf_content.proof.sig);
        CHECK(contains(decoded.pro->profile_flags, ProProfileFlags::ProBadge));
        CHECK(contains(decoded.pro->msg_flags, ProMessageFlags::CharLimit10k));
        CHECK(content_body(decoded.content) == large_message);
    }

    SECTION("Encrypt/decrypt for legacy groups is rejected") {
        REQUIRE(recipient_pubkey[0] == std::byte{0x05});
        b32 group_enc_key{};
        CHECK_THROWS_AS(
                encode_for_group(
                        plaintext,
                        keys.ed_sk0,
                        timestamp_ms,
                        recipient_pubkey,
                        group_enc_key,
                        std::nullopt),
                std::runtime_error);
    }

    SECTION("Encrypt/decrypt for groups v2 (w/ encrypted envelope, plaintext content) with Pro") {
        const auto group_v2_seed =
                "0123456789abcdef0123456789abcdeff00baadeadb33f000000000000000000"_hex_b;
        auto [group_v2_pk, group_v2_sk] = ed25519::keypair(group_v2_seed);

        b33 group_v2_session_pk;
        group_v2_session_pk[0] = std::byte{0x03};
        std::ranges::copy(group_v2_pk, group_v2_session_pk.begin() + 1);
        std::span<const std::byte, 32> group_enc_key{group_v2_sk.data(), 32};

        auto encoded = encode_for_group(
                plaintext,
                keys.ed_sk0,
                timestamp_ms,
                group_v2_session_pk,
                group_enc_key,
                user_pro_ed_sk);

        std::array<std::span<const std::byte, 32>, 1> group_keys{group_enc_key};
        auto decoded = decode_for_group(group_keys, group_v2_pk, encoded, pro_backend_pubkey);
        REQUIRE(decoded.pro);
        CHECK(decoded.pro->status == ProStatus::Valid);
        CHECK(std::ranges::equal(
                decoded.sender_x25519_pubkey, std::as_bytes(std::span{keys.curve_pk0})));
    }

    SECTION("Decrypt for sync messages with Pro") {
        auto encoded = encode_dm_v1(
                plaintext, keys.ed_sk0, timestamp_ms, recipient_pubkey, user_pro_ed_sk);

        // Try decrypt with a timestamp past the pro proof expiry date: expiry is judged against
        // the time the content was signed.
        {
            const auto bad_timestamp = protobuf_content.proof.expiry_at + 1s;
            SerialisedProtobufContentWithProForTesting bad_protobuf_content =
                    build_protobuf_content_with_session_pro(
                            /*data_body*/ data_body,
                            /*user_rotating_privkey*/ user_pro_ed_sk,
                            /*pro_backend_privkey*/ keys.ed_sk1,
                            /*content_at=*/bad_timestamp,
                            /*pro_expiry_at*/ timestamp_s,
                            /*msg_bitset*/ {},
                            /*profile_bitset*/ {});

            auto encoded_bad = encode_dm_v1(
                    to_span(bad_protobuf_content.plaintext),
                    keys.ed_sk0,
                    bad_timestamp,
                    recipient_pubkey,
                    user_pro_ed_sk);
            auto decoded = decode_dm_v1(keys.ed_sk1, encoded_bad, pro_backend_pubkey);
            REQUIRE(decoded.pro);
            CHECK(decoded.pro->status == ProStatus::Expired);
        }

        // Try decrypt with a bad backend key
        {
            b32 bad_pro_ed_pk;
            std::ranges::copy(pro_backend_pubkey, bad_pro_ed_pk.begin());
            bad_pro_ed_pk[0] ^= std::byte{1};
            auto decoded = decode_dm_v1(keys.ed_sk1, encoded, bad_pro_ed_pk);
            REQUIRE(decoded.pro);
            CHECK(decoded.pro->status == ProStatus::InvalidProBackendSig);
        }

        // Try decrypt with bad key (ed_sk0 which was the sender; ed_sk1 the recipient)
        CHECK_THROWS(decode_dm_v1(keys.ed_sk0, encoded, pro_backend_pubkey));
    }

    SECTION("Encode/decode for community (content message)") {
        auto encoded = encode_for_community(plaintext, std::nullopt);
        CHECK(encoded.size() % COMMUNITY_OR_1O1_MSG_PADDING == 0);

        auto decoded = decode_for_community(encoded, timestamp_s, pro_backend_pubkey);
        CHECK_FALSE(decoded.pro);
    }

    SECTION("Encode/decode for community (content message+pro)") {
        auto encoded = encode_for_community(plaintext, user_pro_ed_sk);
        CHECK(encoded.size() % COMMUNITY_OR_1O1_MSG_PADDING == 0);

        auto decoded = decode_for_community(encoded, timestamp_s, pro_backend_pubkey);
        REQUIRE(decoded.pro);
        CHECK(decoded.pro->status == ProStatus::Valid);
    }

    SECTION("Encode/decode for community inbox (content message)") {
        const auto community_seed =
                "0123456789abcdef0123456789abcdeff00baadeadb33f000000000000000000"_hex_b;
        auto [community_pk, community_sk] = ed25519::keypair(community_seed);

        auto blinded_id = [&](const uc64& ed_sk) {
            b33 id;
            id[0] = std::byte{0x15};
            std::ranges::copy(session::blind15_key_pair(ed_sk, community_pk).first, id.begin() + 1);
            return id;
        };
        auto sender_id = blinded_id(keys.ed_sk0);
        auto recipient_id = blinded_id(keys.ed_sk1);

        auto encoded = encode_for_community_inbox(
                plaintext, keys.ed_sk0, recipient_id, community_pk, std::nullopt);

        auto [decrypted, sender] = session::decrypt_from_blinded_recipient(
                keys.ed_sk1, community_pk, sender_id, recipient_id, encoded);

        auto decoded = decode_for_community(decrypted, timestamp_s, pro_backend_pubkey);
        CHECK_FALSE(decoded.pro);
    }
}

TEST_CASE("Pro rotating-seed derivation", "[session-protocol][pro][pro_kat]") {
    // Deterministic BLAKE2b of the Pro master seed and the floored rotation period, so every device
    // derives the same seed for the same period. Vectors computed independently (Python
    // hashlib.blake2b, person="ProRotatingSeed_", input = seed || decimal-ASCII(period_start)).
    auto master =
            oxenc::from_hex("0101010101010101010101010101010101010101010101010101010101010101");
    auto seed_hex = [&](int64_t unix_ts) {
        auto s = ProProof::rotating_seed(
                to_byte_span(master.data(), master.size()),
                std::chrono::sys_seconds{std::chrono::seconds{unix_ts}});
        return oxenc::to_hex(s.begin(), s.end());
    };

    // KAT: 1700000000 floors to period start 1699488000; the next period starts at 1700092800.
    CHECK(seed_hex(1700000000) ==
          "e617ee563883b95a736a4e375e581f578150346046b08fdb58d07f6a317c2ff7");
    CHECK(seed_hex(1700604800) ==
          "01887cd6b6827c3b335c5ab677ce831a6b253016e3d23646639188036d97bd91");

    // Idempotent within a rotation period (any ts in the same 7-day window), distinct across them.
    CHECK(seed_hex(1700000000 + 3600) == seed_hex(1700000000));
    CHECK(seed_hex(1700604800) != seed_hex(1700000000));
}

// Decodes a community message, returning nullopt if it was rejected.
static std::optional<DecodedCommunityMessage> decode_community(
        std::span<const std::byte> blob, std::chrono::sys_seconds now) {
    try {
        return decode_for_community(blob, now, pro_backend::PUBKEY);
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

TEST_CASE("Session protocol decoded message fields", "[session_protocol][envelope]") {
    SessionProtos::Content content;
    content.mutable_datamessage()->set_body("Good news, everyone!");
    auto padded = pad_message(to_span(content.SerializeAsString()));

    constexpr sys_ms ts{1'700'000'000'123ms};
    b64 sig;
    sig.fill(std::byte{0x42});

    SECTION("Community message without a signature") {
        auto decoded = decode_community(padded, floor<std::chrono::seconds>(ts));
        REQUIRE(decoded.has_value());
        CHECK_FALSE(decoded->pro_sig);
    }

    SECTION("Community message carrying a signature") {
        SessionProtos::Content signed_content = content;
        signed_content.set_prosigforcommunitymessageonly(std::string{to_string_view(sig)});
        auto signed_padded = pad_message(to_span(signed_content.SerializeAsString()));
        auto decoded = decode_community(signed_padded, floor<std::chrono::seconds>(ts));
        REQUIRE(decoded.has_value());
        CHECK(decoded->pro_sig == sig);
    }

    SECTION("One-to-one with only a placeholder Pro signature") {
        auto sender_seed = "0123456789abcdef0123456789abcdef00000000000000000000000000000000"_hex_b;
        auto recip_seed = "0123456789abcdef0123456789abcdef11111111111111111111111111111111"_hex_b;
        auto [sender_pk, sender_sk] = ed25519::keypair(sender_seed);
        auto [recip_pk, recip_sk] = ed25519::keypair(recip_seed);
        b33 recip_sid;
        recip_sid[0] = std::byte{0x05};
        auto recip_x = ed25519::pk_to_x25519(recip_pk);
        std::ranges::copy(recip_x, recip_sid.begin() + 1);

        content.set_sigtimestamp(epoch_ms(ts));
        auto plaintext = content.SerializeAsString();
        auto encoded = encode_dm_v1(to_span(plaintext), sender_sk, ts, recip_sid, std::nullopt);

        auto decoded = decode_dm_v1(recip_sk, encoded, pro_backend::PUBKEY);
        CHECK(decoded.sent_timestamp == ts);
        CHECK(decoded.sender_ed25519_pubkey == sender_pk);
        CHECK(decoded.sender_x25519_pubkey == ed25519::pk_to_x25519(sender_pk));
        CHECK_FALSE(decoded.pro_sig);
        CHECK_FALSE(decoded.pro);
    }

    SECTION("Group message, which has no sender Ed25519 key") {
        auto sender_seed = "0123456789abcdef0123456789abcdef00000000000000000000000000000000"_hex_b;
        auto group_seed = "0123456789abcdef0123456789abcdef22222222222222222222222222222222"_hex_b;
        auto [sender_pk, sender_sk] = ed25519::keypair(sender_seed);
        auto [group_pk, group_sk] = ed25519::keypair(group_seed);
        b33 group_id;
        group_id[0] = std::byte{0x03};
        std::ranges::copy(group_pk, group_id.begin() + 1);
        b32 group_key;
        group_key.fill(std::byte{0x11});

        content.set_sigtimestamp(epoch_ms(ts));
        auto plaintext = content.SerializeAsString();
        auto encoded = encode_for_group(
                to_span(plaintext), sender_sk, ts, group_id, group_key, std::nullopt);

        std::array<std::span<const std::byte, 32>, 1> keys{group_key};
        auto decoded = decode_for_group(keys, group_pk, encoded, pro_backend::PUBKEY);
        CHECK(decoded.sent_timestamp == ts);
        CHECK_FALSE(decoded.sender_ed25519_pubkey);
        CHECK(decoded.sender_x25519_pubkey == ed25519::pk_to_x25519(sender_pk));
    }
}

TEST_CASE("Community message Pro signature", "[session_protocol][community][pro]") {
    TestKeys keys = get_deterministic_test_keys();
    auto backend_pk = std::as_bytes(std::span{keys.ed_pk1});
    const std::chrono::sys_seconds now{1'754'971'101s};

    auto [user_pro_pk, user_pro_sk] = ed25519::keypair(
            "0123456789abcdef0123456789abcdeff00baa00000000000000000000000000"_hex_b);
    auto protobuf_content = build_protobuf_content_with_session_pro(
            "hello",
            user_pro_sk,
            /*pro_backend_privkey*/ keys.ed_sk1,
            /*content_at*/ now,
            /*pro_expiry_at*/ now,
            /*msg_bitset*/ {},
            /*profile_bitset*/ {});
    auto plaintext = to_span(protobuf_content.plaintext);

    auto body_of = [](std::span<const std::byte> content) {
        SessionProtos::Content parsed;
        REQUIRE(parsed.ParseFromArray(content.data(), content.size()));
        return parsed.datamessage().body();
    };

    SECTION("Signed with the proof's rotating key") {
        auto encoded = encode_for_community(plaintext, user_pro_sk);
        auto decoded = decode_for_community(encoded, now, backend_pk);
        CHECK(body_of(decoded.content) == "hello");
        REQUIRE(decoded.pro_sig);
        REQUIRE(decoded.pro);
        CHECK(decoded.pro->status == ProStatus::Valid);
        CHECK(decoded.pro->proof.rotating_pubkey == protobuf_content.proof.rotating_pubkey);

        CHECK(decode_for_community(encoded, now + 1s, backend_pk).pro->status ==
              ProStatus::Expired);

        auto wrong_backend = std::as_bytes(std::span{keys.ed_pk0});
        CHECK(decode_for_community(encoded, now, wrong_backend).pro->status ==
              ProStatus::InvalidProBackendSig);
    }

    SECTION("Signed with a key other than the proof's") {
        auto encoded = encode_for_community(plaintext, keys.ed_sk0);
        auto decoded = decode_for_community(encoded, now, backend_pk);
        REQUIRE(decoded.pro);
        CHECK(decoded.pro->status == ProStatus::InvalidUserSig);
    }

    SECTION("Altered after signing") {
        auto encoded = encode_for_community(plaintext, user_pro_sk);
        auto signed_content = decode_for_community(encoded, now, backend_pk).content;
        SessionProtos::Content altered;
        REQUIRE(altered.ParseFromArray(signed_content.data(), signed_content.size()));
        altered.mutable_datamessage()->set_body("goodbye");
        auto decoded = decode_for_community(
                pad_message(to_span(altered.SerializeAsString())), now, backend_pk);
        CHECK(body_of(decoded.content) == "goodbye");
        REQUIRE(decoded.pro);
        CHECK(decoded.pro->status == ProStatus::InvalidUserSig);
    }

    SECTION("Not signed") {
        auto decoded = decode_for_community(
                encode_for_community(plaintext, std::nullopt), now, backend_pk);
        CHECK(body_of(decoded.content) == "hello");
        CHECK_FALSE(decoded.pro_sig);
        CHECK_FALSE(decoded.pro);
    }

    SECTION("A signature of the wrong size") {
        SessionProtos::Content content;
        REQUIRE(content.ParseFromArray(plaintext.data(), plaintext.size()));
        content.set_prosigforcommunitymessageonly(std::string(63, 'x'));
        CHECK_THROWS(decode_for_community(
                pad_message(to_span(content.SerializeAsString())), now, backend_pk));
    }
}

// Protobuf wire encoding by hand, for messages the generated serialisers will not write: the same
// field number twice, with different wire types.
static void append_varint(std::string& out, uint64_t value) {
    for (; value >= 0x80; value >>= 7)
        out += static_cast<char>((value & 0x7f) | 0x80);
    out += static_cast<char>(value);
}

static void append_varint_field(std::string& out, uint32_t field, uint64_t value) {
    append_varint(out, uint64_t{field} << 3);
    append_varint(out, value);
}

static void append_bytes_field(std::string& out, uint32_t field, std::string_view bytes) {
    append_varint(out, uint64_t{field} << 3 | 2);
    append_varint(out, bytes.size());
    out += bytes;
}

TEST_CASE("Community messages are a Content and nothing else", "[session_protocol][community]") {
    const std::chrono::sys_seconds now{1'700'000'000s};

    auto body_of = [](std::span<const std::byte> content) {
        SessionProtos::Content parsed;
        REQUIRE(parsed.ParseFromArray(content.data(), content.size()));
        return parsed.datamessage().body();
    };

    SECTION("A message that is also a valid Envelope saying something else") {
        // Each parser takes only the occurrences of a field number whose wire type its own schema
        // gives that field, so one message can be a Content and an Envelope with different
        // contents.  The community server reads a post as a Content, so every client must too.
        SessionProtos::DataMessage benign;
        benign.set_body("benign");
        SessionProtos::Content hidden;
        hidden.mutable_datamessage()->set_body("hidden");

        // Field 8 is Envelope.content to an Envelope parser, and dataExtractionNotification to a
        // Content parser, whose required `type` the leading varint supplies.
        std::string field8;
        append_varint_field(field8, 1, SessionProtos::DataExtractionNotification_Type_SCREENSHOT);
        field8 += hidden.SerializeAsString();

        std::string blob;
        append_varint_field(blob, 1, SessionProtos::Envelope_Type_SESSION_MESSAGE);
        append_varint_field(blob, 5, epoch_ms(sys_ms{now}));
        append_bytes_field(blob, 1, benign.SerializeAsString());
        append_bytes_field(blob, 8, field8);

        SessionProtos::Envelope as_envelope;
        REQUIRE(as_envelope.ParseFromString(blob));
        SessionProtos::Content enveloped;
        REQUIRE(enveloped.ParseFromString(as_envelope.content()));
        REQUIRE(enveloped.datamessage().body() == "hidden");

        auto decoded = decode_community(to_span(blob), now);
        REQUIRE(decoded.has_value());
        CHECK(body_of(decoded->content) == "benign");
    }

    SECTION("A message sent as an Envelope") {
        // An Envelope's content, field 8, is a dataExtractionNotification to a Content parser, and
        // no real Content is a valid one: it lacks that message's required `type`.
        SessionProtos::Content content;
        content.mutable_datamessage()->set_body("hello");
        SessionProtos::Envelope env;
        env.set_type(SessionProtos::Envelope_Type_SESSION_MESSAGE);
        env.set_timestamp(epoch_ms(sys_ms{now}));
        env.set_content(
                std::string{to_string_view(pad_message(to_span(content.SerializeAsString())))});
        CHECK_FALSE(decode_community(to_span(env.SerializeAsString()), now).has_value());

        b64 sig;
        sig.fill(std::byte{0x42});
        env.set_prosig(std::string{to_string_view(sig)});
        CHECK_FALSE(decode_community(to_span(env.SerializeAsString()), now).has_value());

        env.set_source("not a Session ID");
        env.set_sourcedevice(7);
        env.set_servertimestamp(1'234'567);
        CHECK_FALSE(decode_community(to_span(env.SerializeAsString()), now).has_value());
    }
}
