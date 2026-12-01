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
    cbytes64 sig_over_plaintext_with_user_pro_key_c;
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

    // Setup the C versions for convenience
    std::memcpy(
            result.sig_over_plaintext_with_user_pro_key_c.data,
            result.sig_over_plaintext_with_user_pro_key.data(),
            sizeof(result.sig_over_plaintext_with_user_pro_key_c.data));
    return result;
}

TEST_CASE("Session protocol helpers C API", "[session-protocol][helpers]") {

    // Do tests that require no setup
    SECTION("Ensure get pro features detects large message") {
        // Below the size threshold
        {
            session_protocol_pro_features_for_msg pro_msg =
                    session_protocol_pro_features_for_message(
                            SESSION_PROTOCOL_STANDARD_CHARACTER_LIMIT);
            REQUIRE(pro_msg.status == SESSION_PROTOCOL_PRO_FEATURES_FOR_MSG_STATUS_SUCCESS);
            REQUIRE(pro_msg.bitset == 0);
        }

        // Exceeding the standard size threshold
        {
            session_protocol_pro_features_for_msg pro_msg =
                    session_protocol_pro_features_for_message(
                            SESSION_PROTOCOL_STANDARD_CHARACTER_LIMIT + 1);
            REQUIRE(pro_msg.status == SESSION_PROTOCOL_PRO_FEATURES_FOR_MSG_STATUS_SUCCESS);
            REQUIRE((pro_msg.bitset & SESSION_PROTOCOL_PRO_MESSAGE_FEATURE_10K_CHARACTER_LIMIT));
        }

        // At the max size threshold
        {
            session_protocol_pro_features_for_msg pro_msg =
                    session_protocol_pro_features_for_message(
                            SESSION_PROTOCOL_PRO_HIGHER_CHARACTER_LIMIT);
            REQUIRE(pro_msg.status == SESSION_PROTOCOL_PRO_FEATURES_FOR_MSG_STATUS_SUCCESS);
            REQUIRE((pro_msg.bitset & SESSION_PROTOCOL_PRO_MESSAGE_FEATURE_10K_CHARACTER_LIMIT));
        }

        // Over the max size threshold
        {
            session_protocol_pro_features_for_msg pro_msg =
                    session_protocol_pro_features_for_message(
                            SESSION_PROTOCOL_PRO_HIGHER_CHARACTER_LIMIT + 1);
            REQUIRE(pro_msg.status ==
                    SESSION_PROTOCOL_PRO_FEATURES_FOR_MSG_STATUS_EXCEEDS_CHARACTER_LIMIT);
            REQUIRE(pro_msg.bitset == 0);
        }
    }

    // Tests that require some setup code
    using namespace session;
    TestKeys keys = get_deterministic_test_keys();

    // Tuesday, 12 August 2025 03:58:21 UTC
    const std::chrono::sys_seconds timestamp_s =
            std::chrono::sys_seconds(std::chrono::seconds(1754971101));
    const std::chrono::sys_time<std::chrono::milliseconds> timestamp_ms = timestamp_s;
    const std::string_view data_body = "hello";

    // Generate the user's Session Pro rotating key for testing encrypted payloads with Session
    // Pro metadata
    const auto user_pro_seed =
            "0123456789abcdef0123456789abcdeff00baa00000000000000000000000000"_hex_b;
    auto [user_pro_ed_pk, user_pro_ed_sk] = ed25519::keypair(user_pro_seed);

    SECTION("Encrypt with and w/o pro sig produce same payload size") {
        // Same payload size because the encrypt function should put in a dummy signature if one
        // wasn't specific to make pro and non-pro envelopes indistinguishable.
        cbytes33 recipient_pubkey = {};
        std::memcpy(recipient_pubkey.data, keys.session_pk1.data(), sizeof(recipient_pubkey.data));

        // Written only on failure, but printed by INFO after successful calls too.
        char error[256] = {};

        // Withhold the pro signature
        session_protocol_encoded_for_destination encrypt_without_pro_sig =
                session_protocol_encode_dm_v1(
                        data_body.data(),
                        data_body.size(),
                        keys.ed_sk0.data(),
                        keys.ed_sk0.size(),
                        timestamp_ms.time_since_epoch().count(),
                        &recipient_pubkey,
                        nullptr,
                        0,
                        error,
                        sizeof(error));
        INFO(error);
        REQUIRE(encrypt_without_pro_sig.error_len_incl_null_terminator == 0);

        // Set the pro signature
        session_protocol_encoded_for_destination encrypt_with_pro_sig =
                session_protocol_encode_dm_v1(
                        data_body.data(),
                        data_body.size(),
                        keys.ed_sk0.data(),
                        keys.ed_sk0.size(),
                        timestamp_ms.time_since_epoch().count(),
                        &recipient_pubkey,
                        keys.ed_sk0.data(),  // Use random key, doesn't matter, we're checking size
                        keys.ed_sk0.size(),
                        error,
                        sizeof(error));
        REQUIRE(encrypt_with_pro_sig.error_len_incl_null_terminator == 0);

        // Should have the same payload size
        REQUIRE(encrypt_without_pro_sig.ciphertext.size == encrypt_with_pro_sig.ciphertext.size);
        session_protocol_encode_for_destination_free(&encrypt_without_pro_sig);
        session_protocol_encode_for_destination_free(&encrypt_with_pro_sig);
    }

    // Setup a dummy "Session Pro Backend" key
    // We reuse test key 1 as the "Session Pro" backend key that signs the proofs as it
    // doesn't matter what key really, just that we have one available for signing.

    // Written only on failure, but printed by INFO after successful calls too.
    char error[256] = {};

    SECTION("Encrypt/decrypt for contact in default namespace w/o pro attached") {
        // Build content without pro attached
        std::string plaintext;
        {
            SessionProtos::Content content = {};
            content.set_sigtimestamp(timestamp_ms.time_since_epoch().count());

            SessionProtos::DataMessage* data = content.mutable_datamessage();
            data->set_body(std::string(data_body));
            plaintext = content.SerializeAsString();
            REQUIRE(plaintext.size() > data_body.size());
        }

        // Encrypt
        session_protocol_encoded_for_destination encrypt_result = {};
        {
            cbytes33 recipient_pubkey = {};
            std::memcpy(recipient_pubkey.data, keys.session_pk1.data(), keys.session_pk1.size());
            encrypt_result = session_protocol_encode_dm_v1(
                    plaintext.data(),
                    plaintext.size(),
                    keys.ed_sk0.data(),
                    keys.ed_sk0.size(),
                    timestamp_ms.time_since_epoch().count(),
                    &recipient_pubkey,
                    nullptr,
                    0,
                    error,
                    sizeof(error));
            REQUIRE(encrypt_result.error_len_incl_null_terminator == 0);
        }

        // Decrypt envelope
        span_u8 key = {keys.ed_sk1.data(), keys.ed_sk1.size()};
        session_protocol_decode_envelope_keys decrypt_keys = {};
        decrypt_keys.decrypt_keys = &key;
        decrypt_keys.decrypt_keys_len = 1;
        session_protocol_decoded_envelope decrypt_result = session_protocol_decode_envelope(
                &decrypt_keys,
                encrypt_result.ciphertext.data,
                encrypt_result.ciphertext.size,
                keys.ed_pk1.data(),
                keys.ed_pk1.size(),
                error,
                sizeof(error));
        INFO("ERROR: " << error);
        REQUIRE(decrypt_result.success);
        REQUIRE(decrypt_result.error_len_incl_null_terminator == 0);
        session_protocol_encode_for_destination_free(&encrypt_result);

        // Verify pro
        ProProof nil_proof = {};
        REQUIRE(decrypt_result.pro.status ==
                SESSION_PROTOCOL_PRO_STATUS_NIL);  // Pro was not attached
        REQUIRE(decrypt_result.pro.msg_bitset == 0);
        REQUIRE(decrypt_result.pro.profile_bitset == 0);
        // No proof was attached, so the decoded proof is empty (matches a default-constructed one).
        REQUIRE(std::memcmp(
                        decrypt_result.pro.proof.sig.data,
                        nil_proof.sig.data(),
                        sizeof(decrypt_result.pro.proof.sig.data)) == 0);

        // Verify it is decryptable
        SessionProtos::Content decrypt_content = {};
        REQUIRE(decrypt_content.ParseFromArray(
                decrypt_result.content_plaintext.data, decrypt_result.content_plaintext.size));
        REQUIRE(decrypt_content.has_datamessage());
        const SessionProtos::DataMessage& data = decrypt_content.datamessage();
        REQUIRE(data.body() == data_body);
        session_protocol_decode_envelope_free(&decrypt_result);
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

    // Setup base destination object with the pro signature w/ Session pubkey 1 as the recipient
    cbytes64 base_pro_sig = {};
    std::memcpy(
            base_pro_sig.data,
            protobuf_content.sig_over_plaintext_with_user_pro_key.data(),
            sizeof(base_pro_sig.data));

    uint64_t base_sent_timestamp_ms = timestamp_ms.time_since_epoch().count();
    cbytes33 base_recipient_pubkey = {};
    REQUIRE(sizeof(base_recipient_pubkey.data) == keys.session_pk1.size());
    std::memcpy(base_recipient_pubkey.data, keys.session_pk1.data(), keys.session_pk1.size());

    SECTION("Check non-encryptable messages produce only plaintext") {
        SECTION("Community inbox") {
            auto [blind15_pk, blind15_sk] = session::blind15_key_pair(
                    keys.ed_sk1, to_byte_span<32>(keys.ed_pk1.data()), /*blind factor*/ nullptr);
            cbytes33 blind15_recipient = {};
            blind15_recipient.data[0] = 0x15;
            std::memcpy(blind15_recipient.data + 1, blind15_pk.data(), blind15_pk.size());
            cbytes32 community_pubkey = {};

            session_protocol_encoded_for_destination encrypt_result =
                    session_protocol_encode_for_community_inbox(
                            protobuf_content.plaintext.data(),
                            protobuf_content.plaintext.size(),
                            keys.ed_sk0.data(),
                            keys.ed_sk0.size(),
                            &blind15_recipient,
                            &community_pubkey,
                            user_pro_ed_sk.data(),
                            user_pro_ed_sk.size(),
                            error,
                            sizeof(error));
            INFO("ERROR: " << error);
            REQUIRE(encrypt_result.ciphertext.size > 0);
            REQUIRE(encrypt_result.error_len_incl_null_terminator == 0);
            session_protocol_encode_for_destination_free(&encrypt_result);
        }

        SECTION("Contact in non-default namespace") {
            session_protocol_encoded_for_destination encrypt_result = session_protocol_encode_dm_v1(
                    protobuf_content.plaintext.data(),
                    protobuf_content.plaintext.size(),
                    keys.ed_sk0.data(),
                    keys.ed_sk0.size(),
                    base_sent_timestamp_ms,
                    &base_recipient_pubkey,
                    user_pro_ed_sk.data(),
                    user_pro_ed_sk.size(),
                    error,
                    sizeof(error));
            INFO("ERROR: " << error);
            REQUIRE(encrypt_result.ciphertext.size > 0);
            REQUIRE(encrypt_result.error_len_incl_null_terminator == 0);
            session_protocol_encode_for_destination_free(&encrypt_result);
        }
    }

    SECTION("Encrypt/decrypt for contact in default namespace with Pro") {
        // Encrypt content
        session_protocol_encoded_for_destination encrypt_result = session_protocol_encode_dm_v1(
                protobuf_content.plaintext.data(),
                protobuf_content.plaintext.size(),
                keys.ed_sk0.data(),
                keys.ed_sk0.size(),
                base_sent_timestamp_ms,
                &base_recipient_pubkey,
                user_pro_ed_sk.data(),
                user_pro_ed_sk.size(),
                error,
                sizeof(error));
        REQUIRE(encrypt_result.error_len_incl_null_terminator == 0);

        // Decrypt envelope
        span_u8 key = {keys.ed_sk1.data(), keys.ed_sk1.size()};
        session_protocol_decode_envelope_keys decrypt_keys = {};
        decrypt_keys.decrypt_keys = &key;
        decrypt_keys.decrypt_keys_len = 1;
        session_protocol_decoded_envelope decrypt_result = session_protocol_decode_envelope(
                &decrypt_keys,
                encrypt_result.ciphertext.data,
                encrypt_result.ciphertext.size,
                keys.ed_pk1.data(),
                keys.ed_pk1.size(),
                error,
                sizeof(error));
        REQUIRE(decrypt_result.success);
        REQUIRE(decrypt_result.error_len_incl_null_terminator == 0);
        session_protocol_encode_for_destination_free(&encrypt_result);

        // Verify pro
        REQUIRE(decrypt_result.pro.status ==
                SESSION_PROTOCOL_PRO_STATUS_VALID);  // Pro was attached
        // The proof survived the encode/decode round-trip: its authenticating signature is
        // unchanged (Ed25519 is deterministic over the canonical message).
        REQUIRE(std::memcmp(
                        decrypt_result.pro.proof.sig.data,
                        protobuf_content.proof.sig.data(),
                        sizeof(decrypt_result.pro.proof.sig.data)) == 0);
        REQUIRE(decrypt_result.pro.msg_bitset == 0);      // No features requested
        REQUIRE(decrypt_result.pro.profile_bitset == 0);  // No features requested

        // Verify the content can be parsed w/ protobufs
        SessionProtos::Content decrypt_content = {};
        REQUIRE(decrypt_content.ParseFromArray(
                decrypt_result.content_plaintext.data, decrypt_result.content_plaintext.size));
        REQUIRE(decrypt_content.has_datamessage());
        const SessionProtos::DataMessage& data = decrypt_content.datamessage();
        REQUIRE(data.body() == data_body);
        session_protocol_decode_envelope_free(&decrypt_result);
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

        session_protocol_encoded_for_destination encrypt_result = session_protocol_encode_dm_v1(
                future_content.plaintext.data(),
                future_content.plaintext.size(),
                keys.ed_sk0.data(),
                keys.ed_sk0.size(),
                base_sent_timestamp_ms,
                &base_recipient_pubkey,
                user_pro_ed_sk.data(),
                user_pro_ed_sk.size(),
                error,
                sizeof(error));
        REQUIRE(encrypt_result.error_len_incl_null_terminator == 0);

        span_u8 key = {keys.ed_sk1.data(), keys.ed_sk1.size()};
        session_protocol_decode_envelope_keys decrypt_keys = {};
        decrypt_keys.decrypt_keys = &key;
        decrypt_keys.decrypt_keys_len = 1;
        session_protocol_decoded_envelope decrypt_result = session_protocol_decode_envelope(
                &decrypt_keys,
                encrypt_result.ciphertext.data,
                encrypt_result.ciphertext.size,
                keys.ed_pk1.data(),
                keys.ed_pk1.size(),
                error,
                sizeof(error));
        // The message is delivered rather than silently swallowed by the unreadable proof...
        REQUIRE(decrypt_result.success);
        REQUIRE(decrypt_result.error_len_incl_null_terminator == 0);
        session_protocol_encode_for_destination_free(&encrypt_result);

        // ...but with nothing to evaluate the proof is flagged invalid, i.e. non-pro.
        REQUIRE(decrypt_result.pro.status == SESSION_PROTOCOL_PRO_STATUS_INVALID);

        // The underlying message content survives intact.
        SessionProtos::Content decrypt_content = {};
        REQUIRE(decrypt_content.ParseFromArray(
                decrypt_result.content_plaintext.data, decrypt_result.content_plaintext.size));
        REQUIRE(decrypt_content.has_datamessage());
        REQUIRE(decrypt_content.datamessage().body() == data_body);
        session_protocol_decode_envelope_free(&decrypt_result);
    }

    SECTION("Encrypt/decrypt for contact in default namespace with Pro + features") {
        std::string large_message;
        large_message.resize(SESSION_PROTOCOL_STANDARD_CHARACTER_LIMIT + 1);

        session_protocol_pro_features_for_msg pro_msg =
                session_protocol_pro_features_for_message(large_message.size());
        REQUIRE((pro_msg.bitset & SESSION_PROTOCOL_PRO_MESSAGE_FEATURE_10K_CHARACTER_LIMIT));

        uint64_t profile_bitset = 0;
        profile_bitset |= SESSION_PROTOCOL_PRO_PROFILE_FEATURE_PRO_BADGE;

        SerialisedProtobufContentWithProForTesting protobuf_content_with_pro_and_features =
                build_protobuf_content_with_session_pro(
                        /*data_body*/ large_message,
                        /*user_rotating_privkey*/ user_pro_ed_sk,
                        /*pro_backend_privkey*/ keys.ed_sk1,
                        /*content_at*/ timestamp_s,
                        /*pro_expiry_at*/ timestamp_s,
                        /*msg_bitset*/ pro_msg.bitset,
                        /*proilfe_bitset*/ profile_bitset);

        // Encrypt content
        session_protocol_encoded_for_destination encrypt_result = session_protocol_encode_dm_v1(
                protobuf_content_with_pro_and_features.plaintext.data(),
                protobuf_content_with_pro_and_features.plaintext.size(),
                keys.ed_sk0.data(),
                keys.ed_sk0.size(),
                base_sent_timestamp_ms,
                &base_recipient_pubkey,
                user_pro_ed_sk.data(),
                user_pro_ed_sk.size(),
                error,
                sizeof(error));
        INFO("ERROR: " << error);
        REQUIRE(encrypt_result.error_len_incl_null_terminator == 0);

        // Decrypt envelope
        span_u8 key = {keys.ed_sk1.data(), keys.ed_sk1.size()};
        session_protocol_decode_envelope_keys decrypt_keys = {};
        decrypt_keys.decrypt_keys = &key;
        decrypt_keys.decrypt_keys_len = 1;
        session_protocol_decoded_envelope decrypt_result = session_protocol_decode_envelope(
                &decrypt_keys,
                encrypt_result.ciphertext.data,
                encrypt_result.ciphertext.size,
                keys.ed_pk1.data(),
                keys.ed_pk1.size(),
                error,
                sizeof(error));
        INFO("ERROR: " << error);
        REQUIRE(decrypt_result.success);
        REQUIRE(decrypt_result.error_len_incl_null_terminator == 0);
        REQUIRE(decrypt_result.envelope.timestamp_ms == base_sent_timestamp_ms);
        session_protocol_encode_for_destination_free(&encrypt_result);

        // Verify pro
        REQUIRE(decrypt_result.pro.status ==
                SESSION_PROTOCOL_PRO_STATUS_VALID);  // Pro was attached
        // The proof survived the encode/decode round-trip: its authenticating signature is
        // unchanged (Ed25519 is deterministic over the canonical message).
        REQUIRE(std::memcmp(
                        decrypt_result.pro.proof.sig.data,
                        protobuf_content.proof.sig.data(),
                        sizeof(decrypt_result.pro.proof.sig.data)) == 0);
        REQUIRE(
                (decrypt_result.pro.profile_bitset &
                 SESSION_PROTOCOL_PRO_PROFILE_FEATURE_PRO_BADGE));
        REQUIRE(
                (decrypt_result.pro.msg_bitset &
                 SESSION_PROTOCOL_PRO_MESSAGE_FEATURE_10K_CHARACTER_LIMIT));

        // Verify the content can be parsed w/ protobufs
        SessionProtos::Content decrypt_content = {};
        REQUIRE(decrypt_content.ParseFromArray(
                decrypt_result.content_plaintext.data, decrypt_result.content_plaintext.size));
        REQUIRE(decrypt_content.has_datamessage());
        const SessionProtos::DataMessage& data = decrypt_content.datamessage();
        REQUIRE(data.body() == large_message);
        session_protocol_decode_envelope_free(&decrypt_result);
    }

    SECTION("Encrypt/decrypt for legacy groups is rejected") {
        CHECK(base_recipient_pubkey.data[0] == 0x05);
        cbytes32 group_enc_key = {};

        session_protocol_encoded_for_destination encrypt_result = session_protocol_encode_for_group(
                protobuf_content.plaintext.data(),
                protobuf_content.plaintext.size(),
                keys.ed_sk0.data(),
                keys.ed_sk0.size(),
                base_sent_timestamp_ms,
                &base_recipient_pubkey,
                &group_enc_key,
                nullptr,
                0,
                error,
                sizeof(error));
        REQUIRE(encrypt_result.error_len_incl_null_terminator > 0);
        REQUIRE(encrypt_result.error_len_incl_null_terminator <= sizeof(error));
        REQUIRE(!encrypt_result.success);
        session_protocol_encode_for_destination_free(&encrypt_result);
    }

    SECTION("Encrypt/decrypt for groups v2 (w/ encrypted envelope, plaintext content) with Pro") {
        // TODO: Finish setting up a fake group
        const auto group_v2_seed =
                "0123456789abcdef0123456789abcdeff00baadeadb33f000000000000000000"_hex_b;
        auto [group_v2_pk, group_v2_sk] = ed25519::keypair(group_v2_seed);

        // Encrypt
        session_protocol_encoded_for_destination encrypt_result = {};
        {
            cbytes33 group_v2_session_pk = {};
            cbytes32 group_v2_session_sk = {};
            group_v2_session_pk.data[0] = 0x03;
            std::memcpy(
                    group_v2_session_pk.data + 1,
                    to_unsigned(group_v2_pk.data()),
                    group_v2_pk.size());
            std::memcpy(
                    group_v2_session_sk.data,
                    to_unsigned(group_v2_sk.data()),
                    sizeof(group_v2_session_sk.data));

            encrypt_result = session_protocol_encode_for_group(
                    protobuf_content.plaintext.data(),
                    protobuf_content.plaintext.size(),
                    keys.ed_sk0.data(),
                    keys.ed_sk0.size(),
                    base_sent_timestamp_ms,
                    &group_v2_session_pk,
                    &group_v2_session_sk,
                    user_pro_ed_sk.data(),
                    user_pro_ed_sk.size(),
                    error,
                    sizeof(error));
            INFO("Encrypt for group error: " << error);
            REQUIRE(encrypt_result.success);
            REQUIRE(encrypt_result.error_len_incl_null_terminator == 0);
        }

        // Decrypt envelope
        span_u8 key = {to_unsigned(group_v2_sk.data()), 32};
        session_protocol_decode_envelope_keys decrypt_keys = {};
        decrypt_keys.group_ed25519_pubkey = {to_unsigned(group_v2_pk.data()), group_v2_pk.size()};
        decrypt_keys.decrypt_keys = &key;
        decrypt_keys.decrypt_keys_len = 1;

        // TODO: Finish setting up a group so we can check the decrypted result for now this will
        // throw because the keys aren't setup correctly.
        session_protocol_decoded_envelope decrypt_result = session_protocol_decode_envelope(
                &decrypt_keys,
                encrypt_result.ciphertext.data,
                encrypt_result.ciphertext.size,
                keys.ed_pk1.data(),
                keys.ed_pk1.size(),
                error,
                sizeof(error));
        INFO("Decrypt for group error: " << error);
        REQUIRE(decrypt_result.success);
        REQUIRE(decrypt_result.pro.status == SESSION_PROTOCOL_PRO_STATUS_VALID);
        REQUIRE(decrypt_result.error_len_incl_null_terminator == 0);
        static_assert(
                sizeof(decrypt_result.sender_x25519_pubkey.data) == keys.curve_pk0.max_size());
        REQUIRE(memcmp(decrypt_result.sender_x25519_pubkey.data,
                       keys.curve_pk0.data(),
                       keys.curve_pk0.size()) == 0);

        session_protocol_encode_for_destination_free(&encrypt_result);
        session_protocol_decode_envelope_free(&decrypt_result);
    }

    SECTION("Encrypt/decrypt for sync messages with Pro") {
        // Encrypt
        session_protocol_encoded_for_destination encrypt_result = session_protocol_encode_dm_v1(
                protobuf_content.plaintext.data(),
                protobuf_content.plaintext.size(),
                keys.ed_sk0.data(),
                keys.ed_sk0.size(),
                base_sent_timestamp_ms,
                &base_recipient_pubkey,
                user_pro_ed_sk.data(),
                user_pro_ed_sk.size(),
                error,
                sizeof(error));
        REQUIRE(encrypt_result.error_len_incl_null_terminator == 0);

        // Decrypt
        span_u8 key = {keys.ed_sk1.data(), keys.ed_sk1.size()};
        session_protocol_decode_envelope_keys decrypt_keys = {};
        decrypt_keys.decrypt_keys = &key;
        decrypt_keys.decrypt_keys_len = 1;
        {
            session_protocol_decoded_envelope decrypt_result = session_protocol_decode_envelope(
                    &decrypt_keys,
                    encrypt_result.ciphertext.data,
                    encrypt_result.ciphertext.size,
                    keys.ed_pk1.data(),
                    keys.ed_pk1.size(),
                    error,
                    sizeof(error));
            REQUIRE(decrypt_result.error_len_incl_null_terminator == 0);
            REQUIRE(decrypt_result.success);

            // Verify pro
            REQUIRE(decrypt_result.pro.status ==
                    SESSION_PROTOCOL_PRO_STATUS_VALID);  // Pro was attached
            // The proof survived the encode/decode round-trip: its authenticating signature is
            // unchanged (Ed25519 is deterministic over the canonical message).
            REQUIRE(std::memcmp(
                            decrypt_result.pro.proof.sig.data,
                            protobuf_content.proof.sig.data(),
                            sizeof(decrypt_result.pro.proof.sig.data)) == 0);
            REQUIRE(decrypt_result.pro.msg_bitset == 0);      // No features requested
            REQUIRE(decrypt_result.pro.profile_bitset == 0);  // No features requested

            // Verify the content can be parsed w/ protobufs
            SessionProtos::Content decrypt_content = {};
            REQUIRE(decrypt_content.ParseFromArray(
                    decrypt_result.content_plaintext.data, decrypt_result.content_plaintext.size));
            REQUIRE(decrypt_content.has_datamessage());
            const SessionProtos::DataMessage& data = decrypt_content.datamessage();
            REQUIRE(data.body() == data_body);
            session_protocol_decode_envelope_free(&decrypt_result);
        }

        // Try decrypt with a timestamp past the pro proof expiry date
        {
            // Build protobuf `Content` message, serialise to `plaintext` and get it signed by the
            // user's "Session Pro" key into `sig_over_plaintext_with_user_pro_key`
            std::chrono::milliseconds bad_timestamp_ms =
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                            protobuf_content.proof.expiry_at.time_since_epoch()) +
                    std::chrono::seconds(1);

            SerialisedProtobufContentWithProForTesting bad_protobuf_content =
                    build_protobuf_content_with_session_pro(
                            /*data_body*/ data_body,
                            /*user_rotating_privkey*/ user_pro_ed_sk,
                            /*pro_backend_privkey*/ keys.ed_sk1,
                            /*content_at=*/
                            std::chrono::sys_seconds(
                                    std::chrono::duration_cast<std::chrono::seconds>(
                                            bad_timestamp_ms)),
                            /*pro_expiry_at*/ timestamp_s,
                            /*msg_bitset*/ {},
                            /*profile_bitset*/ {});

            session_protocol_encoded_for_destination encrypt_bad_result =
                    session_protocol_encode_dm_v1(
                            bad_protobuf_content.plaintext.data(),
                            bad_protobuf_content.plaintext.size(),
                            keys.ed_sk0.data(),
                            keys.ed_sk0.size(),
                            bad_timestamp_ms.count(),
                            &base_recipient_pubkey,
                            user_pro_ed_sk.data(),
                            user_pro_ed_sk.size(),
                            error,
                            sizeof(error));
            REQUIRE(encrypt_bad_result.error_len_incl_null_terminator == 0);

            session_protocol_decoded_envelope decrypt_result = session_protocol_decode_envelope(
                    &decrypt_keys,
                    encrypt_bad_result.ciphertext.data,
                    encrypt_bad_result.ciphertext.size,
                    keys.ed_pk1.data(),
                    keys.ed_pk1.size(),
                    error,
                    sizeof(error));
            REQUIRE(decrypt_result.success);
            REQUIRE(decrypt_result.pro.status == SESSION_PROTOCOL_PRO_STATUS_EXPIRED);
            REQUIRE(decrypt_result.error_len_incl_null_terminator == 0);
            session_protocol_decode_envelope_free(&decrypt_result);
        }

        // Try decrypt with a bad backend key
        {
            uc32 bad_pro_ed_pk = keys.ed_pk1;
            bad_pro_ed_pk[0] ^= 1;
            session_protocol_decoded_envelope decrypt_result = session_protocol_decode_envelope(
                    &decrypt_keys,
                    encrypt_result.ciphertext.data,
                    encrypt_result.ciphertext.size,
                    bad_pro_ed_pk.data(),
                    bad_pro_ed_pk.size(),
                    error,
                    sizeof(error));
            REQUIRE(decrypt_result.success);
            REQUIRE(decrypt_result.pro.status ==
                    SESSION_PROTOCOL_PRO_STATUS_INVALID_PRO_BACKEND_SIG);
            REQUIRE(decrypt_result.error_len_incl_null_terminator == 0);
            session_protocol_decode_envelope_free(&decrypt_result);
        }

        // Try decrypt with bad key (ed_sk0 which was the sender; ed_sk1 the recipient)
        span_u8 bad_key = {keys.ed_sk0.data(), keys.ed_sk0.size()};
        {
            session_protocol_decode_envelope_keys bad_decrypt_keys = {};
            bad_decrypt_keys.decrypt_keys = &bad_key;
            bad_decrypt_keys.decrypt_keys_len = 1;
            session_protocol_decoded_envelope decrypt_result = session_protocol_decode_envelope(
                    &bad_decrypt_keys,
                    encrypt_result.ciphertext.data,
                    encrypt_result.ciphertext.size,
                    keys.ed_pk1.data(),
                    keys.ed_pk1.size(),
                    error,
                    sizeof(error));
            INFO("Checking error from bad envelope decryption: " << std::string_view(
                         error, decrypt_result.error_len_incl_null_terminator - 1));
            REQUIRE(!decrypt_result.success);
            REQUIRE(decrypt_result.error_len_incl_null_terminator > 0);
            REQUIRE(decrypt_result.error_len_incl_null_terminator <= sizeof(error));
            // A failed decode reports no envelope fields at all.
            CHECK(decrypt_result.envelope.flags == 0);
            CHECK(decrypt_result.envelope.timestamp_ms == 0);
            CHECK(std::ranges::equal(
                    decrypt_result.envelope.pro_sig.data, std::array<unsigned char, 64>{}));
            session_protocol_decode_envelope_free(&decrypt_result);
        }

        // Try decrypt with multiple keys, 1 bad, 1 good key
        {
            auto key_list = std::array{bad_key, key};
            session_protocol_decode_envelope_keys multi_decrypt_keys = {};
            multi_decrypt_keys.decrypt_keys = key_list.data();
            multi_decrypt_keys.decrypt_keys_len = key_list.size();
            session_protocol_decoded_envelope decrypt_result = session_protocol_decode_envelope(
                    &multi_decrypt_keys,
                    encrypt_result.ciphertext.data,
                    encrypt_result.ciphertext.size,
                    keys.ed_pk1.data(),
                    keys.ed_pk1.size(),
                    error,
                    sizeof(error));
            REQUIRE(decrypt_result.success);
            REQUIRE(decrypt_result.pro.status == SESSION_PROTOCOL_PRO_STATUS_VALID);
            REQUIRE(decrypt_result.error_len_incl_null_terminator == 0);
            // Only the successful attempt's values, not anything from the failed one before it.
            CHECK(decrypt_result.envelope.flags == (SESSION_PROTOCOL_ENVELOPE_FLAGS_TIMESTAMP |
                                                    SESSION_PROTOCOL_ENVELOPE_FLAGS_PRO_SIG));
            CHECK(decrypt_result.envelope.timestamp_ms == base_sent_timestamp_ms);
            session_protocol_decode_envelope_free(&decrypt_result);
        }
        session_protocol_encode_for_destination_free(&encrypt_result);
    }

    SECTION("Encode/decode for community (content message)") {
        session_protocol_encoded_for_destination encoded = session_protocol_encode_for_community(
                protobuf_content.plaintext.data(),
                protobuf_content.plaintext.size(),
                nullptr,
                0,
                error,
                sizeof(error));
        scope_exit encoded_free{[&]() { session_protocol_encode_for_destination_free(&encoded); }};
        REQUIRE(encoded.ciphertext.size % SESSION_PROTOCOL_COMMUNITY_OR_1O1_MSG_PADDING == 0);

        session_protocol_decoded_community_message decoded = session_protocol_decode_for_community(
                encoded.ciphertext.data,
                encoded.ciphertext.size,
                timestamp_s.time_since_epoch().count(),
                keys.ed_pk1.data(),
                keys.ed_pk1.size(),
                error,
                sizeof(error));
        scope_exit decoded_free{[&]() { session_protocol_decode_for_community_free(&decoded); }};
        REQUIRE(!decoded.has_pro);
    }

    SECTION("Encode/decode for community (content message+pro)") {
        session_protocol_encoded_for_destination encoded = session_protocol_encode_for_community(
                protobuf_content.plaintext.data(),
                protobuf_content.plaintext.size(),
                user_pro_ed_sk.data(),
                user_pro_ed_sk.size(),
                error,
                sizeof(error));
        scope_exit encoded_free{[&]() { session_protocol_encode_for_destination_free(&encoded); }};
        REQUIRE(encoded.ciphertext.size % SESSION_PROTOCOL_COMMUNITY_OR_1O1_MSG_PADDING == 0);

        session_protocol_decoded_community_message decoded = session_protocol_decode_for_community(
                encoded.ciphertext.data,
                encoded.ciphertext.size,
                timestamp_s.time_since_epoch().count(),
                keys.ed_pk1.data(),
                keys.ed_pk1.size(),
                error,
                sizeof(error));
        scope_exit decoded_free{[&]() { session_protocol_decode_for_community_free(&decoded); }};
        REQUIRE(decoded.has_pro);
        REQUIRE(decoded.pro.status == SESSION_PROTOCOL_PRO_STATUS_VALID);
    }

    SECTION("Encode/decode for community inbox (content message)") {
        const auto community_seed =
                "0123456789abcdef0123456789abcdeff00baadeadb33f000000000000000000"_hex_b;
        auto [community_pk, community_sk] = ed25519::keypair(community_seed);

        cbytes32 session_blind15_sk0 = {};
        cbytes33 session_blind15_pk0 = {};
        session_blind15_pk0.data[0] = 0x15;
        {
            auto [pk, sk] = session::blind15_key_pair(keys.ed_sk0, community_pk);
            std::memcpy(session_blind15_pk0.data + 1, pk.data(), pk.size());
            std::memcpy(session_blind15_sk0.data, sk.data(), sk.size());
        }

        cbytes32 session_blind15_sk1 = {};
        cbytes33 session_blind15_pk1 = {};
        session_blind15_pk1.data[0] = 0x15;
        {
            auto [pk, sk] = session::blind15_key_pair(keys.ed_sk1, community_pk);
            std::memcpy(session_blind15_pk1.data + 1, pk.data(), pk.size());
            std::memcpy(session_blind15_sk1.data, sk.data(), sk.size());
        }

        cbytes33 recipient_pubkey = session_blind15_pk1;
        cbytes32 community_pubkey = {};
        std::memcpy(community_pubkey.data, community_pk.data(), community_pk.size());

        session_protocol_encoded_for_destination encoded =
                session_protocol_encode_for_community_inbox(
                        protobuf_content.plaintext.data(),
                        protobuf_content.plaintext.size(),
                        keys.ed_sk0.data(),
                        keys.ed_sk0.size(),
                        &recipient_pubkey,
                        &community_pubkey,
                        nullptr,
                        0,
                        error,
                        sizeof(error));
        scope_exit encoded_free{[&]() { session_protocol_encode_for_destination_free(&encoded); }};

        auto [decrypted_cipher, sender_id] = session::decrypt_from_blinded_recipient(
                keys.ed_sk1,
                community_pk,
                to_byte_span(session_blind15_pk0.data),
                to_byte_span(session_blind15_pk1.data),
                to_byte_span(encoded.ciphertext.data, encoded.ciphertext.size));

        session_protocol_decoded_community_message decoded = session_protocol_decode_for_community(
                decrypted_cipher.data(),
                decrypted_cipher.size(),
                timestamp_s.time_since_epoch().count(),
                keys.ed_pk1.data(),
                keys.ed_pk1.size(),
                error,
                sizeof(error));
        scope_exit decoded_free{[&]() { session_protocol_decode_for_community_free(&decoded); }};
        REQUIRE(!decoded.has_pro);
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

// What a C envelope must hold: the timestamp, the Pro signature exactly when given one (and zero
// otherwise), and nothing at all in the fields no C++ result carries, whatever the protobuf
// envelope held.
static void check_c_envelope(
        sys_ms sent_timestamp,
        const std::optional<b64>& pro_sig,
        const session_protocol_envelope& c) {
    CHECK(c.flags & SESSION_PROTOCOL_ENVELOPE_FLAGS_TIMESTAMP);
    CHECK(c.timestamp_ms == static_cast<uint64_t>(epoch_ms(sent_timestamp)));

    CHECK(bool(c.flags & SESSION_PROTOCOL_ENVELOPE_FLAGS_PRO_SIG) == pro_sig.has_value());
    CHECK(std::ranges::equal(std::as_bytes(std::span{c.pro_sig.data}), pro_sig.value_or(b64{})));

    CHECK_FALSE(c.flags & SESSION_PROTOCOL_ENVELOPE_FLAGS_SOURCE);
    CHECK(std::ranges::equal(c.source.data, std::array<unsigned char, 33>{}));
    CHECK_FALSE(c.flags & SESSION_PROTOCOL_ENVELOPE_FLAGS_SOURCE_DEVICE);
    CHECK(c.source_device == 0);
    CHECK_FALSE(c.flags & SESSION_PROTOCOL_ENVELOPE_FLAGS_SERVER_TIMESTAMP);
    CHECK(c.server_timestamp == 0);
}

// Decodes a community message through both APIs, checking that they agree.  Returns nullopt if the
// message was rejected.
static std::optional<DecodedCommunityMessage> decode_community(
        std::span<const std::byte> blob, std::chrono::sys_seconds now) {
    auto c = session_protocol_decode_for_community(
            blob.data(),
            blob.size(),
            epoch_seconds(now),
            pro_backend::PUBKEY.data(),
            pro_backend::PUBKEY.size(),
            nullptr,
            0);
    scope_exit c_free{[&]() { session_protocol_decode_for_community_free(&c); }};

    std::optional<DecodedCommunityMessage> decoded;
    try {
        decoded = decode_for_community(blob, now, pro_backend::PUBKEY);
    } catch (const std::exception&) {
    }
    REQUIRE(c.success == decoded.has_value());
    if (decoded) {
        CHECK(std::ranges::equal(
                std::as_bytes(std::span{c.content_plaintext.data, c.content_plaintext.size}),
                decoded->content));
        CHECK(std::ranges::equal(
                std::as_bytes(std::span{c.pro_sig.data}), decoded->pro_sig.value_or(b64{})));
        CHECK(c.has_pro == decoded->pro.has_value());
    }
    return decoded;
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

        span_u8 key{to_unsigned(recip_sk.data()), recip_sk.size()};
        session_protocol_decode_envelope_keys keys{};
        keys.decrypt_keys = &key;
        keys.decrypt_keys_len = 1;
        auto c = session_protocol_decode_envelope(
                &keys,
                encoded.data(),
                encoded.size(),
                pro_backend::PUBKEY.data(),
                pro_backend::PUBKEY.size(),
                nullptr,
                0);
        scope_exit c_free{[&]() { session_protocol_decode_envelope_free(&c); }};
        REQUIRE(c.success);
        CHECK_FALSE(c.envelope.flags & SESSION_PROTOCOL_ENVELOPE_FLAGS_PRO_SIG);
        check_c_envelope(decoded.sent_timestamp, decoded.pro_sig, c.envelope);
        CHECK(std::ranges::equal(
                std::as_bytes(std::span{c.sender_ed25519_pubkey.data}), sender_pk));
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

        span_u8 c_key{to_unsigned(group_key.data()), group_key.size()};
        session_protocol_decode_envelope_keys c_keys{};
        c_keys.group_ed25519_pubkey = {to_unsigned(group_pk.data()), group_pk.size()};
        c_keys.decrypt_keys = &c_key;
        c_keys.decrypt_keys_len = 1;
        auto c = session_protocol_decode_envelope(
                &c_keys,
                encoded.data(),
                encoded.size(),
                pro_backend::PUBKEY.data(),
                pro_backend::PUBKEY.size(),
                nullptr,
                0);
        scope_exit c_free{[&]() { session_protocol_decode_envelope_free(&c); }};
        REQUIRE(c.success);
        CHECK(std::ranges::equal(c.sender_ed25519_pubkey.data, std::array<unsigned char, 32>{}));
        CHECK(std::ranges::equal(
                std::as_bytes(std::span{c.sender_x25519_pubkey.data}),
                ed25519::pk_to_x25519(sender_pk)));
        check_c_envelope(decoded.sent_timestamp, decoded.pro_sig, c.envelope);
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
