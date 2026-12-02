#include <fmt/format.h>
#include <oxenc/hex.h>
#include <sodium/crypto_sign_ed25519.h>
#include <sodium/randombytes.h>

#include <charconv>
#include <oxen/log.hpp>
#include <session/config/groups/keys.hpp>
#include <session/pro_backend.hpp>
#include <session/session_encrypt.hpp>
#include <session/session_protocol.hpp>
#include <session/types.hpp>
#include <session/util.hpp>
#include <string_view>

#include "SessionProtos.pb.h"
#include "WebSocketResources.pb.h"
#include "internal-util.hpp"
#include "pro_message.hpp"

namespace {
std::vector<std::byte> proof_signed_message(
        std::span<const std::byte> revocation_tag,
        std::span<const std::byte> rotating_pubkey,
        std::int64_t expiry_ts) {

    // This must match the Pro proof signed message in pro-wire-protocol.md §2 (built per §1.1). No
    // version is part of the message: the 16-byte domain prefix (BUILD_PROOF_DOMAIN) is itself what
    // binds this proof to its format, since it is covered by the signature.
    return session::pro::signed_message(
            session::BUILD_PROOF_DOMAIN, revocation_tag, rotating_pubkey, expiry_ts);
}
}  // namespace

namespace session {

static_assert(sizeof(ProProof::revocation_tag) == 32);
static_assert(sizeof(ProProof::rotating_pubkey) == 32);
static_assert(sizeof(ProProof::sig) == 64);

bool ProProof::verify_signature(std::span<const std::byte, 32> verify_pubkey) const {
    return ed25519::verify(sig, verify_pubkey, signed_message());
}

bool ProProof::verify_message(
        std::span<const std::byte, 64> sig, std::span<const std::byte> msg) const {
    return ed25519::verify(sig, rotating_pubkey, msg);
}

bool ProProof::is_active(std::chrono::sys_seconds unix_ts) const {
    return unix_ts <= expiry_at;
}

ProStatus ProProof::status(
        std::span<const std::byte, 32> verify_pubkey,
        std::chrono::sys_seconds unix_ts,
        std::optional<std::span<const std::byte, 64>> user_sig,
        std::span<const std::byte> signed_msg) const {
    ProStatus result = ProStatus::Valid;
    // Verify the at the proof is verified by the Session Pro Backend key (e.g.: It was
    // issued by an authoritative backend)
    if (!verify_signature(verify_pubkey))
        result = ProStatus::InvalidProBackendSig;

    // Check if the message was signed if the user passed one in to verify against
    if (result == ProStatus::Valid && user_sig) {
        if (!verify_message(*user_sig, signed_msg))
            result = ProStatus::InvalidUserSig;
    }

    // Check if the proof has expired
    if (result == ProStatus::Valid && !is_active(unix_ts))
        result = ProStatus::Expired;
    return result;
}

std::vector<std::byte> ProProof::signed_message() const {
    return proof_signed_message(revocation_tag, rotating_pubkey, session::epoch_seconds(expiry_at));
}

cleared_b32 ProProof::rotating_seed(
        std::span<const std::byte> master_seed, std::chrono::sys_seconds now) {
    if (master_seed.size() != 32 && master_seed.size() != 64)
        throw std::invalid_argument{
                "Invalid master_seed: expected a 32-byte Ed25519 seed or 64-byte libsodium key"};

    // Floor `now` to the start of its rotation period, then hash master_seed[0:32] ‖
    // dec(period_start), where dec() is canonical decimal ASCII -- the same integer encoding the
    // rest of the Pro wire uses (signed_message, §1.1), so there's one integer convention and no
    // endianness to pin.
    auto period_start = now - now.time_since_epoch() % PRO_ROTATING_SEED_PERIOD;
    char dec[20];
    auto [ptr, ec] = std::to_chars(dec, dec + sizeof(dec), epoch_seconds(period_start));
    assert(ec == std::errc{});  // dec is large enough for any int64, so this cannot fail
    std::string_view dec_sv{dec, static_cast<size_t>(ptr - dec)};

    // Unkeyed, personalised (salt=null) BLAKE2b-256 -- byte-for-byte the libsodium
    // crypto_generichash_blake2b_salt_personal this replaces; the wrapper concatenates its args.
    auto out = session::hash::blake2b_pers<32>(
            "ProRotatingSeed_"_b2b_pers, master_seed.first(32), dec_sv);

    cleared_b32 result = {};
    std::memcpy(result.data(), out.data(), result.size());
    return result;
}

};  // namespace session

namespace session {

ProFeaturesForMsg pro_features_for_message(size_t codepoint_count) {
    ProFeaturesForMsg result = {};
    result.status = ProFeaturesForMsgStatus::Success;
    if (codepoint_count > STANDARD_CHARACTER_LIMIT) {
        if (codepoint_count <= PRO_HIGHER_CHARACTER_LIMIT) {
            result.flags |= ProMessageFlags::CharLimit10k;
        } else {
            result.error = "Message exceeds the maximum character limit allowed";
            result.status = ProFeaturesForMsgStatus::ExceedsCharacterLimit;
        }
    }
    return result;
}

constexpr std::byte PADDING_TERMINATING_BYTE{0x80};
std::vector<std::byte> pad_message(std::span<const std::byte> payload) {

    // Calculate amount of padding required
    size_t padded_content_size = payload.size() + 1 /*padding byte*/;
    uint8_t const bytes_for_padding =
            COMMUNITY_OR_1O1_MSG_PADDING - (padded_content_size % COMMUNITY_OR_1O1_MSG_PADDING);
    padded_content_size += bytes_for_padding;
    assert(padded_content_size % COMMUNITY_OR_1O1_MSG_PADDING == 0);

    // Do the padding
    std::vector<std::byte> result;
    result.resize(padded_content_size);
    std::memcpy(result.data(), payload.data(), payload.size());
    result[payload.size()] = PADDING_TERMINATING_BYTE;
    return result;
}

static std::span<const std::byte> unpad_message(std::span<const std::byte> payload) {
    auto size = payload.size() - count_trailing(payload);

    // The 0x80 terminator is required by the padding scheme, so its absence means the message was
    // not padded at all.
    // TODO: We should enforce this but no client enforces it right now.
    if (size > 0 && payload[size - 1] == PADDING_TERMINATING_BYTE)
        size--;

    return payload.first(size);
}

// Attaches a Session Pro signature to an envelope. With no pro key a decoy signature is attached
// instead, so that pro and non-pro messages are indistinguishable on the wire (see
// ed25519::decoy_signature).
static void attach_pro_sig_to_envelope(
        SessionProtos::Envelope& envelope,
        std::span<const std::byte> content,
        const ed25519::OptionalPrivKeySpan& pro_key) {
    b64 signature = pro_key ? ed25519::sign(*pro_key, content) : ed25519::decoy_signature();
    std::string* pro_sig = envelope.mutable_prosig();
    pro_sig->assign(reinterpret_cast<const char*>(signature.data()), signature.size());
}

// TODO: We don't need to actually pad the community message since that's unencrypted,
// there's no need to make the message sizes uniform but we need it for backwards
// compat. We can remove this eventually, first step is to unify the clients.
std::vector<std::byte> encode_for_community(
        std::span<const std::byte> plaintext,
        const ed25519::OptionalPrivKeySpan& pro_rotating_ed25519_privkey) {
    if (!pro_rotating_ed25519_privkey)
        return pad_message(plaintext);

    // Parsed rather than signed as given, because the signature goes inside the Content, in a
    // field the caller must not have set.
    SessionProtos::Content content_w_sig;
    if (!content_w_sig.ParseFromArray(plaintext.data(), plaintext.size()))
        throw std::runtime_error{"Parsing community message failed"};

    if (content_w_sig.has_prosigforcommunitymessageonly())
        throw std::runtime_error{
                "Pro signature for community message must not be set. Libsession's "
                "responsible for generating the signature and setting it"};

    // The signature is over the padded Content without the signature field: that is what the
    // receiver verifies it against, by clearing the field from what it receives and serialising and
    // padding the rest again.
    std::vector<std::byte> padded = pad_message(plaintext);
    auto pro_sig = ed25519::sign(*pro_rotating_ed25519_privkey, padded);

    // Only then is the signature set into the Content, which is serialised and padded again to be
    // sent.
    content_w_sig.set_prosigforcommunitymessageonly(
            reinterpret_cast<const char*>(pro_sig.data()), pro_sig.size());
    std::vector<std::byte> reserialized(content_w_sig.ByteSizeLong());
    [[maybe_unused]] bool ok =
            content_w_sig.SerializeToArray(reserialized.data(), reserialized.size());
    assert(ok);
    return pad_message(reserialized);
}

std::vector<std::byte> encode_for_community_inbox(
        std::span<const std::byte> plaintext,
        const ed25519::PrivKeySpan& ed25519_privkey,
        std::span<const std::byte, 33> recipient_pubkey,
        std::span<const std::byte, 32> community_pubkey,
        const ed25519::OptionalPrivKeySpan& pro_rotating_ed25519_privkey) {
    std::vector<std::byte> content = encode_for_community(plaintext, pro_rotating_ed25519_privkey);
    return encrypt_for_blinded_recipient(
            ed25519_privkey, community_pubkey, recipient_pubkey, content);
}

std::vector<std::byte> encode_dm_v1(
        std::span<const std::byte> plaintext,
        const ed25519::PrivKeySpan& ed25519_privkey,
        sys_ms sent_timestamp,
        std::span<const std::byte, 33> recipient_pubkey,
        const ed25519::OptionalPrivKeySpan& pro_rotating_ed25519_privkey) {
    // For 1o1 messages, encrypt the padded payload for the recipient. See:
    //   https://github.com/session-foundation/session-desktop/blob/a04e62427034a6b6fee39dcff7dbabf0d0131b13/ts/session/crypto/BufferPadding.ts#L49
    std::vector<std::byte> encrypted =
            encrypt_for_recipient(ed25519_privkey, recipient_pubkey, pad_message(plaintext));

    // Create envelope.
    // Set sourcedevice to 1 as per:
    //   https://github.com/session-foundation/session-ios/blob/82deef869d0f7389b799295817f42ad14f8a1316/SessionMessagingKit/Utilities/MessageWrapper.swift#L57
    SessionProtos::Envelope envelope;
    envelope.set_type(SessionProtos::Envelope_Type_SESSION_MESSAGE);
    envelope.set_sourcedevice(1);
    envelope.set_timestamp(epoch_ms(sent_timestamp));
    envelope.set_content(encrypted.data(), encrypted.size());
    attach_pro_sig_to_envelope(envelope, encrypted, pro_rotating_ed25519_privkey);

    // Wrap in websocket message
    WebSocketProtos::WebSocketMessage msg;
    msg.set_type(WebSocketProtos::WebSocketMessage_Type::WebSocketMessage_Type_REQUEST);
    WebSocketProtos::WebSocketRequestMessage* req_msg = msg.mutable_request();
    req_msg->set_verb("");      // Required but unused on iOS
    req_msg->set_path("");      // Required but unused on iOS
    req_msg->set_requestid(0);  // Required but unused on iOS
    req_msg->set_body(envelope.SerializeAsString());

    std::vector<std::byte> result(msg.ByteSizeLong());
    [[maybe_unused]] bool ok = msg.SerializeToArray(result.data(), result.size());
    assert(ok);
    return result;
}

std::vector<std::byte> encode_for_group(
        std::span<const std::byte> plaintext,
        const ed25519::PrivKeySpan& ed25519_privkey,
        sys_ms sent_timestamp,
        std::span<const std::byte, 33> group_ed25519_pubkey,
        std::span<const std::byte, 32> group_enc_key,
        const ed25519::OptionalPrivKeySpan& pro_rotating_ed25519_privkey) {
    if (group_ed25519_pubkey[0] != std::byte{static_cast<uint8_t>(SessionIDPrefix::group)}) {
        // Legacy groups which have a 05 prefixed key
        throw std::runtime_error{
                "Unsupported configuration, encrypting for a legacy group (0x05 prefix) is "
                "no longer supported"};
    }

    // Create envelope.
    // Set sourcedevice to 1 as per:
    //   https://github.com/session-foundation/session-ios/blob/82deef869d0f7389b799295817f42ad14f8a1316/SessionMessagingKit/Utilities/MessageWrapper.swift#L57
    SessionProtos::Envelope envelope;
    envelope.set_type(SessionProtos::Envelope_Type_CLOSED_GROUP_MESSAGE);
    envelope.set_sourcedevice(1);
    envelope.set_timestamp(epoch_ms(sent_timestamp));
    envelope.set_content(plaintext.data(), plaintext.size());
    attach_pro_sig_to_envelope(envelope, plaintext, pro_rotating_ed25519_privkey);

    std::string bytes = envelope.SerializeAsString();
    return encrypt_for_group(
            ed25519_privkey,
            group_ed25519_pubkey.subspan<1>(),
            group_enc_key,
            to_span(bytes),
            /*compress*/ true,
            /*padding*/ 256);
}

// The time a one-to-one or group envelope says its message was sent: of the envelope's own fields,
// only this and the Pro signature (which each decoder handles itself) are used.
//
// TODO: We do not parse the envelope type anymore, we infer the type from the namespace.
// Deciding whether or not we decrypt the envelope vs the content depends on the function
// called (dm vs group) so we don't care about the type anymore.  When the type is removed
// from the schema, we can remove this TODO.
static sys_ms envelope_timestamp(const SessionProtos::Envelope& pb) {
    // Required, so a successful ParseFromArray guarantees it is there.
    return from_epoch_ms(static_cast<int64_t>(pb.timestamp()));
}

// Parses the proof and feature flags embedded in a protobuf ProMessage into a DecodedPro. A proof
// we can't read is NOT fatal: it degrades to a non-pro message flagged ProStatus::Invalid (the
// caller then skips signature evaluation), so a future proof format -- which arrives as its own
// field/message, not a version bump on this one -- cannot make an older client silently drop the
// whole message. Throws only when a proof that IS present is structurally malformed (corruption,
// not forward-compat). The caller evaluates `.status` for a proof that parsed.
static DecodedPro parse_pro_message(const SessionProtos::ProMessage& pro_msg) {
    DecodedPro pro = {};
    pro.msg_flags = static_cast<ProMessageFlags>(pro_msg.msgbitset());
    pro.profile_flags = static_cast<ProProfileFlags>(pro_msg.profilebitset());

    // No proof to read: either the sender attached none, or it is in a format we don't know -- a
    // new proof format is a new field/message rather than a version bump on this one, so to this
    // client it simply isn't here. Nothing to evaluate, so flag Invalid and let the caller deliver
    // a non-pro message rather than dropping it.
    if (!pro_msg.has_proof()) {
        pro.status = ProStatus::Invalid;
        return pro;
    }

    // A proof that is present but the wrong shape is corruption, not forward-compat: hard error.
    const SessionProtos::ProProof& proto_proof = pro_msg.proof();
    ProProof& proof = pro.proof;
    bool valid = proto_proof.has_revocationtag() &&
                 proto_proof.revocationtag().size() == proof.revocation_tag.max_size() &&
                 proto_proof.has_rotatingpublickey() &&
                 proto_proof.rotatingpublickey().size() == proof.rotating_pubkey.max_size() &&
                 proto_proof.has_expiryunixts() && proto_proof.has_sig() &&
                 proto_proof.sig().size() == proof.sig.max_size();
    if (!valid)
        throw std::runtime_error{"Parse failed, pro metadata was malformed"};

    std::memcpy(
            proof.revocation_tag.data(),
            proto_proof.revocationtag().data(),
            proto_proof.revocationtag().size());
    std::memcpy(
            proof.rotating_pubkey.data(),
            proto_proof.rotatingpublickey().data(),
            proto_proof.rotatingpublickey().size());
    proof.expiry_at = session::as_sys_seconds(proto_proof.expiryunixts());
    std::memcpy(proof.sig.data(), proto_proof.sig().data(), proto_proof.sig().size());
    return pro;
}

// Shared helper 2: parses Content protobuf from result.content (which must already be
// set) and extracts pro metadata/verification.
static void parse_content_and_pro(
        DecodedMessage& result,
        const SessionProtos::Envelope& envelope,
        std::span<const std::byte, 32> pro_backend_pubkey) {

    // TODO: We parse the content in libsession to extract pro metadata but we return the unparsed
    // blob back to the caller. This is temporary, eventually we will return a proxy structure for
    // the protobuf Content type to the user. We avoid returning the direct protobuf type to keep
    // the interface simple and avoid leaking protobuf implementation detail into the libsession
    // interface.
    SessionProtos::Content content = {};
    if (!content.ParseFromArray(result.content.data(), result.content.size()))
        throw std::runtime_error{
                fmt::format("Parse content from envelope failed: {}b", result.content.size())};

    // A signature must always be present on the envelope. This is to make a pro and non-pro
    // envelope indistinguishable. If the message does not have pro then this signature must still
    // be set but will be ignored. So in all instances a signature must be attached (real or
    // dummy).
    //
    // TODO: However for backwards compatibility, so old client's sending their envelopes to new
    // clients won't have the pro signature set. We have to allow these for now until we
    // deprecate the supporting of messages from those clients. For forwards compatibility, the new
    // clients will send the message with the pro signature attached. The old clients will ignore
    // the new fields.
    //
    // This should be deprecated in about 1-2yrs from this message. 2025-08-18 doyle
    if (envelope.has_prosig()) {
        // Checked even when it is only a placeholder.
        const std::string& pro_sig = envelope.prosig();
        if (pro_sig.size() != std::tuple_size_v<b64>)
            throw std::runtime_error("Parse envelope failed, pro signature has wrong size");

        if (content.has_promessage()) {
            if (!content.sigtimestamp())
                throw std::runtime_error{fmt::format(
                        "Content does not have signature timestamp set, pro proof expiry is "
                        "unverifiable (content was {}b)",
                        result.content.size())};

            // Only here is it a signature the caller can use; without Pro data it is a placeholder.
            std::memcpy(result.pro_sig.emplace().data(), pro_sig.data(), pro_sig.size());
            DecodedPro& pro = result.pro.emplace(parse_pro_message(content.promessage()));

            // A proof we couldn't read is already flagged ProStatus::Invalid, with no proof to
            // check -- leave it as non-pro.
            if (pro.status != ProStatus::Invalid) {
                // Evaluate the pro status given the extracted components (was it signed, is it
                // expired, was the message signed validly?)
                // Note that we sign the envelope content wholesale. For 1o1 which are padded to 160
                // bytes, this means that we expected the user to have signed the padding as well.
                auto unix_ts = std::chrono::floor<std::chrono::seconds>(
                        std::chrono::sys_time<std::chrono::milliseconds>(
                                std::chrono::milliseconds(content.sigtimestamp())));
                // pro_sig.size() validated == 64 above
                pro.status = pro.proof.status(
                        pro_backend_pubkey,
                        unix_ts,
                        to_byte_span<64>(pro_sig.data()),
                        to_span(envelope.content()));
            }
        }
    }
}

DecodedMessage decode_dm_v1(
        const ed25519::PrivKeySpan& ed25519_privkey,
        std::span<const std::byte> websocket_message,
        std::span<const std::byte, 32> pro_backend_pubkey) {
    DecodedMessage result = {};

    // 1-on-1/sync messages are wrapped in a WebSocket message protobuf
    WebSocketProtos::WebSocketMessage ws_msg;
    if (!ws_msg.ParseFromArray(websocket_message.data(), websocket_message.size()))
        throw std::runtime_error{fmt::format(
                "Parse websocket wrapped envelope from payload failed: {}",
                websocket_message.size())};
    if (!ws_msg.has_request())
        throw std::runtime_error{"Parse websocket wrapped envelope failed, missing request"};
    if (!ws_msg.request().has_body())
        throw std::runtime_error{"Parse websocket wrapped envelope failed, missing request body"};

    SessionProtos::Envelope envelope = {};
    if (!envelope.ParseFromArray(ws_msg.request().body().data(), ws_msg.request().body().size()))
        throw std::runtime_error{"Parse envelope from plaintext failed"};

    result.sent_timestamp = envelope_timestamp(envelope);

    if (!envelope.has_content())
        throw std::runtime_error{"Parse decrypted message failed, missing content"};

    // The inner content is encrypted with Session protocol (Ed25519 DH)
    auto [content, sender_ed25519_pubkey] =
            session::decrypt_incoming(ed25519_privkey, to_span(envelope.content()));

    // Strip padding from content
    auto unpadded = unpad_message(content);
    content.resize(unpadded.size());
    result.content = std::move(content);

    result.sender_ed25519_pubkey = sender_ed25519_pubkey;
    result.sender_x25519_pubkey = ed25519::pk_to_x25519(sender_ed25519_pubkey);

    parse_content_and_pro(result, envelope, pro_backend_pubkey);
    return result;
}

DecodedMessage decode_for_group(
        std::span<std::span<const std::byte, 32>> group_keys,
        std::span<const std::byte, 32> group_ed25519_pubkey,
        std::span<const std::byte> encrypted_message,
        std::span<const std::byte, 32> pro_backend_pubkey) {
    DecodedMessage result = {};

    // Groups v2: the entire envelope payload is encrypted with a group symmetric key
    DecryptGroupMessage decrypt =
            decrypt_group_message(group_keys, group_ed25519_pubkey, encrypted_message);

    if (decrypt.session_id.size() != 66)
        throw std::runtime_error{fmt::format(
                "Parse encrypted envelope failed, extracted session ID was wrong size: {}",
                decrypt.session_id.size())};

    assert(decrypt.session_id.starts_with("05"));
    oxenc::from_hex(
            decrypt.session_id.begin() + 2,
            decrypt.session_id.end(),
            result.sender_x25519_pubkey.begin());

    SessionProtos::Envelope envelope = {};
    if (!envelope.ParseFromArray(decrypt.plaintext.data(), decrypt.plaintext.size()))
        throw std::runtime_error{"Parse envelope from decrypted group data failed"};

    result.sent_timestamp = envelope_timestamp(envelope);

    if (!envelope.has_content())
        throw std::runtime_error{"Parse decrypted message failed, missing content"};

    // Group content is plaintext (the envelope itself was the encrypted layer)
    result.content = to_vector(envelope.content());

    parse_content_and_pro(result, envelope, pro_backend_pubkey);
    return result;
}

DecodedCommunityMessage decode_for_community(
        std::span<const std::byte> padded_content,
        std::chrono::sys_seconds unix_ts,
        std::span<const std::byte, 32> pro_backend_pubkey) {
    DecodedCommunityMessage result;

    // Read as a Content and nothing else, even when the same bytes would also parse as something
    // else such as an Envelope: the community server reads a post as a Content, and every client
    // must agree with it on what the post says.
    std::span<const std::byte> unpadded = unpad_message(padded_content);
    SessionProtos::Content content;
    if (!content.ParseFromArray(unpadded.data(), unpadded.size()))
        throw std::runtime_error{"Decoding community message failed, could not parse Content"};
    result.content = to_vector(unpadded);

    if (!content.has_prosigforcommunitymessageonly())
        return result;

    const std::string& pro_sig = content.prosigforcommunitymessageonly();
    if (pro_sig.size() != std::tuple_size_v<b64>)
        throw std::runtime_error{"Decoding community message failed, pro signature has wrong size"};
    std::memcpy(result.pro_sig.emplace().data(), pro_sig.data(), pro_sig.size());

    if (!content.has_promessage())
        return result;

    DecodedPro& pro = result.pro.emplace(parse_pro_message(content.promessage()));

    // A proof we couldn't read is already flagged ProStatus::Invalid, with no proof to check --
    // leave it as non-pro.
    if (pro.status == ProStatus::Invalid)
        return result;

    // The sender signed the padded Content before putting the signature into it, so what was signed
    // is this Content without that field, serialised and padded again.
    content.clear_prosigforcommunitymessageonly();
    pro.status = pro.proof.status(
            pro_backend_pubkey,
            unix_ts,
            *result.pro_sig,
            pad_message(to_span(content.SerializeAsString())));
    return result;
}

}  // namespace session
