#pragma once

#include <session/session_protocol.h>

#include <chrono>
#include <cstdint>
#include <optional>
#include <session/clock.hpp>
#include <session/crypto/ed25519.hpp>
#include <session/hash.hpp>
#include <session/sodium_array.hpp>
#include <session/types.hpp>
#include <span>
#include <string_view>

/// A complimentary file to session encrypt (which has the low level encryption function for Session
/// protocol types). This file contains high-level helper functions for decoding payloads on the
/// Session protocol. Prefer functions here before resorting to the lower-level cryptography.
///
/// The general overview is that this file introduces functionality to abstract away protobufs types
/// on the Session Protocol from client implementations by wrapping the data structures where
/// necessary in libsession. In general clients will use the functions in this file as follows:
///
/// - Derive Session Pro feature flags from a message for populating the new Pro fields for messages
///
/// - Wrap and/or encrypt a plaintext content message into an Envelope or Websocket message
///   (depending on the configured namespace and destination) ready to be sent on the wire with
///   `encode_for_destination`.
///
/// - Decrypt an incoming message in its websocket wrapped, and or encrypted envelope form with
///   `decode_envelope`
///
/// TODO: In future the goal is to begin abstracting more protobuf types away from client
/// implementations such that the only dependency clients need to encode and decode Session Protocol
/// messages is libsession itself and that it will provide wrapper/proxy types for and handle
/// converting those into the wire format.

namespace session {

using namespace std::literals;

/// Maximum number of UTF-16 code points a standard (non-Pro) message can use; a longer message must
/// activate the Session Pro higher-character-limit feature. (The C `SESSION_PROTOCOL_*` symbols
/// point at these.)
inline constexpr int STANDARD_CHARACTER_LIMIT = 2000;
/// Maximum number of UTF-16 code points a Session Pro entitled user can send. Not used internally;
/// provided to centralise the protocol definition for library consumers.
inline constexpr int PRO_HIGHER_CHARACTER_LIMIT = 10000;
/// Number of conversations a user without Session Pro can pin.
inline constexpr int STANDARD_PINNED_CONVERSATION_LIMIT = 5;
/// Byte multiple a community or 1o1 message `Content` is padded up to: before it is posted, for a
/// community message, and before it is encrypted, for a 1o1 one.
inline constexpr int COMMUNITY_OR_1O1_MSG_PADDING = 160;

/// Rotation window for the Session Pro rotating key: ProProof::rotating_seed yields the same seed
/// for all timestamps within one such period and a fresh one at each boundary.
inline constexpr auto PRO_ROTATING_SEED_PERIOD = 7 * 24h;

/// How long before a proof's expiry a client preemptively renews it -- and, correspondingly, the
/// minimum remaining entitlement (access expiry beyond now) that makes a preemptive renewal worth
/// doing. See UserProfile::pro_renewal_target.
///
/// Do NOT increase this beyond 60min without a coordinating backend change: the Pro backend sizes
/// the padding on its proof-expiry grid around exactly this 1h lead, so a client that begins
/// renewing at the lead always reaches the backend after the subscription's grace-inclusive true
/// end. Renewing earlier than 1h before expiry would arrive before the upstream store's final
/// chance to report a renewal, yielding a spurious `subscription_expired` on a subscription that is
/// in fact renewing.
inline constexpr auto PRO_RENEWAL_LEAD = 60min;

/// When a renewal has come due but the current time lands right at a rotating-seed period boundary,
/// pro_renewal_target defers it by this long rather than renewing at the ambiguous instant, giving
/// a device cleanly on one side of the boundary a chance to renew first. Best-effort collision
/// avoidance only.
inline constexpr auto PRO_RENEWAL_BOUNDARY_DEFER = 1min;

/// The boundary deferral above is skipped (renew now instead) unless the deferred renewal would
/// still leave at least this much of the current proof's validity.
inline constexpr auto PRO_RENEWAL_BOUNDARY_MIN_VALIDITY = 5min;

// Session Pro 16-byte signing domain prefixes; each prefixes the Ed25519-signed message for its
// endpoint (pro-wire-protocol.md §2 proof, §3 signed requests). ASCII, `_`-right-padded to 16
// bytes.
//
// BUILD_PROOF_DOMAIN is also what pins a proof to its format: the `_v0` in it is part of the signed
// bytes, so a proof of some future format signed under its own domain simply fails verification
// here. That is why a proof carries no version field of its own -- and why this literal is a wire
// constant that must not be "tidied up" along with any C++ renaming.
inline constexpr std::string_view GENERATE_PROOF_DOMAIN = "ProGenerateProof";
inline constexpr std::string_view BUILD_PROOF_DOMAIN = "ProProof_v0_____";
inline constexpr std::string_view GET_PRO_STATUS_DOMAIN = "ProGetProStatus_";
inline constexpr std::string_view GET_PAYMENT_DETAILS_DOMAIN = "ProGetPayDetails";
static_assert(GENERATE_PROOF_DOMAIN.size() == 16);
static_assert(BUILD_PROOF_DOMAIN.size() == 16);
static_assert(GET_PRO_STATUS_DOMAIN.size() == 16);
static_assert(GET_PAYMENT_DETAILS_DOMAIN.size() == 16);

enum class ProStatus {
    // Pro proof sig was not signed by the Pro backend key
    InvalidProBackendSig = SESSION_PROTOCOL_PRO_STATUS_INVALID_PRO_BACKEND_SIG,
    // Pro sig in the envelope was not signed by the Rotating key
    InvalidUserSig = SESSION_PROTOCOL_PRO_STATUS_INVALID_USER_SIG,
    Valid = SESSION_PROTOCOL_PRO_STATUS_VALID,      // Proof is verified; has not expired
    Expired = SESSION_PROTOCOL_PRO_STATUS_EXPIRED,  // Proof is verified; has expired
    // Nothing could be evaluated, so whatever is in DecodedPro::proof is not to be trusted. Today
    // this means the message carried no proof we can read: either the sender attached none, or it
    // is in a format this client does not know -- a new proof format is a new field/message rather
    // than a version bump on the existing one, so to an older client it simply does not appear as
    // `proof`. Deliberately the general "unusable proof" answer rather than a reason-specific one,
    // so a future unreadable-proof case needs no new status and no caller has to learn one. Such a
    // message is delivered as non-pro rather than dropped, so a future proof format costs the
    // sender their Pro affordances on old clients instead of costing them the whole message.
    Invalid = SESSION_PROTOCOL_PRO_STATUS_INVALID,
};

class ProProof {
  public:
    /// Opaque revocation tag identifying this proof (from the Session Pro backend)
    b32 revocation_tag;

    /// The public key that the Session client registers their Session Pro entitlement under.
    /// Session clients must sign messages with this key along side the sending of this proof for
    /// the network to authenticate their usage of the proof
    b32 rotating_pubkey;

    /// Unix epoch timestamp to which this proof's entitlement to Session Pro features is valid to
    std::chrono::sys_seconds expiry_at;

    /// Signature over the contents of the proof. It is signed by the Session Pro Backend key which
    /// is the entity responsible for issueing tamper-proof Sesison Pro certificates for Session
    /// clients.
    b64 sig;

    /// API: pro/Proof::verify_signature
    ///
    /// Verify that the proof's contents was not tampered with by hashing the proof and checking
    /// that the hash was signed by the secret key of the given Ed25519 public key.
    ///
    /// For Session Pro intents and purposes, we expect proofs to be signed by the Session Pro
    /// Backend public key. This function throws if an incorrectly sized key is passed in.
    ///
    /// Inputs:
    /// - `verify_pubkey` -- 32 byte Ed25519 public key of the corresponding secret key to check if
    /// they are the original signatory of the proof.
    ///
    /// Outputs:
    /// - `bool` - True if the given key was the signatory of the proof, false otherwise
    bool verify_signature(std::span<const std::byte, 32> verify_pubkey) const;

    /// API: pro/Proof::verify_message
    ///
    /// Check if the `rotating_pubkey` in the proof was the signatory of the message and signature
    /// passed in. This function throws if an signature is passed in that isn't 64 bytes.
    ///
    /// Inputs:
    /// - `sig` -- Signature to verify with the `rotating_pubkey`. The signature should have
    ///   originally been signed over `msg` passed in.
    /// - `msg` -- Message that the signature signed over with. It will be verified using the
    ///   embedded `rotating_pubkey`.
    ///
    /// Outputs:
    /// - `bool` - True if the message was signed by the embedded `rotating_pubkey` false otherwise.
    bool verify_message(std::span<const std::byte, 64> sig, std::span<const std::byte> msg) const;

    /// API: pro/Proof::is_active
    ///
    /// Check if Pro proof is currently entitled to Pro given the `unix_ts` with respect to the
    /// proof's `expiry_at`
    ///
    /// Inputs:
    /// - `unix_ts` -- Unix timestamp to compare against the embedded `expiry_at`
    ///   to determine if the proof has expired or not
    ///
    /// Outputs:
    /// - `bool` - True if proof is active (i.e. has not expired), false otherwise.
    bool is_active(std::chrono::sys_seconds unix_ts) const;

    /// API: pro/Proof::status
    ///
    /// Evaluate the status of the pro proof by checking it is signed by the `verify_pubkey`, it has
    /// not expired via `unix_ts` and optionally verify that the `signed_msg` was signed by the
    /// `rotating_pubkey` embedded in the proof.
    ///
    /// Internally this function calls `verify_signature`, `verify_message` and optionally
    /// `is_active` in sequence. This function throws if an invalidly sized public key or signature
    /// are passed in. They must be 32 and 64 bytes respectively.
    ///
    /// Inputs:
    /// - `verify_pubkey` -- 32 byte Ed25519 public key of the corresponding secret key to check if
    ///   they are the original signatory of the proof.
    /// - `unix_ts` -- Unix timestamp to compared against the embedded `expiry_at`
    ///   to determine if the proof has expired or not
    /// - `user_sig` -- optionally, the user's 64-byte signature over `signed_msg`; when set, this
    ///   verifies that the proof's embedded `rotating_pubkey` produced it. Omit (the default) to
    ///   skip the user-signature check.
    /// - `signed_msg` -- the message bytes that `user_sig` signs; ignored when `user_sig` is unset.
    ///
    /// Outputs:
    /// - `ProStatus` - The derived status given the components of the message. If `user_sig` is
    ///   not set then this function can never return `ProStatus::InvalidUserSig` from the set of
    ///   possible enum values. Otherwise this funtion can return all possible values.
    ProStatus status(
            std::span<const std::byte, 32> verify_pubkey,
            std::chrono::sys_seconds unix_ts,
            std::optional<std::span<const std::byte, 64>> user_sig = std::nullopt,
            std::span<const std::byte> signed_msg = {}) const;

    /// API: pro/Proof::signed_message
    ///
    /// Build the exact byte string that the backend signs to produce this proof's `sig`, and that
    /// verification reconstructs to check it (pro-wire-protocol.md §2, per §1.1). The message is
    /// Ed25519-signed directly — there is no pre-hash.
    std::vector<std::byte> signed_message() const;

    /// API: pro/Proof::rotating_seed
    ///
    /// Deterministically derive the rotating Session Pro seed for the 7-day seed period containing
    /// `now`. Every device deriving "as of `now`" gets the same seed with no coordination, so
    /// concurrent proof (re)generations converge on one credential instead of racing. The 7-day
    /// quantization is a property of this derivation only; it is NOT the key-rotation cadence,
    /// which is dictated by the backend via the proof expiry. The seed is the private counterpart
    /// of the `rotating_pubkey` a proof for this period authorizes: it is fed to
    /// generate_pro_proof, and once the backend returns a signed proof for it the same seed is
    /// persisted in the config credential (its `r`) and is what subsequently signs Pro messages.
    ///
    /// Inputs:
    /// - `master_seed` -- the account's Session Pro *master* key/seed (as produced by
    ///   ed25519_pro_privkey_for_ed25519_seed), NOT the session-id seed; its first 32 bytes are
    ///   used. Rooting rotating keys under the Pro master keeps all Pro key material in one
    ///   hierarchy and lets the Pro subsystem avoid ever touching the account's identity seed.
    /// - `now` -- the current time (floored to the 7-day seed period internally).
    ///
    /// Outputs:
    /// - The 32-byte rotating seed (secret; zeroed on destruction).
    static cleared_b32 rotating_seed(
            std::span<const std::byte> master_seed, std::chrono::sys_seconds now);

    bool operator==(const ProProof& other) const {
        return revocation_tag == other.revocation_tag && rotating_pubkey == other.rotating_pubkey &&
               expiry_at == other.expiry_at && sig == other.sig;
    }
};

enum class ProFeaturesForMsgStatus {
    Success = SESSION_PROTOCOL_PRO_FEATURES_FOR_MSG_STATUS_SUCCESS,

    /// Message exceeded the maximum character limit allowed for Session Pro
    ExceedsCharacterLimit = SESSION_PROTOCOL_PRO_FEATURES_FOR_MSG_STATUS_EXCEEDS_CHARACTER_LIMIT,
};

// Session Pro profile feature flags. The enumerator values are the single-bit masks (`1 <<
// position`) and are the source of truth for these feature bits; the C API re-exposes the same
// values as `extern const uint64_t SESSION_PROTOCOL_PRO_PROFILE_FEATURE_*` constants. Combine and
// test them with the bitwise operators defined below.
enum class ProProfileFlags : uint64_t {
    None = 0,
    ProBadge = 1ull << 0,
    AnimatedAvatar = 1ull << 1,
};

// Session Pro message feature flags (see ProProfileFlags).
enum class ProMessageFlags : uint64_t {
    None = 0,
    CharLimit10k = 1ull << 0,
};

namespace detail {
    template <typename>
    inline constexpr bool is_pro_flags = false;
    template <>
    inline constexpr bool is_pro_flags<ProProfileFlags> = true;
    template <>
    inline constexpr bool is_pro_flags<ProMessageFlags> = true;

    template <typename E>
    concept ProFlags = is_pro_flags<E>;
}  // namespace detail

// Bitwise algebra for the Pro feature flag sets above. Defined once for every flag enum via the
// `ProFlags` concept so the two types can't be accidentally mixed and so the logic lives in a
// single place.
template <detail::ProFlags E>
constexpr E operator|(E a, E b) {
    return static_cast<E>(static_cast<uint64_t>(a) | static_cast<uint64_t>(b));
}
template <detail::ProFlags E>
constexpr E& operator|=(E& a, E b) {
    return a = a | b;
}
template <detail::ProFlags E>
constexpr E operator&(E a, E b) {
    return static_cast<E>(static_cast<uint64_t>(a) & static_cast<uint64_t>(b));
}
template <detail::ProFlags E>
constexpr E& operator&=(E& a, E b) {
    return a = a & b;
}
template <detail::ProFlags E>
constexpr E operator~(E a) {
    return static_cast<E>(~static_cast<uint64_t>(a));
}

// True if every bit set in `flag` is also set in `flags` (i.e. `flags` contains `flag`).
template <detail::ProFlags E>
constexpr bool contains(E flags, E flag) {
    return (flags & flag) == flag;
}

struct ProFeaturesForMsg {
    ProFeaturesForMsgStatus status;
    std::string_view error;
    ProMessageFlags flags;
};

struct DecodedPro {
    ProStatus status;  // Validity of the proof embedded in the envelope
    // Session Pro proof that was embedded in the envelope, this is always populated irrespective of
    // the status but the validity of the contents should be verified by checking `status`
    ProProof proof;
    ProMessageFlags msg_flags;
    ProProfileFlags profile_flags;
};

struct DecodedMessage {
    // When the sender says it sent the message.  Every message has one: the field is required, and
    // a message without it fails to decode.
    sys_ms sent_timestamp;

    // The protobuf-encoded `Content` of the message, decrypted and with its padding removed.
    std::vector<std::byte> content;

    // The sender's Ed25519 pubkey, for a one-to-one message: its encrypted content carries the key
    // it was signed with.  Always nullopt for a groups v2 message, which carries only the sender's
    // Session ID, and an X25519 key cannot be turned back into the Ed25519 key it came from.
    std::optional<b32> sender_ed25519_pubkey;

    // The sender's X25519 pubkey, for every message: derived from the Ed25519 pubkey for a
    // one-to-one message, and taken from the Session ID inside a groups v2 message.
    b32 sender_x25519_pubkey;

    // The sender's Session Pro signature, set when the message carries Pro data for it to be
    // checked against.  (Every message carries a signature, so that Pro and non-Pro messages look
    // alike; one without Pro data is only a placeholder.)
    std::optional<b64> pro_sig;

    // Set if the message carries Pro data. The caller must check the status to determine if the
    // embedded pro data/proof was valid, invalid or whether or not the proof has expired.
    std::optional<DecodedPro> pro;
};

struct DecodedCommunityMessage {
    // The protobuf-encoded `Content` of the message, with its padding removed.
    std::vector<std::byte> content;

    // The sender's Session Pro signature, if the message has one in the community-only signature
    // field of its `Content`.
    std::optional<b64> pro_sig;

    // Set if the message carries Pro data. The caller must check the status to determine if the
    // embedded pro data/proof was valid, invalid or whether or not the proof has expired.
    std::optional<DecodedPro> pro;
};

/// API: session_protocol/pro_features_for_message
///
/// Determine the Pro features required for a conversation message of a given length.
///
/// Inputs:
/// - `codepoint_count` -- the number of Unicode codepoints in the message. Callers count this
///   themselves (every platform's native string type counts codepoints directly).
///
/// Outputs (a ProFeaturesForMsg):
/// - `status` -- Success, or ExceedsCharacterLimit if the message is over the maximum limit. When
///   not Success, only `error` is meaningful.
/// - `error` -- On a non-Success `status`, a read-only description of the failure; empty otherwise.
/// - `flags` -- Feature flags suitable for writing directly into the protobuf
///   `ProMessage.messageFeatures`
ProFeaturesForMsg pro_features_for_message(size_t codepoint_count);

/// API: session_protocol/pad_message
///
/// Pad a message to the required alignment for 1o1/community messages (160 bytes) including space
/// for the padding-terminating byte.
std::vector<std::byte> pad_message(std::span<const std::byte> payload);

/// API: session_protocol/encode_dm_v1
///
/// Encode a plaintext "v1" message for a one-on-one conversation message (either text message, or
/// conversation metadata) in the Session Protocol. This function wraps the plaintext in the
/// necessary structures and encrypts it for transmission to a single recipient.
///
/// This function throws if any input argument is invalid (e.g., incorrect key sizes).
///
/// Inputs:
/// - plaintext -- The protobuf serialized Content plaintext, unpadded payload of the message.
/// - ed25519_privkey -- The sender's Ed25519 private key; accepts a 32-byte seed or 64-byte
///   libsodium "secret".  Used to identify the sender and sign the payload.
/// - sent_timestamp -- The timestamp to assign to the message envelope, in unix epoch milliseconds.
///   This must match the protobuf encoded Content's `sigTimestamp` in the given `plaintext`.
/// - recipient_pubkey -- The recipient's Session ID (33 bytes: 0x05 prefix + X25519 pubkey).
/// - pro_rotating_ed25519_privkey -- Optional libsodium-style secret key (64 bytes) or seed (32
///   bytes) of the user's Session Pro Proof `rotating_pubkey`. This key is authorised to entitle
///   the message with Pro features by signing it.  Can also be passed as a 32-byte seed.  Omit
///   (or pass std::nullopt) to opt-out of Pro feature entitlement.
///
/// Outputs:
/// - Encrypted, encoded payload, with all required protobuf encoding and wrapping.
std::vector<std::byte> encode_dm_v1(
        std::span<const std::byte> plaintext,
        const ed25519::PrivKeySpan& ed25519_privkey,
        sys_ms sent_timestamp,
        std::span<const std::byte, 33> recipient_pubkey,
        const ed25519::OptionalPrivKeySpan& pro_rotating_ed25519_privkey = std::nullopt);

/// API: session_protocol/encode_for_community_inbox
///
/// Encode a plaintext message for a community-handled direct message in the Session Protocol.  Such
/// DMs are used to initiate contact with blinded users without needing to expose their Session ID
/// unless they accept the contact.  This function wraps the plaintext in the necessary structures
/// and encrypts it for transmission to a community inbox server.
///
/// This function throws if any input argument is invalid (e.g., incorrect key sizes).
///
/// Inputs:
/// - plaintext -- The protobuf serialized payload containing the Content to be encrypted. Must
///   not be already encrypted and must not be padded.
/// - ed25519_privkey -- The sender's Ed25519 private key; accepts a 32-byte seed or 64-byte
///   libsodium key. Used to encrypt the plaintext.
/// - recipient_pubkey -- The recipient's Session public key (33 bytes).
/// - community_pubkey -- The community inbox server's public key (32 bytes).
/// - pro_rotating_ed25519_privkey -- Optional libsodium-style secret key (64 bytes) that is the
///   secret component of the user's Session Pro Proof `rotating_pubkey`. This key is authorised to
///   entitle the message with Pro features by signing it. Can also be passed as a 32-byte seed.
///   Pass in the empty span to opt-out of Pro feature entitlement.
///
/// Outputs:
/// - Encryption result for the plaintext. The retured payload is suitable for sending on the wire
///   (i.e: it has been protobuf encoded/wrapped if necessary).
std::vector<std::byte> encode_for_community_inbox(
        std::span<const std::byte> plaintext,
        const ed25519::PrivKeySpan& ed25519_privkey,
        std::span<const std::byte, 33> recipient_pubkey,
        std::span<const std::byte, 32> community_pubkey,
        const ed25519::OptionalPrivKeySpan& pro_rotating_ed25519_privkey);

/// API: session_protocol/encode_community_message
///
/// Encode a plaintext `Content` message for sending to a community in the Session Protocol. This
/// function encodes Session Pro metadata including generating and embedding the Session Pro
/// signature, when given a Session Pro rotating Ed25519 key into the final payload suitable for
/// transmission on the wire.
///
/// This function throws if any input argument is invalid (e.g., incorrect key sizes). It also
/// throws if the pro signature is already set in the plaintext `Content` or the `plaintext` cannot
/// be interpreted as a `Content` message.
///
/// Inputs:
/// - plaintext -- The protobuf serialized payload containing the Content to be encrypted. Must
///   not be already encrypted and must not be padded.
/// - pro_rotating_ed25519_privkey -- Optional libsodium-style secret key (64 bytes) that is the
///   secret component of the user's Session Pro Proof `rotating_pubkey`. This key is authorised to
///   entitle the message with Pro features by signing it. Can also be passed as a 32-byte seed.
///   Pass in the empty span to opt-out of Pro feature entitlement.
///
/// Outputs:
/// - Encryption result for the plaintext. The retured payload is suitable for sending on the wire
///   (i.e: it has been protobuf encoded/wrapped if necessary).
std::vector<std::byte> encode_for_community(
        std::span<const std::byte> plaintext,
        const ed25519::OptionalPrivKeySpan& pro_rotating_ed25519_privkey);

/// API: session_protocol/encode_for_group
///
/// Encode a plaintext message for a group in the Session Protocol. This function wraps the
/// plaintext in the necessary structures and encrypts it for transmission to a group, using the
/// group's encryption key. Only v2 groups (with 0x03 prefixed keys) are supported. Passing a legacy
/// group (0x05 prefix) will cause the function to throw.
///
/// This function throws if any input argument is invalid (e.g., incorrect key sizes).
///
/// Inputs:
/// - plaintext -- The protobuf serialized payload containing the Content to be encrypted. Must
///   not be already encrypted and must not be padded.
/// - ed25519_privkey -- The sender's Ed25519 private key; accepts a 32-byte seed or 64-byte
///   libsodium key. Used to encrypt the plaintext.
/// - sent_timestamp -- The timestamp to assign to the message envelope.
/// - group_ed25519_pubkey -- The group's public key (33 bytes) for encryption with a 0x03 prefix
/// - group_enc_key -- The group's encryption key (32 bytes) for groups v2 messages, typically the
///   latest key for the group (e.g., Keys::group_enc_key).
/// - pro_rotating_ed25519_privkey -- Optional libsodium-style secret key (64 bytes) that is the
///   secret component of the user's Session Pro Proof `rotating_pubkey`. This key is authorised to
///   entitle the message with Pro features by signing it. Can also be passed as a 32-byte seed.
///   Pass in the empty span to opt-out of Pro feature entitlement.
///
/// Outputs:
/// - Encryption result for the plaintext. The retured payload is suitable for sending on the wire
///   (i.e: it has been protobuf encoded/wrapped if necessary).
std::vector<std::byte> encode_for_group(
        std::span<const std::byte> plaintext,
        const ed25519::PrivKeySpan& ed25519_privkey,
        sys_ms sent_timestamp,
        std::span<const std::byte, 33> group_ed25519_pubkey,
        std::span<const std::byte, 32> group_enc_key,
        const ed25519::OptionalPrivKeySpan& pro_rotating_ed25519_privkey);

/// API: session_protocol/decode_dm_v1
///
/// Decodes a one-to-one (or legacy group) message: the counterpart of `encode_dm_v1`.  The message
/// is a WebSocket message wrapping a protobuf `Envelope`, whose `Content` is encrypted with the
/// Session protocol (Ed25519 DH).  Unwraps it, decrypts the content and returns it along with any
/// Session Pro data.  (Groups v2 messages, where the whole envelope is encrypted with a group key,
/// are decoded by `decode_for_group`.)
///
/// If the message does not use Session Pro features, `pro` is nullopt.  Otherwise it holds the
/// Session Pro proof embedded in the message, the features used, and whether the proof was
/// valid/expired etc.
///
/// The sent timestamp of the protobuf encoded content is the timestamp that the Session Pro proof
/// is checked against to ensure that it was not expired at the time the message was constructed.
/// Once a proof is decoded successfully and was not deemed expired (e.g. pro status returned
/// success) any additional timestamp can be checked against the proof by comparing the timestamp on
/// the proof itself directly (since the proof has been cryptographically verified at that point).
///
/// This function will throw if parsing failed such as a required field is missing, the field is
/// smaller or larger than expected, decryption failed, or an invariant failed. Notably this
/// function does not throw if the Session Pro proof failed to verify. Always check the pro status
/// field to verify if the Session Pro was present and/or valid or invalid.
///
/// Inputs:
/// - `ed25519_privkey` -- the receiver's Ed25519 private key used to decrypt the message content;
///   a libsodium-style 64-byte secret key, or a 32-byte seed.
/// - `websocket_message` -- the message as stored: a WebSocket message wrapping an `Envelope`
///   whose content is encrypted.
/// - `pro_backend_pubkey` -- the Session Pro backend public key to verify the signature embedded in
///   the proof, validating whether or not the attached proof was indeed issued by an authorised
///   issuer
///
/// Outputs:
/// - `DecodedMessage`, with:
///   - `sent_timestamp` -- When the sender says it sent the message.
///   - `content` -- The decrypted, unpadded protobuf encoded `Content` of the message.
///   - `sender_ed25519_pubkey` -- The sender's ed25519 public key embedded in the encrypted
///     content (always set by this function).
///   - `sender_x25519_pubkey` -- The sender's x25519 public key, derived from the sender's ed25519
///     key.
///   - `pro_sig` -- The sender's Session Pro signature, if the message carries Pro data.
///   - `pro` -- Set if the message carries Pro data.  The `status` field in the decoded pro object
///     should be used to determine whether or not the caller can respect the contents of the
///     `proof` and `features`.  If the `status` is set to valid the caller can proceed with
///     entitling the message with access to pro features if it's using any.
DecodedMessage decode_dm_v1(
        const ed25519::PrivKeySpan& ed25519_privkey,
        std::span<const std::byte> websocket_message,
        std::span<const std::byte, 32> pro_backend_pubkey);

/// API: session_protocol/decode_for_group
///
/// Decodes a groups v2 message: the counterpart of `encode_for_group`.  The whole `Envelope` is
/// encrypted with a group symmetric key (decrypted via `decrypt_group_message`), and the `Content`
/// inside it is not encrypted again.
///
/// Throws on parse or decryption failure.  As with `decode_dm_v1`, a Session Pro proof that fails
/// to verify does not throw: check the pro status.
///
/// Inputs:
/// - `group_keys` -- recent symmetric group encryption keys to try; multiple keys are needed
///   because the key rotates periodically, and retrieved messages may still be encrypted with a
///   pre-rotation key if they were sent before the rotation occurred.
/// - `group_ed25519_pubkey` -- the group's Ed25519 public key (without the 03 prefix).
/// - `encrypted_message` -- the message as stored, encrypted with one of the group keys.
/// - `pro_backend_pubkey` -- the Session Pro backend public key to verify the signature embedded in
///   the proof.
///
/// Outputs:
/// - `DecodedMessage`, as for `decode_dm_v1` except that `sender_ed25519_pubkey` is always nullopt
///   and `sender_x25519_pubkey` comes from the sender's Session ID inside the decrypted message.
DecodedMessage decode_for_group(
        std::span<std::span<const std::byte, 32>> group_keys,
        std::span<const std::byte, 32> group_ed25519_pubkey,
        std::span<const std::byte> encrypted_message,
        std::span<const std::byte, 32> pro_backend_pubkey);

/// API: session_protocol/decode_for_community
///
/// Decodes a community message: the counterpart of `encode_for_community`.  A community message is
/// a padded, unencrypted protobuf `Content`, with the sender's Session Pro signature, if any, in
/// its `proSigForCommunityMessageOnly` field.  Removes the padding, parses the `Content` and checks
/// any Session Pro proof it carries against that signature.
///
/// The message is parsed as a `Content` only: bytes that would also parse as some other message,
/// such as an `Envelope`, are still read as the `Content` they also are.
///
/// Throws if the message is not a valid `Content` or its signature is the wrong size.  As with
/// `decode_dm_v1`, a Session Pro proof that fails to verify does not throw: check the pro status.
///
/// Inputs:
/// - `padded_content` -- the community message as posted: a padded protobuf `Content`.
/// - `unix_ts` -- pass in the current system time which is used to determine, whether or
///   not the Session Pro proof has expired or not if it is in the payload. Ignored if there's no
///   proof in the message.
/// - `pro_backend_pubkey` -- the Session Pro backend public key to verify the signature embedded in
///   the proof, validating whether or not the attached proof was indeed issued by an authorised
///   issuer
///
/// Outputs:
/// - `DecodedCommunityMessage`, with:
///   - `content` -- The unpadded protobuf encoded `Content`, as it was posted (so including any
///     signature field).
///   - `pro_sig` -- The Session Pro signature from the `Content`, if it has one.
///   - `pro` -- Set if the message carries both a signature and Pro data.  The `status` field in
///     the decoded pro object should be used to determine whether or not the caller can respect the
///     contents of the `proof` and `features`.  If the `status` is set to valid the caller can
///     proceed with entitling the message with access to pro features if it's using any.
DecodedCommunityMessage decode_for_community(
        std::span<const std::byte> padded_content,
        std::chrono::sys_seconds unix_ts,
        std::span<const std::byte, 32> pro_backend_pubkey);

}  // namespace session
