#include "session/xed25519.hpp"

#include <sodium/crypto_core_ed25519.h>
#include <sodium/crypto_scalarmult_ed25519.h>
#include <sodium/crypto_sign_ed25519.h>
#include <sodium/randombytes.h>

#include <bit>
#include <cassert>
#include <cstring>
#include <stdexcept>

#include "session/hash.hpp"
#include "session/util.hpp"

namespace session::xed25519 {

using namespace session::literals;

// Internal unsigned char arrays, for passing directly to libsodium
template <size_t N>
using uchars = std::array<unsigned char, N>;

namespace {

    // We construct an Ed25519-like signature with one important difference: where Ed25519
    // calculates `r = H(S || M) mod L` (where S is the second half of the SHA-512 hash of the
    // secret key) we instead calculate `r = H(a || M || Z) mod L`.
    //
    // This deviates from Signal's XEd25519 specified derivation of r in that we use a personalized
    // Black2b hash (for better performance and cryptographic properties), rather than a
    // custom-prefixed SHA-512 hash.
    uchars<32> xed25519_compute_r(const uchars<32>& a, std::span<const std::byte> msg) {
        uchars<64> random;
        randombytes_buf(random.data(), random.size());

        constexpr static auto personality = "xed25519signatur"_b2b_pers;

        uchars<64> h_aMZ;
        hash::blake2b_pers(h_aMZ, personality, a, msg, random);

        uchars<32> r;
        crypto_core_ed25519_scalar_reduce(r.data(), h_aMZ.data());
        return r;
    }

    // Assigns S = H(R || A || M) mod L
    void ed25519_hram(
            unsigned char* S,
            const unsigned char* R,
            const uchars<32>& A,
            std::span<const std::byte> msg) {
        uchars<64> hram;
        crypto_hash_sha512_state st;
        crypto_hash_sha512_init(&st);
        crypto_hash_sha512_update(&st, R, 32);
        crypto_hash_sha512_update(&st, A.data(), A.size());
        crypto_hash_sha512_update(&st, to_unsigned(msg.data()), msg.size());
        crypto_hash_sha512_final(&st, hram.data());

        crypto_core_ed25519_scalar_reduce(S, hram.data());
    }

    // The string_view overloads are the only place a caller can get the length wrong: the binary
    // API takes fixed-extent spans, so a bad size there is a compile error.  `name` is the
    // parameter name as it appears in the public API, for the exception message.
    template <size_t N>
    std::span<const std::byte, N> require_bytes(std::string_view val, std::string_view name) {
        if (val.size() != N)
            throw std::invalid_argument{
                    "Invalid " + std::string{name} + ": expected " + std::to_string(N) + " bytes"};
        return to_byte_span<N>(val.data());
    }

}  // namespace

b64 sign(std::span<const std::byte, 32> curve25519_privkey, std::span<const std::byte> msg) {
    uchars<32> A;
    // Convert the x25519 privkey to an ed25519 pubkey:
    crypto_scalarmult_ed25519_base(A.data(), to_unsigned(curve25519_privkey.data()));

    // Signal's XEd25519 spec requires that the sign bit be zero, so if it isn't we negate.
    bool negative = A[31] >> 7;
    A[31] &= 0x7f;

    uchars<32> a, neg_a;
    std::memcpy(a.data(), curve25519_privkey.data(), a.size());
    crypto_core_ed25519_scalar_negate(neg_a.data(), a.data());

    // constant_time_conditional_assign works on std::byte arrays; use bit_cast for uchars
    auto ba = std::bit_cast<std::array<std::byte, 32>>(a);
    auto bna = std::bit_cast<std::array<std::byte, 32>>(neg_a);
    constant_time_conditional_assign(ba, bna, negative);
    a = std::bit_cast<uchars<32>>(ba);

    // We now have our a, A privkey/public.  (Note that a is just the private key scalar, *not* the
    // ed25519 secret key).

    uchars<32> r = xed25519_compute_r(a, msg);
    uchars<64> sig_uc;  // R || S
    auto* R = sig_uc.data();
    auto* S = sig_uc.data() + 32;

    crypto_scalarmult_ed25519_base_noclamp(R, r.data());

    // Now we have compute S = r + H(R || A || M)a
    ed25519_hram(S, R, A, msg);                      // S = H(R||A||M)
    crypto_core_ed25519_scalar_mul(S, S, a.data());  // S *= a
    crypto_core_ed25519_scalar_add(S, S, r.data());  // S += r

    return std::bit_cast<b64>(sig_uc);
}

std::string sign(std::string_view curve25519_privkey, std::string_view msg) {
    auto sig = sign(
            require_bytes<32>(curve25519_privkey, "curve25519_privkey"), to_span<std::byte>(msg));
    return std::string{reinterpret_cast<const char*>(sig.data()), sig.size()};
}

bool verify(
        std::span<const std::byte, 64> signature,
        std::span<const std::byte, 32> curve25519_pubkey,
        std::span<const std::byte> msg) {
    auto ed_pubkey = pubkey(curve25519_pubkey);
    return 0 == crypto_sign_ed25519_verify_detached(
                        to_unsigned(signature.data()),
                        to_unsigned(msg.data()),
                        msg.size(),
                        to_unsigned(ed_pubkey.data()));
}

bool verify(std::string_view signature, std::string_view curve25519_pubkey, std::string_view msg) {
    return verify(
            require_bytes<64>(signature, "signature"),
            require_bytes<32>(curve25519_pubkey, "curve25519_pubkey"),
            to_span<std::byte>(msg));
}

// pubkey(...) is in xed25519-tweetnacl.cpp

std::string pubkey(std::string_view curve25519_pubkey) {
    auto ed_pk = pubkey(require_bytes<32>(curve25519_pubkey, "curve25519_pubkey"));
    return std::string{reinterpret_cast<const char*>(ed_pk.data()), ed_pk.size()};
}

}  // namespace session::xed25519
