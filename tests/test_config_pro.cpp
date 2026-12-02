#include <oxenc/bt_producer.h>
#include <oxenc/hex.h>
#include <sodium/crypto_sign_ed25519.h>

#include <catch2/catch_test_macros.hpp>
#include <iostream>
#include <session/config/pro.hpp>

#include "session/crypto/ed25519.hpp"
#include "utils.hpp"
using namespace oxenc::literals;

TEST_CASE("Pro", "[config][pro]") {
    // Setup keys
    auto [rotating_pk, rotating_sk] = ed25519::keypair();
    auto [signing_pk, signing_sk] = ed25519::keypair();

    // Setup the Pro data structure
    session::config::ProConfig pro_cpp = {};
    {
        pro_cpp.rotating_privkey = rotating_sk;
        pro_cpp.proof.rotating_pubkey = rotating_pk;
        pro_cpp.proof.expiry_at = std::chrono::sys_seconds(1s);
        constexpr auto revocation_tag =
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"_hex_u;
        static_assert(pro_cpp.proof.revocation_tag.max_size() == revocation_tag.size());
        std::memcpy(
                pro_cpp.proof.revocation_tag.data(), revocation_tag.data(), revocation_tag.size());
    }

    // Sign the proof with the faux pro backend key
    {
        // Sign the proof with the faux pro backend key (Ed25519 over the message directly).
        static_assert(crypto_sign_ed25519_BYTES == pro_cpp.proof.sig.max_size());
        auto msg_to_sign = pro_cpp.proof.signed_message();

        ed25519::sign(pro_cpp.proof.sig, signing_sk, msg_to_sign);
    }

    // Verify expiry
    {
        CHECK(pro_cpp.proof.is_active(pro_cpp.proof.expiry_at));
        CHECK_FALSE(pro_cpp.proof.is_active(pro_cpp.proof.expiry_at + 1s));
    }

    // Verify it can verify messages signed with the rotating public key
    {
        std::string_view body = "hello world";
        auto sig = ed25519::sign(rotating_sk, to_span(body));
        CHECK(pro_cpp.proof.verify_message(sig, to_span(body)));
    }

    // Round-trip the proof through its bt-encoded config value.
    {
        std::string encoded = pro_cpp.serialize();

        session::config::ProConfig loaded_pro = {};
        CHECK(loaded_pro.load(encoded));
        CHECK(loaded_pro.rotating_privkey == pro_cpp.rotating_privkey);
        CHECK(loaded_pro.proof.revocation_tag == pro_cpp.proof.revocation_tag);
        CHECK(loaded_pro.proof.rotating_pubkey ==
              pro_cpp.proof.rotating_pubkey);  // derived from seed
        CHECK(loaded_pro.proof.expiry_at == pro_cpp.proof.expiry_at);
        CHECK(loaded_pro.proof.sig == pro_cpp.proof.sig);
        CHECK(loaded_pro.proof.verify_signature(signing_pk));
    }

    // A tampered signature still loads (load doesn't verify) but fails verify_signature.
    {
        pro_cpp.proof.sig.data()[0] = ~pro_cpp.proof.sig.data()[0];  // break the sig
        std::string encoded = pro_cpp.serialize();

        session::config::ProConfig loaded_pro = {};
        CHECK(loaded_pro.load(encoded));
        CHECK_FALSE(loaded_pro.proof.verify_signature(signing_pk));
    }
}
