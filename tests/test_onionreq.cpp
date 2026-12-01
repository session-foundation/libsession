#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers.hpp>
#include <session/onionreq/hop_encryption.hpp>
#include <session/onionreq/parser.hpp>
#include <session/onionreq/response_parser.hpp>

#include "utils.hpp"

using namespace session;
using namespace session::onionreq;
using namespace session::network;

TEST_CASE("Onion request encryption", "[encryption][onionreq]") {

    auto A = "bbdfc83022d0aff084a6f0c529a93d1c4d728bf7e41199afed0e01ae70d20540"_hex_b;
    auto B = "caea52c5b0c316d85ffb53ea536826618b13dee40685f166f632653114526a78"_hex_b;
    auto b = "8fcd8ad3a15c76f76f1c56dff0c529999f8c59b4acda79e05666e54d5727dca1"_hex_b;

    auto enc_gcm =
            "1eb6ae1cd72f60999486365749bd5dc15cc0b6a2a44d7d063daa5e93722f0c025fd00306403b61"
            ""_hex_b;
    auto enc_gcm_broken1 =
            "1eb6ae1cd72f60999486365759bd5dc15cc0b6a2a44d7d063daa5e93722f0c025fd00306403b61"
            ""_hex_b;
    auto enc_gcm_broken2 =
            "1eb6ae1cd72f60999486365749bd5dc15cc0b6a2a44d7d063daa5e93722f0c025fd00306403b69"
            ""_hex_b;
    auto enc_xchacha20 =
            "9e1a3abe60eff3ea5c23556cc7e225b6f94355315f7281f66ecf4dbb06e7899a52b863e03cde3b28"
            "7d1638d765db75de02b032"_hex_b;
    auto enc_xchacha20_broken1 =
            "9e1a3abe60eff3ea5c23556cc7e225b6f94355315f7281f66ecf4dbb06e7899a52b863e03cde3b28"
            "7d1638d765db75de02b033"_hex_b;
    auto enc_xchacha20_broken2 =
            "9e1a3abe60eff3ea5c23556ccfe225b6f94355315f7281f66ecf4dbb06e7899a52b863e03cde3b28"
            "7d1638d765db75de02b032"_hex_b;

    HopEncryption e{x25519_seckey::from_bytes(b), x25519_pubkey::from_bytes(B), true};

    CHECK(to_string(e.decrypt_aesgcm(enc_gcm, x25519_pubkey::from_bytes(A))) == "Hello world");
    CHECK(to_string(e.decrypt_xchacha20(enc_xchacha20, x25519_pubkey::from_bytes(A))) ==
          "Hello world");
    CHECK_THROWS(e.decrypt_aesgcm(enc_xchacha20_broken1, x25519_pubkey::from_bytes(A)));
    CHECK_THROWS(e.decrypt_aesgcm(enc_xchacha20_broken2, x25519_pubkey::from_bytes(A)));
    CHECK_THROWS(e.decrypt_xchacha20(enc_xchacha20_broken1, x25519_pubkey::from_bytes(A)));
    CHECK_THROWS(e.decrypt_xchacha20(enc_xchacha20_broken2, x25519_pubkey::from_bytes(A)));

    const auto remote = x25519_pubkey::from_bytes(A);

    // The shortest valid ciphertexts are the encryption of nothing: the nonce (or IV) and the tag.
    auto enc_xchacha20_empty = e.encrypt_xchacha20({}, remote);
    CHECK(enc_xchacha20_empty.size() == 24 + 16);
    CHECK(e.decrypt_xchacha20(enc_xchacha20_empty, remote).empty());
    auto enc_gcm_empty = e.encrypt_aesgcm({}, remote);
    CHECK(enc_gcm_empty.size() == 12 + 16);
    CHECK(e.decrypt_aesgcm(enc_gcm_empty, remote).empty());

    // Anything shorter has to be rejected before it is split into its parts, not read past its end.
    for (size_t size : {0, 1, 15, 16, 23, 24, 39}) {
        INFO("XChaCha20 ciphertext size: " << size);
        CHECK_THROWS_AS(
                e.decrypt_xchacha20(std::vector<std::byte>(size, std::byte{0x41}), remote),
                std::invalid_argument);
    }
    for (size_t size : {0, 1, 11, 12, 15, 16, 27}) {
        INFO("AES-GCM ciphertext size: " << size);
        CHECK_THROWS_AS(
                e.decrypt_aesgcm(std::vector<std::byte>(size, std::byte{0x41}), remote),
                std::invalid_argument);
    }
    CHECK_THROWS_WITH(
            e.decrypt_xchacha20(std::vector<std::byte>(39, std::byte{0x41}), remote),
            "xchacha20 ciphertext is too short: 39 bytes");

    CHECK_FALSE(HopEncryption::response_long_enough(EncryptType::xchacha20, 39));
    CHECK(HopEncryption::response_long_enough(EncryptType::xchacha20, 40));
    CHECK_FALSE(HopEncryption::response_long_enough(EncryptType::aes_gcm, 27));
    CHECK(HopEncryption::response_long_enough(EncryptType::aes_gcm, 28));
}

TEST_CASE("Onion request parser", "[onionreq][parser]") {

    auto A = "8167e97672005c669a48858c69895f395ca235219ac3f7a4210022b1f910e652"_hex_b;
    auto a = "d2ee09e1a557a077d385fcb69a11ffb6909ecdcc8348def3e0e4172c8a1431c1"_hex_b;
    auto B = "8388de69bc0d4b6196133233ad9a46ba0473474bc67718aad96a3a33c257f726"_hex_b;
    auto b = "2f4d1c0d28e137777ec0a316e9f4f763e3e66662a6c51994c6315c9ef34b6deb"_hex_b;

    auto enc_gcm =
            "270000009525d587d188c92a966eef0e7162bef99a6171a124575b998072a8ee7eb265e0b6f0930ed96504"
            "7b22656e635f74797065223a20226165732d67636d222c2022657068656d6572616c5f6b6579223a202238"
            "31363765393736373230303563363639613438383538633639383935663339356361323335323139616333"
            "6637613432313030323262316639313065363532227d"_hex_b;
    auto enc_xchacha20 =
            "33000000e440bc244ddcafd947b86fc5a964aa58de54a6d75cc0f0f3840db14b6c1176a8e2e0a04d5fbdf9"
            "8f23adee1edc8362ab99b10b7b22656e635f74797065223a2022786368616368613230222c202265706865"
            "6d6572616c5f6b6579223a2022383136376539373637323030356336363961343838353863363938393566"
            "33393563613233353231396163336637613432313030323262316639313065363532227d"_hex_b;

    OnionReqParser parser_gcm{B, b, enc_gcm};
    CHECK(to_string(parser_gcm.payload()) == "Hello world");
    CHECK(to_string_view(parser_gcm.remote_pubkey()) == to_string_view(A));
    auto aes_reply = parser_gcm.encrypt_reply(to_span("Goodbye world"));
    CHECK(aes_reply.size() == 12 + 13 + 16);

    HopEncryption e{x25519_seckey::from_bytes(a), x25519_pubkey::from_bytes(A), false};
    CHECK(to_string(e.decrypt_aesgcm(aes_reply, x25519_pubkey::from_bytes(B))) == "Goodbye world");

    OnionReqParser parser_xchacha20{B, b, enc_xchacha20};
    CHECK(to_string(parser_xchacha20.payload()) == "Hello world");
    CHECK(to_string_view(parser_xchacha20.remote_pubkey()) == to_string_view(A));
    auto xcha_reply = parser_xchacha20.encrypt_reply(to_span("Goodbye world"));
    CHECK(xcha_reply.size() == 16 + 13 + 24);
    CHECK(to_string(e.decrypt_xchacha20(xcha_reply, x25519_pubkey::from_bytes(B))) ==
          "Goodbye world");

    // The client's side of the same exchanges, for a v4 request: the reply is a bencoded list of
    // the response info and the body.
    ResponseParser response_parser{
            x25519_pubkey::from_bytes(B),
            {x25519_pubkey::from_bytes(A), x25519_seckey::from_bytes(a)},
            EncryptType::xchacha20,
            true};
    constexpr auto v4_reply = R"(l12:{"code":200}5:helloe)"sv;
    auto decrypted = response_parser.decrypted_response(
            to_string(parser_xchacha20.encrypt_reply(to_span(v4_reply))));
    CHECK(decrypted.status_code == 200);
    CHECK(decrypted.body == "hello");

    // An AES-GCM reply to an XChaCha20 request decrypts too, for the legacy push notification
    // server (see `ResponseParser::decrypt`).
    decrypted = response_parser.decrypted_response(
            to_string(parser_gcm.encrypt_reply(to_span(v4_reply))));
    CHECK(decrypted.status_code == 200);
    CHECK(decrypted.body == "hello");

    CHECK_THROWS_WITH(
            response_parser.decrypted_response(std::string(39, '\0')),
            "Response is too short to be an onion request response: 39 bytes");
}
