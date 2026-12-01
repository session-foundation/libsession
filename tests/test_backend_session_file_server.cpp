#include <fmt/format.h>

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <catch2/matchers/catch_matchers_exception.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>
#include <session/network/backends/session_file_server.hpp>
#include <utility>

#include "utils.hpp"

using namespace session::network;
using Catch::Matchers::MessageMatches;
using Catch::Matchers::StartsWith;

TEST_CASE("Download url parsing", "[backend][session_file_server]") {

    auto parsed_download_url = file_server::parse_download_url("https://example.com/file/abc123"sv);
    REQUIRE(parsed_download_url.has_value());
    CHECK(parsed_download_url->scheme == "https"sv);
    CHECK(parsed_download_url->host == "example.com"sv);
    CHECK(parsed_download_url->file_id == "abc123"sv);
    CHECK_FALSE(parsed_download_url->custom_pubkey_hex.has_value());
    CHECK_FALSE(parsed_download_url->wants_stream_decryption);

    // Strips a trailing forward slash from the file_id
    parsed_download_url = file_server::parse_download_url("https://example.com/file/abc123/"sv);
    REQUIRE(parsed_download_url.has_value());
    CHECK(parsed_download_url->scheme == "https"sv);
    CHECK(parsed_download_url->host == "example.com"sv);
    CHECK(parsed_download_url->file_id == "abc123"sv);
    CHECK_FALSE(parsed_download_url->custom_pubkey_hex.has_value());
    CHECK_FALSE(parsed_download_url->wants_stream_decryption);

    // Identifies that the url wants stream-based decryption
    parsed_download_url = file_server::parse_download_url("https://example.com/file/abc123/#d"sv);
    REQUIRE(parsed_download_url.has_value());
    CHECK(parsed_download_url->scheme == "https"sv);
    CHECK(parsed_download_url->host == "example.com"sv);
    CHECK(parsed_download_url->file_id == "abc123"sv);
    CHECK_FALSE(parsed_download_url->custom_pubkey_hex.has_value());
    CHECK(parsed_download_url->wants_stream_decryption);

    // Extracts the custom pubkey
    parsed_download_url = file_server::parse_download_url(
            "https://example.com/file/abc123#p=3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"sv);
    REQUIRE(parsed_download_url.has_value());
    CHECK(parsed_download_url->scheme == "https"sv);
    CHECK(parsed_download_url->host == "example.com"sv);
    CHECK(parsed_download_url->file_id == "abc123"sv);
    CHECK(parsed_download_url->custom_pubkey_hex ==
          "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"sv);
    CHECK_FALSE(parsed_download_url->wants_stream_decryption);

    // Ignores the pubkey if it matches the default one
    parsed_download_url = file_server::parse_download_url(fmt::format(
            "https://example.com/file/abc123#p={}"sv, file_server::DEFAULT_CONFIG.pubkey_hex));
    REQUIRE(parsed_download_url.has_value());
    CHECK(parsed_download_url->scheme == "https"sv);
    CHECK(parsed_download_url->host == "example.com"sv);
    CHECK(parsed_download_url->file_id == "abc123"sv);
    CHECK_FALSE(parsed_download_url->custom_pubkey_hex.has_value());
    CHECK_FALSE(parsed_download_url->wants_stream_decryption);

    // Handles both fragments
    parsed_download_url = file_server::parse_download_url(
            "https://example.com/file/abc123#p=3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29&d"sv);
    REQUIRE(parsed_download_url.has_value());
    CHECK(parsed_download_url->scheme == "https"sv);
    CHECK(parsed_download_url->host == "example.com"sv);
    CHECK(parsed_download_url->file_id == "abc123"sv);
    CHECK(parsed_download_url->custom_pubkey_hex ==
          "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"sv);
    CHECK(parsed_download_url->wants_stream_decryption);

    // Handles both fragments in the opposite order
    parsed_download_url = file_server::parse_download_url(
            "https://example.com/file/abc123#d&p=3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"sv);
    REQUIRE(parsed_download_url.has_value());
    CHECK(parsed_download_url->scheme == "https"sv);
    CHECK(parsed_download_url->host == "example.com"sv);
    CHECK(parsed_download_url->file_id == "abc123"sv);
    CHECK(parsed_download_url->custom_pubkey_hex ==
          "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"sv);
    CHECK(parsed_download_url->wants_stream_decryption);

    // A valueless `d=` is NOT the stream-encryption fragment.  Session Desktop builds its fragment
    // with URLSearchParams, which serialises a valueless key with the `=`, so its stream-encrypted
    // uploads are read as legacy by every client that parses the url through here.
    parsed_download_url = file_server::parse_download_url("https://example.com/file/abc123#d="sv);
    REQUIRE(parsed_download_url.has_value());
    CHECK(parsed_download_url->file_id == "abc123"sv);
    CHECK_FALSE(parsed_download_url->wants_stream_decryption);

    parsed_download_url = file_server::parse_download_url(
            "https://example.com/file/abc123#p=3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29&d="sv);
    REQUIRE(parsed_download_url.has_value());
    CHECK(parsed_download_url->custom_pubkey_hex ==
          "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"sv);
    CHECK_FALSE(parsed_download_url->wants_stream_decryption);

    // Doesn't have an issue with a legacy url
    parsed_download_url = file_server::parse_download_url(
            "http://filev2.getsession.org/files/2478430809375318"sv);
    CHECK(parsed_download_url.has_value());

    // Doesn't have an issue with a url that isn't in the right format
    parsed_download_url = file_server::parse_download_url("https://example.com/test/test2"sv);
    CHECK_FALSE(parsed_download_url.has_value());
}

TEST_CASE("Download url rejects an unusable pubkey", "[backend][session_file_server]") {
    // `p=` says which key to encrypt the request to, so a url carrying one we cannot use is not a
    // url we can fall back on: ignoring the fragment would keep the url's host but quietly
    // substitute our own file server's key, sending the request to a host that cannot read it.
    // What makes a key usable is [ed25519][pubkey]'s subject; this only has to show the check is
    // reached, alongside the shapes the url parser turns away before the key is even decoded.
    auto rejected = GENERATE(
            // Well-formed hex of the right length, but not a point on the curve
            "0123456789abcdef0123456789abcdef00000000000000000000000000000000"sv,
            // Too short, too long, not hex, and absent -- `p=` with nothing after it
            "abc123"sv,
            "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da2900"sv,
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"sv,
            ""sv);

    INFO("pubkey: " << rejected);
    CHECK_FALSE(file_server::parse_download_url(
                        fmt::format("https://example.com/file/abc123#p={}", rejected))
                        .has_value());

    // A well-formed key is still accepted, so the check above is rejecting the key and not the url
    CHECK(file_server::parse_download_url(
                  "https://example.com/file/abc123#p="
                  "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"sv)
                  .has_value());
}

TEST_CASE("Download url generation", "[backend][session_file_server]") {
    auto url = file_server::generate_download_url(
            "abc123"sv,
            {"http",
             "example.com",
             123,
             "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29",
             12345},
            true);
    CHECK(url ==
          "http://example.com:123/file/"
          "abc123#p=3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29&d");

    // Omits the stream encryption fragment for a file encrypted the legacy way
    url = file_server::generate_download_url(
            "abc123"sv,
            {"http",
             "example.com",
             123,
             "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29",
             12345},
            false);
    CHECK(url ==
          "http://example.com:123/file/"
          "abc123#p=3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29");

    // Omits the pubkey when it matches the default pubkey
    url = file_server::generate_download_url(
            "abc123"sv,
            {"http", "example.com", 123, file_server::DEFAULT_CONFIG.pubkey_hex, 12345},
            true);
    CHECK(url == "http://example.com:123/file/abc123#d");

    // Omits all fragments for a legacy-encrypted file on the default server
    url = file_server::generate_download_url(
            "abc123"sv,
            {"http", "example.com", 123, file_server::DEFAULT_CONFIG.pubkey_hex, 12345},
            false);
    CHECK(url == "http://example.com:123/file/abc123");

    // Works with other values
    url = file_server::generate_download_url(
            "12345678"sv,
            {"https", "example2.com", 321, file_server::DEFAULT_CONFIG.pubkey_hex, 54321},
            false);
    CHECK(url == "https://example2.com:321/file/12345678");

    // Omits the port when the scheme already implies it, so urls for a default-port server are
    // unchanged from every previous version
    url = file_server::generate_download_url(
            "abc123"sv,
            {"http", "example.com", 80, file_server::DEFAULT_CONFIG.pubkey_hex, 12345},
            false);
    CHECK(url == "http://example.com/file/abc123");

    url = file_server::generate_download_url(
            "abc123"sv,
            {"https", "example.com", 443, file_server::DEFAULT_CONFIG.pubkey_hex, 12345},
            false);
    CHECK(url == "https://example.com/file/abc123");

    // The default file server is unaffected
    url = file_server::generate_download_url("abc123"sv, file_server::DEFAULT_CONFIG, false);
    CHECK(url == fmt::format("http://{}/file/abc123", file_server::DEFAULT_CONFIG.host));

    // Names a custom server's session router endpoint, leaving out the port when it is the default
    // one that whoever parses this will assume anyway
    url = file_server::generate_download_url(
            "abc123"sv,
            {"http",
             "example.com",
             123,
             file_server::DEFAULT_CONFIG.pubkey_hex,
             12345,
             file_server::SRouterTarget{"somewhere.sesh"}},
            false);
    CHECK(url == "http://example.com:123/file/abc123#sr=somewhere.sesh");

    // ... but includes it when it isn't
    url = file_server::generate_download_url(
            "abc123"sv,
            {"http",
             "example.com",
             123,
             file_server::DEFAULT_CONFIG.pubkey_hex,
             12345,
             file_server::SRouterTarget{"somewhere.sesh", 4567}},
            false);
    CHECK(url == "http://example.com:123/file/abc123#sr=somewhere.sesh:4567");

    // Joins with the other fragments rather than replacing them
    url = file_server::generate_download_url(
            "abc123"sv,
            {"http",
             "example.com",
             123,
             "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29",
             12345,
             file_server::SRouterTarget{"somewhere.sesh", 4567}},
            true);
    CHECK(url ==
          "http://example.com:123/file/"
          "abc123#p=3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29&d"
          "&sr=somewhere.sesh:4567");
}

TEST_CASE("Download url session router round trip", "[backend][session_file_server]") {
    // What we generate has to be what we parse: the generating side had no way to name a session
    // router endpoint at all until now, while the parsing side has always understood one, so
    // nothing checked that the two agreed.
    auto check_round_trip = [](file_server::SRouterTarget target, uint16_t expected_port) {
        auto url = file_server::generate_download_url(
                "abc123"sv,
                {"http", "example.com", 123, file_server::DEFAULT_CONFIG.pubkey_hex, 12345, target},
                true);

        auto parsed = file_server::parse_download_url(url);
        REQUIRE(parsed.has_value());
        CHECK(parsed->file_id == "abc123");
        CHECK(parsed->wants_stream_decryption);
        REQUIRE(parsed->srouter_target.has_value());
        CHECK(parsed->srouter_target->address == target.address);
        CHECK(parsed->srouter_target->port == expected_port);
    };

    check_round_trip({"somewhere.sesh"}, file_server::QUIC_DEFAULT_PORT);
    check_round_trip(
            {"somewhere.sesh", file_server::QUIC_DEFAULT_PORT}, file_server::QUIC_DEFAULT_PORT);
    check_round_trip({"somewhere.sesh", 4567}, 4567);
    check_round_trip({"name.loki", 1}, 1);

    // Without a target there is no fragment, and nothing to parse back
    auto url = file_server::generate_download_url(
            "abc123"sv,
            {"http", "example.com", 123, file_server::DEFAULT_CONFIG.pubkey_hex, 12345},
            false);
    auto parsed = file_server::parse_download_url(url);
    REQUIRE(parsed.has_value());
    CHECK_FALSE(parsed->srouter_target.has_value());
}

TEST_CASE("Download url port round trip", "[backend][session_file_server]") {
    // A self-hosted file server on a non-default port. Dropping the port here sent every recipient
    // to 80/443, which returns a response rather than an error -- so it surfaced as an
    // undecryptable attachment, far from its cause.
    constexpr auto custom_pubkey =
            "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"sv;
    auto url = file_server::generate_download_url(
            "abc123"sv, {"http", "192.168.1.2", 8000, std::string{custom_pubkey}, 12345}, false);
    CHECK(url == fmt::format("http://192.168.1.2:8000/file/abc123#p={}", custom_pubkey));

    auto parsed = file_server::parse_download_url(url);
    REQUIRE(parsed.has_value());
    CHECK(parsed->scheme == "http"sv);
    // The port is split OUT of the host: `to_request` builds a destination from the two separately,
    // so a host still carrying ":8000" would be a valid-looking hostname pointing nowhere.
    CHECK(parsed->host == "192.168.1.2"sv);
    REQUIRE(parsed->port.has_value());
    CHECK(*parsed->port == 8000);
    CHECK(parsed->file_id == "abc123"sv);
    REQUIRE(parsed->custom_pubkey_hex.has_value());
    CHECK(*parsed->custom_pubkey_hex == custom_pubkey);

    // No explicit port stays absent rather than being invented, so the caller's default applies
    parsed = file_server::parse_download_url("https://example.com/file/abc123"sv);
    REQUIRE(parsed.has_value());
    CHECK(parsed->host == "example.com"sv);
    CHECK_FALSE(parsed->port.has_value());

    // An IPv6 literal keeps every colon it came with: the trailing one is a port separator only
    // when a number follows it, which is the case the whole-string `parse_int` above exists to
    // distinguish.
    parsed = file_server::parse_download_url("http://[::1]/file/abc123"sv);
    REQUIRE(parsed.has_value());
    CHECK(parsed->host == "[::1]"sv);
    CHECK_FALSE(parsed->port.has_value());

    parsed = file_server::parse_download_url("http://[::1]:8000/file/abc123"sv);
    REQUIRE(parsed.has_value());
    CHECK(parsed->host == "[::1]"sv);
    REQUIRE(parsed->port.has_value());
    CHECK(*parsed->port == 8000);
}

TEST_CASE("Built-in file server onion pubkeys", "[backend][session_file_server]") {
    // A download url carries the file server's ED25519 key, while an onion request needs the X25519
    // form, so every request derives one from the other. Pinned here because the two forms are 32
    // bytes either way: using the wrong one produces a perfectly well-formed key that simply never
    // decrypts, and the only symptom is the file server rejecting the request without naming a key.
    // Storing the derived form in `pubkey_hex` is louder but no easier to spot from the outside: it
    // is not a valid Ed25519 point, so the derivation throws and every upload fails before it ever
    // reaches the network.
    CHECK(compute_x25519_pubkey(ed25519_pubkey::from_hex(file_server::DEFAULT_CONFIG.pubkey_hex))
                  .hex() == "09324794aa9c11948189762d198c618148e9136ac9582068180661208927ef34");

    CHECK(compute_x25519_pubkey(ed25519_pubkey::from_hex(file_server::TESTNET_CONFIG.pubkey_hex))
                  .hex() == "16d6c60aebb0851de7e6f4dc0a4734671dbf80f73664c008596511454cb6576d");
}

TEST_CASE("File server requests reject oversized pubkeys", "[backend][session_file_server]") {
    auto config = file_server::DEFAULT_CONFIG;
    config.pubkey_hex += "00";

    DownloadRequest request{};
    request.download_url = "https://example.com/file/abc123";

    CHECK_THROWS_AS(
            file_server::to_request("download", config, std::move(request)), std::runtime_error);
}

TEST_CASE("File server requests reject malformed pubkeys", "[backend][session_file_server]") {
    // The file server key can be set by the application, and the request builders are what parse
    // it.  The message is matched, not just the type, because the builders throw
    // `std::runtime_error` for unrelated reasons too, as does the key conversion for a well-formed
    // key that is not a valid point.
    const auto key_rejected = MessageMatches(StartsWith("Hex key data is invalid: "));
    const auto& good_hex = file_server::DEFAULT_CONFIG.pubkey_hex;
    const std::pair<std::string_view, std::string> bad_keys[] = {
            {"one byte short", good_hex.substr(0, 62)},
            {"odd length", good_hex.substr(0, 63)},
            {"empty", ""},
            {"not hex", std::string(64, 'z')},
            {"one byte long", good_hex + "00"},
    };

    for (const auto& [name, hex] : bad_keys) {
        DYNAMIC_SECTION(name) {
            auto config = file_server::DEFAULT_CONFIG;
            config.pubkey_hex = hex;

            DownloadRequest download{};
            download.download_url = "https://example.com/file/abc123";
            CHECK_THROWS_MATCHES(
                    file_server::to_request("download", config, std::move(download)),
                    std::runtime_error,
                    key_rejected);

            // An upload with no data is rejected before the key is looked at.
            UploadRequest upload{};
            upload.next_data =
                    [chunk = std::vector<std::byte>{std::byte{1}, std::byte{2}}]() mutable {
                        return std::exchange(chunk, {});
                    };
            CHECK_THROWS_MATCHES(
                    file_server::to_request("upload", config, std::move(upload)),
                    std::runtime_error,
                    key_rejected);

            CHECK_THROWS_MATCHES(
                    file_server::extend_ttl(
                            "abc123", std::chrono::hours{1}, config, std::chrono::seconds{10}),
                    std::runtime_error,
                    key_rejected);
        }
    }

    SECTION("the message counts hex digits") {
        auto config = file_server::DEFAULT_CONFIG;
        config.pubkey_hex = good_hex.substr(0, 62);
        CHECK_THROWS_WITH(
                file_server::extend_ttl(
                        "abc123", std::chrono::hours{1}, config, std::chrono::seconds{10}),
                "Hex key data is invalid: expected 64 hex digits, received 62");

        config.pubkey_hex = good_hex.substr(0, 63);
        CHECK_THROWS_WITH(
                file_server::extend_ttl(
                        "abc123", std::chrono::hours{1}, config, std::chrono::seconds{10}),
                "Hex key data is invalid: expected 64 hex digits, received 63");
    }
}
