#include <fstream>
#include <session/attachments.hpp>
#include <session/client/error_codes.hpp>
#include <session/image/profile_picture.hpp>
#include <session/network/backends/session_file_server.hpp>

#include "../../src/client/download_cache.hpp"
#include "../image_drawing.hpp"
#include "../utils.hpp"
#include "config_helpers.hpp"

namespace cache = session::client::cache;

namespace {

using bytes = std::vector<std::byte>;

std::filesystem::path write_file(
        const std::filesystem::path& dir, std::string name, const bytes& b) {
    auto path = dir / name;
    std::ofstream out{path, std::ios::binary};
    out.write(reinterpret_cast<const char*>(b.data()), static_cast<std::streamsize>(b.size()));
    return path;
}

bytes photo() {
    return image_test::save(
            image_test::draw(
                    900,
                    600,
                    [](int x, int y) { return image_test::rgba{uint8_t(x), uint8_t(y), 40, 255}; })
                    .get(),
            ".png");
}

bytes animation() {
    auto img = image_test::draw(
            60, 40, [](int, int y) { return y < 40 ? image_test::RED : image_test::BLUE; }, 3, 2);
    std::vector<int> delays{100, 100};
    vips_image_set_array_int(img.get(), "delay", delays.data(), int(delays.size()));
    return image_test::save(img.get(), ".gif");
}

// Starts `start` with a handler and waits for it to be answered, through every loop the answer
// passes on its way.
template <typename T, typename Start>
Expected<T> answer(Client& c, Start start) {
    std::optional<Expected<T>> got;
    start([&](Expected<T> r) { got = std::move(r); });
    REQUIRE(wait_for([&] {
        sync(c);
        return got.has_value();
    }));
    return std::move(*got);
}

image::ProfilePicture prepare(
        Client& c,
        const std::filesystem::path& file,
        std::optional<image::Square> crop = std::nullopt,
        bool allow_animated = false) {
    auto made = answer<image::ProfilePicture>(c, [&](auto cb) {
        c.prepare_profile_picture(file, crop, allow_animated, std::move(cb));
    });
    REQUIRE(made);
    return *std::move(made);
}

Expected<void> set_picture(Client& c, bytes picture) {
    return answer<void>(
            c, [&](auto cb) { c.set_profile_picture(std::move(picture), std::move(cb)); });
}

config::profile_pic our_picture(Client& c) {
    return TestHelper::on_loop(
            c.core, [&] { return c.core.configs.user_profile().get_profile_pic(); });
}

bool flagged_animated(Client& c) {
    auto flags = TestHelper::on_loop(
            c.core, [&] { return c.core.configs.user_profile().get_profile_flags(); });
    return (static_cast<uint64_t>(flags) &
            static_cast<uint64_t>(ProProfileFlags::AnimatedAvatar)) != 0;
}

// The extend requests sent so far: what keeping the picture alive asks of the file server.
std::vector<size_t> extends(MockNetwork& net) {
    std::vector<size_t> out;
    for (size_t i = 0; i < net.sent_requests.size(); i++)
        if (net.sent_requests[i].request.endpoint.ends_with("/extend"))
            out.push_back(i);
    return out;
}

// Answers extend request `i`; a success says the file is kept until `expires`, or does not say.
void reply(
        Client& c,
        MockNetwork& net,
        size_t i,
        bool ok,
        int16_t status,
        std::optional<int64_t> expires = std::nullopt) {
    auto cb = net.sent_requests[i].callback;
    std::optional<std::string> body;
    if (ok)
        body = R"({{"expires": {}}})"_format(expires.value_or(0));
    cb(ok, false, status, {}, std::move(body));
    sync(c);
}

}  // namespace

TEST_CASE(
        "Client: our profile picture is made from the square chosen, and moves only when allowed",
        "[client][pictures][own_picture]") {
    TempCacheDir dir;
    TempClient c;
    auto png = write_file(dir.path, "pick.png", photo());
    auto gif = write_file(dir.path, "pick.gif", animation());

    auto still = prepare(*c, png, image::Square{300, 0, 600});
    CHECK(still.edge == 600);
    CHECK(still.frames == 1);
    CHECK(std::string_view{reinterpret_cast<const char*>(still.bytes.data()), 4} == "RIFF");

    auto refused = answer<image::ProfilePicture>(*c, [&](auto cb) {
        c->prepare_profile_picture(gif, std::nullopt, false, std::move(cb));
    });
    REQUIRE_FALSE(refused);
    CHECK(refused.error().code == err::profile_picture_animated);

    auto moving = prepare(*c, gif, std::nullopt, /*allow_animated=*/true);
    CHECK(moving.frames == 2);
    CHECK(moving.edge == 40);

    auto failure = [&](const std::filesystem::path& file, std::optional<image::Square> crop) {
        auto r = answer<image::ProfilePicture>(
                *c, [&](auto cb) { c->prepare_profile_picture(file, crop, false, std::move(cb)); });
        REQUIRE_FALSE(r);
        return r.error().code;
    };
    CHECK(failure(png, image::Square{0, 0, 0}) == err::profile_picture_bad_square);
    CHECK(failure(png, image::Square{400, 0, 600}) == err::profile_picture_bad_square);
    CHECK(failure(dir.path / "missing.png", std::nullopt) == err::profile_picture_unreadable);
    CHECK(failure(write_file(dir.path, "notes.txt", bytes(300, std::byte{'n'})), std::nullopt) ==
          err::profile_picture_unreadable);

    auto preview = answer<image::ProfilePicturePreview>(
            *c, [&](auto cb) { c->profile_picture_preview(gif, 1000, std::move(cb)); });
    REQUIRE(preview);
    CHECK(preview->animated);
    CHECK(preview->picture_width == 60);
    CHECK(preview->picture_height == 40);
}

TEST_CASE(
        "Client: setting our profile picture uploads it, keeps our copy, and writes the profile",
        "[client][pictures][own_picture]") {
    TempCacheDir dir;
    TempClient c;
    auto* net = attach_mock_network(c->core);
    c->set_cache_dir(dir.path);

    auto still = prepare(*c, write_file(dir.path, "pick.png", photo()));
    REQUIRE(set_picture(*c, still.bytes));

    REQUIRE(net->served.size() == 1);
    auto& [id, encrypted] = *net->served.begin();
    auto pic = our_picture(*c);
    CHECK(pic.url == network::file_server::generate_download_url(
                             id, c->core.network()->file_server_config, true));

    // Encrypted as every client encrypts a profile picture: deterministically, in its own domain,
    // so the key is the one the same bytes always give.
    {
        auto seed = c->core.globals.account_seed();
        auto [again, key] = attachment::encrypt(
                seed.seed(), still.bytes, attachment::Domain::PROFILE_PIC, true);
        CHECK(pic.key == bytes{key.begin(), key.end()});
        CHECK(again == encrypted);
    }
    CHECK_FALSE(flagged_animated(*c));

    // Our copy is in the cache under its url, so showing it never downloads it -- including the
    // fetch that recording a new picture of ours starts, as it does anybody's.
    CHECK(std::filesystem::exists(TestHelper::cache_path(*c, cache::PROFILE_DIR, pic.url)));
    CHECK(net->downloads.empty());

    SECTION("a failed upload changes nothing") {
        auto other =
                prepare(*c, write_file(dir.path, "other.png", photo()), image::Square{0, 0, 500});
        net->failing_uploads = 1;
        auto r = set_picture(*c, other.bytes);
        REQUIRE_FALSE(r);
        CHECK(r.error().code == err::upload_failed);
        CHECK(our_picture(*c).url == pic.url);
    }

    SECTION("bytes that are not a profile picture are refused without uploading") {
        auto jpeg = image_test::save(
                image_test::draw(100, 100, [](int, int) { return image_test::RED; }).get(), ".jpg");
        auto r = set_picture(*c, jpeg);
        REQUIRE_FALSE(r);
        CHECK(r.error().code == err::profile_picture_not_prepared);
        CHECK(net->served.size() == 1);
    }

    SECTION("of two sets, the later wins whichever upload finishes first") {
        auto other =
                prepare(*c, write_file(dir.path, "other.png", photo()), image::Square{0, 0, 500});
        auto third =
                prepare(*c, write_file(dir.path, "third.png", photo()), image::Square{100, 0, 500});
        net->hold_uploads = true;
        std::optional<Expected<void>> earlier, later;
        c->set_profile_picture(other.bytes, [&](Expected<void> r) { earlier = std::move(r); });
        c->set_profile_picture(third.bytes, [&](Expected<void> r) { later = std::move(r); });
        sync(*c);
        REQUIRE(net->held.size() == 2);

        std::swap(net->held[0], net->held[1]);
        net->release_upload();
        sync(*c);
        REQUIRE(later);
        CHECK(*later);
        auto now = our_picture(*c);
        CHECK(now.url != pic.url);

        // The earlier one finishes last and records nothing, but it was asked for and is not an
        // error: what was asked for last is what the profile holds.
        net->release_upload();
        sync(*c);
        REQUIRE(earlier);
        CHECK(*earlier);
        CHECK(our_picture(*c).url == now.url);
    }

    SECTION("a removal made while a set uploads wins") {
        auto moving =
                prepare(*c, write_file(dir.path, "pick.gif", animation()), std::nullopt, true);
        net->hold_uploads = true;
        std::optional<Expected<void>> set;
        c->set_profile_picture(moving.bytes, [&](Expected<void> r) { set = std::move(r); });
        sync(*c);
        REQUIRE(net->held.size() == 1);

        c->remove_profile_picture(await);
        net->release_upload();
        sync(*c);
        REQUIRE(set);
        CHECK(*set);
        CHECK(our_picture(*c).empty());
        CHECK_FALSE(flagged_animated(*c));
    }

    SECTION("an animated one is flagged, and removing it clears the flag with it") {
        auto moving =
                prepare(*c, write_file(dir.path, "pick.gif", animation()), std::nullopt, true);
        REQUIRE(set_picture(*c, moving.bytes));
        CHECK(flagged_animated(*c));
        CHECK(our_picture(*c).url != pic.url);

        c->remove_profile_picture(await);
        CHECK(our_picture(*c).empty());
        CHECK_FALSE(flagged_animated(*c));
    }
}

TEST_CASE(
        "Client: our profile picture is kept on the file server while it is used",
        "[client][pictures][own_picture]") {
    TempCacheDir dir;
    TempClient c;
    auto* net = attach_mock_network(c->core);
    c->set_cache_dir(dir.path);

    auto still = prepare(*c, write_file(dir.path, "pick.png", photo()));
    REQUIRE(set_picture(*c, still.bytes));
    auto first = our_picture(*c);
    auto file_id = network::file_server::parse_download_url(first.url)->file_id;

    // Just set: nothing to do.
    TestHelper::keep_profile_picture(*c);
    sync(*c);
    CHECK(extends(*net).empty());

    // Kept once a day.
    ScopedClockOffset clock{23h};
    TestHelper::keep_profile_picture(*c);
    sync(*c);
    CHECK(extends(*net).empty());

    clock.advance(2h);
    TestHelper::keep_profile_picture(*c);
    sync(*c);
    auto asked = extends(*net);
    REQUIRE(asked.size() == 1);
    CHECK(net->sent_requests[asked[0]].request.endpoint == "file/{}/extend"_format(file_id));

    SECTION("an extension restarts the clock") {
        reply(*c, *net, asked[0], true, 200);
        TestHelper::keep_profile_picture(*c);
        sync(*c);
        CHECK(extends(*net).size() == 1);

        clock.advance(25h);
        TestHelper::keep_profile_picture(*c);
        sync(*c);
        CHECK(extends(*net).size() == 2);
    }

    SECTION("a failure is tried again later while the file has days left") {
        reply(*c, *net, asked[0], false, 500);
        CHECK(net->served.size() == 1);
        CHECK(our_picture(*c).url == first.url);

        // Not counted as kept, so the next poll asks again.
        TestHelper::keep_profile_picture(*c);
        sync(*c);
        CHECK(extends(*net).size() == 2);
    }

    SECTION("a failure close to expiry uploads it again") {
        clock.advance(12 * 24h);
        reply(*c, *net, asked[0], false, 500);
        CHECK(net->served.size() == 2);
        auto now = our_picture(*c);
        CHECK(now.url != first.url);
        // The same bytes, so the same key.
        CHECK(now.key == first.key);
    }

    SECTION("a failure after the expiry the server last gave uploads it again") {
        // A file server keeping files for less than the fortnight asked for.
        reply(*c, *net, asked[0], true, 200, epoch_seconds(clock_now_s() + 1h));
        clock.advance(25h);
        TestHelper::keep_profile_picture(*c);
        sync(*c);
        auto again = extends(*net);
        REQUIRE(again.size() == 2);
        reply(*c, *net, again[1], false, 500);
        CHECK(net->served.size() == 2);
        CHECK(our_picture(*c).url != first.url);
    }

    SECTION("a file gone from the server is uploaded again however recent") {
        reply(*c, *net, asked[0], false, 404);
        REQUIRE(net->served.size() == 2);
        CHECK(our_picture(*c).url != first.url);
        CHECK(std::filesystem::exists(
                TestHelper::cache_path(*c, cache::PROFILE_DIR, our_picture(*c).url)));
        CHECK(net->downloads.empty());
    }

    SECTION("a re-upload finishing after a new picture is set does not bring the old one back") {
        net->hold_uploads = true;
        reply(*c, *net, asked[0], false, 404);
        REQUIRE(net->held.size() == 1);

        auto other =
                prepare(*c, write_file(dir.path, "other.png", photo()), image::Square{0, 0, 500});
        std::optional<Expected<void>> set;
        c->set_profile_picture(other.bytes, [&](Expected<void> r) { set = std::move(r); });
        sync(*c);
        REQUIRE(net->held.size() == 2);

        // The new picture's upload finishes first, then the old one's re-upload.
        std::swap(net->held[0], net->held[1]);
        net->release_upload();
        sync(*c);
        REQUIRE(set);
        REQUIRE(*set);
        auto now = our_picture(*c);
        CHECK(now.url != first.url);

        net->release_upload();
        sync(*c);
        CHECK(our_picture(*c).url == now.url);
    }

    SECTION("a picture larger than we make is made again from our copy and uploaded") {
        reply(*c, *net, asked[0], true, 200);
        // As a client with other rules might have set it: 800 px.
        auto big = image_test::save(
                image_test::draw(800, 800, [](int, int) { return image_test::GREEN; }).get(),
                ".jpg");
        auto seed = c->core.globals.account_seed();
        auto [encrypted, key] =
                attachment::encrypt(seed.seed(), big, attachment::Domain::PROFILE_PIC, true);
        net->served["big"] = encrypted;
        auto url = network::file_server::generate_download_url(
                "big", c->core.network()->file_server_config, true);
        TestHelper::on_loop(
                c->core, [&] { c->core.configs.user_profile().set_profile_pic(url, key); });
        TestHelper::write_cached(*c, cache::PROFILE_DIR, url, big);
        // Setting it was a profile change, which restarts the clock as an extension does.
        clock.advance(25h);

        auto served = net->served.size();
        TestHelper::keep_profile_picture(*c);
        sync(*c);
        CHECK(net->served.size() == served + 1);
        auto now = our_picture(*c);
        CHECK(now.url != url);
        auto copy = TestHelper::read_cached(*c, cache::PROFILE_DIR, now.url);
        REQUIRE(copy);
        image::Source source{std::span<const std::byte>{*copy}};
        auto info = image::probe(source);
        REQUIRE(info);
        CHECK(info->format == image::Format::webp);
        CHECK(info->width == image::profile_picture_edge);
    }
}

TEST_CASE(
        "Client: a re-upload of a replaced picture is settled when it is merged",
        "[client][pictures][own_picture]") {
    TempCacheDir dir;
    TempClient c;
    attach_mock_network(c->core);
    c->set_cache_dir(dir.path);
    ScopedClockOffset clock{0s};

    REQUIRE(set_picture(*c, prepare(*c, write_file(dir.path, "pick.png", photo())).bytes));
    auto first = our_picture(*c);

    // Another device re-uploads the picture it knows, finishing after a new one was set here.
    clock.advance(20s);
    auto reuploaded = profile_from_another_device(*c, [&](config::UserProfile& theirs) {
        theirs.set_reupload_profile_pic("http://example.com/first-again", first.key);
    });
    auto their_stamp = epoch_seconds(clock_now_s());
    clock.advance(-10s);
    REQUIRE(set_picture(
            *c,
            prepare(*c, write_file(dir.path, "other.png", photo()), image::Square{0, 0, 500})
                    .bytes));
    auto second = our_picture(*c);

    clock.advance(20s);
    merge_profile(*c, reuploaded);
    CHECK(our_picture(*c).url == second.url);
    // Restamped past the re-upload, so that clients reading only the timestamps agree.
    auto stamp = TestHelper::on_loop(
            c->core, [&] { return c->core.configs.user_profile().get_profile_updated(); });
    CHECK(epoch_seconds(stamp) > their_stamp);
    CHECK_FALSE(TestHelper::on_loop(
            c->core, [&] { return c->core.configs.user_profile().settle_profile_pic(); }));
}
