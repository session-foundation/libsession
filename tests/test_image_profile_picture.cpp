#include <catch2/catch_test_macros.hpp>
#include <optional>
#include <session/image/profile_picture.hpp>
#include <stdexcept>
#include <string_view>
#include <vector>

#include "image_drawing.hpp"

using namespace image_test;
using namespace std::literals;

namespace {

using bytes = std::vector<std::byte>;

std::string_view text(const bytes& b) {
    return {reinterpret_cast<const char*>(b.data()), b.size()};
}

// Red on the left half, blue on the right: where a square was taken from shows in its colours.
rgba halves(int width, int x) {
    return x < width / 2 ? RED : BLUE;
}

image_ptr decoded(const bytes& file, bool all_frames = false) {
    image_ptr lazy{vips_image_new_from_buffer(
            file.data(), file.size(), all_frames ? "n=-1" : "", nullptr)};
    REQUIRE(lazy);
    std::string loader;
    if (const char* name; vips_image_get_string(lazy.get(), "vips-loader", &name) == 0)
        loader = name;
    CHECK(loader == "webpload_buffer");
    image_ptr img{vips_image_copy_memory(lazy.get())};
    REQUIRE(img);
    return img;
}

std::optional<image::ProfilePicture> make(
        const bytes& file, std::optional<image::Square> crop, bool keep_animation = false) {
    image::Source source{std::span<const std::byte>{file}};
    return image::profile_picture(source, crop, keep_animation);
}

// Three frames, each one solid colour, so that a frame out of place shows.
image_ptr three_colours(int w, int h) {
    auto img = draw(
            w,
            h,
            [h](int, int y) {
                switch (y / h) {
                    case 0: return RED;
                    case 1: return GREEN;
                    default: return BLUE;
                }
            },
            3,
            3);
    std::vector<int> delays{100, 200, 300};
    vips_image_set_array_int(img.get(), "delay", delays.data(), int(delays.size()));
    return img;
}

}  // namespace

TEST_CASE("Profile picture: the square chosen is the square made", "[image][profile_picture]") {
    auto photo = save(draw(1200, 800, [](int x, int) { return halves(1200, x); }).get(), ".png");

    SECTION("a square of the right half alone is blue throughout") {
        auto out = make(photo, image::Square{600, 100, 600});
        REQUIRE(out);
        CHECK(out->edge == 600);
        CHECK(out->frames == 1);
        auto img = decoded(out->bytes);
        CHECK(img->Xsize == 600);
        CHECK(img->Ysize == 600);
        CHECK(near(pixel(img.get(), 20, 300), BLUE));
        CHECK(near(pixel(img.get(), 580, 300), BLUE));
    }

    SECTION("a larger square is scaled down to the edge, keeping where the halves meet") {
        // 800 square from the left edge: the halves meet 600 in, three quarters of the way across.
        auto out = make(photo, image::Square{0, 0, 800});
        REQUIRE(out);
        CHECK(out->edge == 600);
        auto img = decoded(out->bytes);
        CHECK(near(pixel(img.get(), 400, 300), RED));
        CHECK(near(pixel(img.get(), 500, 300), BLUE));
    }

    SECTION("without a square, the centre one") {
        auto out = make(photo, std::nullopt);
        REQUIRE(out);
        auto img = decoded(out->bytes);
        CHECK(img->Xsize == 600);
        CHECK(near(pixel(img.get(), 250, 300), RED));
        CHECK(near(pixel(img.get(), 350, 300), BLUE));
    }

    SECTION("a square smaller than the edge is not enlarged") {
        auto out = make(photo, image::Square{700, 0, 200});
        REQUIRE(out);
        CHECK(out->edge == 200);
        CHECK(decoded(out->bytes)->Xsize == 200);
    }

    SECTION("a square that is empty or reaches outside the picture is refused") {
        CHECK_THROWS_AS(make(photo, image::Square{0, 0, 0}), std::invalid_argument);
        CHECK_THROWS_AS(make(photo, image::Square{401, 0, 800}), std::invalid_argument);
        CHECK_THROWS_AS(make(photo, image::Square{0, 1, 800}), std::invalid_argument);
        CHECK(make(photo, image::Square{400, 0, 800}));
    }
}

TEST_CASE(
        "Profile picture: a square is measured on the picture as displayed",
        "[image][profile_picture]") {
    // Stored 300 wide and 200 high, red above blue, and displayed turned a quarter clockwise: 200
    // wide and 300 high, blue on the left and red on the right.
    auto stored = draw(300, 200, [](int, int y) { return y < 100 ? RED : BLUE; });
    vips_image_set_int(stored.get(), "orientation", 6);
    vips_image_set_string(stored.get(), "exif-ifd0-Artist", "SecretArtist");
    auto jpeg = save(stored.get(), ".jpg");

    CHECK_THROWS_AS(make(jpeg, image::Square{0, 0, 300}), std::invalid_argument);
    auto out = make(jpeg, image::Square{0, 100, 200});
    REQUIRE(out);
    CHECK(out->edge == 200);
    auto img = decoded(out->bytes);
    CHECK(near(pixel(img.get(), 40, 100), BLUE));
    CHECK(near(pixel(img.get(), 160, 100), RED));
    CHECK(text(out->bytes).find("SecretArtist") == std::string_view::npos);
    CHECK(text(out->bytes).find("Exif") == std::string_view::npos);
}

TEST_CASE(
        "Profile picture: an animation keeps its frames only when asked to",
        "[image][profile_picture]") {
    auto gif = save(three_colours(80, 60).get(), ".gif");
    {
        image::Source source{std::span<const std::byte>{gif}};
        auto info = image::probe(source);
        REQUIRE(info);
        CHECK(image::profile_picture_animated(*info));
    }

    SECTION("kept: every frame, cropped alike, with its delay") {
        auto out = make(gif, image::Square{20, 0, 60}, /*keep_animation=*/true);
        REQUIRE(out);
        CHECK(out->frames == 3);
        CHECK(out->edge == 60);
        auto img = decoded(out->bytes, /*all_frames=*/true);
        CHECK(img->Xsize == 60);
        CHECK(vips_image_get_page_height(img.get()) == 60);
        CHECK(vips_image_get_n_pages(img.get()) == 3);
        CHECK(near(pixel(img.get(), 30, 30), RED));
        CHECK(near(pixel(img.get(), 30, 90), GREEN));
        CHECK(near(pixel(img.get(), 30, 150), BLUE));
        int* delays = nullptr;
        int n = 0;
        REQUIRE(vips_image_get_array_int(img.get(), "delay", &delays, &n) == 0);
        CHECK(std::vector<int>(delays, delays + n) == std::vector<int>{100, 200, 300});
    }

    SECTION("not kept: the first frame as a still") {
        auto out = make(gif, std::nullopt, /*keep_animation=*/false);
        REQUIRE(out);
        CHECK(out->frames == 1);
        auto img = decoded(out->bytes, /*all_frames=*/true);
        CHECK(img->Ysize == 60);
        CHECK(near(pixel(img.get(), 30, 30), RED));
    }

    SECTION("an animated PNG is made as a still even when asked to keep it moving") {
        auto apng = animated_png(save(draw(40, 30, [](int, int) { return RED; }).get(), ".png"));
        image::Source source{std::span<const std::byte>{apng}};
        auto info = image::probe(source);
        REQUIRE(info);
        CHECK_FALSE(image::profile_picture_animated(*info));
        CHECK(image::profile_picture_verdict(*info, true) == image::ProfilePictureVerdict::encode);
        auto out = make(apng, std::nullopt, /*keep_animation=*/true);
        REQUIRE(out);
        CHECK(out->frames == 1);
    }
}

TEST_CASE(
        "Profile picture: the same picture makes the same bytes, and only a picture makes any",
        "[image][profile_picture]") {
    auto photo = save(
            draw(900, 700, [](int x, int y) { return rgba{uint8_t(x), uint8_t(y), 9, 255}; }).get(),
            ".jpg");
    auto first = make(photo, image::Square{10, 20, 650});
    REQUIRE(first);
    CHECK(make(photo, image::Square{10, 20, 650})->bytes == first->bytes);
    CHECK(text(first->bytes).starts_with("RIFF"));
    CHECK(first->bytes.size() <= image::max_profile_picture_size);

    bytes pdf(400, std::byte{'%'});
    CHECK_THROWS_AS(make(pdf, std::nullopt), std::runtime_error);
}

TEST_CASE(
        "Profile picture: the preview is upright, fitted, and says what it was fitted from",
        "[image][profile_picture]") {
    auto wide = save(draw(3000, 1000, [](int x, int) { return halves(3000, x); }).get(), ".jpg");
    image::Source source{std::span<const std::byte>{wide}};
    auto preview = image::profile_picture_preview(source, 1200);
    CHECK(preview.width == 1200);
    CHECK(preview.height == 400);
    CHECK(preview.picture_width == 3000);
    CHECK(preview.picture_height == 1000);
    CHECK_FALSE(preview.animated);
    auto img = decode_jpeg(preview.bytes);
    CHECK(img->Xsize == 1200);

    auto stored = draw(300, 200, [](int, int) { return RED; });
    vips_image_set_int(stored.get(), "orientation", 6);
    auto sideways = save(stored.get(), ".jpg");
    image::Source turned{std::span<const std::byte>{sideways}};
    auto upright = image::profile_picture_preview(turned, 1000);
    CHECK(upright.width == 200);
    CHECK(upright.height == 300);
    CHECK(upright.picture_width == 200);
    CHECK(upright.picture_height == 300);

    auto gif = save(three_colours(80, 60).get(), ".gif");
    image::Source moving{std::span<const std::byte>{gif}};
    auto still = image::profile_picture_preview(moving, 1000);
    CHECK(still.animated);
    CHECK(still.height == 60);
}
