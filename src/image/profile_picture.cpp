#include "session/image/profile_picture.hpp"

#include <vips/vips.h>

#include <algorithm>
#include <stdexcept>

#include "jpeg_encode.hpp"
#include "session/image/rendition.hpp"
#include "session/image/thumbnail.hpp"
#include "source_internal.hpp"
#include "thumbnail_internal.hpp"
#include "vips_internal.hpp"

namespace session::image {

namespace {

    // The decode limits are checked against the whole picture at its own size, which is the most
    // any square of it can need decoded: a small square of a large picture is scaled up to the
    // edge from far more of the picture than a large one.
    uint32_t longest_edge(const Info& info) {
        return std::max(info.width, info.height);
    }

    // The same square of every frame, stacked again as libvips holds an animation.  The frame
    // delays and loop count ride on the image's metadata, which the extracts and the join keep from
    // the first input; the page height is the one thing to set anew.
    detail::image_ptr extract_square(
            VipsImage* img, int left, int top, int side, int frames, int page_height) {
        VipsImage* out = nullptr;
        if (frames <= 1) {
            if (vips_extract_area(img, &out, left, top, side, side, nullptr))
                detail::throw_vips_error("profile picture: cropping failed");
            return detail::image_ptr{out};
        }

        std::vector<detail::image_ptr> pages;
        std::vector<VipsImage*> raw;
        pages.reserve(frames);
        raw.reserve(frames);
        for (int i = 0; i < frames; i++) {
            if (vips_extract_area(img, &out, left, top + i * page_height, side, side, nullptr))
                detail::throw_vips_error("profile picture: cropping a frame failed");
            raw.push_back(out);
            pages.emplace_back(out);
        }
        if (vips_arrayjoin(raw.data(), &out, frames, "across", 1, nullptr))
            detail::throw_vips_error("profile picture: joining the frames failed");
        detail::image_ptr joined{out};
        if (vips_copy(joined.get(), &out, nullptr))
            detail::throw_vips_error("profile picture: copying the frames failed");
        detail::image_ptr result{out};
        vips_image_set_int(result.get(), VIPS_META_PAGE_HEIGHT, side);
        return result;
    }

}  // namespace

bool profile_picture_animated(const Info& info) {
    return info.animated() && !info.first_frame_only();
}

ProfilePictureVerdict profile_picture_verdict(const Info& info, bool keep_animation) {
    if (!info.decodable)
        return ProfilePictureVerdict::cannot_decode;
    bool all_frames = keep_animation && profile_picture_animated(info);
    if (!detail::acceptable(info, longest_edge(info), /*crop=*/false) ||
        !info.within_pixel_limits(all_frames))
        return ProfilePictureVerdict::too_large;
    return ProfilePictureVerdict::encode;
}

std::optional<ProfilePicture> profile_picture(
        Source& source, std::optional<Square> crop, bool keep_animation) {
    auto info = probe(source);
    if (!info || profile_picture_verdict(*info, keep_animation) != ProfilePictureVerdict::encode)
        throw std::runtime_error{"profile picture: not a picture this build can make one from"};

    const uint64_t width = info->width, height = info->height;
    Square sq;
    if (crop) {
        sq = *crop;
        if (sq.size == 0 || uint64_t{sq.x} + sq.size > width || uint64_t{sq.y} + sq.size > height)
            throw std::invalid_argument{"profile picture: the square is not inside the picture"};
    } else {
        sq.size = static_cast<uint32_t>(std::min(width, height));
        sq.x = static_cast<uint32_t>((width - sq.size) / 2);
        sq.y = static_cast<uint32_t>((height - sq.size) / 2);
    }

    const bool animated = keep_animation && profile_picture_animated(*info);
    const uint64_t edge = std::min<uint64_t>(profile_picture_edge, sq.size);
    // The whole picture at the scale that makes the square `edge`, rounded up so that the square
    // is short of it only when the decoder rounds down; then that square of it.  Scaling the whole
    // rather than cutting first lets the decoder shrink on load, so a 50 MP photo is never decoded
    // at full size for a 600 px square of most of it.
    auto box_width =
            static_cast<uint32_t>(std::max<uint64_t>(1, (width * edge + sq.size - 1) / sq.size));
    auto box_height =
            static_cast<uint32_t>(std::max<uint64_t>(1, (height * edge + sq.size - 1) / sq.size));

    try {
        // A fresh pipeline for each quality: libvips decodes lazily, and a second encode of the
        // same image would read its source again from where the first one left it.
        for (int quality : profile_picture_qualities) {
            auto img =
                    detail::scaled(source, *info, box_width, box_height, /*crop=*/false, animated);
            int frames = animated ? vips_image_get_n_pages(img.get()) : 1;
            int page_height = animated ? vips_image_get_page_height(img.get()) : img->Ysize;
            const int scaled_width = img->Xsize;

            auto left = static_cast<int>(uint64_t{sq.x} * scaled_width / width);
            auto top = static_cast<int>(uint64_t{sq.y} * page_height / height);
            int side = std::min({static_cast<int>(edge), scaled_width - left, page_height - top});
            if (side <= 0)
                throw std::runtime_error{"profile picture: the square scaled to nothing"};

            auto square = extract_square(img.get(), left, top, side, frames, page_height);
            auto bytes = detail::encode_webp(square.get(), quality);
            // A loader can take a read failure for a truncated file and return what it decoded,
            // only warning; the source still holds the failure.
            detail::source_access::rethrow_error(source);
            if (bytes.size() <= max_profile_picture_size)
                return ProfilePicture{
                        std::move(bytes),
                        static_cast<uint32_t>(side),
                        static_cast<uint32_t>(frames)};
        }
        return std::nullopt;
    } catch (...) {
        detail::source_access::rethrow_error(source);
        throw;
    }
}

ProfilePicturePreview profile_picture_preview(Source& source, uint32_t edge) {
    auto info = probe(source);
    if (!info ||
        profile_picture_verdict(*info, /*keep_animation=*/false) != ProfilePictureVerdict::encode)
        throw std::runtime_error{"profile picture: not a picture this build can make one from"};

    edge = std::clamp(edge, min_rendition_edge, max_rendition_edge);
    uint32_t box = std::min(edge, longest_edge(*info));
    try {
        auto img = detail::scaled(source, *info, box, box, /*crop=*/false);
        ProfilePicturePreview out;
        out.width = static_cast<uint32_t>(img->Xsize);
        out.height = static_cast<uint32_t>(img->Ysize);
        out.picture_width = info->width;
        out.picture_height = info->height;
        out.animated = profile_picture_animated(*info);
        out.bytes = vips_image_hasalpha(img.get())
                          ? detail::encode_webp(img.get(), thumbnail_quality)
                          : detail::encode_jpeg(img.get(), thumbnail_quality);
        detail::source_access::rethrow_error(source);
        return out;
    } catch (...) {
        detail::source_access::rethrow_error(source);
        throw;
    }
}

}  // namespace session::image
