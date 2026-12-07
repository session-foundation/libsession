#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

#include "probe.hpp"
#include "source.hpp"

namespace session::image {

/// The edge of the square a profile picture is made at.  A smaller square is not enlarged.
inline constexpr uint32_t profile_picture_edge = 600;

/// The most a profile picture may take, in bytes before encryption: what the other clients refuse
/// beyond.
inline constexpr size_t max_profile_picture_size = 5'000'000;

/// The WebP qualities tried, in order, until the picture fits `max_profile_picture_size`.  Only a
/// long animation needs more than the first.
inline constexpr std::array<int, 4> profile_picture_qualities{80, 70, 60, 50};

/// A square part of a picture, in pixels of the picture as displayed (`Info::width` and `height`,
/// after orientation): what a crop screen showing the upright picture chose.
struct Square {
    uint32_t x = 0;
    uint32_t y = 0;
    uint32_t size = 0;
};

/// What `profile_picture` can do with a picture, from its header alone.
enum class ProfilePictureVerdict {
    /// Make it.
    encode,
    /// Not decode it at all: a format this build does not read (HEIC off Apple, say).
    cannot_decode,
    /// Decode it only past the decode limits `thumbnail` keeps to.
    too_large,
};

/// API: image/profile_picture_animated
///
/// Whether `profile_picture` keeps the picture `probe` described as `info` moving when asked to: an
/// animation libvips decodes every frame of.  An animated PNG is not one (`Info::first_frame_only`)
/// and is made as a still from its first frame.
bool profile_picture_animated(const Info& info);

/// API: image/profile_picture_verdict
///
/// What `profile_picture` would do with the picture `probe` described as `info`, with
/// `keep_animation` as it would be passed.  Cheap enough to ask while a user is choosing a file.
ProfilePictureVerdict profile_picture_verdict(const Info& info, bool keep_animation);

/// A profile picture made from a picture.
struct ProfilePicture {
    /// A WebP, `edge` square, with no metadata at all.
    std::vector<std::byte> bytes;
    uint32_t edge;
    /// 1 for a still.
    uint32_t frames;
};

/// API: image/profile_picture
///
/// The `crop` square of the picture in `source`, made into a profile picture as the other clients
/// make one: scaled to `profile_picture_edge` square (never enlarged), orientation applied,
/// converted to sRGB, and encoded as a lossy WebP from its pixels, so that nothing of the original
/// file but its picture survives.  Without `crop`, the largest square at the centre.
///
/// An animation keeps every frame and its delays when `keep_animation` and
/// `profile_picture_animated` both say so; otherwise its first frame is made into a still.
///
/// Each of `profile_picture_qualities` is tried in turn until the result is at most
/// `max_profile_picture_size`.  The same input gives the same bytes from the same build.
///
/// Returns nullopt when it does not fit at any of them.  Throws std::invalid_argument for a `crop`
/// that is empty or not inside the picture, and std::runtime_error for a picture
/// `profile_picture_verdict` does not say to encode, and for one that fails to decode or encode.
std::optional<ProfilePicture> profile_picture(
        Source& source, std::optional<Square> crop, bool keep_animation);

/// What a crop screen shows while the user chooses the square.
struct ProfilePicturePreview {
    /// A still of the first frame, upright, fitted inside the edge asked for and never enlarged: a
    /// JPEG, or a WebP when it has transparency.
    std::vector<std::byte> bytes;
    uint32_t width;
    uint32_t height;
    /// The picture's own size as displayed, which `Square` is measured in: the preview's pixels
    /// scaled by `picture_width / width`.
    uint32_t picture_width;
    uint32_t picture_height;
    /// Whether `profile_picture` would keep it moving: `profile_picture_animated`.
    bool animated;
};

/// API: image/profile_picture_preview
///
/// The picture in `source` as a crop screen shows it, fitted inside `edge` x `edge`, where `edge`
/// is clamped to [`min_rendition_edge`, `max_rendition_edge`].  Every platform draws the same
/// image, whatever the format, which is what lets `profile_picture` take a square measured on it.
///
/// Throws std::runtime_error, as `profile_picture` does, for a picture it would not make.
ProfilePicturePreview profile_picture_preview(Source& source, uint32_t edge);

}  // namespace session::image
