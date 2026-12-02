#include "session/network/backends/session_open_group_server.hpp"

#include <fmt/ranges.h>
#include <oxenc/base64.h>

#include <oxen/log.hpp>
#include <oxen/log/format.hpp>

#include "session/network/backends/backend_util.hpp"

using namespace oxen;
using namespace std::literals;
using namespace oxen::log::literals;

namespace session::network::open_group_server {

constexpr std::string_view ENDPOINT_ROOM = "room/{}";
constexpr std::string_view ENDPOINT_FILE = "room/{}/file/{}";

// Some clients (e.g. older Android versions) generate community file download urls without the
// room segment (`{base_url}/file/{file_id}`). We accept these as a fallback so their attachments
// remain downloadable.
constexpr std::string_view LEGACY_ENDPOINT_FILE = "file/{}";

std::optional<DownloadInfo> parse_download_url(std::string_view url) {
    // Expected format: {base_url}/room/{room}/file/{file_id}(?:#d)
    // Examples:
    //   https://example.com/room/test/file/123
    //   https://example.com/room/test/file/123#d
    // Legacy fallback (no room, e.g. from older Android clients): {base_url}/file/{file_id}
    //   https://example.com/file/123
    DownloadInfo info{};

    int64_t file_id;

    auto match = backends::match_endpoint(ENDPOINT_FILE, url);

    if (match && !match->base.empty() && match->captures.size() == 2) {
        info.room = std::string{match->captures[0]};

        if (!quic::parse_int(match->captures[1], file_id))
            return std::nullopt;
    } else {
        // Fall back to the legacy room-less endpoint. The room can't be recovered from such a url
        // so it's left empty for the caller to populate from context (the conversation the
        // attachment belongs to).
        match = backends::match_endpoint(LEGACY_ENDPOINT_FILE, url);

        if (!match || match->base.empty() || match->captures.size() != 1)
            return std::nullopt;

        if (!quic::parse_int(match->captures[0], file_id))
            return std::nullopt;
    }

    info.file_id = file_id;
    info.base_url = match->base;
    info.wants_stream_decryption = false;

    // Parse fragments if present (d)
    auto fragment_pos = url.find('#');
    if (fragment_pos == std::string_view::npos)
        return info;

    auto fragments = url.substr(fragment_pos + 1);

    for (auto fragment : split(fragments, "&", true)) {
        if (fragment == backends::FRAGMENT_STREAM_ENCRYPTION)
            info.wants_stream_decryption = true;
        // else ignore (unknown or invalid fragment)
    }

    return info;
}

std::string generate_download_url(uint64_t file_id, const config::OpenGroupServer& config) {
    auto buf =
            fmt::format("{}/{}", config.base_url, fmt::format(ENDPOINT_FILE, config.room, file_id));

    if (config.use_stream_encryption)
        buf += fmt::format("#{}", backends::FRAGMENT_STREAM_ENCRYPTION);

    return buf;
}

}  // namespace session::network::open_group_server
