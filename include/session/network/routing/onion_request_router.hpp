#pragma once

#include <atomic>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "session/network/backends/session_file_server.hpp"
#include "session/network/request_queue.hpp"
#include "session/network/routing/network_router.hpp"
#include "session/network/snode_pool.hpp"

namespace session::network {

namespace config {
    struct OnionRequestRouter {
        FileServer file_server_config;
        std::optional<std::filesystem::path> cache_directory;
        std::chrono::days edge_node_cache_duration;

        opt::netid::Target netid;
        std::vector<service_node> seed_nodes;

        network::opt::retry_delay retry_delay;

        uint8_t path_length;
        uint8_t path_strike_threshold;
        uint8_t path_build_retry_limit;
        std::chrono::minutes path_rotation_frequency;
        uint8_t node_strike_threshold;
        bool disable_pre_build_paths;
        bool single_path_mode;
        std::unordered_map<PathCategory, uint8_t> min_path_counts;
    };
}  // namespace config

struct cached_edge_node {
    service_node node;
    std::chrono::system_clock::time_point first_connected_at;

    template <typename OutputIt>
    void to_disk(OutputIt out) const {
        auto timestamp = std::chrono::duration_cast<std::chrono::seconds>(
                                 first_connected_at.time_since_epoch())
                                 .count();

        fmt::format_to(
                out,
                "{}|{}|{}|{}|{}.{}.{}|{}|{}\n",
                node.remote_pubkey.hex(),
                node.host(),
                node.https_port,
                node.omq_port,
                node.storage_server_version[0],
                node.storage_server_version[1],
                node.storage_server_version[2],
                node.swarm_id,
                timestamp);
    }

    static cached_edge_node from_disk(std::string_view str);
};

namespace cached_edge_node_disk_format {
    constexpr size_t TIMESTAMP = 10;  // unix timestamp

    constexpr size_t MAX_LINE_SIZE = service_node_disk_format::MAX_LINE_SIZE + TIMESTAMP;
}  // namespace cached_edge_node_disk_format

struct OnionPath {
    std::string id;
    std::vector<service_node> nodes;
    std::chrono::system_clock::time_point created_at;
    std::chrono::system_clock::time_point edge_first_connected_at;

    size_t active_requests = 0;
    uint16_t strike_count = 0;
    bool rotation_in_progress = false;

    /// What has gone along this path, for `get_open_paths`.  The path's own rather than a
    /// destination's, since an onion path carries requests to every destination: a replacement
    /// starts again from zero.
    uint64_t requests_sent = 0;
    uint64_t proxied_requests_sent = 0;
    std::optional<std::chrono::steady_clock::time_point> last_request_at;

    /// How its requests' round trips have gone: the router sends no pings, so these stand in for
    /// them.  A round trip includes the destination's own time to answer.  There is no jitter:
    /// consecutive requests differ in kind, size and destination, so the difference between their
    /// round trips is mostly that, not the network.
    std::chrono::milliseconds mean_round_trip{0};
    int responses = 0;
    int timeouts = 0;

    /// Folds in one request's outcome: answered after `round_trip`, or timed out.
    void record_round_trip(std::optional<std::chrono::steady_clock::duration> round_trip);

    std::string to_string() const;
};

struct PendingRotation {
    std::string old_path_id;
    PathCategory category;
    OnionPath new_path;
};

inline PathCategory to_path_category(RequestCategory category) {
    switch (category) {
        case RequestCategory::standard: return PathCategory::standard;
        case RequestCategory::standard_small: return PathCategory::standard;
        case RequestCategory::file: return PathCategory::file;
        case RequestCategory::file_small: return PathCategory::file;
        // Nothing to distinguish here: the stream a config would get is a Session Router notion,
        // and an onion path carries it like any other standard request.
        case RequestCategory::config: return PathCategory::standard;
    }
    return PathCategory::standard;  // Should not be reached
}

/// Runs on loops it does not own; its owner outlives it.  Its own jobs capture `this` bare -- see
/// _jq -- while callbacks handed to the transport or the snode pool, which outlive this router,
/// keep a weak guard.
class OnionRequestRouter : public IRouter, public std::enable_shared_from_this<OnionRequestRouter> {
  private:
    friend class TestOnionRequestRouter;

    bool _ready = false;
    bool _suspended = false;
    config::OnionRequestRouter _config;
    oxen::quic::Loop& _loop;
    // Only ever given jobs that capture what they need by value, so it needs no queue of its own.
    oxen::quic::Loop& _disk_loop;
    std::weak_ptr<SnodePool> _snode_pool;
    std::weak_ptr<ITransport> _transport;

    std::vector<cached_edge_node> _cached_edge_nodes;
    std::unordered_map<PathCategory, std::vector<OnionPath>> _paths;
    std::unordered_map<PathCategory, std::vector<OnionPath>> _paths_pending_drop;
    std::unordered_map<PathCategory, std::shared_ptr<detail::RequestQueue>> _request_queues;
    std::unordered_map<std::string, std::pair<UploadRequest, std::thread>> _active_uploads;
    std::unordered_map<std::string, DownloadRequest> _active_downloads;

    oxen::quic::event_ptr _path_rotation_timer;
    std::unordered_map<PathCategory, int> _in_progress_path_builds;
    std::unordered_map<std::string, int> _path_build_retries;
    std::unordered_map<
            std::string,
            std::pair<
                    std::vector<service_node>,
                    std::optional<std::chrono::system_clock::time_point>>>
            _pending_paths;
    std::multimap<std::chrono::steady_clock::time_point, std::pair<std::string, PathCategory>>
            _path_rotation_schedule;
    std::unordered_map<std::string, PendingRotation> _pending_rotation_paths;

    // Disk I/O
    std::filesystem::path _edge_node_cache_file_path;

    /// This router's own jobs, rather than the loop's shared queue, so that ~OnionRequestRouter can
    /// take them away from the loop before anything is torn down: `stop()` waits out whatever is
    /// running and cancels the rest.  That is what lets the jobs capture `this` bare.
    ///
    /// Declared last so that it is also the first member destroyed.
    oxen::quic::JobQueue _jq{_loop};

  public:
    /// Builds a router and starts its setup.
    ///
    /// Setup cannot start in the constructor.  It hands the snode pool a callback guarded by
    /// `weak_from_this()`, which is empty until a shared_ptr owns the router, and
    /// `Loop::make_shared` wraps the router only after the constructor returns.  Setup started
    /// there runs on the loop thread and can capture the guard first; the callback then has
    /// nothing to lock, `_finish_setup` never runs, and every request waits until it times out.
    static std::shared_ptr<OnionRequestRouter> make(
            config::OnionRequestRouter config,
            oxen::quic::Loop& loop,
            oxen::quic::Loop& disk_loop,
            std::weak_ptr<SnodePool> snode_pool,
            std::weak_ptr<ITransport> transport);

    /// Public only for `Loop::make_shared`: use `make()`.  A router constructed directly never sets
    /// up, which the unit tests rely on when they hand it paths themselves.
    OnionRequestRouter(
            config::OnionRequestRouter config,
            oxen::quic::Loop& loop,
            oxen::quic::Loop& disk_loop,
            std::weak_ptr<SnodePool> snode_pool,
            std::weak_ptr<ITransport> transport);
    ~OnionRequestRouter() override;

    void suspend() override;
    void resume(bool automatically_reconnect = true) override;
    void close_connections() override;
    void clear_cache() override;

    ConnectionStatus get_status() const override { return _status.load(); };
    std::optional<PathInfo> get_path_to(const service_node& node) override;
    std::vector<OpenPath> get_open_paths() override;
    std::vector<service_node> get_all_used_nodes() override;
    void send_request(Request request, network_response_callback_t callback) override;
    void upload(UploadRequest request) override;  // deprecated: use upload_file()
    void upload_file(FileUploadRequest request, std::span<const std::byte> seed) override;
    void download(DownloadRequest request) override;

  private:
    std::atomic<ConnectionStatus> _status{ConnectionStatus::unknown};

    // Disk I/O functions
    void _load_from_disk();
    static void _clear_disk_cache(const std::filesystem::path& file_path);
    static void _perform_edge_node_write(
            const std::filesystem::path& file_path, std::span<const cached_edge_node> edge_nodes);

    // All of the below functions should only be called from within `_loop`
    // Starts setup; `make()` calls it once a shared_ptr owns this.
    void _start_setup();
    void _finish_setup();
    void _pre_build_paths_if_needed();
    void _drop_struck_cached_edge_nodes();
    void _close_connections();
    void _update_status();
    void _send_request_internal(Request request, network_response_callback_t callback);
    void _upload_internal(UploadRequest request);
    void _cleanup_upload(const std::string& upload_id);

    // Dispatches a pre-built file server upload request to the loop thread.  Called from a
    // background thread after data accumulation.  `is_cancelled` is checked before sending
    // and on completion; `on_result` receives the parsed file_metadata or error.
    void _dispatch_upload(
            std::string upload_id,
            Request request,
            std::function<bool()> is_cancelled,
            std::function<void(std::variant<file_metadata, int16_t>, bool)> on_result);
    void _download_internal(DownloadRequest request);

    void _build_path(
            PathCategory category,
            std::optional<std::string> initiating_req_id,
            const std::vector<service_node>& nodes_to_exclude,
            std::optional<std::string> original_path_id = std::nullopt,
            std::optional<service_node> specific_edge_node = std::nullopt,
            std::optional<std::chrono::system_clock::time_point> edge_node_first_connection_at =
                    std::nullopt);
    void _on_edge_connectivity_response(
            const std::string& path_id,
            PathCategory category,
            std::optional<std::string> initiating_req_id,
            bool success,
            std::optional<uint64_t> error_code);

    OnionPath* _find_valid_path(const Request& request);

    // The path a request with these properties would go down, without needing a request to ask.
    // `target_node` is not merely informational: a path containing the destination is skipped, so
    // the answer genuinely depends on where the request is going.
    OnionPath* _find_valid_path(
            const service_node* target_node,
            RequestCategory category,
            std::optional<uint8_t> desired_path_index,
            std::string_view request_id);

    void _send_on_path(OnionPath& path, Request request, network_response_callback_t callback);
    void _handle_transport_response(
            std::string path_id,
            Request original_request,
            bool success,
            bool timeout,
            int16_t status_code,
            std::vector<std::pair<std::string, std::string>> headers,
            std::optional<std::string> decrypted_body,
            network_response_callback_t callback);

    void _decrement_and_cleanup_path(const std::string& path_id, PathCategory category);
    /// The live path `path_id`, or one retiring with requests still on it; null once it is gone.
    OnionPath* _path_by_id(const std::string& path_id, PathCategory category);
    void _handle_path_failure(
            const std::string& path_id,
            const PathCategory& category,
            const std::unordered_set<ed25519_pubkey>& already_penalized_nodes);
    void _try_repair_path(
            const std::string& path_id,
            const PathCategory& category,
            const ed25519_pubkey& bad_node_pubkey);

    void _schedule_path_rotation(
            const std::string& path_id,
            PathCategory category,
            std::chrono::steady_clock::time_point rotate_at);
    void _check_path_rotations(std::optional<std::chrono::steady_clock::time_point> now);
    void _update_rotation_timer();
    void _rotate_path(const std::string& path_id, PathCategory category);
    void _on_rotation_verification_response(
            const std::string& new_path_id,
            bool success,
            bool timeout,
            int16_t status_code,
            std::chrono::steady_clock::time_point rotate_at);
};

}  // namespace session::network
