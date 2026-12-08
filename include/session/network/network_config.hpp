#pragma once

#include <chrono>
#include <filesystem>
#include <functional>
#include <limits>
#include <oxen/log.hpp>
#include <span>
#include <string_view>
#include <type_traits>

#include "session/network/network_opt.hpp"
#include "session/types.hpp"

namespace session::network::config {

using namespace std::chrono_literals;
namespace fs = std::filesystem;

struct Config {
  public:
    opt::netid::Target netid = opt::netid::Target::mainnet;
    opt::router::Type router = opt::router::Type::onion_requests;
    opt::transport::Type transport = opt::transport::Type::quic;

    // File server options
    std::optional<std::string> custom_file_server_scheme = std::nullopt;
    std::optional<std::string> custom_file_server_host = std::nullopt;
    std::optional<uint16_t> custom_file_server_port = std::nullopt;
    std::optional<std::string> custom_file_server_pubkey_hex = std::nullopt;
    std::optional<uint64_t> custom_file_server_max_file_size = std::nullopt;
    std::optional<std::string> custom_file_server_srouter_address = std::nullopt;
    std::optional<uint16_t> custom_file_server_srouter_port = std::nullopt;

    // QUIC file server options
    std::optional<std::string> quic_file_server_ed_pubkey;
    std::optional<std::string> quic_file_server_address;
    std::optional<uint16_t> quic_file_server_port;

    // General options
    bool increase_no_file_limit = false;
    uint8_t path_length = 3;
    bool enforce_subnet_diversity = true;
    opt::retry_delay retry_delay = opt::retry_delay(200ms, 5s);
    uint8_t num_nodes_to_check_for_network_offset = 3;
    std::chrono::minutes min_resume_clock_resync_interval = 10min;
    std::chrono::milliseconds min_network_offset = 5s;
    std::shared_ptr<oxen::quic::Loop> disk_loop;

    // Hooks.  The Network takes them from here as it is constructed, before it starts any work of
    // its own, and never changes them afterwards: that is what lets its own thread call them with
    // no synchronisation, and what means the first status change cannot be missed.

    /// See `opt::on_status_changed`.
    std::function<void(ConnectionStatus status)> on_status_changed;

    /// See `opt::on_network_info_changed`.
    std::function<void(std::chrono::milliseconds network_time_offset, int hardfork, int softfork)>
            on_network_info_changed;

    /// Called when a storage server sends us something we did not ask for, on a connection we
    /// already hold -- which is how a swarm subscription delivers messages.  `node` names the swarm
    /// member; `endpoint` and `body` are the pushed request's, unparsed, and `body` is only valid
    /// for the duration of the call.
    ///
    /// Only reachable with a routing mode that gives the storage server a connection to us, which
    /// means `session_router` or `direct`.  Under `onion_requests` the server has nothing to push
    /// down: the connection it can see belongs to the last relay rather than to us, so it would key
    /// the subscription to that relay.  This is not a property of onion routing in general --
    /// `session_router` is onion-routed too, and is the mode this exists for.
    ///
    /// This and the two below are for whatever owns the Network: `Core::make_network` sets all
    /// three, replacing anything put here.
    std::function<void(
            const ed25519_pubkey& node, std::string_view endpoint, std::span<const std::byte> body)>
            on_server_push;

    /// Called once a connection to `node` is usable, including when it comes back after having
    /// been lost.  Per-connection state the far end holds for us -- a subscription -- does not
    /// survive that, so this is where it has to be established again.
    std::function<void(const ed25519_pubkey& node)> on_connection_established;

    /// Called when a connection to `node` is gone, for any reason.  A subscription held on it is
    /// gone too, and the far end will not say so: it simply stops pushing.
    std::function<void(const ed25519_pubkey& node)> on_connection_lost;

    /// Has the application's two hooks, where set, hand each call to `deliver` as a job rather
    /// than running it where the network raises it, so that an owner can run them on a thread of
    /// its choosing.
    void deliver_app_hooks_through(std::function<void(std::function<void()>)> deliver);

    // Netid Options
    std::vector<service_node> seed_nodes;

    // Snode Pool Options
    std::optional<fs::path> cache_directory;
    std::optional<fs::path> fallback_snode_pool_path;
    std::chrono::minutes cache_expiration = 2h;
    std::chrono::milliseconds cache_min_lifetime = 2s;
    size_t cache_min_size = 12;
    size_t cache_min_swarm_size = 3;
    uint8_t cache_num_nodes_to_use_for_refresh = 3;
    uint8_t cache_min_num_refresh_presence_to_include_node = 2;
    uint8_t cache_node_strike_threshold = 3;

    // Onion Request Router Options
    uint8_t onionreq_path_strike_threshold = 3;
    uint8_t onionreq_path_build_retry_limit = 10;
    std::unordered_map<PathCategory, uint8_t> onionreq_min_path_counts = {
            {PathCategory::standard, 2}, {PathCategory::file, 2}};
    bool onionreq_single_path_mode = false;
    bool onionreq_disable_pre_build_paths = false;
    std::chrono::minutes onionreq_path_rotation_frequency{10min};
    std::chrono::days onionreq_edge_node_cache_duration = std::chrono::days{10};

    // Quic Transport Options

    /// How long a QUIC handshake straight out to a node's own address gets: the guard node of an
    /// onion request, a direct-mode destination, a connectivity check.  One internet round trip and
    /// a little slack.
    std::chrono::milliseconds quic_handshake_timeout{5s};

    /// How long a QUIC handshake gets when its packets go through a Session Router tunnel.
    ///
    /// A separate figure because it measures something else entirely: the connection is nominally
    /// to ::1, but every packet of it crosses the whole tunnel, so the budget has to cover a
    /// multi-hop round trip rather than a direct one.  That it currently sits at a value other
    /// constants here also happen to use means nothing -- move either one on its own merits.
    std::chrono::milliseconds quic_tunnel_handshake_timeout{10s};

    std::chrono::seconds quic_keep_alive{10s};
    std::optional<size_t> quic_max_udp_payload;
    std::optional<opt::quic_congestion_control> quic_congestion_control;

    template <typename... Opt>
        requires(sizeof...(Opt) > 0 && (opt::is_option<std::decay_t<Opt>> && ...))
    Config(Opt&&... opts) {
        // parse all options
        ((void)handle_config_opt(std::forward<Opt>(opts)), ...);
        _init();
    }
    explicit Config(const std::vector<opt::any>& opts);

    Config() = default;

  private:
    void _init();

    void handle_config_opt(opt::netid netid);
    void handle_config_opt(opt::router router);
    void handle_config_opt(opt::transport transport);

    // File server options
    void handle_config_opt(opt::file_server_scheme fss);
    void handle_config_opt(opt::file_server_host fsh);
    void handle_config_opt(opt::file_server_port fsp);
    void handle_config_opt(opt::file_server_pubkey_hex fsph);
    void handle_config_opt(opt::file_server_max_file_size fsmfs);
    void handle_config_opt(opt::file_server_srouter fssr);

    // General options
    void handle_config_opt(opt::increase_no_file_limit infl);
    void handle_config_opt(opt::path_length pl);
    void handle_config_opt(opt::disable_subnet_diversity dsd);
    void handle_config_opt(opt::retry_delay rd);
    void handle_config_opt(opt::num_nodes_to_check_for_network_offset nncno);
    void handle_config_opt(opt::min_resume_clock_resync_interval mrcri);
    void handle_config_opt(opt::min_network_offset mno);
    void handle_config_opt(opt::disk_loop dl);

    // Hooks
    void handle_config_opt(opt::on_status_changed osc);
    void handle_config_opt(opt::on_network_info_changed onic);

    // Snode pool options
    void handle_config_opt(opt::cache_directory dir);
    void handle_config_opt(opt::fallback_snode_pool_path fspp);
    void handle_config_opt(opt::cache_expiration ce);
    void handle_config_opt(opt::cache_min_lifetime mcl);
    void handle_config_opt(opt::cache_min_size mcs);
    void handle_config_opt(opt::cache_min_swarm_size mss);
    void handle_config_opt(opt::cache_num_nodes_to_use_for_refresh nnr);
    void handle_config_opt(opt::cache_min_num_refresh_presence_to_include_node mnrp);
    void handle_config_opt(opt::cache_node_strike_threshold nst);

    // QUIC file server options
    void handle_config_opt(opt::quic_file_server_ed_pubkey qfep);
    void handle_config_opt(opt::quic_file_server_address qfa);
    void handle_config_opt(opt::quic_file_server_port qfp);

    // Quic transport options
    void handle_config_opt(opt::quic_handshake_timeout qht);
    void handle_config_opt(opt::quic_tunnel_handshake_timeout qtht);
    void handle_config_opt(opt::quic_keep_alive qka);
    void handle_config_opt(opt::quic_max_udp_payload qmup);
    void handle_config_opt(opt::quic_congestion_control qcc);

    // Onion request router options
    void handle_config_opt(opt::onionreq_path_strike_threshold pst);
    void handle_config_opt(opt::onionreq_path_build_retry_limit pbrl);
    void handle_config_opt(opt::onionreq_min_path_count mpc);
    void handle_config_opt(opt::onionreq_single_path_mode spm);
    void handle_config_opt(opt::onionreq_disable_pre_build_paths dpbp);
    void handle_config_opt(opt::onionreq_path_rotation_frequency prf);
    void handle_config_opt(opt::onionreq_edge_node_cache_duration encd);

    template <typename Opt>
    void handle_config_opt(std::optional<Opt>&& o) {
        if (o)
            handle_config_opt(*std::move(o));
    }
    template <typename Opt>
    void handle_config_opt(const std::optional<Opt>& o) {
        if (o)
            handle_config_opt(*o);
    }
};

}  // namespace session::network::config
