#include "session/network/network_config.hpp"

#include <oxen/log.hpp>
#include <oxen/log/format.hpp>
#include <variant>

using namespace oxen;
using namespace oxen::log::literals;

namespace session::network::config {

inline auto cat = oxen::log::Cat("network");

Config::Config(const std::vector<opt::any>& opts) {
    for (const auto& o : opts)
        std::visit([this](const auto& option) { handle_config_opt(option); }, o);
    _init();
}

void Config::_init() {
    log::debug(cat, "Network config created successfully");
}

void Config::handle_config_opt(opt::netid netid_) {
    netid = netid_.target;
    seed_nodes = std::move(netid_.seed_nodes);

    switch (netid_.target) {
        case opt::netid::Target::mainnet:
            log::debug(
                    cat, "Network config set to mainnet with {} seed node(s)", seed_nodes.size());
            break;
        case opt::netid::Target::testnet:
            log::debug(
                    cat, "Network config set to testnet with {} seed node(s)", seed_nodes.size());
            break;

        case opt::netid::Target::devnet:
            log::debug(cat, "Network config set to devnet with {} seed node(s)", seed_nodes.size());
            break;
    }
}

void Config::handle_config_opt(opt::router router_) {
    router = router_.type;

    switch (router_.type) {
        case opt::router::Type::onion_requests:
            log::debug(cat, "Network config set to route requests using Onion Requests");
            break;

        case opt::router::Type::session_router:
            log::debug(cat, "Network config set to route requests using Session Router");
            break;

        case opt::router::Type::direct:
            log::debug(cat, "Network config set to route requests directly");
            break;
    }
}

void Config::handle_config_opt(opt::transport transport_) {
    transport = transport_.type;

    switch (transport_.type) {
        case opt::transport::Type::quic:
            log::debug(cat, "Network config set to transport requests via QUIC");
            break;
    }
}

// MARK: File server options

void Config::handle_config_opt(opt::file_server_scheme fss) {
    custom_file_server_scheme = fss.scheme;
    log::debug(cat, "Network config custom file server scheme set to {}", fss.scheme);
}

void Config::handle_config_opt(opt::file_server_host fsh) {
    custom_file_server_host = fsh.host;
    log::debug(cat, "Network config custom file server host set to {}", fsh.host);
}

void Config::handle_config_opt(opt::file_server_port fsp) {
    custom_file_server_port = fsp.port;
    log::debug(cat, "Network config custom file server port set to {}", fsp.port);
}

void Config::handle_config_opt(opt::file_server_pubkey_hex fsph) {
    custom_file_server_pubkey_hex = fsph.pubkey_hex;
    log::debug(cat, "Network config custom file server pubkey set to {}", fsph.pubkey_hex);
}

void Config::handle_config_opt(opt::file_server_max_file_size fsmfs) {
    custom_file_server_max_file_size = fsmfs.max_file_size;
    log::debug(
            cat, "Network config custom file server max file size set to {}", fsmfs.max_file_size);
}

void Config::handle_config_opt(opt::file_server_srouter fssr) {
    custom_file_server_srouter_address = fssr.address;
    custom_file_server_srouter_port = fssr.port;
    log::debug(
            cat,
            "Network config custom file server session router endpoint set to {}:{}",
            fssr.address,
            fssr.port ? "{}"_format(*fssr.port) : "<default>");
}

// MARK: QUIC file server options

void Config::handle_config_opt(opt::quic_file_server_ed_pubkey qfep) {
    quic_file_server_ed_pubkey = std::move(qfep.pubkey_hex);
    log::debug(cat, "Network config QUIC file server Ed25519 pubkey set");
}

void Config::handle_config_opt(opt::quic_file_server_address qfa) {
    quic_file_server_address = std::move(qfa.address);
    log::debug(cat, "Network config QUIC file server address set to {}", *quic_file_server_address);
}

void Config::handle_config_opt(opt::quic_file_server_port qfp) {
    quic_file_server_port = qfp.port;
    log::debug(cat, "Network config QUIC file server port set to {}", qfp.port);
}

// MARK: General options

void Config::handle_config_opt(opt::increase_no_file_limit) {
    increase_no_file_limit = true;
    log::debug(cat, "Network config will attempt to increase the NOFILE limit");
}

void Config::handle_config_opt(opt::path_length pl) {
    path_length = pl.length;
    log::debug(cat, "Network config path length set to {}", pl.length);
}

void Config::handle_config_opt(opt::disable_subnet_diversity) {
    enforce_subnet_diversity = false;
    log::debug(cat, "Network config disabled subnet diversity");
}

void Config::handle_config_opt(opt::retry_delay rd) {
    retry_delay = std::move(rd);
    log::debug(
            cat,
            "Network config retry delay set to min: {}ms, max: {}ms",
            retry_delay.base_delay.count(),
            retry_delay.max_delay.count());
}

void Config::handle_config_opt(opt::num_nodes_to_check_for_network_offset nncno) {
    num_nodes_to_check_for_network_offset = nncno.count;
    log::debug(
            cat,
            "Network config number of nodes to be used for calculating median network offset set "
            "to {}",
            nncno.count);
}

void Config::handle_config_opt(opt::min_resume_clock_resync_interval mrcri) {
    min_resume_clock_resync_interval = mrcri.duration;
    log::debug(
            cat,
            "Network config minimum interval between clock resyncs after resuming set to {}min",
            mrcri.duration.count());
}

void Config::handle_config_opt(opt::min_network_offset mno) {
    min_network_offset = mno.duration;
    log::debug(
            cat, "Network config minimum applied network offset set to {}ms", mno.duration.count());
}

void Config::handle_config_opt(opt::disk_loop dl) {
    disk_loop = std::move(dl.loop);
}

void Config::handle_config_opt(opt::on_status_changed osc) {
    on_status_changed = std::move(osc.callback);
}

void Config::handle_config_opt(opt::on_network_info_changed onic) {
    on_network_info_changed = std::move(onic.callback);
}

void Config::deliver_app_hooks_through(std::function<void(std::function<void()>)> deliver) {
    if (on_status_changed)
        on_status_changed = [deliver, f = std::move(on_status_changed)](ConnectionStatus status) {
            deliver([f, status] { f(status); });
        };
    if (on_network_info_changed)
        on_network_info_changed =
                [deliver, f = std::move(on_network_info_changed)](
                        std::chrono::milliseconds offset, int hardfork, int softfork) {
                    deliver([f, offset, hardfork, softfork] { f(offset, hardfork, softfork); });
                };
}

// MARK: Snode Pool Options

void Config::handle_config_opt(opt::cache_directory dir) {
    cache_directory = std::move(dir.path);

    if (cache_directory)
        log::debug(cat, "Network config using cache dir {}", cache_directory->string());
}

void Config::handle_config_opt(opt::fallback_snode_pool_path fspp) {
    fallback_snode_pool_path = std::move(fspp.path);

    if (fallback_snode_pool_path)
        log::debug(
                cat,
                "Network config using fallback snode pool path {}",
                fallback_snode_pool_path->string());
}

void Config::handle_config_opt(opt::cache_expiration ce) {
    cache_expiration = ce.duration;
    log::debug(
            cat,
            "Network config snode pool cache expiration set to {} minutes",
            ce.duration.count());
}

void Config::handle_config_opt(opt::cache_min_lifetime mcl) {
    cache_min_lifetime = mcl.duration;
    log::debug(
            cat,
            "Network config snode pool minimum cache lifetime set to {}ms",
            mcl.duration.count());
}

void Config::handle_config_opt(opt::cache_min_size mcs) {
    cache_min_size = mcs.size;
    log::debug(cat, "Network config min snode pool cache size set to {}", mcs.size);
}

void Config::handle_config_opt(opt::cache_min_swarm_size mss) {
    cache_min_swarm_size = mss.size;
    log::debug(cat, "Network config min swarm size set to {}", mss.size);
}

void Config::handle_config_opt(opt::cache_num_nodes_to_use_for_refresh nnr) {
    cache_num_nodes_to_use_for_refresh = nnr.count;
    log::debug(
            cat,
            "Network config number of cached nodes to be used for refreshing the snode pool cache "
            "set to {}{}",
            nnr.count,
            (nnr.count > 0 ? "" : ", refreshes will always use a random seed node"));
}

void Config::handle_config_opt(opt::cache_min_num_refresh_presence_to_include_node mnrp) {
    cache_min_num_refresh_presence_to_include_node = mnrp.count;
    log::debug(
            cat,
            "Network config minimum number of refresh responses a node needs to be present in to "
            "be included in the snode pool cache set to {}{}",
            mnrp.count,
            (mnrp.count > 1 ? "" : ", nodes will always be included"));
}

void Config::handle_config_opt(opt::cache_node_strike_threshold nst) {
    cache_node_strike_threshold = nst.count;
    log::debug(cat, "Network config snode pool node strike threshold set to {}", nst.count);
}

// MARK: Quic Transport Options

void Config::handle_config_opt(opt::quic_handshake_timeout qht) {
    quic_handshake_timeout = qht.duration;
    log::debug(cat, "Network config quic handshake timeout set to {}ms", qht.duration.count());
}

void Config::handle_config_opt(opt::quic_tunnel_handshake_timeout qtht) {
    quic_tunnel_handshake_timeout = qtht.duration;
    log::debug(
            cat,
            "Network config quic tunnelled handshake timeout set to {}ms",
            qtht.duration.count());
}

void Config::handle_config_opt(opt::quic_keep_alive qka) {
    quic_keep_alive = qka.duration;
    log::debug(cat, "Network config quic keep alive set to {}s", qka.duration.count());
}

void Config::handle_config_opt(opt::quic_max_udp_payload qmup) {
    quic_max_udp_payload = qmup.size;
    log::debug(cat, "Network config max QUIC UDP payload set to {} bytes", qmup.size);
}

void Config::handle_config_opt(opt::quic_congestion_control qcc) {
    quic_congestion_control = qcc;

    switch (qcc) {
        case opt::quic_congestion_control::bbr:
            log::debug(cat, "Network config quic congestion control set to BBR");
            break;

        case opt::quic_congestion_control::cubic:
            log::debug(cat, "Network config quic congestion control set to cubic");
            break;

        case opt::quic_congestion_control::reno:
            log::debug(cat, "Network config quic congestion control set to Reno");
            break;
    }
}

// MARK: Onion Request Router Options

void Config::handle_config_opt(opt::onionreq_path_strike_threshold pst) {
    onionreq_path_strike_threshold = pst.count;
    log::debug(cat, "Network config onion request path strike threshold set to {}", pst.count);
}

void Config::handle_config_opt(opt::onionreq_path_build_retry_limit pbrl) {
    onionreq_path_build_retry_limit = pbrl.count;
    log::debug(cat, "Network config onion request path build retry limit set to {}", pbrl.count);
}

void Config::handle_config_opt(opt::onionreq_min_path_count mpc) {
    onionreq_min_path_counts.emplace(mpc.category, mpc.min_count);

    log::debug(
            cat,
            "Network config min {} onion request path count set to {}",
            to_string(mpc.category),
            mpc.min_count);
}

void Config::handle_config_opt(opt::onionreq_single_path_mode) {
    onionreq_single_path_mode = true;
    log::debug(cat, "Network config onion requests set to single path mode");
}

void Config::handle_config_opt(opt::onionreq_disable_pre_build_paths) {
    onionreq_disable_pre_build_paths = true;
    log::debug(cat, "Network config disabled pre-building onion request paths");
}

void Config::handle_config_opt(opt::onionreq_path_rotation_frequency prf) {
    onionreq_path_rotation_frequency = prf.duration;
    log::debug(
            cat,
            "Network config onion request path rotation frequency set to {}min",
            prf.duration.count());
}

void Config::handle_config_opt(opt::onionreq_edge_node_cache_duration encd) {
    onionreq_edge_node_cache_duration = encd.duration;
    log::debug(
            cat,
            "Network config onion request edge node cache duration set to {}d",
            encd.duration.count());
}

}  // namespace session::network::config
