#pragma once

#include <chrono>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <oxen/quic/loop.hpp>
#include <vector>

#include "session/network/key_types.hpp"
#include "session/network/network_config.hpp"
#include "session/network/service_node.hpp"
#include "swarm.hpp"

namespace session {
class TestHelper;
}

namespace session::network {

namespace config {
    struct SnodePool {
        std::optional<std::filesystem::path> cache_directory;
        std::optional<std::filesystem::path> fallback_snode_pool_path;
        std::chrono::minutes cache_expiration;
        std::chrono::milliseconds cache_min_lifetime;
        bool enforce_subnet_diversity;
        network::opt::retry_delay retry_delay;

        opt::netid::Target netid;
        std::vector<service_node> seed_nodes;

        size_t cache_min_size;
        size_t cache_min_swarm_size;
        uint8_t cache_num_nodes_to_use_for_refresh;
        uint8_t cache_min_num_refresh_presence_to_include_node;
        uint16_t cache_node_strike_threshold;

        /// Storage server version at or above which a swarm member is preferred, or nullopt to
        /// treat every member alike.
        ///
        /// Deliberately a version rather than a reason: what the version *means* belongs to
        /// whoever sets this, and this layer only has to order by it.
        std::optional<std::array<uint16_t, 3>> prefer_min_version;

        /// This is the number of usable nodes the router needs from the pool in order to connect,
        /// for a router that builds its paths from the pool.  When at least this many are usable, a
        /// refresh that would go direct only because the router isn't connected defers for a
        /// limited time (see `_should_defer_for_router`).  The default of zero means that a refresh
        /// never defers.
        size_t router_min_usable_nodes = 0;
    };
}  // namespace config

class empty_file_exception : public std::runtime_error {
  public:
    empty_file_exception() : std::runtime_error{"Empty file"} {}
};

class SnodePool : public std::enable_shared_from_this<SnodePool> {
    friend class session::TestHelper;  // for unit tests

  public:
    using network_fetcher_t = std::function<void(Request, network_response_callback_t)>;

    // `refreshed` is false when the pool could not be refreshed at all - suspended, no candidate
    // nodes, no fetcher.  Callers that retry their work on this callback have to check it: without
    // it the only way to signal "that didn't happen" was to never call back, which leaves whatever
    // the caller set up beforehand set up forever.
    using refresh_callback_t = std::function<void(bool refreshed)>;
    using fetcher_connectivity_check_t = std::function<bool()>;

    SnodePool(
            config::SnodePool config,
            oxen::quic::Loop& loop,
            oxen::quic::Loop& disk_loop,
            network_fetcher_t direct_fetcher);
    virtual ~SnodePool();

    void suspend();
    void resume();

    // Sets the fetcher that sends refresh requests through the router, which is used for every
    // request while `connectivity_check` passes.
    //
    // `overall_timeout` replaces the overall timeout given to each routed request, whose default is
    // sized to onion request paths.  `connect_wait` is for a router that can connect without the
    // pool: for that long from this call, a refresh that finds the router unavailable waits for
    // it rather than going direct, until `notify_routed_fetcher_available` is called or the time
    // runs out.  It defaults to no wait, which a router that needs the pool to connect must keep.
    void set_routed_fetcher(
            network_fetcher_t routed_fetcher,
            fetcher_connectivity_check_t connectivity_check,
            std::optional<std::chrono::milliseconds> overall_timeout = std::nullopt,
            std::chrono::milliseconds connect_wait = 0ms);

    // Tells the pool that the routed fetcher's connectivity check may now pass, which starts a
    // refresh that is waiting for the router (see `set_routed_fetcher`) without waiting out the
    // rest of `connect_wait`.
    void notify_routed_fetcher_available();

    // Returns the number of nodes currently in the pool
    size_t size();

    // Forcibly clears the cache from memory and disk
    void clear_cache();

    // Records that a specific node has failed a request
    virtual void record_node_failure(const service_node& node, bool permanent = false);
    virtual void record_node_failure(const ed25519_pubkey& key, bool permanent = false);
    uint16_t node_strike_count(const service_node& node);
    uint16_t node_strike_count(const ed25519_pubkey& key);

    // Whether the node has collected enough unexpired strikes to be kept out of node selection.
    // Callers that pick a node by some other route - a cached one, say - need this to apply the
    // same bar `get_unused_nodes` does, rather than comparing a raw count to a threshold they'd
    // have to know about.
    virtual bool node_struck_out(const service_node& node);
    virtual bool node_struck_out(const ed25519_pubkey& key);
    void clear_node_strikes();

    // Checks if the pool is empty or stale and triggers a refresh if needed
    virtual void refresh_if_needed(
            const std::vector<service_node>& in_use_nodes,
            refresh_callback_t on_refresh_complete = nullptr);

    // Re-resolves `swarm_pubkey` after a node we believed was in its swarm has told us the account
    // isn't there.  Where `refresh_if_needed` decides on the cache's age, this decides on that
    // rejection, so a mapping we have direct proof is wrong can be replaced long before
    // `cache_expiration`.  `on_complete` runs once the swarm can be resolved again.
    virtual void invalidate_swarm(
            session::network::x25519_pubkey swarm_pubkey, refresh_callback_t on_complete = nullptr);

    // Records the swarm a node named when it rejected a request for `swarm_pubkey`, so the mapping
    // can be corrected without refreshing the whole pool - a swarm change would otherwise have
    // every client of that swarm fetch the full node list, where nothing made them before.
    //
    // Only the node pubkeys are taken from the response, and only ones that resolve against the
    // pool we fetched ourselves, so a redirect can reach registered service nodes we already know
    // and nothing else.  Returns false when the redirect is unusable, which is the caller's cue to
    // fall back to `invalidate_swarm`.
    virtual bool record_swarm_redirect(
            session::network::x25519_pubkey swarm_pubkey,
            const std::vector<ed25519_pubkey>& swarm_node_keys);

    virtual void get_swarm(
            session::network::x25519_pubkey swarm_pubkey,
            bool ignore_strike_count,
            std::function<void(swarm::swarm_id_t, std::vector<service_node>)> callback);

    virtual std::vector<service_node> get_unused_nodes(
            size_t count, const std::vector<service_node>& exclude = {});

  private:
    friend class TestSnodePool;

    bool _suspended = false;
    config::SnodePool _config;
    oxen::quic::Loop& _loop;
    // Only ever given jobs that capture what they need by value, so it needs no queue of its own.
    oxen::quic::Loop& _disk_loop;
    network_fetcher_t _direct_fetcher;
    network_fetcher_t _routed_fetcher;
    fetcher_connectivity_check_t _routed_fetcher_connectivity_check;

    // This is the overall timeout given to a refresh request sent through the router.  It is a
    // member rather than a constant so that a router can replace it and tests can shorten it.
    std::chrono::milliseconds _routed_refresh_overall_timeout;

    // Until this time a refresh that finds the router unavailable waits for it rather than going
    // direct; see `set_routed_fetcher`.  `_refresh_waiting_for_router` is set while one is waiting.
    std::chrono::steady_clock::time_point _wait_for_router_until{};
    bool _refresh_waiting_for_router = false;

    // Data
    std::vector<service_node> _snode_cache;
    std::vector<std::pair<swarm::swarm_id_t, std::vector<service_node>>> _all_swarms;
    std::unordered_map<x25519_pubkey, std::pair<swarm::swarm_id_t, std::vector<service_node>>>
            _swarm_cache;

    // Swarms a node has redirected us to, which `get_swarm` prefers over its own calculation.  Kept
    // apart from `_swarm_cache` deliberately: that is a memo of `_all_swarms` and stays one, where
    // these are claims from outside that outrank it until the pool is refreshed.  The count is the
    // account's redirects since that refresh, which past a limit also ask for the next one.
    std::unordered_map<x25519_pubkey, std::pair<std::vector<service_node>, uint8_t>>
            _swarm_overrides;
    std::map<ed25519_pubkey, std::vector<std::chrono::sys_seconds>> _snode_strikes;
    bool _strikes_flush_scheduled = false;

    // Disk I/O
    std::filesystem::path _snode_cache_file_path;
    std::filesystem::path _strikes_file_path;

    // Refresh logic
    std::chrono::system_clock::time_point _last_snode_cache_update;
    std::chrono::system_clock::time_point _last_evidence_refresh;
    std::chrono::seconds _evidence_refresh_backoff{0};
    std::optional<std::string> _current_snode_cache_refresh_id;
    int _snode_cache_refresh_failure_count = 0;

    // These control how long a refresh defers for a router that builds its paths from the pool, and
    // how often it checks the router meanwhile (see `_should_defer_for_router`).  They are members
    // rather than constants so that tests can shorten them.  `_deferred_for_router_since` is the
    // time the refresh first deferred, and it is cleared once a refresh succeeds or is abandoned.
    std::chrono::milliseconds _defer_for_router_limit = 16s;
    std::chrono::milliseconds _defer_for_router_interval = 1s;
    std::optional<std::chrono::steady_clock::time_point> _deferred_for_router_since;

    // `RefreshFallback` is the source that the next refresh asks instead of its usual one.  It is
    // set when an attempt runs out of nodes to ask without getting a usable answer, and it goes
    // back to `none` once a refresh succeeds or is abandoned.
    enum class RefreshFallback : uint8_t {
        none,

        // The cached nodes did not answer, so the seed nodes are asked, through the router if it
        // is available.
        seed_nodes,

        // The seed nodes did not answer through the router, so they are asked directly.
        seed_nodes_direct,
    };
    RefreshFallback _refresh_fallback = RefreshFallback::none;
    std::vector<service_node> _refresh_candidate_nodes;
    std::vector<std::vector<std::byte>> _snode_refresh_results;
    std::vector<refresh_callback_t> _after_snode_cache_refresh;

    // Counts a node's strikes that haven't expired yet.  `record_node_failure` only appends, so the
    // raw vector answers a different question - every strike the node has ever collected.
    size_t _active_strike_count(const ed25519_pubkey& key) const;
    bool _node_struck_out(const ed25519_pubkey& key) const;

    // Returns up to `count` cached nodes that aren't struck out or in `exclude`, keeping to one
    // node per subnet when subnet diversity is enforced.  Call it on the loop thread.
    std::vector<service_node> _unused_nodes(
            size_t count, const std::vector<service_node>& exclude) const;

    /// This pool's own jobs, rather than the loop's shared queue, so that ~SnodePool can take them
    /// away from the loop before anything is torn down: `stop()` waits out whatever is running and
    /// cancels the rest, including anything scheduled with call_later.  That is what lets the jobs
    /// capture `this` bare.
    ///
    /// Declared last so that it is also the first member destroyed.
    oxen::quic::JobQueue _jq{_loop};

    // Disk I/O functions
    void _load_from_disk();
    static void _clear_disk_cache(const std::filesystem::path& path);
    static void _perform_cache_write(
            const std::filesystem::path& path, const std::vector<service_node>& cache);
    static void _perform_strikes_write(
            const std::filesystem::path& path,
            const std::map<ed25519_pubkey, std::vector<std::chrono::sys_seconds>>& strikes);

    // Refresh functions

    // Returns true when a routed fetcher is set and its connectivity check passes, which is the
    // only condition for a refresh request to go through the router rather than straight to the
    // node.
    bool _routed_fetcher_available() const;

    // Returns whether a refresh should give the router more time to connect rather than going
    // direct.  Call it on the loop thread.
    bool _should_defer_for_router(const std::vector<service_node>& exclude_nodes) const;

    void _refresh_snode_cache(
            std::optional<std::string> request_id = std::nullopt,
            std::vector<service_node> exclude_nodes = {});
    void _launch_next_refresh_request(
            const std::string& request_id,
            const uint8_t index,
            const bool refreshing_from_seed_nodes,
            const bool use_direct_fetcher,
            const uint8_t total_requests);
    void _retry_refresh_request(
            const std::string& request_id,
            const uint8_t index,
            const bool refreshing_from_seed_nodes,
            const bool use_direct_fetcher,
            const uint8_t total_requests);
    void _on_refresh_complete(
            std::string refresh_id,
            std::vector<std::vector<std::byte>> raw_results,
            const bool refreshing_from_seed_nodes,
            const bool use_direct_fetcher,
            const uint8_t total_requests);
    void _update_cache(std::string refresh_id, std::vector<service_node> nodes);
    void _run_pending_refresh_callbacks(bool refreshed);
};

}  // namespace session::network
