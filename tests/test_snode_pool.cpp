#include <oxenc/base64.h>

#include <atomic>
#include <catch2/catch_test_macros.hpp>
#include <filesystem>
#include <fstream>
#include <session/network/snode_pool.hpp>
#include <thread>

#include "utils.hpp"

using namespace session;
using namespace session::network;

namespace session::network {

class TestSnodePool : public SnodePool {
  public:
    std::optional<std::vector<service_node>> mock_unused_nodes;

    TestSnodePool(
            config::SnodePool config,
            std::shared_ptr<oxen::quic::Loop> loop,
            std::shared_ptr<oxen::quic::Loop> disk_loop,
            network_fetcher_t direct_fetcher = [](Request, network_response_callback_t) {}) :
            SnodePool(
                    std::move(config),
                    std::move(loop),
                    std::move(disk_loop),
                    std::move(direct_fetcher)) {}

    void reset_state_with_cache(std::vector<service_node> cache) {
        _loop->call_get([this, cache] {
            _snode_cache = cache;
            _snode_strikes.clear();
        });
    }

    // How often the pool was asked to check whether it needs refreshing; read it only after a
    // loop job has run, since the checks are scheduled onto the loop
    int refresh_checks = 0;

    void refresh_if_needed(
            const std::vector<service_node>& /*in_use_nodes*/,
            refresh_callback_t /*on_refresh_complete*/ = nullptr) override {
        // Don't trigger a cache refresh
        ++refresh_checks;
    }

    void debug_queue_post_refresh_callback(refresh_callback_t cb) {
        _loop->call_get([this, cb = std::move(cb)]() mutable {
            _after_snode_cache_refresh.push_back(std::move(cb));
        });
    }

    // Removes the spare capacity from the pending-callback vector, so that a callback registering
    // another callback while they're being run is *guaranteed* to reallocate the vector.  Without
    // this the re-registration can land in spare capacity, nothing reallocates, and iterating the
    // vector by reference stays accidentally valid - which is exactly why the real crash only
    // showed up on some launches.
    //
    // Copy-then-move-back rather than `shrink_to_fit`, which is only a hint the stdlib may ignore
    // outright.  The move-assign is required to take over the copy's buffer, so we inherit the
    // copy's capacity - but that is only guaranteed to be *at least* `size()`, so this is still
    // best-effort.  The return value is what actually makes it safe: it confirms the capacity
    // really is tight rather than letting the test quietly stop exercising the bug.
    bool debug_remove_post_refresh_callback_spare_capacity() {
        return _loop->call_get([this] {
            auto exact_sized_copy = _after_snode_cache_refresh;
            _after_snode_cache_refresh = std::move(exact_sized_copy);
            return _after_snode_cache_refresh.capacity() == _after_snode_cache_refresh.size();
        });
    }

    size_t pending_post_refresh_callbacks() {
        return _loop->call_get([this] { return _after_snode_cache_refresh.size(); });
    }

    // Called from the test thread, so this also covers `_update_cache` being entered from off the
    // loop thread
    void update_cache(std::vector<service_node> nodes) { _update_cache("test", std::move(nodes)); }

    bool debug_refresh_in_progress() {
        return _loop->call_get([this] { return _current_snode_cache_refresh_id.has_value(); });
    }

    void debug_start_refresh() {
        _loop->call_get([this] { _refresh_snode_cache(); });
    }

    std::optional<std::string> debug_refresh_id() {
        return _loop->call_get([this] { return _current_snode_cache_refresh_id; });
    }

    size_t debug_refresh_candidate_count() {
        return _loop->call_get([this] { return _refresh_candidate_nodes.size(); });
    }

    void debug_clear_refresh_candidates() {
        _loop->call_get([this] { _refresh_candidate_nodes.clear(); });
    }

    int debug_refresh_failure_count() {
        return _loop->call_get([this] { return _snode_cache_refresh_failure_count; });
    }

    void debug_set_refresh_failure_count(int count) {
        _loop->call_get([this, count] { _snode_cache_refresh_failure_count = count; });
    }

    // Launches one of the refresh `request_id`'s fetches, as its retries do
    void debug_launch_refresh_request(const std::string& request_id) {
        _loop->call_get([this, request_id] {
            _launch_next_refresh_request(request_id, 0, false, true, 1);
        });
    }

    // Backdates the pool snapshot so the age-based policies can be exercised without waiting
    void debug_age_pool(std::chrono::seconds by) {
        _loop->call_get([this, by] { _last_snode_cache_update -= by; });
    }

    void debug_age_evidence_refresh(std::chrono::seconds by) {
        _loop->call_get([this, by] { _last_evidence_refresh -= by; });
    }

    std::chrono::seconds debug_evidence_backoff() {
        return _loop->call_get([this] { return _evidence_refresh_backoff; });
    }

    // Runs `fn` on the loop thread, which is what makes `get_swarm` / `invalidate_swarm` resolve
    // inline rather than being queued: a test observing them from off the loop has no ordering
    // guarantee at all
    void debug_run_on_loop(std::function<void()> fn) {
        _loop->call_get([fn = std::move(fn)] { fn(); });
    }

    // Backdates every recorded strike so `STRIKE_EXPIRY` can be crossed without a 48h wait
    void debug_age_strikes(std::chrono::seconds by) {
        _loop->call_get([this, by] {
            for (auto& [key, stamps] : _snode_strikes)
                for (auto& stamp : stamps)
                    stamp -= by;
        });
    }

    // Every strike on record, expired or not - which is what the decision sites used to count
    size_t debug_recorded_strikes(const ed25519_pubkey& key) {
        return _loop->call_get([this, &key] {
            auto it = _snode_strikes.find(key);
            return (it == _snode_strikes.end() ? size_t{0} : it->second.size());
        });
    }

    // Reaches past the no-op override above to the real age-based policy, on the loop thread so it
    // resolves inline
    void debug_refresh_if_needed(refresh_callback_t cb) {
        _loop->call_get([this, cb = std::move(cb)]() mutable {
            SnodePool::refresh_if_needed({}, std::move(cb));
        });
    }

    void debug_set_router_wait(
            std::chrono::milliseconds limit, std::chrono::milliseconds check_interval) {
        _loop->call_get([this, limit, check_interval] {
            _router_wait_limit = limit;
            _router_wait_check_interval = check_interval;
        });
    }

    void debug_on_refresh_complete(std::vector<std::vector<std::byte>> raw_results) {
        auto total_requests = static_cast<uint8_t>(raw_results.size());
        _loop->call_get([&] {
            _on_refresh_complete("test", std::move(raw_results), false, true, total_requests);
        });
    }
};

// `TestSnodePool` stubs out `refresh_if_needed` so tests don't kick off real refreshes; the swarm
// invalidation test needs the real age-based policy to compare against, so it uses this instead
class TestSnodePoolAgePolicy : public TestSnodePool {
  public:
    using TestSnodePool::TestSnodePool;

    void refresh_if_needed(
            const std::vector<service_node>& in_use_nodes,
            refresh_callback_t on_refresh_complete = nullptr) override {
        SnodePool::refresh_if_needed(in_use_nodes, std::move(on_refresh_complete));
    }
};

// Encodes nodes the way the storage server returns them, so they can be fed to
// `_on_refresh_complete`: 51 bytes per node, all multi-byte fields big-endian
std::vector<std::byte> to_snode_cache_bin(const std::vector<service_node>& nodes) {
    std::vector<std::byte> result;
    result.reserve(nodes.size() * 51);

    auto append = [&result](uint64_t value, size_t bytes) {
        for (size_t i = bytes; i-- > 0;)
            result.push_back(static_cast<std::byte>((value >> (i * 8)) & 0xff));
    };

    for (const auto& node : nodes) {
        for (auto byte : node.view_remote_key())
            result.push_back(static_cast<std::byte>(byte));

        append(node.swarm_id, 8);
        append(node.ip.addr, 4);
        append(node.https_port, 2);
        append(node.omq_port, 2);

        for (auto part : node.storage_server_version)
            append(part, 1);
    }

    return result;
}
}  // namespace session::network

TEST_CASE("Network", "[network][get_unused_nodes]") {
    session::network::config::SnodePool pool_config = {
            .cache_expiration = std::chrono::minutes{5},
            .cache_min_lifetime = std::chrono::minutes{5},
            .enforce_subnet_diversity = false,
            .retry_delay = network::opt::retry_delay{50ms, 200ms},
            .netid = opt::netid::Target::testnet,
            .cache_node_strike_threshold = 3};
    auto ed_pk = "4cb76fdc6d32278e3f83dbf608360ecc6b65727934b85d2fb86862ff98c46ab7"_hexbytes;
    auto ed_pk2 = "5ea34e72bb044654a6a23675690ef5ffaaf1656b02f93fb76655f9cbdbe89876"_hexbytes;
    auto ed_pk3 = "e17a692033200ae41350df9709754edde7343e2cf2f23e88f993319e0720e5e5"_hexbytes;
    auto ed_pk4 = "7b633fa6fb462b90db6f0f50384190ce7715e31b7aa93d87dbd7e94e33d4251f"_hexbytes;
    std::vector<service_node> snode_cache;
    std::vector<service_node> unused_nodes;

    for (uint16_t i = 0; i < 5; ++i) {
        snode_cache.emplace_back(service_node{
                ed25519_pubkey::from_bytes(ed_pk),
                oxen::quic::ipv4{"192.168.0.{}"_format(i)},
                static_cast<uint16_t>(20000 + i),
                static_cast<uint16_t>(30000 + i),
                {2, 11, 0},
                0});
        snode_cache.emplace_back(service_node{
                ed25519_pubkey::from_bytes(ed_pk2),
                oxen::quic::ipv4{"192.168.1.{}"_format(i)},
                static_cast<uint16_t>(20100 + i),
                static_cast<uint16_t>(30100 + i),
                {2, 11, 0},
                1});
        snode_cache.emplace_back(service_node{
                ed25519_pubkey::from_bytes(ed_pk3),
                oxen::quic::ipv4{"192.168.2.{}"_format(i)},
                static_cast<uint16_t>(20200 + i),
                static_cast<uint16_t>(30200 + i),
                {2, 11, 0},
                2});
        snode_cache.emplace_back(service_node{
                ed25519_pubkey::from_bytes(ed_pk4),
                oxen::quic::ipv4{"192.168.3.{}"_format(i)},
                static_cast<uint16_t>(20300 + i),
                static_cast<uint16_t>(30300 + i),
                {2, 11, 0},
                3});
    }
    std::sort(snode_cache.begin(), snode_cache.end());

    auto loop = std::make_shared<oxen::quic::Loop>();
    auto disk_loop = std::make_shared<oxen::quic::Loop>();
    auto snode_pool = std::make_shared<TestSnodePool>(pool_config, loop, disk_loop);
    snode_pool->reset_state_with_cache(snode_cache);

    // Should return a result in a different order (since this is random, it's possible that it
    // could return the same order so repeat up to 5 times to make the chance of this negligible)
    snode_pool->reset_state_with_cache(snode_cache);
    auto results_differed = false;
    auto first_result = snode_pool->get_unused_nodes(20);

    for (auto i = 0; i < 5; ++i) {
        auto next_result = snode_pool->get_unused_nodes(20);

        if (next_result != first_result) {
            results_differed = true;
            break;
        }
    }
    INFO("get_unused_nodes() produced the same result 5 times in a row.");
    CHECK(results_differed);

    // Should contain the entire snode cache initially
    snode_pool->reset_state_with_cache(snode_cache);
    unused_nodes = snode_pool->get_unused_nodes(20);
    std::sort(unused_nodes.begin(), unused_nodes.end());
    CHECK(unused_nodes == snode_cache);

    // Should exclude nodes in the exclusion list
    snode_pool->reset_state_with_cache(snode_cache);
    std::vector<service_node> excluded(snode_cache.begin(), snode_cache.begin() + 10);
    std::vector<service_node> remaining(snode_cache.begin() + 10, snode_cache.end());
    unused_nodes = snode_pool->get_unused_nodes(24, excluded);
    std::sort(unused_nodes.begin(), unused_nodes.end());
    CHECK(unused_nodes == remaining);

    // Should exclude nodes which have passed the failure threshold
    snode_pool->reset_state_with_cache(snode_cache);
    for (uint16_t i = 0; i < 10; ++i) {
        snode_pool->record_node_failure(snode_cache[i], true);
    }
    unused_nodes = snode_pool->get_unused_nodes(10);
    std::sort(unused_nodes.begin(), unused_nodes.end());
    CHECK(unused_nodes == remaining);

    // ... but only once they have passed it: ordinary strikes below the threshold leave a node in
    // use (strikes are per pubkey, so these apply to every node sharing the struck node's key)
    snode_pool->reset_state_with_cache(snode_cache);
    auto struck_key = snode_cache[0].remote_pubkey;
    auto uses_struck_key = [&struck_key](const service_node& n) {
        return n.remote_pubkey == struck_key;
    };
    auto with_struck_key = std::ranges::count_if(snode_cache, uses_struck_key);

    snode_pool->record_node_failure(snode_cache[0]);
    snode_pool->record_node_failure(snode_cache[0]);
    CHECK(std::ranges::count_if(snode_pool->get_unused_nodes(20), uses_struck_key) ==
          with_struck_key);

    snode_pool->record_node_failure(snode_cache[0]);
    CHECK(std::ranges::none_of(snode_pool->get_unused_nodes(20), uses_struck_key));

    // Should exclude nodes which have the same subnet
    pool_config = {
            .cache_expiration = std::chrono::minutes{5},
            .cache_min_lifetime = std::chrono::minutes{5},
            .enforce_subnet_diversity = true,
            .retry_delay = network::opt::retry_delay{50ms, 200ms},
            .netid = opt::netid::Target::testnet,
            .cache_node_strike_threshold = 3};
    snode_pool = std::make_shared<TestSnodePool>(pool_config, loop, disk_loop);
    snode_pool->reset_state_with_cache(snode_cache);
    unused_nodes = snode_pool->get_unused_nodes(20);
    std::sort(unused_nodes.begin(), unused_nodes.end());
    CHECK(unused_nodes.size() == 4);

    std::set<oxen::quic::ipv4> result_subnets;
    for (const auto& node : unused_nodes)
        result_subnets.insert(node.ip.to_base(24));
    CHECK(result_subnets.size() == 4);
}

TEST_CASE("Network", "[network][update_cache]") {
    session::network::config::SnodePool pool_config = {
            .cache_expiration = 5min,
            .cache_min_lifetime = 5min,
            .enforce_subnet_diversity = false,
            .retry_delay = network::opt::retry_delay{50ms, 200ms},
            .netid = opt::netid::Target::testnet,
            .cache_node_strike_threshold = 3};
    auto ed_pk = "4cb76fdc6d32278e3f83dbf608360ecc6b65727934b85d2fb86862ff98c46ab7"_hexbytes;
    std::vector<service_node> snode_cache;

    for (uint16_t i = 0; i < 5; ++i)
        snode_cache.emplace_back(service_node{
                ed25519_pubkey::from_bytes(ed_pk),
                oxen::quic::ipv4{"192.168.0.{}"_format(i)},
                static_cast<uint16_t>(20000 + i),
                static_cast<uint16_t>(30000 + i),
                {2, 11, 0},
                0});

    auto loop = std::make_shared<oxen::quic::Loop>();
    auto disk_loop = std::make_shared<oxen::quic::Loop>();
    auto snode_pool = std::make_shared<TestSnodePool>(pool_config, loop, disk_loop);

    // Should tolerate a post-refresh callback registering another post-refresh callback (which is
    // what a deferred `get_swarm` does when the refresh left the cache empty) rather than
    // invalidating the vector it's iterating
    std::vector<int> callbacks_run;
    snode_pool->debug_queue_post_refresh_callback([&](bool) {
        callbacks_run.push_back(0);
        snode_pool->debug_queue_post_refresh_callback([&](bool) { callbacks_run.push_back(3); });
    });
    snode_pool->debug_queue_post_refresh_callback([&](bool) { callbacks_run.push_back(1); });
    snode_pool->debug_queue_post_refresh_callback([&](bool) { callbacks_run.push_back(2); });
    REQUIRE(snode_pool->debug_remove_post_refresh_callback_spare_capacity());
    snode_pool->update_cache({});
    CHECK(callbacks_run == std::vector<int>{0, 1, 2});

    // The callback registered during the run should be kept for the next refresh, not discarded
    CHECK(snode_pool->pending_post_refresh_callbacks() == 1);
    snode_pool->update_cache({});
    CHECK(callbacks_run == std::vector<int>{0, 1, 2, 3});
    CHECK(snode_pool->pending_post_refresh_callbacks() == 0);

    // Should have stored the nodes by the time it returns
    snode_pool->update_cache(snode_cache);
    CHECK(snode_pool->size() == snode_cache.size());
}

TEST_CASE("Network", "[network][refresh_min_cache_size]") {
    session::network::config::SnodePool pool_config = {
            .cache_expiration = 5min,
            .cache_min_lifetime = 5min,
            .enforce_subnet_diversity = false,
            .retry_delay = network::opt::retry_delay{50ms, 200ms},
            .netid = opt::netid::Target::testnet,
            .cache_min_size = 12,
            .cache_node_strike_threshold = 3};
    auto ed_pk = "4cb76fdc6d32278e3f83dbf608360ecc6b65727934b85d2fb86862ff98c46ab7"_hexbytes;
    std::vector<service_node> snode_cache;

    for (uint16_t i = 0; i < 20; ++i)
        snode_cache.emplace_back(service_node{
                ed25519_pubkey::from_bytes(ed_pk),
                oxen::quic::ipv4{"192.168.0.{}"_format(i)},
                static_cast<uint16_t>(20000 + i),
                static_cast<uint16_t>(30000 + i),
                {2, 11, 0},
                0});

    auto loop = std::make_shared<oxen::quic::Loop>();
    auto disk_loop = std::make_shared<oxen::quic::Loop>();
    auto snode_pool = std::make_shared<TestSnodePool>(pool_config, loop, disk_loop);
    snode_pool->reset_state_with_cache(snode_cache);
    REQUIRE(snode_pool->size() == 20);

    // The encoding needs to round-trip or the rest of this test proves nothing
    REQUIRE(service_node::process_snode_cache_bin(to_snode_cache_bin(snode_cache)).first ==
            snode_cache);

    // A refresh returning fewer than `cache_min_size` nodes should be discarded rather than
    // replacing the perfectly good cache we already have
    std::vector<service_node> too_few(snode_cache.begin(), snode_cache.begin() + 11);
    snode_pool->debug_on_refresh_complete({to_snode_cache_bin(too_few)});
    CHECK(snode_pool->size() == 20);

    // ... and an empty refresh likewise
    snode_pool->debug_on_refresh_complete({{}});
    CHECK(snode_pool->size() == 20);

    // A refresh with enough nodes should still replace it
    std::vector<service_node> enough(snode_cache.begin(), snode_cache.begin() + 12);
    snode_pool->debug_on_refresh_complete({to_snode_cache_bin(enough)});
    CHECK(snode_pool->size() == 12);
}

TEST_CASE("Network", "[network][invalidate_swarm]") {
    session::network::config::SnodePool pool_config{
            .cache_expiration = 2h,
            .cache_min_lifetime = 2s,
            .enforce_subnet_diversity = false,
            .retry_delay = network::opt::retry_delay{50ms, 200ms},
            .netid = opt::netid::Target::testnet,
            .cache_min_size = 12,
            .cache_min_swarm_size = 3,
            .cache_num_nodes_to_use_for_refresh = 1,
            .cache_min_num_refresh_presence_to_include_node = 1,
            .cache_node_strike_threshold = 3};

    auto ed_pk_before = "4cb76fdc6d32278e3f83dbf608360ecc6b65727934b85d2fb86862ff98c46ab7"_hexbytes;
    auto ed_pk_after = "5ea34e72bb044654a6a23675690ef5ffaaf1656b02f93fb76655f9cbdbe89876"_hexbytes;

    // Two snapshots of the same two swarms, with an entirely different set of nodes serving them.
    // Which swarm the pubkey lands in doesn't matter; what matters is that the correct answer
    // changed and no node is common to both.
    auto pool_snapshot = [](const std::vector<unsigned char>& ed_pk, uint8_t subnet) {
        std::vector<service_node> nodes;

        for (uint16_t i = 0; i < 12; ++i)
            nodes.emplace_back(service_node{
                    ed25519_pubkey::from_bytes(ed_pk),
                    oxen::quic::ipv4{"192.168.{}.{}"_format(subnet, i)},
                    static_cast<uint16_t>(20000 + i),
                    static_cast<uint16_t>(30000 + i),
                    {2, 11, 0},
                    static_cast<uint64_t>(i < 6 ? 0 : 1)});

        return nodes;
    };
    auto nodes_before = pool_snapshot(ed_pk_before, 0);
    auto nodes_after = pool_snapshot(ed_pk_after, 1);

    auto loop = std::make_shared<oxen::quic::Loop>();
    auto disk_loop = std::make_shared<oxen::quic::Loop>();
    auto snode_pool = std::make_shared<TestSnodePoolAgePolicy>(pool_config, loop, disk_loop);
    snode_pool->update_cache(nodes_before);
    snode_pool->debug_age_pool(10min);

    auto swarm_pubkey = x25519_pubkey::from_hex(
            "0000000000000000000000000000000000000000000000000000000000000000");

    std::vector<service_node> rejected_swarm, recovered_swarm;
    bool age_policy_started_refresh = false, recovery_ran = false;

    snode_pool->debug_run_on_loop([&] {
        snode_pool->get_swarm(
                swarm_pubkey, true, [&](swarm::swarm_id_t, std::vector<service_node> nodes) {
                    rejected_swarm = std::move(nodes);
                });

        // Asking by age is what the 421 path used to do, and on a cache this far short of
        // `cache_expiration` it declines - which is what left the disproven mapping in place
        snode_pool->refresh_if_needed({});
        age_policy_started_refresh = snode_pool->debug_refresh_in_progress();

        snode_pool->invalidate_swarm(swarm_pubkey, [&](bool refreshed) {
            recovery_ran = true;
            CHECK(refreshed);
            snode_pool->get_swarm(
                    swarm_pubkey, true, [&](swarm::swarm_id_t, std::vector<service_node> nodes) {
                        recovered_swarm = std::move(nodes);
                    });
        });
    });

    REQUIRE_FALSE(rejected_swarm.empty());
    CHECK_FALSE(age_policy_started_refresh);

    // The rejection has to produce a refresh, and the retry has to wait for it rather than being
    // handed the answer that was just rejected
    REQUIRE(snode_pool->debug_refresh_in_progress());
    CHECK_FALSE(recovery_ran);

    snode_pool->update_cache(nodes_after);
    REQUIRE(recovery_ran);
    REQUIRE_FALSE(recovered_swarm.empty());

    for (const auto& node : recovered_swarm)
        CHECK(std::ranges::find(rejected_swarm, node) == rejected_swarm.end());

    // A rejection that arrives after we already refreshed on one has to be held off, or a node that
    // rejects everything keeps a client refreshing from three nodes forever
    CHECK(snode_pool->debug_evidence_backoff() == 1min);
    snode_pool->debug_age_pool(10min);
    snode_pool->debug_run_on_loop([&] { snode_pool->invalidate_swarm(swarm_pubkey); });
    CHECK_FALSE(snode_pool->debug_refresh_in_progress());

    // Once it has elapsed the next one runs, and the one after it waits twice as long again
    snode_pool->debug_age_evidence_refresh(90s);
    snode_pool->debug_run_on_loop([&] { snode_pool->invalidate_swarm(swarm_pubkey); });
    CHECK(snode_pool->debug_refresh_in_progress());
    CHECK(snode_pool->debug_evidence_backoff() == 2min);

    // Staying quiet for twice the interval means the next incident starts from the base delay
    // rather than inheriting an escalated one
    snode_pool->update_cache(nodes_after);
    snode_pool->debug_age_pool(10min);
    snode_pool->debug_age_evidence_refresh(10min);
    snode_pool->debug_run_on_loop([&] { snode_pool->invalidate_swarm(swarm_pubkey); });
    CHECK(snode_pool->debug_refresh_in_progress());
    CHECK(snode_pool->debug_evidence_backoff() == 1min);
}

TEST_CASE("Network", "[network][swarm_redirect]") {
    session::network::config::SnodePool pool_config{
            .cache_expiration = 2h,
            .cache_min_lifetime = 2s,
            .enforce_subnet_diversity = false,
            .retry_delay = network::opt::retry_delay{50ms, 200ms},
            .netid = opt::netid::Target::testnet,
            .cache_min_size = 12,
            .cache_min_swarm_size = 3,
            .cache_num_nodes_to_use_for_refresh = 1,
            .cache_min_num_refresh_presence_to_include_node = 1,
            .cache_node_strike_threshold = 3};

    // A redirect is resolved by node pubkey, so every node needs its own
    auto key_for = [](uint16_t i) {
        return ed25519_pubkey::from_hex(
                "4cb76fdc6d32278e3f83dbf608360ecc6b65727934b85d2fb86862ff98c46a{:02x}"_format(i));
    };
    std::vector<service_node> snode_cache;

    for (uint16_t i = 0; i < 12; ++i)
        snode_cache.emplace_back(service_node{
                key_for(i),
                oxen::quic::ipv4{"192.168.0.{}"_format(i)},
                static_cast<uint16_t>(20000 + i),
                static_cast<uint16_t>(30000 + i),
                {2, 11, 0},
                static_cast<uint64_t>(i < 6 ? 0 : 1)});

    auto loop = std::make_shared<oxen::quic::Loop>();
    auto disk_loop = std::make_shared<oxen::quic::Loop>();
    auto snode_pool = std::make_shared<TestSnodePoolAgePolicy>(pool_config, loop, disk_loop);
    snode_pool->update_cache(snode_cache);

    // Old enough that the fallback would refresh, so "no refresh happened" below means the redirect
    // was taken rather than the pool being too fresh to bother
    snode_pool->debug_age_pool(10min);

    auto swarm_pubkey = x25519_pubkey::from_hex(
            "0000000000000000000000000000000000000000000000000000000000000000");

    std::vector<service_node> calculated;
    snode_pool->debug_run_on_loop([&] {
        snode_pool->get_swarm(
                swarm_pubkey, true, [&](swarm::swarm_id_t, std::vector<service_node> nodes) {
                    calculated = std::move(nodes);
                });
    });
    REQUIRE(calculated.size() == 6);

    // Everything the calculation didn't pick, which is what a real redirect would be naming
    std::vector<service_node> elsewhere;
    for (const auto& node : snode_cache)
        if (std::ranges::find(calculated, node) == calculated.end())
            elsewhere.push_back(node);
    REQUIRE(elsewhere.size() == 6);

    // Membership is the claim in every comparison below; the pool is reshuffled on each refresh and
    // a redirect is resolved in pool order, so neither side has an order worth asserting
    auto sorted = [](std::vector<service_node> nodes) {
        std::ranges::sort(nodes);
        return nodes;
    };
    auto keys_of = [](const std::vector<service_node>& nodes, size_t count) {
        std::vector<ed25519_pubkey> keys;
        for (size_t i = 0; i < count && i < nodes.size(); ++i)
            keys.push_back(nodes[i].remote_pubkey);
        return keys;
    };

    // Nodes we've never heard of can't redirect us anywhere - this is what stops a response putting
    // us in touch with something that isn't a registered service node
    CHECK_FALSE(snode_pool->record_swarm_redirect(swarm_pubkey, {key_for(200), key_for(201)}));

    auto current_swarm = [&] {
        std::vector<service_node> swarm;
        snode_pool->debug_run_on_loop([&] {
            snode_pool->get_swarm(
                    swarm_pubkey, true, [&](swarm::swarm_id_t, std::vector<service_node> nodes) {
                        swarm = std::move(nodes);
                    });
        });
        return sorted(std::move(swarm));
    };
    auto overridden = sorted(std::vector<service_node>(elsewhere.begin(), elsewhere.begin() + 4));

    // A usable redirect is taken, and - the point of all this - no pool refresh is started for it
    REQUIRE(snode_pool->record_swarm_redirect(swarm_pubkey, keys_of(elsewhere, 4)));
    CHECK_FALSE(snode_pool->debug_refresh_in_progress());
    CHECK(current_swarm() == overridden);
    CHECK_FALSE(snode_pool->debug_refresh_in_progress());

    // How the named swarm relates to the one we sent to says nothing, since swarms can be
    // rearranged any way at all: a node that has left the overridden swarm names its current
    // members, and one in it naming the calculated swarm is how a wrong redirect gets put right
    CHECK(snode_pool->record_swarm_redirect(swarm_pubkey, keys_of(elsewhere, 4)));
    CHECK(current_swarm() == overridden);
    CHECK(snode_pool->record_swarm_redirect(swarm_pubkey, keys_of(calculated, 6)));
    CHECK(current_swarm() == sorted(calculated));

    // Two sets of nodes that disagree, each redirecting to the other
    auto bounce = [&](int times) {
        for (int i = 0; i < times; ++i)
            REQUIRE(snode_pool->record_swarm_redirect(
                    swarm_pubkey, i % 2 == 0 ? keys_of(elsewhere, 4) : keys_of(calculated, 6)));
    };

    // Every redirect counts, but none is refused for it - refusing would only fail the request.
    // Up to the limit nothing else happens...
    bounce(5);
    CHECK(current_swarm() == overridden);
    CHECK_FALSE(snode_pool->debug_refresh_in_progress());

    // ... and past it the redirect is still followed, but also asks for a refresh, which the pool
    // being old enough lets start
    CHECK(snode_pool->record_swarm_redirect(swarm_pubkey, keys_of(calculated, 6)));
    CHECK(current_swarm() == sorted(calculated));
    CHECK(snode_pool->debug_refresh_in_progress());

    // A refreshed pool is ground truth again, so redirects correcting the old one are dropped
    REQUIRE(snode_pool->record_swarm_redirect(swarm_pubkey, keys_of(elsewhere, 4)));
    snode_pool->update_cache(snode_cache);
    CHECK(current_swarm() == sorted(calculated));

    // ... and the calculated swarm itself, or part of it, is followed like any other
    CHECK(snode_pool->record_swarm_redirect(swarm_pubkey, keys_of(calculated, 6)));
    CHECK(current_swarm() == sorted(calculated));
    auto remaining = std::vector<service_node>(calculated.begin() + 1, calculated.end());
    CHECK(snode_pool->record_swarm_redirect(swarm_pubkey, keys_of(remaining, 5)));
    CHECK(current_swarm() == sorted(remaining));

    // Past the limit with the refresh throttled - the pool was only just refreshed - redirects are
    // still followed, rather than leaving the account on a swarm already known to be wrong
    bounce(6);
    CHECK(snode_pool->record_swarm_redirect(swarm_pubkey, keys_of(elsewhere, 4)));
    CHECK(current_swarm() == overridden);
    CHECK_FALSE(snode_pool->debug_refresh_in_progress());

    // A redirect naming nodes we mostly haven't heard of is followed with the ones we have - they
    // are the right swarm, where the one we had just rejected us - and asks for the refresh that
    // can fill in the rest (from a fresh count, so the limit plays no part)
    snode_pool->update_cache(snode_cache);
    snode_pool->debug_age_pool(10min);
    snode_pool->debug_age_evidence_refresh(10min);
    auto partial = keys_of(elsewhere, 2);
    partial.push_back(key_for(200));
    partial.push_back(key_for(201));
    CHECK(snode_pool->record_swarm_redirect(swarm_pubkey, partial));
    CHECK(current_swarm() ==
          sorted(std::vector<service_node>(elsewhere.begin(), elsewhere.begin() + 2)));
    CHECK(snode_pool->debug_refresh_in_progress());

    // A redirect naming too few nodes to be a swarm asks for the refresh whether or not any of the
    // names were unknown.  One naming a single node we do know has no stale pool to explain it, and
    // is the only thing serving the account until a refresh drops it, so it is the case that most
    // wants one
    snode_pool->update_cache(snode_cache);
    snode_pool->debug_age_pool(10min);
    snode_pool->debug_age_evidence_refresh(10min);
    CHECK(snode_pool->record_swarm_redirect(swarm_pubkey, keys_of(elsewhere, 1)));
    CHECK(current_swarm() ==
          sorted(std::vector<service_node>(elsewhere.begin(), elsewhere.begin() + 1)));
    CHECK(snode_pool->debug_refresh_in_progress());
}

TEST_CASE("Network", "[network][get_swarm_checks_age]") {
    session::network::config::SnodePool pool_config{
            .cache_expiration = 2h,
            .cache_min_lifetime = 2s,
            .enforce_subnet_diversity = false,
            .retry_delay = network::opt::retry_delay{50ms, 200ms},
            .netid = opt::netid::Target::testnet,
            .cache_min_swarm_size = 3,
            .cache_node_strike_threshold = 3};

    std::vector<service_node> snode_cache;
    for (uint16_t i = 0; i < 6; ++i)
        snode_cache.emplace_back(service_node{
                ed25519_pubkey::from_hex(
                        "4cb76fdc6d32278e3f83dbf608360ecc6b65727934b85d2fb86862ff98c46a{:02x}"_format(
                                i)),
                oxen::quic::ipv4{"192.168.0.{}"_format(i)},
                static_cast<uint16_t>(20000 + i),
                static_cast<uint16_t>(30000 + i),
                {2, 11, 0},
                static_cast<uint64_t>(i < 3 ? 0 : 1)});

    auto loop = std::make_shared<oxen::quic::Loop>();
    auto disk_loop = std::make_shared<oxen::quic::Loop>();
    auto snode_pool = std::make_shared<TestSnodePool>(pool_config, loop, disk_loop);
    snode_pool->update_cache(snode_cache);

    auto swarm_pubkey = x25519_pubkey::from_hex(
            "0000000000000000000000000000000000000000000000000000000000000000");

    // The check is scheduled onto the loop, so it has run by the time a later loop job does
    auto checks_for_one_get_swarm = [&] {
        snode_pool->debug_run_on_loop([&] {
            snode_pool->refresh_checks = 0;
            snode_pool->get_swarm(swarm_pubkey, true, [](auto, auto) {});
        });
        snode_pool->debug_run_on_loop([] {});
        return snode_pool->refresh_checks;
    };

    // Worked out from the pool and cached...
    CHECK(checks_for_one_get_swarm() == 1);

    // ... then answered from that cache, and from an override, each of which returns before the
    // swarm is worked out, and neither of which may skip checking whether the pool is stale
    CHECK(checks_for_one_get_swarm() == 1);

    std::vector<ed25519_pubkey> redirect;
    for (const auto& node : snode_cache)
        redirect.push_back(node.remote_pubkey);
    REQUIRE(snode_pool->record_swarm_redirect(swarm_pubkey, redirect));
    CHECK(checks_for_one_get_swarm() == 1);
}

TEST_CASE("Network", "[network][strike_expiry]") {
    session::network::config::SnodePool pool_config{
            .cache_expiration = 5min,
            .cache_min_lifetime = 5min,
            .enforce_subnet_diversity = false,
            .retry_delay = network::opt::retry_delay{50ms, 200ms},
            .netid = opt::netid::Target::testnet,
            .cache_min_size = 0,
            .cache_min_swarm_size = 0,
            .cache_num_nodes_to_use_for_refresh = 0,
            .cache_min_num_refresh_presence_to_include_node = 0,
            .cache_node_strike_threshold = 3};

    // Strikes are keyed by node pubkey, so these have to differ per node or striking one strikes
    // every node sharing its key
    std::vector<std::vector<unsigned char>> ed_pks{
            "4cb76fdc6d32278e3f83dbf608360ecc6b65727934b85d2fb86862ff98c46ab7"_hexbytes,
            "5ea34e72bb044654a6a23675690ef5ffaaf1656b02f93fb76655f9cbdbe89876"_hexbytes,
            "e17a692033200ae41350df9709754edde7343e2cf2f23e88f993319e0720e5e5"_hexbytes,
            "7b633fa6fb462b90db6f0f50384190ce7715e31b7aa93d87dbd7e94e33d4251f"_hexbytes};
    std::vector<service_node> snode_cache;

    for (uint16_t i = 0; i < ed_pks.size(); ++i)
        snode_cache.emplace_back(service_node{
                ed25519_pubkey::from_bytes(ed_pks[i]),
                oxen::quic::ipv4{"192.168.0.{}"_format(i)},
                static_cast<uint16_t>(20000 + i),
                static_cast<uint16_t>(30000 + i),
                {2, 11, 0},
                0});

    auto loop = std::make_shared<oxen::quic::Loop>();
    auto disk_loop = std::make_shared<oxen::quic::Loop>();
    auto snode_pool = std::make_shared<TestSnodePool>(pool_config, loop, disk_loop);
    snode_pool->reset_state_with_cache(snode_cache);

    snode_pool->record_node_failure(snode_cache[0], true);
    snode_pool->record_node_failure(snode_cache[1], true);
    REQUIRE(snode_pool->node_strike_count(snode_cache[0]) == 3);
    REQUIRE(snode_pool->get_unused_nodes(4).size() == 2);

    // Once the strikes are older than `STRIKE_EXPIRY` the node has to become selectable again; a
    // node dropped for a blip two days ago is not evidence about the node now
    snode_pool->debug_age_strikes(49h);
    CHECK(snode_pool->node_strike_count(snode_cache[0]) == 0);
    CHECK(snode_pool->get_unused_nodes(4).size() == 4);

    // ... and a fresh failure starts from one rather than stacking onto the expired ones, which is
    // also what stops the vector growing for the life of the process
    snode_pool->record_node_failure(snode_cache[0]);
    CHECK(snode_pool->node_strike_count(snode_cache[0]) == 1);
    CHECK(snode_pool->debug_recorded_strikes(snode_cache[0].remote_pubkey) == 1);
}

TEST_CASE("Network", "[network][refresh_callback_contract]") {
    session::network::config::SnodePool pool_config{
            .cache_expiration = 2h,
            .cache_min_lifetime = 2s,
            .enforce_subnet_diversity = false,
            .retry_delay = network::opt::retry_delay{50ms, 200ms},
            .netid = opt::netid::Target::testnet,
            .seed_nodes = {},
            .cache_min_size = 0,
            .cache_min_swarm_size = 0,
            .cache_num_nodes_to_use_for_refresh = 0,
            .cache_min_num_refresh_presence_to_include_node = 0,
            .cache_node_strike_threshold = 3};
    auto ed_pk = "4cb76fdc6d32278e3f83dbf608360ecc6b65727934b85d2fb86862ff98c46ab7"_hexbytes;
    std::vector<service_node> snode_cache;

    for (uint16_t i = 0; i < 5; ++i)
        snode_cache.emplace_back(service_node{
                ed25519_pubkey::from_bytes(ed_pk),
                oxen::quic::ipv4{"192.168.0.{}"_format(i)},
                static_cast<uint16_t>(20000 + i),
                static_cast<uint16_t>(30000 + i),
                {2, 11, 0},
                0});

    auto loop = std::make_shared<oxen::quic::Loop>();
    auto disk_loop = std::make_shared<oxen::quic::Loop>();
    auto snode_pool = std::make_shared<TestSnodePool>(pool_config, loop, disk_loop);

    auto run = [&snode_pool] {
        std::pair<bool, bool> result{false, true};  // {called, refreshed}
        snode_pool->debug_refresh_if_needed(
                [&result](bool refreshed) { result = {true, refreshed}; });
        return result;
    };

    // An empty cache and no seed nodes means the refresh cannot even start.  The callback still has
    // to run: callers set state up before calling (`_resync_clock` sets its in-progress id) and
    // never hearing back leaves that set for the life of the process.
    auto [called, refreshed] = run();
    CHECK(called);
    CHECK_FALSE(refreshed);

    // Nothing needing a refresh is the answer the caller asked for, not a failure to get one
    snode_pool->update_cache(snode_cache);
    std::tie(called, refreshed) = run();
    CHECK(called);
    CHECK(refreshed);

    // ... and a suspended pool reports that it didn't refresh rather than going quiet
    snode_pool->suspend();
    std::tie(called, refreshed) = run();
    CHECK(called);
    CHECK_FALSE(refreshed);
}

TEST_CASE("Network", "[network][suspend_refresh]") {
    session::network::config::SnodePool pool_config{
            .cache_expiration = 2h,
            .cache_min_lifetime = 2s,
            .enforce_subnet_diversity = false,
            .retry_delay = network::opt::retry_delay{50ms, 200ms},
            .netid = opt::netid::Target::testnet,
            .cache_min_size = 1,
            .cache_min_swarm_size = 1,
            .cache_num_nodes_to_use_for_refresh = 1,
            .cache_min_num_refresh_presence_to_include_node = 1,
            .cache_node_strike_threshold = 3};

    std::vector<service_node> snode_cache;
    for (uint16_t i = 0; i < 4; ++i)
        snode_cache.emplace_back(service_node{
                ed25519_pubkey::from_hex(
                        "4cb76fdc6d32278e3f83dbf608360ecc6b65727934b85d2fb86862ff98c46a{:02x}"_format(
                                i)),
                oxen::quic::ipv4{"192.168.0.{}"_format(i)},
                static_cast<uint16_t>(20000 + i),
                static_cast<uint16_t>(30000 + i),
                {2, 11, 0},
                0});

    // The default fetcher never answers, so a refresh stays in progress until the test ends it
    auto loop = std::make_shared<oxen::quic::Loop>();
    auto disk_loop = std::make_shared<oxen::quic::Loop>();
    auto snode_pool = std::make_shared<TestSnodePool>(pool_config, loop, disk_loop);
    snode_pool->update_cache(snode_cache);

    SECTION("Suspending abandons a refresh in progress, and answers what waits on it") {
        snode_pool->debug_start_refresh();
        REQUIRE(snode_pool->debug_refresh_in_progress());

        std::optional<bool> answer;
        snode_pool->debug_queue_post_refresh_callback(
                [&answer](bool refreshed) { answer = refreshed; });
        snode_pool->debug_set_refresh_failure_count(3);

        snode_pool->suspend();
        CHECK(answer == false);
        CHECK_FALSE(snode_pool->debug_refresh_in_progress());
        CHECK(snode_pool->debug_refresh_failure_count() == 0);
    }

    SECTION("A fetch belonging to an abandoned refresh leaves the next refresh alone") {
        snode_pool->debug_start_refresh();
        auto abandoned = snode_pool->debug_refresh_id();
        REQUIRE(abandoned);
        snode_pool->suspend();
        snode_pool->resume();

        snode_pool->debug_start_refresh();
        auto current = snode_pool->debug_refresh_id();
        REQUIRE(current);
        REQUIRE(current != abandoned);
        auto candidates = snode_pool->debug_refresh_candidate_count();

        snode_pool->debug_launch_refresh_request(*abandoned);
        CHECK(snode_pool->debug_refresh_id() == current);
        CHECK(snode_pool->debug_refresh_candidate_count() == candidates);
    }

    SECTION("An abandoned refresh's retry after running out of candidates restarts nothing") {
        // Running out schedules a retry of the whole refresh, after the retry delay
        auto run_out_then_suspend = [&] {
            snode_pool->debug_start_refresh();
            auto id = snode_pool->debug_refresh_id();
            REQUIRE(id);
            snode_pool->debug_clear_refresh_candidates();
            snode_pool->debug_launch_refresh_request(*id);
            snode_pool->suspend();
            snode_pool->resume();
        };
        auto past_retry_delay = [] { std::this_thread::sleep_for(500ms); };

        // Once it was the refresh that used to restart itself here
        run_out_then_suspend();
        past_retry_delay();
        CHECK_FALSE(snode_pool->debug_refresh_in_progress());

        // ... and with another refresh started by the time it fires, that one is left running
        run_out_then_suspend();
        snode_pool->debug_start_refresh();
        auto current = snode_pool->debug_refresh_id();
        REQUIRE(current);
        past_retry_delay();
        CHECK(snode_pool->debug_refresh_id() == current);
    }
}

namespace {

// Builds `count` nodes with distinct keys and addresses.  Nodes built with different `group`s are
// distinct from each other as well.
std::vector<service_node> make_nodes(uint16_t group, uint16_t count) {
    std::vector<service_node> nodes;

    for (uint16_t i = 0; i < count; ++i)
        nodes.emplace_back(service_node{
                ed25519_pubkey::from_hex("{:032x}{:032x}"_format(group + 1, i + 1)),
                oxen::quic::ipv4{"10.{}.0.{}"_format(group, i + 1)},
                static_cast<uint16_t>(20000 + i),
                static_cast<uint16_t>(30000 + i),
                {2, 11, 0},
                static_cast<uint64_t>(i % 4)});

    return nodes;
}

// Returns the body a direct `active_nodes_bin` request receives for `nodes`.
std::string direct_body(const std::vector<service_node>& nodes) {
    auto bin = to_snode_cache_bin(nodes);
    return std::string{reinterpret_cast<const char*>(bin.data()), bin.size()};
}

// Returns the body a routed `active_nodes_bin` request receives for `nodes`, which onion requests
// deliver base64-encoded.
std::string routed_body(const std::vector<service_node>& nodes) {
    return oxenc::to_base64(direct_body(nodes));
}

// Stands in for one of the pool's fetchers.  It records each request it is given and holds the
// request's callback until the test answers it, so a request the test never answers behaves like
// one a router is holding while it waits for paths.  The pool calls fetchers on its loop thread
// while the test reads them from its own, hence the lock.
struct FakeFetcher {
    struct Call {
        Request request;
        network_response_callback_t callback;
    };

    using answer_t = std::function<std::optional<std::string>(const service_node&)>;
    using hold_t = std::function<bool(const service_node&)>;

    std::mutex mutex;
    std::vector<Call> calls;

    // When `auto_answer` is set, the fetcher answers each request itself with what `auto_answer`
    // returns for the request's node, and a request it returns no value for fails.  The answer is
    // posted to `loop`, so it arrives after the fetcher has returned, as a real fetcher's does.  A
    // request to a node `hold` returns true for is left unanswered as usual.
    answer_t auto_answer;
    hold_t hold;
    std::shared_ptr<oxen::quic::Loop> loop;

    void answer_automatically(
            std::shared_ptr<oxen::quic::Loop> answer_loop, answer_t answer, hold_t held = nullptr) {
        std::lock_guard lock{mutex};
        loop = std::move(answer_loop);
        auto_answer = std::move(answer);
        hold = std::move(held);
    }

    SnodePool::network_fetcher_t fetcher() {
        return [this](Request request, network_response_callback_t callback) {
            std::lock_guard lock{mutex};
            auto node = std::get<service_node>(request.destination);
            calls.push_back({std::move(request), callback});

            if (!auto_answer || (hold && hold(node)))
                return;

            loop->call_soon([callback = std::move(callback), body = auto_answer(node)] {
                if (body)
                    callback(true, false, 200, {}, body);
                else
                    callback(false, false, -1, {}, "Failed");
            });
        };
    }

    std::vector<service_node> destinations() {
        std::lock_guard lock{mutex};
        std::vector<service_node> result;
        for (const auto& call : calls)
            result.push_back(std::get<service_node>(call.request.destination));
        return result;
    }

    size_t count() {
        std::lock_guard lock{mutex};
        return calls.size();
    }

    Call call(size_t index) {
        std::lock_guard lock{mutex};
        return calls.at(index);
    }

    service_node destination(size_t index) {
        return std::get<service_node>(call(index).request.destination);
    }
};

// Answers a fetcher call on the pool's loop thread, which is where a real fetcher calls back.  A
// call answered without a body fails.
void answer(TestSnodePool& pool, const FakeFetcher::Call& call, std::optional<std::string> body) {
    pool.debug_run_on_loop([&] {
        if (body)
            call.callback(true, false, 200, {}, std::move(body));
        else
            call.callback(false, false, -1, {}, "Failed");
    });
}

// Waits for `condition` to hold.  The pool retries a failed request after a delay on its loop, so
// a test sees the retry only some time after answering.
bool eventually(const std::function<bool()>& condition) {
    auto deadline = std::chrono::steady_clock::now() + 2s;

    while (!condition()) {
        if (std::chrono::steady_clock::now() > deadline)
            return false;

        std::this_thread::sleep_for(5ms);
    }

    return true;
}

bool contains(const std::vector<service_node>& nodes, const service_node& node) {
    return std::ranges::find(nodes, node) != nodes.end();
}

// Returns whether every node in `nodes[begin, end)` is one of `from`.
bool all_from(
        const std::vector<service_node>& nodes,
        size_t begin,
        size_t end,
        const std::vector<service_node>& from) {
    if (end > nodes.size() || begin > end)
        return false;

    return std::all_of(nodes.begin() + begin, nodes.begin() + end, [&from](const auto& node) {
        return contains(from, node);
    });
}

// Writes `nodes` in the format of the bundled fallback node list and removes the file again when
// destroyed.
struct FallbackPoolFile {
    std::filesystem::path path;

    explicit FallbackPoolFile(const std::vector<service_node>& nodes) :
            path{std::filesystem::temp_directory_path() /
                 "snode_pool_fallback_{}.json"_format(
                         std::chrono::steady_clock::now().time_since_epoch().count())} {
        std::string entries;

        for (const auto& node : nodes)
            entries +=
                    "{}{{\"pubkey_ed25519\":\"{}\",\"public_ip\":\"{}\",\"storage_port\":{},"
                    "\"storage_lmq_port\":{},\"swarm_id\":{}}}"_format(
                            (entries.empty() ? "" : ","),
                            node.remote_pubkey.hex(),
                            node.ip.to_string(),
                            node.https_port,
                            node.omq_port,
                            node.swarm_id);

        std::ofstream{path} << "{{\"height\":1,\"service_node_states\":[{}]}}"_format(entries);
    }

    ~FallbackPoolFile() {
        std::error_code ec;
        std::filesystem::remove(path, ec);
    }
};

}  // namespace

TEST_CASE("Network", "[network][refresh_routing]") {
    auto cache = make_nodes(0, 10);
    auto seeds = make_nodes(1, 2);
    auto refreshed = make_nodes(2, 8);
    auto fallback = make_nodes(3, 7);
    FallbackPoolFile fallback_file{fallback};

    session::network::config::SnodePool pool_config{
            .fallback_snode_pool_path = fallback_file.path,
            .cache_expiration = 2h,
            .cache_min_lifetime = 0ms,
            .enforce_subnet_diversity = false,
            .retry_delay = network::opt::retry_delay{10ms, 20ms},
            .netid = opt::netid::Target::testnet,
            .seed_nodes = seeds,
            .cache_min_size = 6,
            .cache_min_swarm_size = 1,
            .cache_num_nodes_to_use_for_refresh = 3,
            .cache_min_num_refresh_presence_to_include_node = 2,
            .cache_node_strike_threshold = 3};

    FakeFetcher direct;
    FakeFetcher routed;
    std::atomic<bool> router_connected = true;

    auto loop = std::make_shared<oxen::quic::Loop>();
    auto disk_loop = std::make_shared<oxen::quic::Loop>();
    auto snode_pool =
            std::make_shared<TestSnodePool>(pool_config, loop, disk_loop, direct.fetcher());
    snode_pool->set_routed_fetcher(
            routed.fetcher(), [&router_connected] { return router_connected.load(); });

    SECTION("A refresh from a healthy cache goes through the router when it is connected") {
        snode_pool->update_cache(cache);
        snode_pool->debug_start_refresh();

        REQUIRE(eventually([&] { return routed.count() == 3; }));
        CHECK(direct.count() == 0);

        for (size_t i = 0; i < 3; ++i) {
            CHECK(contains(cache, routed.destination(i)));
            answer(*snode_pool, routed.call(i), routed_body(refreshed));
        }

        CHECK_FALSE(snode_pool->debug_refresh_in_progress());
        CHECK(snode_pool->size() == refreshed.size());
    }

    SECTION("A refresh from seed nodes goes through the router when it is connected") {
        snode_pool->debug_start_refresh();

        REQUIRE(eventually([&] { return routed.count() == 1; }));
        CHECK(direct.count() == 0);
        CHECK(contains(seeds, routed.destination(0)));

        answer(*snode_pool, routed.call(0), routed_body(refreshed));
        CHECK(snode_pool->size() == refreshed.size());
    }

    SECTION("A refresh from a healthy cache goes direct when the router can't connect") {
        router_connected = false;
        snode_pool->update_cache(cache);
        snode_pool->debug_start_refresh();

        REQUIRE(eventually([&] { return direct.count() == 3; }));
        CHECK(routed.count() == 0);

        for (size_t i = 0; i < 3; ++i) {
            CHECK(contains(cache, direct.destination(i)));
            answer(*snode_pool, direct.call(i), direct_body(refreshed));
        }

        CHECK(snode_pool->size() == refreshed.size());
    }

    SECTION("An empty pool bootstraps directly from a seed node when the router can't connect") {
        router_connected = false;
        snode_pool->debug_start_refresh();

        REQUIRE(eventually([&] { return direct.count() == 1; }));
        CHECK(routed.count() == 0);
        CHECK(contains(seeds, direct.destination(0)));

        answer(*snode_pool, direct.call(0), direct_body(refreshed));
        CHECK(snode_pool->size() == refreshed.size());
    }

    SECTION("An empty pool falls back to the bundled node list when every seed node fails") {
        router_connected = false;
        snode_pool->debug_start_refresh();

        for (size_t i = 0; i < seeds.size(); ++i) {
            REQUIRE(eventually([&] { return direct.count() == i + 1; }));
            CHECK(contains(seeds, direct.destination(i)));
            answer(*snode_pool, direct.call(i), std::nullopt);
        }

        REQUIRE(eventually([&] { return snode_pool->size() == fallback.size(); }));
        CHECK_FALSE(snode_pool->debug_refresh_in_progress());
        CHECK(routed.count() == 0);
    }

    SECTION("A refresh that leaves too few usable nodes clears the strikes") {
        // This is the state after a long time without a working connection.  Every cached node has
        // been struck out, and the refresh that works once the connection is back returns the same
        // nodes.
        router_connected = false;
        snode_pool->update_cache(cache);
        for (const auto& node : cache)
            snode_pool->record_node_failure(node, true);
        REQUIRE(snode_pool->get_unused_nodes(3).empty());

        // A path build waiting on the refresh picks its nodes in the callback
        std::atomic<int> usable_in_callback = -1;
        snode_pool->debug_queue_post_refresh_callback([&](bool) {
            usable_in_callback = static_cast<int>(snode_pool->get_unused_nodes(3).size());
        });
        snode_pool->debug_start_refresh();

        REQUIRE(eventually([&] { return direct.count() == 3; }));
        for (size_t i = 0; i < 3; ++i)
            answer(*snode_pool, direct.call(i), direct_body(cache));

        REQUIRE(eventually([&] { return usable_in_callback != -1; }));
        CHECK(usable_in_callback == 3);
        CHECK(snode_pool->get_unused_nodes(cache.size()).size() == cache.size());
    }

    SECTION("A refresh that leaves enough usable nodes keeps the strikes") {
        // 6 of the 10 nodes are left, which is exactly `cache_min_size`
        router_connected = false;
        snode_pool->update_cache(cache);
        for (size_t i = 0; i < 4; ++i)
            snode_pool->record_node_failure(cache[i], true);
        snode_pool->debug_start_refresh();

        REQUIRE(eventually([&] { return direct.count() == 3; }));
        for (size_t i = 0; i < 3; ++i)
            answer(*snode_pool, direct.call(i), direct_body(cache));

        REQUIRE(eventually([&] { return !snode_pool->debug_refresh_in_progress(); }));
        for (size_t i = 0; i < cache.size(); ++i)
            CHECK(snode_pool->node_struck_out(cache[i]) == (i < 4));
    }

    SECTION("A router that can't connect until the pool is refreshed doesn't block the refresh") {
        // This router connects once the pool has been refreshed, as a real router does once it has
        // nodes to build paths from.  Its fetcher never answers before then, as a real router
        // holds requests until it has a path.
        router_connected = false;
        std::atomic<int> setup_refreshed = -1;
        snode_pool->debug_refresh_if_needed([&](bool pool_refreshed) {
            setup_refreshed = pool_refreshed;
            router_connected = pool_refreshed;
        });

        REQUIRE(eventually([&] { return direct.count() == 1; }));
        CHECK(routed.count() == 0);
        CHECK(contains(seeds, direct.destination(0)));

        answer(*snode_pool, direct.call(0), direct_body(refreshed));
        REQUIRE(eventually([&] { return setup_refreshed != -1; }));
        CHECK(setup_refreshed == 1);
        CHECK(snode_pool->size() == refreshed.size());

        // With the router connected, the next refresh goes through it
        snode_pool->debug_start_refresh();
        REQUIRE(eventually([&] { return routed.count() == 3; }));
        CHECK(direct.count() == 1);
    }
}

TEST_CASE("Network", "[network][refresh_routing_router_drops]") {
    auto cache = make_nodes(0, 10);
    auto refreshed = make_nodes(2, 8);

    session::network::config::SnodePool pool_config{
            .cache_expiration = 2h,
            .cache_min_lifetime = 0ms,
            .enforce_subnet_diversity = false,
            .retry_delay = network::opt::retry_delay{10ms, 20ms},
            .netid = opt::netid::Target::testnet,
            .seed_nodes = make_nodes(1, 2),
            .cache_min_size = 6,
            .cache_min_swarm_size = 1,
            .cache_num_nodes_to_use_for_refresh = 3,
            .cache_min_num_refresh_presence_to_include_node = 2,
            .cache_node_strike_threshold = 3};

    FakeFetcher direct;
    FakeFetcher routed;
    std::atomic<bool> router_connected = true;

    auto loop = std::make_shared<oxen::quic::Loop>();
    auto disk_loop = std::make_shared<oxen::quic::Loop>();
    auto snode_pool =
            std::make_shared<TestSnodePool>(pool_config, loop, disk_loop, direct.fetcher());
    snode_pool->set_routed_fetcher(
            routed.fetcher(), [&router_connected] { return router_connected.load(); });
    snode_pool->update_cache(cache);

    snode_pool->debug_start_refresh();
    REQUIRE(eventually([&] { return routed.count() == 3; }));
    REQUIRE(direct.count() == 0);

    // A router can hold a request while it waits for a path that needs this refresh, so each
    // routed request has to carry a deadline that covers that wait.  Without one, the request never
    // fails and the refresh never gets to retry it directly.  The deadline has to be longer than
    // the request timeout, or a request sent after an ordinary path build could expire first.
    auto check_routed_deadline = [&routed](size_t index) {
        auto request = routed.call(index).request;
        REQUIRE(request.overall_timeout.has_value());
        CHECK(*request.overall_timeout > request.request_timeout);
    };

    for (size_t i = 0; i < 3; ++i)
        check_routed_deadline(i);

    // The router loses its connection, so the failed request is retried directly
    router_connected = false;
    answer(*snode_pool, routed.call(0), std::nullopt);
    REQUIRE(eventually([&] { return direct.count() == 1; }));
    CHECK(routed.count() == 3);
    CHECK(contains(cache, direct.destination(0)));

    // A direct request has only its request timeout, so connecting to the node doesn't count
    // against it
    CHECK_FALSE(direct.call(0).request.overall_timeout.has_value());

    // The router reconnects, so a retry goes back through it
    router_connected = true;
    answer(*snode_pool, direct.call(0), std::nullopt);
    REQUIRE(eventually([&] { return routed.count() == 4; }));
    CHECK(direct.count() == 1);
    check_routed_deadline(3);

    // Responses that came by either route complete the refresh together
    answer(*snode_pool, routed.call(1), routed_body(refreshed));
    answer(*snode_pool, routed.call(2), routed_body(refreshed));
    router_connected = false;
    answer(*snode_pool, routed.call(3), std::nullopt);
    REQUIRE(eventually([&] { return direct.count() == 2; }));
    answer(*snode_pool, direct.call(1), direct_body(refreshed));

    CHECK_FALSE(snode_pool->debug_refresh_in_progress());
    CHECK(snode_pool->size() == refreshed.size());
}

TEST_CASE("Network", "[network][refresh_routing][refresh_fallback]") {
    auto cache = make_nodes(0, 10);
    auto seeds = make_nodes(1, 2);
    auto refreshed = make_nodes(2, 8);

    auto pool_config = [](std::vector<service_node> seed_nodes,
                          std::optional<std::filesystem::path> fallback_path) {
        return session::network::config::SnodePool{
                .fallback_snode_pool_path = std::move(fallback_path),
                .cache_expiration = 2h,
                .cache_min_lifetime = 0ms,
                .enforce_subnet_diversity = false,
                .retry_delay = network::opt::retry_delay{10ms, 20ms},
                .netid = opt::netid::Target::testnet,
                .seed_nodes = std::move(seed_nodes),
                .cache_min_size = 6,
                .cache_min_swarm_size = 1,
                .cache_num_nodes_to_use_for_refresh = 3,
                .cache_min_num_refresh_presence_to_include_node = 2,
                .cache_node_strike_threshold = 3};
    };

    // Returns an answer function that answers only requests to `nodes`, with `body`.
    auto answer_only = [](std::vector<service_node> nodes, std::string body) {
        return [nodes = std::move(nodes),
                body = std::move(body)](const service_node& node) -> std::optional<std::string> {
            if (!contains(nodes, node))
                return std::nullopt;
            return body;
        };
    };
    auto fail_all = [](const service_node&) -> std::optional<std::string> { return std::nullopt; };

    FakeFetcher direct;
    FakeFetcher routed;
    std::atomic<bool> router_connected = true;
    std::atomic<int> refresh_result = -1;

    auto loop = std::make_shared<oxen::quic::Loop>();
    auto disk_loop = std::make_shared<oxen::quic::Loop>();

    auto make_pool = [&](std::vector<service_node> seed_nodes,
                         bool with_router,
                         std::optional<std::filesystem::path> fallback_path = std::nullopt) {
        auto pool = std::make_shared<TestSnodePool>(
                pool_config(std::move(seed_nodes), std::move(fallback_path)),
                loop,
                disk_loop,
                direct.fetcher());
        if (with_router)
            pool->set_routed_fetcher(
                    routed.fetcher(), [&router_connected] { return router_connected.load(); });
        return pool;
    };

    // Starts a refresh whose outcome `refresh_result` records.  The callback is queued here rather
    // than when the pool is made, because `update_cache` runs the queued callbacks.
    auto start_refresh = [&refresh_result](TestSnodePool& pool) {
        refresh_result = -1;
        pool.debug_queue_post_refresh_callback([&refresh_result](bool ok) { refresh_result = ok; });
        pool.debug_start_refresh();
    };

    SECTION("With no router, the seed nodes are asked once every cached node has failed") {
        direct.answer_automatically(loop, answer_only(seeds, direct_body(refreshed)));
        auto snode_pool = make_pool(seeds, false);
        snode_pool->update_cache(cache);
        start_refresh(*snode_pool);

        REQUIRE(eventually([&] { return refresh_result != -1; }));
        CHECK(refresh_result == 1);
        auto asked = direct.destinations();
        REQUIRE(asked.size() == cache.size() + 1);
        CHECK(all_from(asked, 0, cache.size(), cache));
        CHECK(all_from(asked, cache.size(), asked.size(), seeds));
        CHECK(snode_pool->size() == refreshed.size());
    }

    SECTION("With a router that never answers, the seed nodes are asked directly in the end") {
        // The router reports itself connected throughout, but every request through it fails: the
        // cached nodes are asked through it, then the seed nodes, then the seed nodes directly.
        routed.answer_automatically(loop, fail_all);
        direct.answer_automatically(loop, answer_only(seeds, direct_body(refreshed)));
        auto snode_pool = make_pool(seeds, true);
        snode_pool->update_cache(cache);
        start_refresh(*snode_pool);

        REQUIRE(eventually([&] { return refresh_result != -1; }));
        CHECK(refresh_result == 1);
        auto through_router = routed.destinations();
        REQUIRE(through_router.size() == cache.size() + seeds.size());
        CHECK(all_from(through_router, 0, cache.size(), cache));
        CHECK(all_from(through_router, cache.size(), through_router.size(), seeds));
        REQUIRE(direct.count() == 1);
        CHECK(contains(seeds, direct.destination(0)));
        CHECK(snode_pool->size() == refreshed.size());

        // The refresh succeeded, so the next one starts from the cached nodes through the router
        // again
        routed.answer_automatically(loop, answer_only(refreshed, routed_body(refreshed)));
        start_refresh(*snode_pool);

        REQUIRE(eventually([&] { return refresh_result != -1; }));
        CHECK(refresh_result == 1);
        through_router = routed.destinations();
        CHECK(through_router.size() == cache.size() + seeds.size() + 3);
        CHECK(all_from(
                through_router, cache.size() + seeds.size(), through_router.size(), refreshed));
        CHECK(direct.count() == 1);
    }

    SECTION("With an empty pool, seed nodes that fail through the router are asked directly") {
        routed.answer_automatically(loop, fail_all);
        direct.answer_automatically(loop, answer_only(seeds, direct_body(refreshed)));
        auto snode_pool = make_pool(seeds, true);
        start_refresh(*snode_pool);

        REQUIRE(eventually([&] { return refresh_result != -1; }));
        CHECK(refresh_result == 1);
        auto through_router = routed.destinations();
        CHECK(through_router.size() == seeds.size());
        CHECK(all_from(through_router, 0, through_router.size(), seeds));
        REQUIRE(direct.count() == 1);
        CHECK(contains(seeds, direct.destination(0)));
        CHECK(snode_pool->size() == refreshed.size());
    }

    SECTION("Once the seed nodes have failed directly too, the chain starts over") {
        // Each cached node fails the first time it is asked and answers the second time, and the
        // seed nodes never answer by either route, so only a second pass over the cache, after the
        // seed nodes have been tried both ways, can succeed.
        std::mutex mutex;
        std::set<ed25519_pubkey> failed_once;
        routed.answer_automatically(
                loop, [&](const service_node& node) -> std::optional<std::string> {
                    std::lock_guard lock{mutex};
                    if (contains(seeds, node) || failed_once.insert(node.remote_pubkey).second)
                        return std::nullopt;
                    return routed_body(refreshed);
                });
        direct.answer_automatically(loop, fail_all);
        auto snode_pool = make_pool(seeds, true);
        snode_pool->update_cache(cache);
        start_refresh(*snode_pool);

        REQUIRE(eventually([&] { return refresh_result != -1; }));
        CHECK(refresh_result == 1);
        auto through_router = routed.destinations();
        auto first_pass_end = cache.size() + seeds.size();
        REQUIRE(through_router.size() == first_pass_end + 3);
        CHECK(all_from(through_router, 0, cache.size(), cache));
        CHECK(all_from(through_router, cache.size(), first_pass_end, seeds));
        CHECK(all_from(through_router, first_pass_end, through_router.size(), cache));
        auto asked_directly = direct.destinations();
        CHECK(asked_directly.size() == seeds.size());
        CHECK(all_from(asked_directly, 0, asked_directly.size(), seeds));
        CHECK(snode_pool->size() == refreshed.size());
    }

    SECTION("The bundled node list never replaces a saved one") {
        // Nothing answers until every cached node and seed node has failed.  The bundled list is
        // there to be used at that point, but the cached nodes are asked again instead.
        FallbackPoolFile fallback_file{make_nodes(3, 7)};
        std::mutex mutex;
        std::set<ed25519_pubkey> failed_once;
        direct.answer_automatically(
                loop, [&](const service_node& node) -> std::optional<std::string> {
                    std::lock_guard lock{mutex};
                    if (contains(seeds, node) || failed_once.insert(node.remote_pubkey).second)
                        return std::nullopt;
                    return direct_body(refreshed);
                });
        auto snode_pool = make_pool(seeds, false, fallback_file.path);
        snode_pool->update_cache(cache);
        start_refresh(*snode_pool);

        REQUIRE(eventually([&] { return refresh_result != -1; }));
        CHECK(refresh_result == 1);
        auto asked = direct.destinations();
        auto first_pass_end = cache.size() + seeds.size();
        REQUIRE(asked.size() == first_pass_end + 3);
        CHECK(all_from(asked, 0, cache.size(), cache));
        CHECK(all_from(asked, cache.size(), first_pass_end, seeds));
        CHECK(all_from(asked, first_pass_end, asked.size(), cache));
        CHECK(snode_pool->size() == refreshed.size());
    }

    SECTION("With no seed nodes configured, the cached nodes are asked again") {
        // Each cached node fails the first time it is asked and answers the second time
        std::mutex mutex;
        std::set<ed25519_pubkey> failed_once;
        direct.answer_automatically(
                loop, [&](const service_node& node) -> std::optional<std::string> {
                    std::lock_guard lock{mutex};
                    if (failed_once.insert(node.remote_pubkey).second)
                        return std::nullopt;
                    return direct_body(refreshed);
                });
        auto snode_pool = make_pool({}, false);
        snode_pool->update_cache(cache);
        start_refresh(*snode_pool);

        REQUIRE(eventually([&] { return refresh_result != -1; }));
        CHECK(refresh_result == 1);
        auto asked = direct.destinations();
        CHECK(asked.size() == cache.size() + 3);
        CHECK(all_from(asked, 0, asked.size(), cache));
        CHECK(snode_pool->size() == refreshed.size());
    }

    SECTION("Suspending the pool abandons a fallback to the seed nodes") {
        // The cached nodes fail and the seed nodes never answer, so the refresh is left waiting on
        // a seed node
        direct.answer_automatically(loop, fail_all, [&seeds](const service_node& node) {
            return contains(seeds, node);
        });
        auto snode_pool = make_pool(seeds, false);
        snode_pool->update_cache(cache);
        start_refresh(*snode_pool);

        REQUIRE(eventually([&] { return direct.count() == cache.size() + 1; }));
        REQUIRE(contains(seeds, direct.destination(cache.size())));

        snode_pool->suspend();
        snode_pool->resume();

        // Nothing is answered from here on, so the test ends with nothing queued on the loop
        direct.answer_automatically(loop, fail_all, [](const service_node&) { return true; });
        start_refresh(*snode_pool);

        REQUIRE(eventually([&] { return direct.count() == cache.size() + 4; }));
        auto asked = direct.destinations();
        CHECK(all_from(asked, cache.size() + 1, asked.size(), cache));
    }
}

TEST_CASE("Network", "[network][refresh_routing][router_wait]") {
    auto cache = make_nodes(0, 10);
    auto seeds = make_nodes(1, 2);
    auto refreshed = make_nodes(2, 8);

    // The router needs this many usable nodes to connect, as an onion path of three hops does
    constexpr size_t path_length = 3;

    // These are shortened from the pool's 10s and 1s so that a test which waits out the limit
    // doesn't take long.  A refresh that goes direct "at once" has to do so well inside the limit.
    constexpr auto wait_limit = 1s;
    constexpr auto check_interval = 20ms;
    constexpr auto well_inside_limit = 500ms;

    FakeFetcher direct;
    FakeFetcher routed;
    std::atomic<bool> router_connected = false;
    std::atomic<int> refresh_result = -1;

    auto loop = std::make_shared<oxen::quic::Loop>();
    auto disk_loop = std::make_shared<oxen::quic::Loop>();

    auto make_pool = [&](size_t router_min_usable_nodes) {
        auto pool = std::make_shared<TestSnodePool>(
                session::network::config::SnodePool{
                        .cache_expiration = 2h,
                        .cache_min_lifetime = 0ms,
                        .enforce_subnet_diversity = false,
                        .retry_delay = network::opt::retry_delay{10ms, 20ms},
                        .netid = opt::netid::Target::testnet,
                        .seed_nodes = seeds,
                        .cache_min_size = 6,
                        .cache_min_swarm_size = 1,
                        .cache_num_nodes_to_use_for_refresh = 3,
                        .cache_min_num_refresh_presence_to_include_node = 2,
                        .cache_node_strike_threshold = 3,
                        .router_min_usable_nodes = router_min_usable_nodes},
                loop,
                disk_loop,
                direct.fetcher());
        pool->set_routed_fetcher(
                routed.fetcher(), [&router_connected] { return router_connected.load(); });
        pool->debug_set_router_wait(wait_limit, check_interval);
        return pool;
    };
    auto snode_pool = make_pool(path_length);

    // Sets the pool to `nodes` and makes it expired, as a pool loaded at launch more than two hours
    // after it was last refreshed is
    auto expire_pool = [&](TestSnodePool& pool, const std::vector<service_node>& nodes) {
        pool.update_cache(nodes);
        pool.debug_age_pool(3h);
    };

    // Asks for a refresh as the clock resync does at launch, and records its outcome in
    // `refresh_result`
    auto ask_for_refresh = [&](TestSnodePool& pool) {
        refresh_result = -1;
        pool.debug_refresh_if_needed([&refresh_result](bool ok) { refresh_result = ok; });
    };

    // Waits long enough that a refresh which wasn't going to wait would have sent its requests
    auto settle = [] { std::this_thread::sleep_for(100ms); };

    SECTION("An expired pool is refreshed through the router once it connects") {
        expire_pool(*snode_pool, cache);
        ask_for_refresh(*snode_pool);
        settle();

        CHECK(direct.count() == 0);
        CHECK(routed.count() == 0);
        CHECK(refresh_result == -1);
        CHECK(snode_pool->debug_refresh_in_progress());

        router_connected = true;
        REQUIRE(eventually([&] { return routed.count() == 3; }));
        CHECK(direct.count() == 0);

        for (size_t i = 0; i < 3; ++i) {
            CHECK(contains(cache, routed.destination(i)));
            answer(*snode_pool, routed.call(i), routed_body(refreshed));
        }

        REQUIRE(eventually([&] { return refresh_result != -1; }));
        CHECK(refresh_result == 1);
        CHECK(snode_pool->size() == refreshed.size());
    }

    SECTION("A router that never connects is given up on after the limit") {
        // The refresh then goes direct and down the fallback chain: the cached nodes fail, so a
        // seed node is asked, without waiting for the router again
        direct.answer_automatically(loop, [&seeds, &refreshed](const service_node& node) {
            return (contains(seeds, node) ? std::optional{direct_body(refreshed)} : std::nullopt);
        });
        auto started = std::chrono::steady_clock::now();
        expire_pool(*snode_pool, cache);
        ask_for_refresh(*snode_pool);

        REQUIRE(eventually([&] { return direct.count() > 0; }));
        CHECK(std::chrono::steady_clock::now() - started >= wait_limit - 100ms);
        REQUIRE(eventually([&] { return refresh_result != -1; }));
        CHECK(refresh_result == 1);

        auto asked = direct.destinations();
        REQUIRE(asked.size() == cache.size() + 1);
        CHECK(all_from(asked, 0, cache.size(), cache));
        CHECK(all_from(asked, cache.size(), asked.size(), seeds));
        CHECK(routed.count() == 0);
    }

    SECTION("An empty pool is refreshed directly at once") {
        auto started = std::chrono::steady_clock::now();
        ask_for_refresh(*snode_pool);

        REQUIRE(eventually([&] { return direct.count() == 1; }));
        CHECK(std::chrono::steady_clock::now() - started < well_inside_limit);
        CHECK(contains(seeds, direct.destination(0)));

        answer(*snode_pool, direct.call(0), direct_body(refreshed));
        REQUIRE(eventually([&] { return refresh_result != -1; }));
        CHECK(refresh_result == 1);
    }

    SECTION("A pool with too few usable nodes is refreshed directly at once") {
        // All ten nodes are saved, but eight are struck out, which leaves fewer than a path needs
        expire_pool(*snode_pool, cache);
        for (size_t i = 0; i < 8; ++i)
            snode_pool->record_node_failure(cache[i], true);
        auto started = std::chrono::steady_clock::now();
        ask_for_refresh(*snode_pool);

        REQUIRE(eventually([&] { return direct.count() == 3; }));
        CHECK(std::chrono::steady_clock::now() - started < well_inside_limit);
        CHECK(routed.count() == 0);
    }

    SECTION("A refresh due after the router drops waits for it to come back") {
        router_connected = true;
        expire_pool(*snode_pool, cache);
        ask_for_refresh(*snode_pool);
        REQUIRE(eventually([&] { return routed.count() == 3; }));
        for (size_t i = 0; i < 3; ++i)
            answer(*snode_pool, routed.call(i), routed_body(refreshed));
        REQUIRE(eventually([&] { return refresh_result == 1; }));

        // The router loses its paths, and the pool expires again
        router_connected = false;
        snode_pool->debug_age_pool(3h);
        ask_for_refresh(*snode_pool);
        settle();
        CHECK(direct.count() == 0);
        CHECK(routed.count() == 3);

        router_connected = true;
        REQUIRE(eventually([&] { return routed.count() == 6; }));
        for (size_t i = 3; i < 6; ++i)
            answer(*snode_pool, routed.call(i), routed_body(refreshed));
        REQUIRE(eventually([&] { return refresh_result != -1; }));
        CHECK(refresh_result == 1);
        CHECK(direct.count() == 0);
    }

    SECTION("Suspending ends a refresh that is waiting for the router") {
        expire_pool(*snode_pool, cache);
        ask_for_refresh(*snode_pool);
        settle();
        REQUIRE(refresh_result == -1);

        snode_pool->suspend();
        CHECK(refresh_result == 0);
        CHECK_FALSE(snode_pool->debug_refresh_in_progress());

        // Nothing it scheduled runs afterwards, even once the pool is resumed
        snode_pool->resume();
        std::this_thread::sleep_for(wait_limit + 200ms);
        CHECK(direct.count() == 0);
        CHECK(routed.count() == 0);
        CHECK_FALSE(snode_pool->debug_refresh_in_progress());
    }

    SECTION("A path build that needs the refresh doesn't wait for the router") {
        // With too few nodes for a path, the router's path build asks the pool for a refresh, and
        // the clock resync asks for one too.  The router can't connect until the refresh has
        // filled the pool, so the refresh goes direct at once and answers both.
        expire_pool(*snode_pool, std::vector<service_node>(cache.begin(), cache.begin() + 2));
        std::atomic<int> path_build_result = -1;
        auto started = std::chrono::steady_clock::now();
        snode_pool->debug_refresh_if_needed(
                [&path_build_result](bool ok) { path_build_result = ok; });
        ask_for_refresh(*snode_pool);

        REQUIRE(eventually([&] { return direct.count() == 1; }));
        CHECK(std::chrono::steady_clock::now() - started < well_inside_limit);
        answer(*snode_pool, direct.call(0), direct_body(refreshed));

        REQUIRE(eventually([&] { return path_build_result != -1 && refresh_result != -1; }));
        CHECK(path_build_result == 1);
        CHECK(refresh_result == 1);
        CHECK(direct.count() == 1);
        CHECK(routed.count() == 0);
    }

    SECTION("A pool with no minimum set never waits for the router") {
        // The pool has no minimum with any router other than the onion request router
        auto pool = make_pool(0);
        auto started = std::chrono::steady_clock::now();
        expire_pool(*pool, cache);
        ask_for_refresh(*pool);

        REQUIRE(eventually([&] { return direct.count() == 3; }));
        CHECK(std::chrono::steady_clock::now() - started < well_inside_limit);
        CHECK(routed.count() == 0);
    }
}
