#include <atomic>
#include <catch2/catch_test_macros.hpp>
#include <future>
#include <mutex>
#include <session/core.hpp>
#include <session/network/session_network.hpp>
#include <thread>

#include "test_helper.hpp"
#include "utils.hpp"

using namespace session;
using namespace oxenc::literals;
using namespace std::literals;

TEST_CASE("Core can hold an optional Network interface", "[core][network]") {
    core::callbacks callbacks;
    auto db_path = std::filesystem::temp_directory_path() / "test_core_network.db";
    if (std::filesystem::exists(db_path))
        std::filesystem::remove(db_path);

    core::Core core{db_path, callbacks};

    SECTION("Network is initially null") {
        CHECK(core.network() == nullptr);
    }

    SECTION("Network can be made and retrieved") {
        auto& attached = core.make_network(network::config::Config{});
        CHECK(core.network() == &attached);
    }

    if (std::filesystem::exists(db_path))
        std::filesystem::remove(db_path);
}

namespace {

constexpr auto PEER = "05fe94b7ad4b7f1cc1bb92671f1f0d243f226e115b33770465e82b503fc3e96e1f"_hex_b;

std::vector<std::byte> some_content() {
    return {std::byte{1}, std::byte{2}, std::byte{3}};
}

// Notes the thread each request is sent from.
struct SenderNotingNetwork : HoldingNetwork {
    using HoldingNetwork::HoldingNetwork;
    std::vector<std::thread::id> senders;

    void send_request(
            network::Request request, network::network_response_callback_t callback) override {
        senders.push_back(std::this_thread::get_id());
        HoldingNetwork::send_request(std::move(request), std::move(callback));
    }
};

}  // namespace

TEST_CASE(
        "Core: a swarm lookup answered on the Network's thread continues on Core's loop",
        "[core][network]") {
    TempCore core;
    auto core_loop = core->loop().call_get([] { return std::this_thread::get_id(); });
    auto* net = attach_mock_network<SenderNotingNetwork>(*core);
    net->hold_swarm_lookups = true;
    TestHelper::seed_pfs_nak(*core, PEER);

    core->send_dm(PEER, some_content(), clock_now_ms());
    TestHelper::drain(*core);
    REQUIRE(net->senders.empty());

    net->answer_lookups();
    TestHelper::drain(*core);
    REQUIRE(net->senders.size() == 1);
    CHECK(net->senders[0] == core_loop);
}

TEST_CASE("Core: a swarm lookup answered as the Network goes fails the send", "[core][network]") {
    // The lookup's answer is queued on Core's loop and only runs once the Network has been
    // destroyed, so there is nothing left to send through.
    std::mutex m;
    std::vector<std::pair<core::MessageSendStatus, std::thread::id>> statuses;
    core::callbacks cbs;
    cbs.message_send_status = [&](int64_t, core::MessageSendStatus s, auto) {
        std::lock_guard lock{m};
        statuses.emplace_back(s, std::this_thread::get_id());
    };
    TempCore core{cbs};
    auto core_loop = core->loop().call_get([] { return std::this_thread::get_id(); });
    auto* net = attach_mock_network<HoldingNetwork>(*core);
    net->hold_swarm_lookups = true;
    auto holding = net->holding.get_future();
    TestHelper::seed_pfs_nak(*core, PEER);

    core->send_dm(PEER, some_content(), clock_now_ms());
    holding.wait();

    core.core.reset();

    std::lock_guard lock{m};
    REQUIRE_FALSE(statuses.empty());
    CHECK(statuses.back().first == core::MessageSendStatus::network_error);
    CHECK(statuses.back().second == core_loop);
}

namespace {

core::Core::network_factory mock_factory(core::Core& core, bool& called) {
    return [&core, &called](network::config::Config config) {
        called = true;
        auto net = std::make_unique<MockNetwork>(std::move(config));
        net->core = &core;
        return net;
    };
}

}  // namespace

TEST_CASE("Core: make_network takes options, a Config, or a factory", "[core][network]") {
    TempCore core;
    bool factory_called = false;

    auto offset_of = [](network::Network& net) {
        return TestHelper::network_config(net).min_network_offset;
    };

    SECTION("options") {
        auto& net = core->make_network(network::opt::min_network_offset{2s});
        CHECK(core->network() == &net);
        CHECK(offset_of(net) == 2s);
    }
    SECTION("a ready Config") {
        auto& net =
                core->make_network(network::config::Config{network::opt::min_network_offset{2s}});
        CHECK(core->network() == &net);
        CHECK(offset_of(net) == 2s);
    }
    SECTION("a factory and options") {
        auto& net = core->make_network(
                mock_factory(*core, factory_called), network::opt::min_network_offset{2s});
        CHECK(factory_called);
        CHECK(dynamic_cast<MockNetwork*>(&net));
        CHECK(offset_of(net) == 2s);
    }
    SECTION("a factory and a ready Config") {
        auto& net = core->make_network(
                mock_factory(*core, factory_called),
                network::config::Config{network::opt::min_network_offset{2s}});
        CHECK(factory_called);
        CHECK(offset_of(net) == 2s);
    }
    SECTION("a factory alone") {
        core->make_network(mock_factory(*core, factory_called));
        CHECK(factory_called);
    }
    SECTION("only once") {
        core->make_network(mock_factory(*core, factory_called));
        CHECK_THROWS_AS(
                core->make_network(mock_factory(*core, factory_called)),
                core::network_already_attached);
    }
}

TEST_CASE("Core: a network's status hook runs on Core's loop", "[core][network]") {
    TempCore core;
    auto core_loop = core->loop().call_get([] { return std::this_thread::get_id(); });

    // A direct-routed network does not change status until it is torn down, when it reports
    // `disconnected`; so that is the one call to expect.
    std::mutex m;
    std::vector<std::pair<network::ConnectionStatus, std::thread::id>> seen;
    network::config::Config config{
            network::opt::on_status_changed{[&](network::ConnectionStatus s) {
                std::lock_guard lock{m};
                seen.emplace_back(s, std::this_thread::get_id());
            }}};
    config.router = network::opt::router::Type::direct;
    bool called = false;
    core->make_network(mock_factory(*core, called), std::move(config));

    core.core.reset();

    std::lock_guard lock{m};
    REQUIRE(seen.size() == 1);
    CHECK(seen[0].first == network::ConnectionStatus::disconnected);
    CHECK(seen[0].second == core_loop);
}

TEST_CASE("Core: a network's status hook sees its first transition", "[core][network]") {
    // An onion-routed network starts building paths as soon as it is constructed, so its first
    // change of status happens before the constructor has returned.
    std::promise<network::ConnectionStatus> first;
    std::atomic<bool> fired{false};
    bool called = false;
    TempCore core;
    core->make_network(
            mock_factory(*core, called),
            network::opt::on_status_changed{[&](network::ConnectionStatus s) {
                if (!fired.exchange(true))
                    first.set_value(s);
            }});
    CHECK(first.get_future().get() == network::ConnectionStatus::connecting);
}
