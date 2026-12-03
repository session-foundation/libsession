#include "common.hpp"

namespace {

core::Core::network_factory mock_factory(Client& c) {
    return [&c](network::config::Config config) {
        auto net = std::make_unique<MockNetwork>(std::move(config));
        net->core = &c.core;
        return net;
    };
}

}  // namespace

TEST_CASE("Client: a network's status hook goes through the dispatcher", "[client][network]") {
    // An onion-routed network starts building paths as soon as it is constructed, so it has a
    // status to report straight away, and the hook is there to hear it.
    std::promise<std::function<void()>> dispatched;
    std::atomic<bool> fired{false};
    std::optional<network::ConnectionStatus> status;
    std::thread::id ran_on;

    TempClient c;
    c->set_dispatcher([&](std::function<void()> job) {
        if (!fired.exchange(true))
            dispatched.set_value(std::move(job));
    });
    // Queued behind setting the dispatcher, so that has happened once this returns.
    c->conversations(await);
    c->make_network(
            mock_factory(*c), network::opt::on_status_changed{[&](network::ConnectionStatus s) {
                status = s;
                ran_on = std::this_thread::get_id();
            }});

    auto job = dispatched.get_future().get();
    CHECK_FALSE(status);
    job();
    CHECK(status == network::ConnectionStatus::connecting);
    CHECK(ran_on == std::this_thread::get_id());
}
