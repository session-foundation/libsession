#include "common.hpp"

namespace {

core::Core::network_factory mock_factory(Client& c, MockNetwork** made = nullptr) {
    return [&c, made](network::config::Config config) {
        auto net = std::make_unique<MockNetwork>(std::move(config));
        net->core = &c.core;
        if (made)
            *made = net.get();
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

TEST_CASE("Client: auto-downloads wait for a network", "[client][network][auto]") {
    TempCacheDir dir;
    std::vector<AttachmentProgress> progress;
    callbacks cbs;
    cbs.attachment_progress = [&](const ConversationId&, const AttachmentProgress& p) {
        progress.push_back(p);
    };
    TempClient c{cbs};
    c->set_cache_dir(dir.path);

    SenderKeys peer;
    auto convo = ConversationId::dm(peer.session_id);
    c->open_dm(convo, await);
    c->conversation(convo, await)->set_auto_download(AutoDownload::all, await);

    std::vector<std::byte> image(4000);
    random::fill(image);
    auto [ct, key] = attachment::encrypt(random::random(32), image, attachment::Domain::ATTACHMENT);
    deliver(*c,
            peer,
            "",
            from_epoch_ms(1000),
            "h1",
            "",
            std::nullopt,
            [&](SessionProtos::DataMessage& data) {
                auto* a = data.add_attachments();
                a->set_id(1);
                a->set_url(network::file_server::generate_download_url("img", {}, true));
                a->set_key(std::string{reinterpret_cast<const char*>(key.data()), key.size()});
                a->set_size(image.size());
                a->set_contenttype("image/png");
            });
    sync(*c);

    // Nothing was started, so there is nothing to report -- not even a failure.
    CHECK(progress.empty());

    MockNetwork* net = nullptr;
    c->make_network(mock_factory(*c, &net));
    sync(*c);
    REQUIRE(net);
    CHECK(net->downloads.size() == 1);
}

TEST_CASE("Client: no automatic download starts while wound down", "[client][network][auto]") {
    TempCacheDir dir;
    TempClient c;
    c->set_cache_dir(dir.path);
    MockNetwork* net = nullptr;
    c->make_network(mock_factory(*c, &net));

    SenderKeys peer;
    auto convo = ConversationId::dm(peer.session_id);
    c->open_dm(convo, await);
    c->conversation(convo, await)->set_auto_download(AutoDownload::all, await);

    c->wind_down();
    TestHelper::drain(c->core);
    std::vector<std::byte> image(4000);
    random::fill(image);
    auto [ct, key] = attachment::encrypt(random::random(32), image, attachment::Domain::ATTACHMENT);
    deliver(*c,
            peer,
            "",
            from_epoch_ms(1000),
            "h1",
            "",
            std::nullopt,
            [&](SessionProtos::DataMessage& data) {
                auto* a = data.add_attachments();
                a->set_id(1);
                a->set_url(network::file_server::generate_download_url("img", {}, true));
                a->set_key(std::string{reinterpret_cast<const char*>(key.data()), key.size()});
                a->set_size(image.size());
                a->set_contenttype("image/png");
            });
    sync(*c);
    CHECK(net->downloads.empty());

    // Queued behind the resume, which is a job on the Client's queue.
    c->resume();
    c->conversations(await);
    CHECK(net->downloads.size() == 1);
}
