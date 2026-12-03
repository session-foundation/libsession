#include "common.hpp"

namespace {

constexpr auto peer = "05fe94b7ad4b7f1cc1bb92671f1f0d243f226e115b33770465e82b503fc3e96e1f"_hex_b;

// A retrieve's answer carrying `data` in the default namespace and nothing in the others, one
// result per subrequest, since Core matches them up by position.
std::string retrieve_answer(
        std::span<const std::byte> request_body,
        std::span<const std::byte> data,
        std::string hash) {
    auto batch = parse_json(request_body);
    auto results = nlohmann::json::array();
    for (const auto& r : batch["requests"]) {
        nlohmann::json body{{"messages", nlohmann::json::array()}};
        if (r["params"]["namespace"] == static_cast<int16_t>(config::Namespace::Default))
            body["messages"].push_back({{"data", oxenc::to_base64(data)}, {"hash", hash}});
        results.push_back({{"code", 200}, {"body", std::move(body)}});
    }
    return nlohmann::json{{"results", std::move(results)}}.dump();
}

// What a shutdown reported, and on which thread.
struct Answer {
    bool forced;
    std::thread::id thread;
};

// A shutdown handler that records its answer for a test to wait on.
struct Answered {
    std::promise<Answer> promise;
    std::future<Answer> future = promise.get_future();

    result_function<bool> handler() {
        return [this](Expected<bool> forced) {
            promise.set_value({*forced, std::this_thread::get_id()});
        };
    }
};

std::thread::id core_loop_thread(Client& c) {
    return c.core.loop().call_get([] { return std::this_thread::get_id(); });
}

// A job held on the disk queue until released, which keeps that queue busy for as long as a test
// needs a drain not to finish.
struct HeldDiskJob {
    std::promise<void> started, release;

    explicit HeldDiskJob(Client& c) {
        TestHelper::client_post_disk(c, [this, released = release.get_future().share()] {
            started.set_value();
            released.wait();
        });
        started.get_future().wait();
    }
};

// Waits for a drain to have stopped the queues.  A spin rather than a wait on something the drain
// signals, since what a timed-out drain decides is exactly what has to be observed before the work
// holding it up is let go.
void until_stopped(Client& c) {
    while (TestHelper::client_queues_running(c) > 0)
        std::this_thread::yield();
}

}  // namespace

TEST_CASE("Client: destroyed with an upload in flight", "[client][shutdown][attachments]") {
    // From #194.  An upload's completion is queued onto the Client's own queue by the network as
    // it is torn down; the queue has to still be there to take it, and it then runs with the
    // network gone.  Either way the message ends up failed, and so retryable.
    TempCacheDir dir;
    auto photo = dir.path / "beach.png";
    std::ofstream{photo, std::ios::binary} << "not really a file";

    for (bool succeed : {false, true}) {
        CAPTURE(succeed);

        std::mutex m;
        std::vector<Message> updates;
        callbacks cbs{.messages_updated = [&](std::vector<Message>&& msgs) {
            std::lock_guard lock{m};
            for (auto& msg : msgs)
                updates.push_back(std::move(msg));
        }};
        TempClient c{cbs};
        auto* net = attach_mock_network<HoldingNetwork>(c->core);
        net->uploads_succeed = succeed;
        TestHelper::seed_pfs_nak(c->core, own_sid(*c));

        auto holding = net->holding.get_future();
        auto id = c->send_message(
                ConversationId::dm(own_sid(*c)),
                {.attachments = {OutgoingAttachment{.path = photo}}},
                await);
        holding.wait();

        c.client.reset();

        std::lock_guard lock{m};
        CHECK(std::ranges::any_of(updates, [&](const Message& msg) {
            return msg.id == id && msg.send_state == SendState::failed;
        }));
    }
}

TEST_CASE("Client: a send cut off by a shutdown is interrupted", "[client][shutdown][send]") {
    // The store fails as the network goes, and that failure comes back through Core to the Client,
    // which has to find its queue still running.  Nobody can say whether the store got there, so
    // it is recorded as interrupted -- reported then, not only relabelled at the next start.
    std::mutex m;
    std::vector<Message> updates;
    callbacks cbs{.messages_updated = [&](std::vector<Message>&& msgs) {
        std::lock_guard lock{m};
        for (auto& msg : msgs)
            updates.push_back(std::move(msg));
    }};
    TempClient c{cbs};
    attach_mock_network<HoldingNetwork>(c->core);
    TestHelper::seed_pfs_nak(c->core, peer);
    TestHelper::seed_pfs_nak(c->core, own_sid(*c));

    auto id = c->send_message(ConversationId::dm(peer), {.body = "did this land?"}, await);
    REQUIRE(c->message(id, await)->send_state == SendState::sending);

    CHECK_FALSE(c->shutdown(std::nullopt, await));
    {
        std::lock_guard lock{m};
        REQUIRE_FALSE(updates.empty());
        CHECK(updates.back().id == id);
        CHECK(updates.back().send_state == SendState::interrupted);
        CHECK(updates.back().sync_send_state == SendState::interrupted);
    }

    c.reopen();
    CHECK(c->message(id, await)->send_state == SendState::interrupted);
}

TEST_CASE("Client: destroyed with a retrieve in flight", "[client][shutdown][receive]") {
    // A retrieve answered as the network goes hands Core a message, and Core hands it to the
    // Client: that has to find the Client still whole, and the message is kept.
    TempClient c;
    auto* net = attach_mock_network<HoldingNetwork>(c->core);

    SenderKeys sender;
    auto ts = clock_now_ms();
    SessionProtos::Content content;
    content.set_sigtimestamp(static_cast<uint64_t>(ts.time_since_epoch().count()));
    content.mutable_datamessage()->set_body("hello there");
    auto plaintext = content.SerializeAsString();
    auto dm = encode_dm_v1(
            std::as_bytes(std::span{plaintext}), sender.ed_sk, ts, own_sid(*c), std::nullopt);

    net->answer_at_teardown = [&](const network::Request& r) -> std::optional<std::string> {
        return retrieve_answer(*r.body, dm, "hash1");
    };
    TestHelper::start_receiving(c->core);

    c.reopen();
    auto convo = c->conversation(ConversationId::dm(sender.session_id), await);
    REQUIRE(convo);
    CHECK(preview_body(*convo) == "hello there");
}

TEST_CASE("Client: work crossing all three queues finishes before shutdown", "[client][shutdown]") {
    // Core's queue to the Client's, to the disk queue and back to Core's: each hop is queued by the
    // one before, so this is only finished if the queues are drained together.
    TempClient c;
    auto& client = *c;
    auto finished = std::make_shared<std::atomic<bool>>(false);

    std::promise<void> release;
    client.core.call_soon([&client, finished, released = release.get_future().share()] {
        released.wait();
        TestHelper::client_call_soon(client, [&client, finished] {
            TestHelper::client_post_disk(client, [&client, finished] {
                client.core.call_soon([finished] { *finished = true; });
            });
        });
    });

    SECTION("shut down") {
        Answered answered;
        client.shutdown(std::nullopt, answered.handler());
        release.set_value();
        CHECK_FALSE(answered.future.get().forced);
        CHECK(*finished);
    }
    SECTION("destroyed") {
        std::thread destroyer{[&] { c.client.reset(); }};
        release.set_value();
        destroyer.join();
        CHECK(*finished);
    }
}

TEST_CASE("Client: a shutdown that runs out of time says so", "[client][shutdown]") {
    TempClient c;

    SECTION("in time") {
        Answered answered;
        c->shutdown(std::nullopt, answered.handler());
        CHECK_FALSE(answered.future.get().forced);
        CHECK(TestHelper::client_queues_running(*c) == 0);
    }
    SECTION("out of time") {
        HeldDiskJob held{*c};
        bool behind_ran = false;
        TestHelper::client_post_disk(*c, [&] { behind_ran = true; });

        Answered answered;
        c->shutdown(0ms, answered.handler());
        until_stopped(*c);
        held.release.set_value();

        CHECK(answered.future.get().forced);
        CHECK_FALSE(behind_ran);
    }
    SECTION("blocking") {
        CHECK_FALSE(c->shutdown(std::nullopt, await));
        CHECK(TestHelper::client_queues_running(*c) == 0);
    }
}

TEST_CASE("Client: a shorter shutdown cuts a longer one short", "[client][shutdown]") {
    TempClient c;
    HeldDiskJob held{*c};

    Answered open_ended, short_limit;
    c->shutdown(std::nullopt, open_ended.handler());
    c->shutdown(0ms, short_limit.handler());
    until_stopped(*c);
    held.release.set_value();

    CHECK(short_limit.future.get().forced);
    // It did not drop anything itself: the shorter one did.
    CHECK_FALSE(open_ended.future.get().forced);
}

TEST_CASE("Client: where a shutdown's handler runs", "[client][shutdown][dispatcher]") {
    TempClient c;

    SECTION("on Core's loop without a dispatcher") {
        Answered answered;
        c->shutdown(std::nullopt, answered.handler());
        CHECK(answered.future.get().thread == core_loop_thread(*c));
    }
    SECTION("through the dispatcher") {
        std::promise<std::function<void()>> dispatched;
        c->set_dispatcher([&](std::function<void()> job) { dispatched.set_value(std::move(job)); });

        Answered answered;
        c->shutdown(std::nullopt, answered.handler());
        auto job = dispatched.get_future().get();
        CHECK(answered.future.wait_for(0s) == std::future_status::timeout);

        job();
        auto answer = answered.future.get();
        CHECK(answer.thread == std::this_thread::get_id());
        CHECK_FALSE(answer.forced);
    }
    SECTION("destroying the Client from it") {
        std::promise<std::function<void()>> dispatched;
        c->set_dispatcher([&](std::function<void()> job) { dispatched.set_value(std::move(job)); });

        bool destroyed = false;
        c->shutdown(std::nullopt, [&](Expected<bool>) {
            c.client.reset();
            destroyed = true;
        });
        dispatched.get_future().get()();
        CHECK(destroyed);
    }
}

TEST_CASE("Client: destroyed straight after a shutdown is started", "[client][shutdown]") {
    // Destruction runs a shutdown of its own and then waits for the one already started, whose
    // last step reaches the Client.  Repeated, since what it guards against is a race.
    auto answered_by_destruction = [](const std::function<void(TempClient&, Answered&)>& destroy) {
        for (int i = 0; i < 20; i++) {
            TempClient c;
            Answered answered;
            destroy(c, answered);
            REQUIRE(answered.future.wait_for(0s) == std::future_status::ready);
            CHECK_FALSE(answered.future.get().forced);
        }
    };

    SECTION("with nothing queued") {
        answered_by_destruction([](TempClient& c, Answered& answered) {
            c->shutdown(std::nullopt, answered.handler());
            c.client.reset();
        });
    }
    SECTION("with work holding both up") {
        answered_by_destruction([](TempClient& c, Answered& answered) {
            HeldDiskJob held{*c};
            c->shutdown(std::nullopt, answered.handler());
            std::thread destroyer{[&] { c.client.reset(); }};
            held.release.set_value();
            destroyer.join();
        });
    }
    SECTION("through a dispatcher") {
        answered_by_destruction([](TempClient& c, Answered& answered) {
            std::mutex m;
            std::vector<std::function<void()>> jobs;
            c->set_dispatcher([&](std::function<void()> job) {
                std::lock_guard lock{m};
                jobs.push_back(std::move(job));
            });
            c->shutdown(std::nullopt, answered.handler());
            c.client.reset();
            std::lock_guard lock{m};
            for (auto& job : jobs)
                job();
        });
    }
}

TEST_CASE("Client: a failing config dump does not stop the shutdown", "[client][shutdown]") {
    // From #229.  The account's configs cannot be written, so both a change's own write and the
    // final dump throw; every queue has to be stopped regardless.
    TempClient c;
    c->core.loop().call_get([&] { c->core.database().conn().sql.exec("DROP TABLE config_dumps"); });
    c->set_display_name("Leia", await);

    SECTION("shut down") {
        CHECK_FALSE(c->shutdown(std::nullopt, await));
        CHECK(TestHelper::client_queues_running(*c) == 0);
    }
    SECTION("destroyed") {
        c.client.reset();
    }
}

TEST_CASE("Client: a blocking shutdown is refused on its own threads", "[client][shutdown]") {
    TempClient c;
    auto refused = [&](oxen::quic::Loop& loop) {
        return loop.call_get([&] {
            try {
                c->shutdown(std::nullopt, await);
            } catch (const std::logic_error&) {
                return true;
            }
            return false;
        });
    };
    CHECK(refused(c->core.loop()));
    CHECK(refused(*c->core.disk_loop()));
    CHECK(TestHelper::client_queues_running(*c) == 3);
}

TEST_CASE(
        "Client: a network's status hook hears it go during a shutdown",
        "[client][shutdown][network]") {
    // A direct-routed stand-in changes status only as it is torn down, so `disconnected` is the one
    // report, and it arrives while the shutdown is draining -- here, with no dispatcher, on Core's
    // loop before the shutdown has returned.  It can make a blocking call into the Client from
    // there, which a Network waiting on its own hook could not.
    std::vector<network::ConnectionStatus> seen;
    std::optional<size_t> conversations;
    TempClient c;
    network::config::Config config{
            network::opt::on_status_changed{[&](network::ConnectionStatus s) {
                seen.push_back(s);
                conversations = c->conversations(await).size();
            }}};
    config.router = network::opt::router::Type::direct;
    c->make_network(
            [&](network::config::Config cfg) {
                auto net = std::make_unique<MockNetwork>(std::move(cfg));
                net->core = &c->core;
                return net;
            },
            std::move(config));

    CHECK_FALSE(c->shutdown(std::nullopt, await));
    CHECK(seen == std::vector{network::ConnectionStatus::disconnected});
    CHECK(conversations == 0);
}
