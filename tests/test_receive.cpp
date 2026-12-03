#include <oxenc/base64.h>
#include <oxenc/bt_producer.h>
#include <oxenc/hex.h>

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>
#include <session/core.hpp>
#include <session/network/session_network.hpp>

#include "test_helper.hpp"

using namespace session;

// The batch a retrieve sends is one subrequest per namespace received, and results are matched to
// it by position.  Both helpers below therefore work from the *request*: which namespaces it asked
// for, and in what order.  That is what the real storage server does, and it means these tests do
// not have to be rewritten each time Core learns to receive another namespace -- a positional
// assertion breaks on every such change and says nothing about why.

// The parameters of the subrequest asking for `ns`.
// Note each of these binds the parsed json to a local before iterating it: ranging directly over
// `parse_json(body)["requests"]` takes a reference *into* a temporary that dies before the loop
// body runs, which reads as an empty batch rather than as an error.
static nlohmann::json params_for(std::span<const std::byte> request_body, int16_t ns) {
    auto batch = parse_json(request_body);
    for (const auto& r : batch["requests"])
        if (r["params"]["namespace"] == ns)
            return r["params"];
    throw std::runtime_error{"batch contains no subrequest for namespace {}"_format(ns)};
}

// The namespaces a batch asked for, sorted, for asserting the whole set at once.
static std::vector<int16_t> namespaces_in(std::span<const std::byte> request_body) {
    auto batch = parse_json(request_body);
    std::vector<int16_t> out;
    for (const auto& r : batch["requests"])
        out.push_back(r["params"]["namespace"].get<int16_t>());
    std::ranges::sort(out);
    return out;
}

// A batch response shaped to the request: one result per subrequest, carrying a single message in
// the one that asked for `ns` and nothing in the rest.
static nlohmann::json make_response(
        std::span<const std::byte> request_body,
        int16_t ns,
        std::vector<std::byte> msg_data,
        std::string hash) {
    auto batch = parse_json(request_body);
    auto results = nlohmann::json::array();
    for (const auto& r : batch["requests"]) {
        nlohmann::json body;
        body["messages"] = nlohmann::json::array();
        if (r["params"]["namespace"] == ns) {
            nlohmann::json item;
            item["data"] = oxenc::to_base64(msg_data);
            item["hash"] = hash;
            body["messages"].push_back(std::move(item));
        }
        results.push_back({{"code", 200}, {"body", std::move(body)}});
    }
    return nlohmann::json{{"results", std::move(results)}};
}

TEST_CASE(
        "Receive: a retrieve asks for every namespace and resumes from the node's cursor",
        "[core][retrieve]") {
    bool received = false;
    core::callbacks cbs;
    cbs.device_link_request = [&](int,
                                  const core::device::Info&,
                                  std::span<const std::string_view>) { received = true; };

    TempCore core{cbs};
    auto* mock_net = attach_mock_network(*core);
    // Use a fixed non-zero pubkey for the node.
    mock_net->current_node.remote_pubkey[0] = std::byte{0x01};

    TestHelper::start_receiving(*core);

    REQUIRE(mock_net->sent_requests.size() == 1);
    auto& sent = mock_net->sent_requests[0];

    CHECK(sent.request.endpoint == "batch");
    auto& body = *sent.request.body;

    // Every namespace the account receives: the four user configs, one-to-one messages, and the two
    // the device group needs.
    CHECK(namespaces_in(body) == std::vector<int16_t>{-21, 0, 2, 3, 4, 5, 21});

    auto batch = parse_json(body);
    for (const auto& r : batch["requests"])
        CHECK(r["method"] == "retrieve");

    // Devices (ns 21) requires auth, and is the namespace the rest of this test uses.
    auto params = params_for(body, 21);
    CHECK(params["pubkey"] == oxenc::to_hex(core->globals.session_id()));
    CHECK(params.contains("pubkey_ed25519"));
    CHECK(params.contains("timestamp"));
    CHECK(params.contains("signature"));
    // No prior hash for this node yet, so no last_hash in any subrequest.
    CHECK_FALSE(params.contains("last_hash"));

    // The config namespaces are owner-writable, so retrieving from them is signed too.
    CHECK(params_for(body, 2).contains("signature"));
    CHECK(params_for(body, 3).contains("signature"));

    // Default (ns 0) is signed; AccountPubkeys (ns -21) is public and is not.
    CHECK(params_for(body, 0).contains("signature"));
    CHECK_FALSE(params_for(body, -21).contains("signature"));

    // Build a valid link request from a second device sharing the same account seed.
    cleared_b32 seed_bytes;
    {
        auto seed_acc = core->globals.account_seed();
        std::ranges::copy(std::as_bytes(seed_acc.seed()), seed_bytes.begin());
    }
    TempCore linker{core::predefined_seed{std::span<const std::byte, 32>{seed_bytes}}};
    auto outer_msg = linker->devices.build_link_request(await).message;

    sent.callback(
            true, false, 200, {}, make_response(*sent.request.body, 21, outer_msg, "hash1").dump());
    TestHelper::drain(*core);

    // Verify last_hash was stored under this specific node's pubkey.
    CHECK(TestHelper::namespace_last_hash(*core, 21, mock_net->current_node.remote_pubkey) ==
          "hash1");
    CHECK(received);

    // Retrieve again with the same node — should include last_hash in the Devices subrequest.
    mock_net->sent_requests.clear();
    TestHelper::start_receiving(*core);

    REQUIRE(mock_net->sent_requests.size() == 1);
    CHECK(params_for(*mock_net->sent_requests[0].request.body, 21)["last_hash"] == "hash1");
}

TEST_CASE("Receive: attaching a network starts receiving at once", "[core][retrieve]") {
    TempCore core;
    // Attached as an application attaches one, rather than through attach_mock_network, which
    // turns this off for the tests that drive every retrieve themselves.
    MockNetwork* mock_net = nullptr;
    core->make_network([&](network::config::Config c) {
        auto net = std::make_unique<MockNetwork>(std::move(c));
        net->core = &*core;
        mock_net = net.get();
        return net;
    });

    // Long before the retrieve interval: the attach started receiving on its own.
    TestHelper::drain(*core);
    REQUIRE(mock_net->sent_requests.size() == 1);
    CHECK(mock_net->sent_requests[0].request.endpoint == "batch");
    CHECK(namespaces_in(*mock_net->sent_requests[0].request.body) ==
          std::vector<int16_t>{-21, 0, 2, 3, 4, 5, 21});
}

TEST_CASE(
        "Receive: retrieves use each node's own last_hash, so switching members misses nothing",
        "[core][retrieve]") {
    TempCore c;
    auto* mock_net = attach_mock_network(*c);

    // Two distinct service nodes with different pubkeys.
    network::service_node node_a, node_b;
    node_a.remote_pubkey[0] = std::byte{0xAA};
    node_b.remote_pubkey[0] = std::byte{0xBB};

    // ── First retrieve: node A, no prior state ──────────────────────────────────
    mock_net->current_node = node_a;
    TestHelper::start_receiving(*c);
    REQUIRE(mock_net->sent_requests.size() == 1);
    {
        auto p = params_for(*mock_net->sent_requests[0].request.body, 21);
        // No prior hash for any node — must not send last_hash.
        CHECK_FALSE(p.contains("last_hash"));
    }
    // Respond with hash "xyz" from node A.
    mock_net->sent_requests[0].callback(
            true,
            false,
            200,
            {},
            make_response(*mock_net->sent_requests[0].request.body, 21, {std::byte{0x01}}, "xyz")
                    .dump());
    TestHelper::drain(*c);
    CHECK(TestHelper::namespace_last_hash(*c, 21, node_a.remote_pubkey) == "xyz");
    CHECK_FALSE(TestHelper::namespace_last_hash(*c, 21, node_b.remote_pubkey).has_value());

    // ── Second retrieve: still node A — must use A's stored hash ────────────────
    mock_net->sent_requests.clear();
    TestHelper::start_receiving(*c);
    REQUIRE(mock_net->sent_requests.size() == 1);
    {
        auto p = params_for(*mock_net->sent_requests[0].request.body, 21);
        CHECK(p["last_hash"] == "xyz");
    }

    // ── Third retrieve: switch to node B — no stored hash for B, so request everything ──
    mock_net->sent_requests.clear();
    mock_net->current_node = node_b;
    TestHelper::start_receiving(*c);
    REQUIRE(mock_net->sent_requests.size() == 1);
    {
        auto p = params_for(*mock_net->sent_requests[0].request.body, 21);
        // B has no recorded hash — must not send last_hash so we get everything.
        CHECK_FALSE(p.contains("last_hash"));
    }
    // Respond with hash "zyx" from node B (the message that B happens to have seen first).
    mock_net->sent_requests[0].callback(
            true,
            false,
            200,
            {},
            make_response(*mock_net->sent_requests[0].request.body, 21, {std::byte{0x02}}, "zyx")
                    .dump());
    TestHelper::drain(*c);
    CHECK(TestHelper::namespace_last_hash(*c, 21, node_b.remote_pubkey) == "zyx");
    // A's hash is untouched.
    CHECK(TestHelper::namespace_last_hash(*c, 21, node_a.remote_pubkey) == "xyz");

    // ── Fourth retrieve: back to node A — must still use A's hash, not B's ──────
    mock_net->sent_requests.clear();
    mock_net->current_node = node_a;
    TestHelper::start_receiving(*c);
    REQUIRE(mock_net->sent_requests.size() == 1);
    {
        auto p = params_for(*mock_net->sent_requests[0].request.body, 21);
        CHECK(p["last_hash"] == "xyz");
    }
}

TEST_CASE("Receive: the sync cursor advances only after the batch is handled", "[core][retrieve]") {
    // Attached below, once there is a Core to own it; the callback that reads it does not run
    // until then either.
    MockNetwork* mock_net = nullptr;

    core::Core* core_ptr = nullptr;
    std::optional<std::string> hash_during_callback;
    bool called = false;

    // Observe the stored cursor from inside the handler.  If it has already advanced by the time
    // the batch is being handled, then a handler that fails -- or a crash at that moment -- loses
    // the batch permanently, because the swarm filters on last_hash.
    core::callbacks cbs;
    cbs.device_link_request =
            [&](int, const core::device::Info&, std::span<const std::string_view>) {
                called = true;
                hash_during_callback = TestHelper::namespace_last_hash(
                        *core_ptr, 21, mock_net->current_node.remote_pubkey);
            };

    TempCore core{cbs};
    core_ptr = &*core;
    mock_net = attach_mock_network(*core);
    mock_net->current_node.remote_pubkey[0] = std::byte{0x01};

    cleared_b32 seed_bytes;
    {
        auto seed_acc = core->globals.account_seed();
        std::ranges::copy(std::as_bytes(seed_acc.seed()), seed_bytes.begin());
    }
    TempCore linker{core::predefined_seed{std::span<const std::byte, 32>{seed_bytes}}};
    auto outer_msg = linker->devices.build_link_request(await).message;

    TestHelper::start_receiving(*core);
    REQUIRE(mock_net->sent_requests.size() == 1);
    mock_net->sent_requests[0].callback(
            true,
            false,
            200,
            {},
            make_response(*mock_net->sent_requests[0].request.body, 21, outer_msg, "hash1").dump());
    TestHelper::drain(*core);

    REQUIRE(called);
    CHECK(!hash_during_callback);
    CHECK(TestHelper::namespace_last_hash(*core, 21, mock_net->current_node.remote_pubkey) ==
          "hash1");
}

// A batch response where every namespace answered successfully and returned nothing.
static nlohmann::json make_empty_response(std::span<const std::byte> request_body) {
    auto batch = parse_json(request_body);
    auto results = nlohmann::json::array();
    for (size_t i = 0; i < batch["requests"].size(); i++)
        results.push_back({{"code", 200}, {"body", {{"messages", nlohmann::json::array()}}}});
    return nlohmann::json{{"results", std::move(results)}};
}

// Marks the result for `ns` as having more behind it, found by the position its subrequest occupies
// -- which is how Core matches results to requests too.
static void set_more(
        nlohmann::json& response, std::span<const std::byte> request_body, int16_t ns) {
    auto batch = parse_json(request_body);
    for (size_t i = 0; i < batch["requests"].size(); i++)
        if (batch["requests"][i]["params"]["namespace"] == ns)
            response["results"][i]["body"]["more"] = true;
}

TEST_CASE(
        "Receive: a truncated namespace is continued before it is reported final",
        "[core][retrieve]") {
    int calls = 0;
    core::callbacks cbs;
    cbs.device_link_request =
            [&](int, const core::device::Info&, std::span<const std::string_view>) { calls++; };

    TempCore core{cbs};
    auto* mock_net = attach_mock_network(*core);
    mock_net->current_node.remote_pubkey[0] = std::byte{0x01};

    cleared_b32 seed_bytes;
    {
        auto seed_acc = core->globals.account_seed();
        std::ranges::copy(std::as_bytes(seed_acc.seed()), seed_bytes.begin());
    }
    TempCore linker{core::predefined_seed{std::span<const std::byte, 32>{seed_bytes}}};
    auto outer_msg = linker->devices.build_link_request(await).message;

    TestHelper::start_receiving(*core);
    REQUIRE(mock_net->sent_requests.size() == 1);

    auto first = *mock_net->sent_requests[0].request.body;
    auto resp = make_response(first, 21, outer_msg, "hash1");
    set_more(resp, first, 21);

    // Copied out before invoking: handling the response appends to `sent_requests` -- the batch is
    // not final, so a continuation goes out -- which can reallocate the vector the callback itself
    // lives in.
    auto reply = mock_net->sent_requests[0].callback;
    reply(true, false, 200, {}, resp.dump());
    TestHelper::drain(*core);

    // The request is stored, but the batch was not final, so nothing has been reported yet.
    CHECK(calls == 0);

    REQUIRE(mock_net->sent_requests.size() == 2);
    auto second = *mock_net->sent_requests[1].request.body;
    CHECK(namespaces_in(second) == std::vector<int16_t>{21});
    CHECK(params_for(second, 21)["last_hash"] == "hash1");

    // Nothing left behind it: an empty answer is still an answer, and is what makes the batch
    // final.
    auto reply2 = mock_net->sent_requests[1].callback;
    reply2(true, false, 200, {}, make_empty_response(second).dump());
    TestHelper::drain(*core);

    CHECK(calls == 1);
}

TEST_CASE("Receive: `more` with nothing returned does not continue", "[core][retrieve]") {
    TempCore core;
    auto* mock_net = attach_mock_network(*core);

    TestHelper::start_receiving(*core);
    REQUIRE(mock_net->sent_requests.size() == 1);

    auto first = *mock_net->sent_requests[0].request.body;
    auto resp = make_empty_response(first);
    set_more(resp, first, 21);

    auto reply = mock_net->sent_requests[0].callback;
    reply(true, false, 200, {}, resp.dump());
    TestHelper::drain(*core);

    // There is no new hash to move the cursor to, so another round would ask the same question.
    CHECK(mock_net->sent_requests.size() == 1);
}

TEST_CASE("Receive: nothing is retrieved while a subscription is held", "[core][retrieve]") {
    TempCore core;
    // A routing mode that can receive pushes, so that a drained retrieve goes on to subscribe.
    network::config::Config config;
    config.router = network::opt::router::Type::direct;
    auto* mock_net = attach_mock_network(*core, std::move(config));

    TestHelper::start_receiving(*core);
    REQUIRE(mock_net->sent_requests.size() == 1);
    auto reply = mock_net->sent_requests[0].callback;
    reply(true,
          false,
          200,
          {},
          make_empty_response(*mock_net->sent_requests[0].request.body).dump());
    TestHelper::drain(*core);

    REQUIRE(mock_net->sent_requests.size() == 2);
    REQUIRE(mock_net->sent_requests[1].request.endpoint == "monitor");

    // Asked for but not yet confirmed: nothing is being pushed, so retrieving carries on.
    TestHelper::start_receiving(*core);
    REQUIRE(mock_net->sent_requests.size() == 3);
    CHECK(mock_net->sent_requests[2].request.endpoint == "batch");

    auto confirm = mock_net->sent_requests[1].callback;
    confirm(true, false, 200, {}, "d7:successi1ee");
    TestHelper::drain(*core);

    // Confirming it sends one last retrieve, to the member subscribed with...
    REQUIRE(mock_net->sent_requests.size() == 4);
    CHECK(mock_net->sent_requests[3].request.endpoint == "batch");

    // ...and from then on that member pushes, so starting to receive sends nothing.
    TestHelper::start_receiving(*core);
    CHECK(mock_net->sent_requests.size() == 4);
}

namespace {

// Takes Core through a drained retrieve to a confirmed subscription with `mock_net`'s current node,
// as a routing mode that can receive pushes does.  Leaves the requests it answered in place.
void subscribe(TempCore& core, MockNetwork& mock_net) {
    // Each answer is copied out first: answering sends more, which can reallocate the list the
    // callback lives in.
    TestHelper::start_receiving(*core);
    auto retrieve = mock_net.sent_requests.back();
    retrieve.callback(true, false, 200, {}, make_empty_response(*retrieve.request.body).dump());
    TestHelper::drain(*core);
    auto confirm = mock_net.sent_requests.back();
    REQUIRE(confirm.request.endpoint == "monitor");
    confirm.callback(true, false, 200, {}, "d7:successi1ee");
    TestHelper::drain(*core);
    REQUIRE(TestHelper::receiving(*core).subscribed);
}

MockNetwork* attach_pushing_network(TempCore& core, std::array<uint16_t, 3> version) {
    network::config::Config config;
    config.router = network::opt::router::Type::direct;
    auto* mock_net = attach_mock_network(*core, std::move(config));
    mock_net->current_node.remote_pubkey[0] = std::byte{0x01};
    mock_net->current_node.storage_server_version = version;
    return mock_net;
}

std::string monitor_ended_for(std::span<const std::byte> account) {
    oxenc::bt_dict_producer d;
    d.append("@", to_string_view(account));
    d.append("errcode", 6);
    d.append("error", "Account is no longer stored by this service node's swarm");
    return std::move(d).str();
}

}  // namespace

TEST_CASE("Receive: monitor_ended ends the subscription", "[core][retrieve]") {
    TempCore core;
    auto* mock_net = attach_pushing_network(core, {2, 12, 0});
    subscribe(core, *mock_net);
    auto node = mock_net->current_node.remote_pubkey;

    // About some other account, or from a node we are not subscribed with: not ours to act on.
    b33 stranger{};
    stranger[0] = std::byte{0x05};
    TestHelper::server_push(*mock_net, node, "monitor_ended", to_span(monitor_ended_for(stranger)));
    auto other = node;
    other[1] = std::byte{0x02};
    TestHelper::server_push(
            *mock_net,
            other,
            "monitor_ended",
            to_span(monitor_ended_for(core->globals.session_id())));
    TestHelper::drain(*core);
    CHECK(TestHelper::receiving(*core).subscribed);

    TestHelper::server_push(
            *mock_net,
            node,
            "monitor_ended",
            to_span(monitor_ended_for(core->globals.session_id())));
    TestHelper::drain(*core);
    auto r = TestHelper::receiving(*core);
    CHECK_FALSE(r.subscribed);
    CHECK_FALSE(r.renew);
    CHECK(r.poll);
}

TEST_CASE("Receive: only a node older than 2.12.0 is probed", "[core][retrieve]") {
    TempCore core;
    SECTION("2.11.x") {
        auto* mock_net = attach_pushing_network(core, {2, 11, 9});
        subscribe(core, *mock_net);
        auto r = TestHelper::receiving(*core);
        CHECK(r.renew);
        CHECK(r.probe);
    }
    SECTION("2.12.0") {
        auto* mock_net = attach_pushing_network(core, {2, 12, 0});
        subscribe(core, *mock_net);
        auto r = TestHelper::receiving(*core);
        CHECK(r.renew);
        CHECK_FALSE(r.probe);
    }
}

TEST_CASE(
        "Receive: a subscription confirmed while shutting down arms nothing", "[core][retrieve]") {
    TempCore core;
    network::config::Config config;
    config.router = network::opt::router::Type::direct;
    auto* net = attach_mock_network<HoldingNetwork>(*core, std::move(config));
    net->current_node.remote_pubkey[0] = std::byte{0x01};
    net->current_node.storage_server_version = {2, 11, 0};
    net->hold_if = [](const network::Request& r) { return r.endpoint == "monitor"; };
    net->answer_at_teardown = [](const network::Request&) -> std::optional<std::string> {
        return "d7:successi1ee";
    };

    // The subscribe is held until the network goes, which is when it is confirmed.
    TestHelper::start_receiving(*core);
    auto retrieve = net->sent_requests.back();
    retrieve.callback(true, false, 200, {}, make_empty_response(*retrieve.request.body).dump());
    TestHelper::drain(*core);
    net->holding.get_future().wait();

    CHECK_FALSE(core->shutdown());
    auto r = TestHelper::receiving(*core);
    CHECK(r.subscribed);
    CHECK_FALSE(r.renew);
    CHECK_FALSE(r.probe);
    CHECK_FALSE(r.poll);
}

// -- Winding down --------------------------------------------------------------------------------

namespace {

void wind_down(TempCore& core) {
    core->wind_down();
    TestHelper::drain(*core);
}

// Twice, because the resume queues its retrieve rather than sending it from inside itself.
void resume(TempCore& core) {
    core->resume();
    TestHelper::drain(*core);
    TestHelper::drain(*core);
}

size_t sent_to(MockNetwork& net, std::string_view endpoint) {
    return std::ranges::count_if(
            net.sent_requests, [&](const auto& r) { return r.request.endpoint == endpoint; });
}

}  // namespace

TEST_CASE(
        "Receive: a wind-down stops the poll, and resuming retrieves at once", "[core][retrieve]") {
    TempCore core;
    auto* mock_net = attach_mock_network(*core);
    REQUIRE(TestHelper::receiving(*core).poll);

    wind_down(core);
    CHECK_FALSE(TestHelper::receiving(*core).poll);

    TestHelper::receive_on_attach(*core);
    resume(core);
    CHECK(TestHelper::receiving(*core).poll);
    CHECK(sent_to(*mock_net, "batch") == 1);
}

TEST_CASE("Receive: a subscription is kept through a wind-down", "[core][retrieve]") {
    TempCore core;
    auto* mock_net = attach_pushing_network(core, {2, 11, 0});
    subscribe(core, *mock_net);

    wind_down(core);
    auto r = TestHelper::receiving(*core);
    CHECK(r.subscribed);
    CHECK_FALSE(r.renew);
    CHECK_FALSE(r.probe);
    CHECK_FALSE(r.poll);

    // Pushed messages still arrive while it is wound down, so nothing is fetched on the way back.
    mock_net->sent_requests.clear();
    TestHelper::receive_on_attach(*core);
    resume(core);
    r = TestHelper::receiving(*core);
    CHECK(r.subscribed);
    CHECK(r.renew);
    CHECK(r.probe);
    CHECK_FALSE(r.poll);
    CHECK(mock_net->sent_requests.empty());
}

TEST_CASE("Receive: nothing is subscribed while wound down", "[core][retrieve]") {
    TempCore core;
    auto* mock_net = attach_pushing_network(core, {2, 12, 0});
    TestHelper::start_receiving(*core);
    auto retrieve = mock_net->sent_requests.back();

    SECTION("a drained retrieve starts no subscription") {
        wind_down(core);
        retrieve.callback(true, false, 200, {}, make_empty_response(*retrieve.request.body).dump());
        TestHelper::drain(*core);
        CHECK(sent_to(*mock_net, "monitor") == 0);
    }
    SECTION("a subscription confirmed meanwhile arms no timers, and sends no closing retrieve") {
        retrieve.callback(true, false, 200, {}, make_empty_response(*retrieve.request.body).dump());
        TestHelper::drain(*core);
        auto confirm = mock_net->sent_requests.back();
        REQUIRE(confirm.request.endpoint == "monitor");

        wind_down(core);
        confirm.callback(true, false, 200, {}, "d7:successi1ee");
        TestHelper::drain(*core);
        auto r = TestHelper::receiving(*core);
        CHECK(r.subscribed);
        CHECK_FALSE(r.renew);
        CHECK(sent_to(*mock_net, "batch") == 1);

        resume(core);
        CHECK(TestHelper::receiving(*core).renew);
    }
}

TEST_CASE(
        "Receive: a subscription lost while wound down is replaced on resume", "[core][retrieve]") {
    TempCore core;
    auto* mock_net = attach_pushing_network(core, {2, 12, 0});
    subscribe(core, *mock_net);

    wind_down(core);
    TestHelper::server_push(
            *mock_net,
            mock_net->current_node.remote_pubkey,
            "monitor_ended",
            to_span(monitor_ended_for(core->globals.session_id())));
    TestHelper::drain(*core);
    auto r = TestHelper::receiving(*core);
    CHECK_FALSE(r.subscribed);
    CHECK_FALSE(r.poll);

    resume(core);
    CHECK(TestHelper::receiving(*core).poll);
}

TEST_CASE(
        "Receive: attaching while wound down starts receiving only on resume", "[core][retrieve]") {
    TempCore core;
    wind_down(core);

    MockNetwork* mock_net = nullptr;
    core->make_network([&](network::config::Config c) {
        auto net = std::make_unique<MockNetwork>(std::move(c));
        net->core = &*core;
        mock_net = net.get();
        return net;
    });
    TestHelper::drain(*core);
    CHECK(mock_net->sent_requests.empty());
    CHECK_FALSE(TestHelper::receiving(*core).poll);

    resume(core);
    CHECK(sent_to(*mock_net, "batch") == 1);
    CHECK(TestHelper::receiving(*core).poll);
}
