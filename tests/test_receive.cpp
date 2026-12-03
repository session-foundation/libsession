#include <oxenc/base64.h>
#include <oxenc/hex.h>

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>
#include <session/core.hpp>
#include <session/crypto/ed25519.hpp>
#include <session/network/session_network.hpp>
#include <session/session_encrypt.hpp>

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
    auto net = std::make_unique<MockNetwork>(network::config::Config{});
    auto* mock_net = net.get();
    mock_net->core = &*core;
    core->set_network(std::move(net));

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

// A batch response shaped to the request, carrying the given (data, hash) messages in the result
// for each namespace that has some and nothing in the rest.
using Answer = std::map<int16_t, std::vector<std::pair<std::vector<std::byte>, std::string>>>;
static nlohmann::json make_batch_response(
        std::span<const std::byte> request_body, const Answer& answer) {
    auto batch = parse_json(request_body);
    auto results = nlohmann::json::array();
    for (const auto& r : batch["requests"]) {
        nlohmann::json body;
        body["messages"] = nlohmann::json::array();
        if (auto it = answer.find(r["params"]["namespace"].get<int16_t>()); it != answer.end())
            for (const auto& [data, hash] : it->second)
                body["messages"].push_back({{"data", oxenc::to_base64(data)}, {"hash", hash}});
        results.push_back({{"code", 200}, {"body", std::move(body)}});
    }
    return nlohmann::json{{"results", std::move(results)}};
}

// A v2 one-to-one message to `core`'s account, for its active account key.
static std::vector<std::byte> dm_to(core::Core& core, const b64& sender_sk, std::string_view body) {
    auto [x25519, mlkem768] = TestHelper::active_account_pubkeys(core);
    b33 recipient;
    std::ranges::copy(core.globals.session_id(), recipient.begin());
    return encrypt_for_recipient_v2(
            sender_sk, recipient, x25519, mlkem768, to_span(body), std::nullopt);
}

namespace {
// A Core counting the one-to-one messages it receives, with `count` of them waiting on its swarm.
struct DmReceiver {
    int received = 0;
    TempCore core;
    MockNetwork* net;
    Answer answer;

    explicit DmReceiver(int count) : core{callbacks()} {
        core->devices.active_account_keys();
        b32 pk;
        b64 sk;
        ed25519::keypair(pk, sk);
        for (int i = 0; i < count; i++)
            answer[0].emplace_back(dm_to(*core, sk, "message"), "d" + std::to_string(i));
        net = attach_mock_network(*core);
        net->current_node.remote_pubkey[0] = std::byte{0x01};
    }

    core::callbacks callbacks() {
        core::callbacks cbs;
        cbs.message_received = [this](core::ReceivedMessage&&) { received++; };
        return cbs;
    }

    std::optional<std::string> dm_cursor() {
        return TestHelper::namespace_last_hash(*core, 0, net->current_node.remote_pubkey);
    }
};
}  // namespace

TEST_CASE(
        "Receive: an answer's one-to-one messages are handled a slice at a time",
        "[core][retrieve]") {
    DmReceiver r{10};
    // As short as it goes: every slice handles the least it can, two messages.
    TestHelper::set_receive_slice_budget(*r.core, std::chrono::microseconds{1});

    TestHelper::start_receiving(*r.core);
    REQUIRE(r.net->sent_requests.size() == 1);
    auto first = *r.net->sent_requests[0].request.body;
    auto resp = make_batch_response(first, r.answer);
    set_more(resp, first, 0);
    auto reply = r.net->sent_requests[0].callback;
    reply(true, false, 200, {}, resp.dump());

    // Looked at between two slices, in one job: the loop goes on with the rest the moment it ends.
    // The first slice ran as the answer arrived and the second before this, and each recorded the
    // cursor for what it handled, so a slice dropped at shutdown resumes from there.  While they
    // are being handled no other retrieve starts, so none fetches them again.
    auto [received, cursor, slicing, sent] = TestHelper::on_loop(*r.core, [&] {
        TestHelper::start_receiving(*r.core);
        return std::tuple{
                r.received,
                r.dm_cursor(),
                TestHelper::receiving_slices(*r.core),
                r.net->sent_requests.size()};
    });
    CHECK(received == 4);
    CHECK(cursor == "d3");
    CHECK(slicing);
    CHECK(sent == 1);

    TestHelper::drain(*r.core);
    CHECK(r.received == 10);
    CHECK(r.dm_cursor() == "d9");

    // The next round, for the namespace reporting more, goes out only after the last slice, from
    // the cursor that slice left.
    REQUIRE(r.net->sent_requests.size() == 2);
    auto second = *r.net->sent_requests[1].request.body;
    CHECK(namespaces_in(second) == std::vector<int16_t>{0});
    CHECK(params_for(second, 0)["last_hash"] == "d9");
}

TEST_CASE(
        "Receive: work queued while an answer is handled runs between its slices",
        "[core][retrieve]") {
    DmReceiver r{10};
    TestHelper::set_receive_slice_budget(*r.core, std::chrono::microseconds{1});

    TestHelper::start_receiving(*r.core);
    REQUIRE(r.net->sent_requests.size() == 1);
    auto reply = r.net->sent_requests[0].callback;
    reply(true,
          false,
          200,
          {},
          make_batch_response(*r.net->sent_requests[0].request.body, r.answer).dump());

    // Queued behind the second slice only, not behind the whole answer.
    CHECK(TestHelper::on_loop(*r.core, [&] { return r.received; }) == 4);

    TestHelper::drain(*r.core);
    CHECK(r.received == 10);
    CHECK_FALSE(TestHelper::receiving_slices(*r.core));

    // Done, so receiving goes on as before.
    TestHelper::start_receiving(*r.core);
    CHECK(r.net->sent_requests.size() == 2);
}

TEST_CASE(
        "Receive: two answers handled at once both hold the next retrieve back",
        "[core][retrieve]") {
    DmReceiver r{10};
    TestHelper::set_receive_slice_budget(*r.core, std::chrono::microseconds{1});
    auto retrieves = [&r] {
        return std::ranges::count_if(
                r.net->sent_requests, [](const auto& s) { return s.request.endpoint == "batch"; });
    };

    // Two retrieves out at once, as when a subscription is confirmed while one is in flight and the
    // confirmation sends its last.
    TestHelper::start_receiving(*r.core);
    TestHelper::start_receiving(*r.core);
    REQUIRE(r.net->sent_requests.size() == 2);
    Answer shorter;
    shorter[0].assign(r.answer[0].begin(), r.answer[0].begin() + 4);
    auto longer_reply = r.net->sent_requests[0].callback;
    auto shorter_reply = r.net->sent_requests[1].callback;
    auto longer_resp = make_batch_response(*r.net->sent_requests[0].request.body, r.answer).dump();
    auto shorter_resp = make_batch_response(*r.net->sent_requests[1].request.body, shorter).dump();

    // Both arrive in one job, so their slices take turns.  Looked at after the second round of
    // them, the shorter is done and the longer is not, and a retrieve asked for then still waits.
    int received = 0;
    bool slicing = false;
    std::ptrdiff_t before = 0, after = 0;
    TestHelper::on_loop(*r.core, [&] {
        longer_reply(true, false, 200, {}, longer_resp);
        shorter_reply(true, false, 200, {}, shorter_resp);
        r.core->call_soon([&] {
            received = r.received;
            slicing = TestHelper::receiving_slices(*r.core);
            before = retrieves();
            TestHelper::start_receiving(*r.core);
            after = retrieves();
        });
    });
    TestHelper::drain(*r.core);
    CHECK(received == 8);
    CHECK(slicing);
    CHECK(after == before);

    // Once both are done, receiving goes on.
    CHECK(r.received == 14);
    CHECK_FALSE(TestHelper::receiving_slices(*r.core));
    before = retrieves();
    TestHelper::start_receiving(*r.core);
    CHECK(retrieves() == before + 1);
}

TEST_CASE("Receive: an answer's slices stop when Core goes away", "[core][retrieve]") {
    DmReceiver r{1000};
    TestHelper::set_receive_slice_budget(*r.core, std::chrono::microseconds{1});

    TestHelper::start_receiving(*r.core);
    REQUIRE(r.net->sent_requests.size() == 1);
    auto reply = r.net->sent_requests[0].callback;
    reply(true,
          false,
          200,
          {},
          make_batch_response(*r.net->sent_requests[0].request.body, r.answer).dump());

    // Destroyed with most of the answer still queued: the rest is dropped with the queue, not
    // handled against a Core that is going away.
    r.core.core.reset();
    CHECK(r.received > 0);
    CHECK(r.received < 1000);
}

TEST_CASE(
        "Receive: a message for an account key that arrives in the same answer decrypts",
        "[core][retrieve]") {
    // Two copies of one device: the original goes on to rotate the account key, and the copy
    // learns of the new key only from the device group message that announces it.
    auto tmp = std::filesystem::temp_directory_path();
    auto original = tmp / fmt::format("{}.db", random::unique_id("test_rotated", 7));
    auto copy = tmp / fmt::format("{}.db", random::unique_id("test_rotated", 7));
    {
        core::Core c{original};
        REQUIRE(c.devices.device_info(await).second);
        c.devices.active_account_keys();
    }
    std::filesystem::copy_file(original, copy);

    std::vector<std::byte> group, dm;
    {
        core::Core c{original};
        c.devices.rotate_account_keys();
        group = TestHelper::on_loop(c, [&] {
                    return c.devices.build_device_group_message();
                }).message;
        b32 pk;
        b64 sk;
        ed25519::keypair(pk, sk);
        dm = dm_to(c, sk, "for the new key");
    }

    int received = 0;
    std::vector<core::MessageDecryptFailure> failures;
    core::callbacks cbs;
    cbs.message_received = [&](core::ReceivedMessage&&) { received++; };
    cbs.message_decrypt_failed = [&](const core::SwarmMessage&, core::MessageDecryptFailure f) {
        failures.push_back(f);
    };
    {
        core::Core c{copy, cbs};
        auto* net = attach_mock_network(c);
        TestHelper::start_receiving(c);
        REQUIRE(net->sent_requests.size() == 1);
        auto reply = net->sent_requests[0].callback;
        reply(true,
              false,
              200,
              {},
              make_batch_response(
                      *net->sent_requests[0].request.body,
                      {{21, {{group, "g1"}}}, {0, {{dm, "d1"}}}})
                      .dump());
        TestHelper::drain(c);
    }

    CHECK(failures.empty());
    CHECK(received == 1);

    std::error_code ec;
    std::filesystem::remove(original, ec);
    std::filesystem::remove(copy, ec);
}
