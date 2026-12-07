#pragma once

#include <fmt/format.h>
#include <oxenc/base64.h>

#include <atomic>
#include <deque>
#include <filesystem>
#include <fstream>
#include <future>
#include <map>
#include <nlohmann/json.hpp>
#include <session/attachments.hpp>
#include <session/core.hpp>
#include <session/core/devices.hpp>
#include <session/format.hpp>
#include <session/network/backends/session_file_server.hpp>
#include <session/network/key_types.hpp>
#include <session/network/routing/network_router.hpp>
#include <session/network/session_network.hpp>
#include <session/network/snode_pool.hpp>
#include <session/random.hpp>
#include <session/sodium_array.hpp>
#include <session/sqlite.hpp>
#include <session/util.hpp>
#include <span>

#include "../src/client/download_cache.hpp"

namespace session {

// nlohmann can't parse a std::byte range directly: libc++'s std::char_traits has no std::byte
// specialization.  Parse request/response bodies via a char view instead.
inline nlohmann::json parse_json(std::span<const std::byte> body) {
    return nlohmann::json::parse(to_string_view(body));
}

/// A minimal in-process mock of network::Network for unit tests.
/// Tests can set `current_node` to control which node get_swarm returns, and inspect
/// `sent_requests` to observe outgoing requests and fire their callbacks.
class MockNetwork : public network::Network {
  public:
    explicit MockNetwork(network::config::Config config = {}) :
            network::Network(std::move(config)) {}

    struct SentRequest {
        network::Request request;
        network::network_response_callback_t callback;
    };
    std::vector<SentRequest> sent_requests;

    // The node returned by get_swarm; tests can change this to simulate swarm-member switches.
    network::service_node current_node;

    // The whole swarm, for code that asks every member rather than one.  Returned instead of
    // `current_node` when set.
    std::vector<network::service_node> current_swarm;

    /// Set to answer requests as they are sent rather than leaving them in `sent_requests` for the
    /// test to fire by hand.  Return nullopt to leave one pending.
    ///
    /// Called with the request; the tuple is (success, timeout, status, body).  Requests are still
    /// recorded either way, so a test can assert on what was sent as well as script the answer.
    using Reply = std::tuple<bool, bool, int16_t, std::optional<std::string>>;
    std::function<std::optional<Reply>(const network::Request&)> auto_reply;

    /// The Core this is attached to, set by attach_mock_network, so that a response driven by hand
    /// can be delivered on Core's loop as a real one is.  Null only for a MockNetwork built
    /// directly, which is what the Network-level tests do.
    core::Core* core = nullptr;

    void send_request(
            network::Request request, network::network_response_callback_t callback) override {
        std::optional<Reply> scripted;
        if (auto_reply)
            scripted = auto_reply(request);

        // Wrapped so that answering lands on Core's loop, which is where a real response is
        // handled: the Network delivers on its own thread and Core marshals it across.  Done here
        // rather than at each answering helper because a test may fire `sent_requests[i].callback`
        // itself, and what that prompts -- continuing a swarm walk, writing a cache entry -- would
        // otherwise sit on the queue until something else happened to run it.  `call_get` is inline
        // once already on the loop, so scripted replies, which are sent from there, cost nothing.
        network::network_response_callback_t on_loop =
                [this, callback = std::move(callback)](
                        bool ok,
                        bool timeout,
                        int16_t status,
                        std::vector<std::pair<std::string, std::string>> headers,
                        std::optional<std::string> body) {
                    if (!core)
                        return callback(ok, timeout, status, std::move(headers), std::move(body));
                    core->call_get([&] {
                        callback(ok, timeout, status, std::move(headers), std::move(body));
                    });
                };

        sent_requests.push_back({std::move(request), on_loop});

        if (scripted) {
            auto [ok, timeout, status, body] = std::move(*scripted);
            on_loop(ok, timeout, status, {}, std::move(body));
        }
    }

    void get_swarm(
            network::x25519_pubkey /*swarm_pubkey*/,
            bool /*ignore_strike_count*/,
            std::function<
                    void(network::swarm_id_t swarm_id, std::vector<network::service_node> swarm)>
                    callback) override {
        if (current_swarm.empty())
            callback(0, {current_node});
        else
            callback(0, current_swarm);
    }

    std::vector<network::DownloadRequest> downloads;

    void download(network::DownloadRequest request) override {
        downloads.push_back(std::move(request));
    }

    // A file server, in as much as anything needs one: uploads are encrypted and kept here, and a
    // download of one serves it back.  Enough to round-trip an attachment through the code that
    // sends and saves it without a network, which is the only part of a file server that is
    // interesting to test against.
    //
    // `served` is keyed by the id in the download url, so a url built by generate_download_url from
    // what upload_file returned finds its way back to the right bytes.
    std::map<std::string, std::vector<std::byte>> served;
    int next_file_id = 1000;
    // How many uploads to come fail, as a file server answering 500 would.
    int failing_uploads = 0;
    // While set, uploads wait in `held` until release_upload() serves the oldest.
    bool hold_uploads = false;
    std::deque<std::pair<network::FileUploadRequest, std::vector<std::byte>>> held;

    void upload_file(network::FileUploadRequest request, std::span<const std::byte> seed) override {
        if (hold_uploads) {
            held.emplace_back(std::move(request), std::vector<std::byte>{seed.begin(), seed.end()});
            return;
        }
        serve_upload(std::move(request), seed);
    }

    void release_upload() {
        REQUIRE_FALSE(held.empty());
        auto [request, seed] = std::move(held.front());
        held.pop_front();
        serve_upload(std::move(request), seed);
    }

    void serve_upload(network::FileUploadRequest request, std::span<const std::byte> seed) {
        if (failing_uploads > 0) {
            failing_uploads--;
            if (request.on_complete)
                request.on_complete(int16_t{500}, false);
            return;
        }
        // Encrypted the same way the routers do it, so what a save reads back is what a real
        // upload would have left on the server: same scheme, same padding, same key derivation.
        std::vector<std::byte> plain;
        if (request.data)
            plain = *request.data;
        else {
            std::ifstream in{request.file, std::ios::binary};
            std::string bytes{std::istreambuf_iterator<char>{in}, {}};
            plain = to_vector<std::byte>(bytes);
        }
        auto [ciphertext, key] =
                attachment::encrypt(seed, plain, request.domain, request.allow_large);

        auto id = std::to_string(next_file_id++);
        served.emplace(id, std::move(ciphertext));

        network::file_metadata meta{id, static_cast<int64_t>(served.at(id).size()), {}, {}};
        if (request.on_progress)
            request.on_progress(meta.size, meta.size);
        if (request.on_complete)
            request.on_complete(std::pair{meta, key}, false);
    }
};

/// Answers one captured download with `data`, delivered in chunks as a transport would rather than
/// in one piece -- a decryptor that only works when handed the whole file at once is a bug this is
/// meant to catch -- and stops the moment its caller asks it to, as a router does.  Returns how
/// many chunks were delivered, which is how a test tells a transfer that was cut short from one
/// that ran to the end.
///
/// `between` runs after each chunk.  A consumer that handles chunks on a thread of its own only
/// asks to stop once it has got to one, and a test counting how soon that happens lets it catch up
/// here -- as a real transfer's pace would -- rather than having every chunk delivered first.
inline size_t serve_one_download(
        network::DownloadRequest& r,
        std::string id,
        std::span<const std::byte> data,
        size_t chunk = 4096,
        std::function<void()> between = nullptr) {
    network::file_metadata meta{std::move(id), static_cast<int64_t>(data.size()), {}, {}};
    size_t delivered = 0;
    for (size_t at = 0; at < data.size() && !r.is_cancelled(); at += chunk) {
        r.on_data(meta, data.subspan(at, std::min(chunk, data.size() - at)));
        delivered++;
        if (between)
            between();
    }
    if (r.is_cancelled())
        r.on_complete(network::ERROR_REQUEST_CANCELLED, false);
    else
        r.on_complete(meta, false);
    return delivered;
}

/// Answers every captured download with `data`.  Returns how many there were.
inline size_t serve_downloads(
        MockNetwork& net, std::span<const std::byte> data, size_t chunk = 4096) {
    auto pending = std::exchange(net.downloads, {});
    for (auto& r : pending)
        serve_one_download(r, "served", data, chunk);
    return pending.size();
}

/// Answers every captured download from what was uploaded, looked up by the file id in its url --
/// so a message whose attachment this Client uploaded can be saved back through the same object.
/// A url naming something never uploaded is answered as the file server answers a missing file.
inline size_t serve_downloads(MockNetwork& net, size_t chunk = 4096) {
    auto pending = std::exchange(net.downloads, {});
    for (auto& r : pending) {
        auto info = network::file_server::parse_download_url(r.download_url);
        auto found = info ? net.served.find(info->file_id) : net.served.end();
        if (found == net.served.end()) {
            r.on_complete(static_cast<int16_t>(404), false);
            continue;
        }

        serve_one_download(r, info->file_id, found->second, chunk);
    }
    return pending.size();
}

/// Fails every captured download, as a file server that no longer holds the file would.
inline size_t fail_downloads(MockNetwork& net, int16_t status = 404) {
    auto pending = std::exchange(net.downloads, {});
    for (auto& r : pending)
        r.on_complete(status, false);
    return pending.size();
}

/// The store requests a MockNetwork has captured, in the order they were sent.  Filtered rather
/// than taken wholesale because a Core with a network attached also fetches PFS keys, so a test
/// that asked for a send finds retrieves in the list it never asked for.
inline std::vector<MockNetwork::SentRequest*> stores(MockNetwork& net) {
    std::vector<MockNetwork::SentRequest*> found;
    for (auto& r : net.sent_requests)
        if (r.request.endpoint == "store")
            found.push_back(&r);
    return found;
}

/// The JSON a store request carries, which is where the namespace and the payload are.
inline nlohmann::json store_body(const MockNetwork::SentRequest& r) {
    if (!r.request.body)
        throw std::logic_error{"store request has no body"};
    return parse_json(*r.request.body);
}

/// The encrypted message a store request is depositing, decoded back out of its base64.
inline std::vector<std::byte> store_payload(const MockNetwork::SentRequest& r) {
    return to_vector<std::byte>(oxenc::from_base64(store_body(r)["data"].get<std::string_view>()));
}

/// The hash answer_stores has the swarm assign a store.  Distinct per destination swarm, so that a
/// test can tell the copy of an outgoing message left in our own swarm from the recipient's.
inline std::string store_hash_for(std::string_view pubkey_hex) {
    return "hash-for-{}"_format(pubkey_hex);
}

/// Hands the first `max` captured requests for `endpoint` to `respond`, leaving everything else
/// pending, and returns how many were answered.
///
/// The pending list is taken away before any of it runs, and must be: a response can prompt Core to
/// send something new, and that push_back would otherwise reallocate `sent_requests` out from under
/// the very callback being invoked.
inline size_t answer_requests(
        MockNetwork& net,
        std::string_view endpoint,
        const std::function<void(MockNetwork::SentRequest&)>& respond,
        size_t max = std::numeric_limits<size_t>::max()) {
    auto pending = std::exchange(net.sent_requests, {});
    size_t answered = 0;
    std::vector<MockNetwork::SentRequest> others;

    for (auto& r : pending) {
        if (r.request.endpoint == endpoint && answered < max) {
            respond(r);
            answered++;
        } else
            others.push_back(std::move(r));
    }

    // Appended rather than assigned: whatever the responses prompted belongs in the list too.
    for (auto& r : others)
        net.sent_requests.push_back(std::move(r));

    return answered;
}

/// Answers every captured store, and returns how many there were -- which is itself worth asserting
/// on, since an outgoing message is two stores and a note to self is one.
inline size_t answer_stores(MockNetwork& net, bool accepted) {
    return answer_requests(net, "store", [accepted](MockNetwork::SentRequest& r) {
        if (accepted) {
            nlohmann::json resp = {
                    {"hash", store_hash_for(store_body(r)["pubkey"].get<std::string_view>())}};
            r.callback(true, false, 200, {}, resp.dump());
        } else
            r.callback(false, false, 500, {}, "nope");
    });
}

inline size_t accept_stores(MockNetwork& net) {
    return answer_stores(net, true);
}

/// Times out captured key fetches, which is what releases a send queued behind one.
inline size_t fail_retrieves(MockNetwork& net, size_t max = std::numeric_limits<size_t>::max()) {
    return answer_requests(
            net,
            "retrieve",
            [](MockNetwork::SentRequest& r) { r.callback(false, true, 0, {}, std::nullopt); },
            max);
}

// Smart-pointer-like RAII wrapper around a Core backed by a unique temporary DB file.
// The DB file is removed on destruction.  Default encryption uses a zeroed raw_key.
// If `extra_dir` is set, that directory tree is also removed recursively on destruction (used by
// make_live_core to clean up the network's cache directory).
struct TempCore {
    std::filesystem::path path;
    std::optional<std::filesystem::path> extra_dir;
    std::unique_ptr<core::Core> core;

    template <core::CoreOption... Opts>
    explicit TempCore(Opts&&... opts) :
            path{std::filesystem::temp_directory_path() /
                 fmt::format("{}.db", session::random::unique_id("test_core", 7))},
            core{std::make_unique<core::Core>(path, std::forward<Opts>(opts)...)} {}

    TempCore(TempCore&&) = default;
    TempCore& operator=(TempCore&&) = default;

    ~TempCore() {
        core.reset();  // close DB before removing the file
        std::error_code ec;
        std::filesystem::remove(path, ec);
        if (extra_dir)
            std::filesystem::remove_all(*extra_dir, ec);
    }

    core::Core* operator->() { return core.get(); }
    core::Core& operator*() { return *core; }
};

/// Stands in for a real router so that Network's own logic -- which sits *above* routing, and which
/// MockNetwork's send_request override skips entirely -- can be driven without a network.
///
/// Every request is recorded and answered from `replies`, keyed by the destination node's pubkey,
/// so a test says "this node is unreachable, that one answers" and then asserts on which were tried
/// and in what order.  Everything else IRouter requires is a no-op: routing strategy is not what is
/// under test here.
class FakeRouter : public network::IRouter {
  public:
    struct Reply {
        bool success = true;
        bool timeout = false;
        int16_t status = 200;
        std::optional<std::string> body = "{}";
    };

    // Destination pubkey -> how that node answers.  Anything not named here answers as unreachable,
    // which makes "only this node works" the short thing to write.
    std::map<network::ed25519_pubkey, Reply> replies;
    Reply default_reply{false, false, network::ERROR_INVALID_DESTINATION, "Node is not reachable"};

    // Every destination tried, in order.  The point of most assertions.
    std::vector<network::ed25519_pubkey> tried;
    std::vector<std::chrono::milliseconds> timeouts;

    void send_request(
            network::Request request, network::network_response_callback_t callback) override {
        auto* node = std::get_if<network::service_node>(&request.destination);
        if (!node)
            return callback(false, false, network::ERROR_INVALID_DESTINATION, {}, "not a node");

        tried.push_back(node->remote_pubkey);
        timeouts.push_back(request.request_timeout);

        auto found = replies.find(node->remote_pubkey);
        const auto& reply = found != replies.end() ? found->second : default_reply;
        callback(reply.success, reply.timeout, reply.status, {}, reply.body);
    }

    void suspend() override {}
    void resume(bool) override {}
    void close_connections() override {}
    void clear_cache() override {}
    network::ConnectionStatus get_status() const override {
        return network::ConnectionStatus::connected;
    }
    void upload(network::UploadRequest) override {}
    void upload_file(network::FileUploadRequest, std::span<const std::byte>) override {}
    void download(network::DownloadRequest) override {}
};

class TestHelper {
  public:
    /// Completes a clock resync on `net`'s loop as though its requests had measured `measured`
    /// (nullopt for one that failed), without sending any.
    static void finish_clock_resync(
            network::Network& net, std::vector<std::optional<std::chrono::milliseconds>> measured) {
        net._loop->call_get([&] {
            net._current_clock_resync_id = "test";
            net._clock_resync_results = std::move(measured);
            net._on_clock_resync_complete();
        });
    }

    /// Starts receiving as the retrieve timer does: on the loop.  Sends a retrieve unless a
    /// subscription is held, which is when Core itself would not.
    ///
    /// Not `core._start_receiving()` on the caller's thread.  A retrieve reaches component state,
    /// which is the loop's alone, and everything the walk does afterwards keys off being there
    /// already -- `JobQueue::call` runs inline inside the loop and defers outside it, so a retrieve
    /// driven from a test's own thread would answer its first member and leave the rest of the walk
    /// queued.
    static void start_receiving(core::Core& core) {
        core.call_get([&core] { core._start_receiving(); });
    }

    /// Stops attaching a network from starting to receive at once, for a test that drives every
    /// retrieve itself.
    static void no_receive_on_attach(core::Core& core) { core._receive_on_attach = false; }

    /// Runs `f` on Core's loop and hands back what it returned.
    ///
    /// Core's components are the loop's, not the caller's, and a test is on its own thread like
    /// any other application.  Wrap the body of anything reaching into `configs` -- or any other
    /// component state -- in one of these; there is no need for one per call, since everything
    /// inside runs on the loop for as long as `f` does.
    ///
    /// This is a test's version of what `Client` does for every one of its own methods.  There is
    /// deliberately no application-facing equivalent on `Configs`: nothing outside libsession
    /// reaches its accessors, and `Client` wraps the parts an application actually wants.
    template <typename F>
    static auto on_loop(core::Core& core, F&& f) {
        return core.call_get(std::forward<F>(f));
    }

    /// Runs everything already queued on Core's job queue and waits for it.
    ///
    /// Needed wherever a test drives a network response by hand: in production those arrive on the
    /// Network's own loop and Core marshals them onto its queue, so the work is finished a moment
    /// after the callback returns rather than during it.  A test calling the handler directly has
    /// to wait for that in the same way, and the queue is FIFO, so a round-trip through it is
    /// enough -- everything posted earlier has run by the time this returns.
    static void drain(core::Core& core) {
        on_loop(core, [] {});
    }

    /// Puts a swarm straight into the pool's cache.  get_swarm consults it first and answers from
    /// it without touching the network, which is what lets swarm-level behaviour be tested at all:
    /// a test pool has no seed nodes, so nothing would ever resolve otherwise.
    static void seed_swarm(
            network::SnodePool& pool,
            const network::x25519_pubkey& swarm_pubkey,
            std::vector<network::service_node> nodes) {
        pool._swarm_cache[swarm_pubkey] = {0, std::move(nodes)};
    }

    /// Substitutes the router beneath a Network, so its own logic can be exercised against
    /// scripted answers.  Also hands back the pool, which a test has to seed for anything
    /// swarm-addressed to resolve.
    static void set_router(network::Network& net, std::shared_ptr<network::IRouter> router) {
        net._router = std::move(router);
    }
    static network::SnodePool& snode_pool(network::Network& net) { return *net._snode_pool; }
    static oxen::quic::Loop& disk_loop(network::Network& net) { return *net._disk_loop; }

    static sqlite::Connection db_conn(core::Core& core) { return core.db.conn(); }

    /// Where a url's cached file lives, with the cache key applied.
    ///
    /// Asked of the Client rather than computed, because the name is keyed on a secret only it
    /// has -- which is the whole point, so that a directory listing is not a list of what this
    /// account has downloaded.  A test checking what was written has to ask whoever wrote it.
    ///
    /// A template for the same reason the config helpers below are: this header does not know the
    /// client types.
    template <typename Client>
    static std::filesystem::path cache_path(
            Client& c, std::string_view kind, std::string_view url) {
        return c._cache_path(kind, url);
    }

    /// Replaces a url's cached file with `data`, encrypted under the cache key as the Client
    /// writes it: a file that decrypts, whatever it holds.
    template <typename Client>
    static void write_cached(
            Client& c,
            std::string_view kind,
            std::string_view url,
            std::span<const std::byte> data) {
        c.core.loop().call_get([&] {
            session::client::cache::write(
                    c._cache_path(kind, url), c._cache_encryption_key(), data);
        });
    }

    /// A url's cached file decrypted, as the Client reads it; nullopt when there is none.
    template <typename Client>
    static std::optional<std::vector<std::byte>> read_cached(
            Client& c, std::string_view kind, std::string_view url) {
        return c.core.loop().call_get([&] {
            return session::client::cache::read(
                    c._cache_path(kind, url), c._cache_encryption_key());
        });
    }

    /// Takes a message's `take_file` attachments as `send_message` does, without sending: the
    /// window between a file being taken and its message being stored, held open.
    template <typename Client, typename Message>
    static auto take_files(Client& c, Message& msg) {
        return c._take_files(msg);
    }

    template <typename Client>
    static void sweep_outgoing(Client& c) {
        c._sweep_outgoing();
    }

    /// Runs the keep-alive for our profile picture, as a poll reaching our swarm does.
    template <typename Client>
    static void keep_profile_picture(Client& c) {
        c.core.call_get([&c] { c._keep_profile_picture(); });
    }

    /// Whether a Client has no thumbnail queued or being made.  Made on a thread of their own and
    /// then written and recorded, so this is the only way a test can know that nothing more is
    /// coming, rather than that nothing has come yet.
    template <typename Client>
    static bool thumbnails_idle(Client& c) {
        return c.core.call_get([&c] { return !c._derived_running && c._derived_pending.empty(); });
    }

    /// Makes a Client act as though a thumbnail were being made, so that whatever is queued from
    /// now on stays queued: what the process ending with thumbnails still to make leaves behind.
    template <typename Client>
    static void stall_thumbnails(Client& c) {
        c.core.call_get([&c] { c._derived_running = true; });
    }

    /// Waits for whatever the derive loop is running or has queued, unless a test is holding the
    /// thread (`hold_thumbnail_thread`), when waiting would be waiting on the test itself.
    template <typename Client>
    static void drain_derive_loop(Client& c) {
        if (derive_holds > 0)
            return;
        // Through the queue rather than the loop, so this runs behind whatever is already queued.
        c._derive_jq->call_get([] { return 0; });
    }

    inline static std::atomic<int> derive_holds{0};

    /// Undoes `stall_thumbnails`: whatever queued meanwhile is made now.
    template <typename Client>
    static void resume_thumbnails(Client& c) {
        c.core.call_get([&c] {
            c._derived_running = false;
            c._pump_derived();
        });
    }

    /// Queues what a Client queues at open.
    template <typename Client>
    static void thumbnail_pass(Client& c) {
        c.core.call_get([&c] { c._thumbnail_pass(); });
    }

    /// Makes a Client act as though it were decoding `entry`'s thumbnail, with no answer to come.
    template <typename Client>
    static void pretend_thumbnail_attempt(Client& c, int64_t entry) {
        c.core.call_get([&c, entry] {
            c._derived_running = true;
            c._derived_attempt.emplace(entry, client::cache::Derived::thumbnail);
        });
    }

    /// Delivers what a thumbnail decode that threw reports, for an attempt marked as the pump
    /// marks one.  No cache file that decrypts makes the decode throw on demand.
    template <typename Client>
    static void thumbnail_threw(Client& c, int64_t entry, std::string name) {
        c.core.call_get([&] {
            c._derived_running = true;
            c._derived_attempt.emplace(entry, client::cache::Derived::thumbnail);
            c._derived_made(
                    entry,
                    client::cache::Derived::thumbnail,
                    std::move(name),
                    std::nullopt,
                    /*failed=*/true,
                    std::nullopt);
        });
    }

    template <typename Client>
    static size_t thumbnails_queued(Client& c) {
        return c.core.call_get([&c] { return c._derived_pending.size(); });
    }

    template <typename Client>
    static std::vector<int64_t> thumbnails_pending(Client& c) {
        return c.core.call_get([&c] {
            std::vector<int64_t> entries;
            for (const auto& p : c._derived_pending)
                entries.push_back(p.entry);
            return entries;
        });
    }

    /// Occupies a Client's thumbnail thread, or its disk loop, until the returned promise is set:
    /// whatever is posted there meanwhile waits behind it.
    template <typename Client>
    static std::shared_ptr<std::promise<void>> hold_thumbnail_thread(Client& c) {
        auto release = std::make_shared<std::promise<void>>();
        // Let go when the job is destroyed, run or dropped by a queue that stopped first: the
        // count must not outlive the Client it was taken on.
        ++derive_holds;
        std::shared_ptr<void> held{nullptr, [](void*) { --derive_holds; }};
        c._post_derive([f = release->get_future().share(), held] { f.wait(); });
        return release;
    }
    template <typename Client>
    static std::shared_ptr<std::promise<void>> hold_disk_loop(Client& c) {
        auto release = std::make_shared<std::promise<void>>();
        c._post_disk([f = release->get_future().share()] { f.wait(); });
        return release;
    }

    /// Drives the database-to-config direction directly, which is what makes the round-trip
    /// assertable: applying a config and then deriving one back has to be the identity, and only a
    /// test can ask for the second half in isolation.
    ///
    /// A template so that this header need not know the client types; it is only ever instantiated
    /// where they are complete.
    ///
    /// Both hop onto the loop themselves rather than leaving it to the caller: what they reach is
    /// a `_`-form on Client, which is what Client's own methods call from inside `_async`, and it
    /// touches the configs.
    template <typename Client, typename Id>
    static void sync_contact(Client& c, const Id& id) {
        on_loop(c.core, [&] { c._sync_contact(id); });
    }

    template <typename Client, typename Id>
    static void sync_convo_volatile(Client& c, const Id& id) {
        on_loop(c.core, [&] { c._sync_convo_volatile(id); });
    }

    /// The push debounce, driven by hand.  A test that waited out real intervals would be both slow
    /// and racy -- the timer fires on the event loop while the test reads from its own thread -- so
    /// what is exercised here is the decision the timer makes, with the clock supplied.
    static bool push_scheduled(core::Configs& configs) { return configs._push_scheduled; }
    static void push_if_due(core::Configs& configs) { configs._push_if_due(); }
    static void backdate_push_state(
            core::Configs& configs,
            std::chrono::milliseconds since_last_change,
            std::chrono::milliseconds since_first_change) {
        auto now = std::chrono::steady_clock::now();
        configs._last_change = now - since_last_change;
        configs._burst_started = now - since_first_change;
    }

    // Returns whether the given migration name is recorded as applied.
    static bool migration_applied(core::Core& core, std::string_view name) {
        return core.db.conn()
                .prepared_maybe_get<std::string>(
                        "SELECT name FROM migrations_applied WHERE name = ?", name)
                .has_value();
    }

    // The cursor a retrieve from this namespace+node would send: the newest hash that node handed
    // us and still holds.  Derived rather than stored, so this asks the same question the retrieve
    // does.
    static std::optional<std::string> namespace_last_hash(
            core::Core& core, int16_t ns, const network::ed25519_pubkey& sn_pubkey) {
        return core.db.conn().prepared_maybe_get<std::string>(
                R"(
SELECT h.hash FROM swarm_hashes h JOIN swarm_nodes n ON n.id = h.node
 WHERE h.namespace = ? AND n.pubkey = ? AND (h.expiry IS NULL OR h.expiry > ?)
 ORDER BY h.id DESC LIMIT 1
)",
                ns,
                sn_pubkey,
                epoch_ms(clock_now_ms()));
    }

    // Device group payload encryption/decryption.  These are private to Devices and currently have
    // no production caller (nothing yet builds or pushes a device group message), so tests are the
    // only thing exercising them.
    static std::vector<std::byte> encrypt_device_data(
            core::Devices& d, const core::device::map& devices) {
        return d.encrypt_device_data(devices);
    }
    static std::vector<std::byte> decrypt_device_data(
            core::Devices& d, std::span<const std::byte> data) {
        return d.decrypt_device_data(data);
    }

    // Feeds an encrypted device group message through the receive path, as a retrieve or a push
    // would.
    static void receive_device_group_message(core::Devices& d, std::span<const std::byte> data) {
        d.receive_device_group_message(data);
    }

    // Returns the raw 32-byte seed for the account key identified by the given x25519 public key.
    static cleared_b32 account_key_seed(
            core::Devices& d, std::span<const std::byte, 32> x25519_pub) {
        cleared_b32 seed;
        auto c = d.conn();
        auto blob = c.prepared_get<sqlite::blob_guts<std::array<std::byte, 32>>>(
                "SELECT seed FROM device_account_keys WHERE pubkey_x25519 = ?",
                std::as_bytes(x25519_pub));
        std::ranges::copy(blob, seed.begin());
        return seed;
    }

    // Returns the {pubkey_x25519, pubkey_mlkem768} of the active (unrotated) account key.
    static std::pair<std::array<std::byte, 32>, std::array<std::byte, 1184>> active_account_pubkeys(
            core::Core& core) {
        auto [x25519, mlkem768] =
                core.db.conn()
                        .prepared_get<
                                sqlite::blob_guts<std::array<std::byte, 32>>,
                                sqlite::blob_guts<std::array<std::byte, 1184>>>(
                                "SELECT pubkey_x25519, pubkey_mlkem768"
                                " FROM device_account_keys WHERE rotated IS NULL");
        return {x25519, mlkem768};
    }

    // Cached PFS key entry as stored in the pfs_key_cache table.
    // fetched_at and pubkeys are nullopt when the entry is a NAK (no valid keys).
    struct PfsCacheEntry {
        std::optional<int64_t> fetched_at;
        std::optional<int64_t> nak_at;
        std::optional<std::array<std::byte, 32>> pubkey_x25519;
        std::optional<std::array<std::byte, 1184>> pubkey_mlkem768;
    };

    // Returns true if any swarm node has handed us a hash in the given namespace.  Used by live
    // tests to detect that a retrieve completed and delivered at least one message.
    static bool has_any_namespace_sync(core::Core& core, config::Namespace ns) {
        auto count = core.db.conn().prepared_get<int64_t>(
                "SELECT COUNT(*) FROM swarm_hashes WHERE namespace = ?", static_cast<int16_t>(ns));
        return count > 0;
    }

    // Seeds the pfs_key_cache with PFS keys for a remote session_id.
    static void seed_pfs_cache(
            core::Core& core,
            std::span<const std::byte, 33> remote_session_id,
            std::span<const std::byte, 32> x25519_pub,
            std::span<const std::byte, 1184> mlkem768_pub) {
        core._store_pfs_keys(remote_session_id, x25519_pub, mlkem768_pub);
    }

    // Seeds a NAK entry in the pfs_key_cache (remote has no published PFS keys).
    static void seed_pfs_nak(core::Core& core, std::span<const std::byte, 33> remote_session_id) {
        core._store_pfs_nak(remote_session_id);
    }

    // Returns the pfs_key_cache entry for the given session_id, or nullopt if absent.
    static std::optional<PfsCacheEntry> pfs_cache_entry(
            core::Core& core, std::span<const std::byte, 33> session_id) {
        using X = sqlite::blob_guts<std::array<std::byte, 32>>;
        using M = sqlite::blob_guts<std::array<std::byte, 1184>>;
        auto row = core.db.conn()
                           .prepared_maybe_get<
                                   std::optional<int64_t>,
                                   std::optional<int64_t>,
                                   std::optional<X>,
                                   std::optional<M>>(
                                   "SELECT fetched_at, nak_at, pubkey_x25519, pubkey_mlkem768"
                                   " FROM pfs_key_cache WHERE session_id = ?",
                                   session_id);
        if (!row)
            return std::nullopt;
        auto [fetched_at, nak_at, pk_x25519, pk_mlkem768] = *row;
        return PfsCacheEntry{
                fetched_at,
                nak_at,
                pk_x25519 ? std::optional{(std::array<std::byte, 32>)*pk_x25519} : std::nullopt,
                pk_mlkem768 ? std::optional{(std::array<std::byte, 1184>)*pk_mlkem768}
                            : std::nullopt};
    }
};

/// Gives `core` a fresh MockNetwork and hands back a non-owning pointer to it.  A Core owns its
/// Network outright -- nothing else may hold it alive -- so a test that goes on poking at the mock
/// keeps a raw pointer rather than a second reference.
///
/// Unlike attaching a network any other way, this does not start receiving at once: a test that
/// uses it drives each retrieve itself and counts what was sent.
///
/// `config` for a test that depends on how the network is configured -- which router it uses, say.
inline MockNetwork* attach_mock_network(core::Core& core, network::config::Config config = {}) {
    auto net = std::make_unique<MockNetwork>(std::move(config));
    auto* raw = net.get();
    raw->core = &core;
    TestHelper::no_receive_on_attach(core);
    core.set_network(std::move(net));
    return raw;
}

}  // namespace session
