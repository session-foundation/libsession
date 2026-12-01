#include <atomic>
#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <chrono>
#include <future>
#include <session/config/user_profile.hpp>
#include <session/core.hpp>
#include <thread>

#include "test_helper.hpp"

using namespace session;
using namespace session::core;
using namespace oxenc::literals;
using namespace std::literals;

TEST_CASE("Globals: set/get round-trip", "[core][globals]") {
    TempCore c{};

    CHECK(!c->globals.get_text("nope"));

    c->globals.set("a_string", "hello");
    c->globals.set("an_int", int64_t{42});
    c->globals.set("a_real", 1.5);

    CHECK(c->globals.get_text("a_string") == "hello");
    CHECK(c->globals.get_integer("an_int") == 42);
    CHECK(c->globals.get_real("a_real") == 1.5);

    // Wrong-type reads come back empty rather than throwing.
    CHECK(!c->globals.get_integer("a_string"));
}

TEST_CASE("Globals: every public accessor round-trips an ordinary key", "[core][globals]") {
    TempCore c{};
    auto& g = c->globals;

    const std::vector<std::byte> blob{
            std::byte{0x00}, std::byte{0xff}, std::byte{0x42}, std::byte{0x05}};
    auto secure_bytes = [](session::secure_buffer& sb) {
        auto acc = sb.access();
        return std::vector<std::byte>(acc.buf.begin(), acc.buf.end());
    };

    g.set("rt_int", int64_t{-42});
    g.set("rt_real", 2.25);
    g.set("rt_text", "hello"sv);
    g.set("rt_blob", std::span<const std::byte>{blob});

    CHECK(g.get_integer("rt_int") == -42);
    CHECK(g.get_real("rt_real") == 2.25);
    CHECK(g.get_text("rt_text") == "hello");
    CHECK(g.get_blob("rt_blob") == blob);
    auto secure = g.get_blob_secure("rt_blob");
    REQUIRE(secure);
    CHECK(secure_bytes(*secure) == blob);

    std::array<std::byte, 4> exact{};
    CHECK(g.get_blob_to("rt_blob", exact));
    CHECK(std::vector<std::byte>(exact.begin(), exact.end()) == blob);
    // A size mismatch is a miss, not a partial copy.
    std::array<std::byte, 3> wrong_size{};
    CHECK_FALSE(g.get_blob_to("rt_blob", wrong_size));

    CHECK(std::get<int64_t>(g.get("rt_int")) == -42);
    CHECK(std::get<double>(g.get("rt_real")) == 2.25);
    CHECK(std::get<std::string>(g.get("rt_text")) == "hello");
    CHECK(std::get<std::vector<std::byte>>(g.get("rt_blob")) == blob);
    CHECK(std::holds_alternative<std::monostate>(g.get("rt_missing")));

    CHECK(std::get<int64_t>(g.get_secure("rt_int")) == -42);
    CHECK(std::get<double>(g.get_secure("rt_real")) == 2.25);
    CHECK(std::get<std::string>(g.get_secure("rt_text")) == "hello");
    auto any_secure = g.get_secure("rt_blob");
    REQUIRE(std::holds_alternative<session::secure_buffer>(any_secure));
    CHECK(secure_bytes(std::get<session::secure_buffer>(any_secure)) == blob);
    CHECK(std::holds_alternative<std::monostate>(g.get_secure("rt_missing")));

    // Each typed getter misses a value of any other type.
    CHECK_FALSE(g.get_real("rt_int"));
    CHECK_FALSE(g.get_text("rt_blob"));
    CHECK_FALSE(g.get_blob("rt_text"));
    CHECK_FALSE(g.get_blob_secure("rt_int"));
    CHECK_FALSE(g.get_blob_to("rt_text", exact));

    CHECK(g.erase("rt_blob"));
    CHECK_FALSE(g.get_blob("rt_blob"));
}

TEST_CASE("Globals: erase", "[core][globals]") {
    TempCore c{};

    c->globals.set("doomed", "value");
    REQUIRE(c->globals.get_text("doomed") == "value");

    CHECK(c->globals.erase("doomed"));
    CHECK(!c->globals.get_text("doomed"));

    // Erasing something that was never set is not an error, just false.
    CHECK(!c->globals.erase("doomed"));
    CHECK(!c->globals.erase("never_existed"));
}

TEST_CASE("Globals: values persist across reopen", "[core][globals]") {
    auto path = std::filesystem::temp_directory_path() /
                fmt::format("{}.db", session::random::unique_id("test_globals", 7));
    std::filesystem::remove(path);

    {
        Core core{path};
        core.globals.set("kept", "yes");
        core.globals.set("dropped", "no");
        CHECK(core.globals.erase("dropped"));
    }
    {
        Core core{path};
        CHECK(core.globals.get_text("kept") == "yes");
        CHECK(!core.globals.get_text("dropped"));
    }

    std::error_code ec;
    std::filesystem::remove(path, ec);
}

TEST_CASE("Globals: defer_account leaves the account unresolved", "[core][globals]") {
    auto path = std::filesystem::temp_directory_path() /
                fmt::format("{}.db", session::random::unique_id("test_defer", 7));
    std::filesystem::remove(path);

    constexpr auto seed = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"_hex_b;

    SECTION("an unresolved account refuses everything needing an identity") {
        Core core{path, defer_account{}};
        CHECK_FALSE(core.globals.have_account());

        CHECK_THROWS_AS(core.globals.session_id(), no_account);
        CHECK_THROWS_AS(core.globals.session_id_hex(), no_account);
        CHECK_THROWS_AS(core.globals.pubkey_ed25519(), no_account);
        CHECK_THROWS_AS(core.globals.account_seed(), no_account);
        CHECK_THROWS_AS(core.globals.seed_mnemonic(), no_account);

        // Refused here rather than failing later inside a background retrieve.
        CHECK_THROWS_AS(core.set_network(std::make_unique<MockNetwork>()), no_account);

        // Everything not needing an identity still works, which is what makes the state useful:
        // the application can open the database and ask, before deciding.
        core.globals.set("some_setting", "value");
        CHECK(core.globals.get_text("some_setting") == "value");
    }

    SECTION("create_account resolves it, and persists") {
        std::string id;
        {
            Core core{path, defer_account{}};
            REQUIRE_FALSE(core.globals.have_account());
            core.globals.create_account(await);
            CHECK(core.globals.have_account());
            id = core.globals.session_id_hex();
            CHECK(id.starts_with("05"));
            // Adopting a second identity would orphan everything stored against the first.
            CHECK_THROWS_AS(core.globals.create_account(await), std::logic_error);
        }
        // Reopening finds the stored seed, so defer_account is a no-op on an existing account.
        Core core{path, defer_account{}};
        CHECK(core.globals.have_account());
        CHECK(core.globals.session_id_hex() == id);
    }

    SECTION("restore_account adopts a given seed") {
        std::string restored;
        {
            Core core{path, defer_account{}};
            core.globals.restore_account(predefined_seed{seed}, await);
            CHECK(core.globals.have_account());
            restored = core.globals.session_id_hex();
        }

        // The same seed via the constructor must reach the same identity.
        auto other = std::filesystem::temp_directory_path() /
                     fmt::format("{}.db", session::random::unique_id("test_defer", 7));
        std::filesystem::remove(other);
        {
            Core core{other, predefined_seed{seed}};
            CHECK(core.globals.session_id_hex() == restored);
        }
        std::error_code ec2;
        std::filesystem::remove(other, ec2);
    }

    SECTION("without the option an account is created outright, as before") {
        Core core{path};
        CHECK(core.globals.have_account());
    }

    std::error_code ec;
    std::filesystem::remove(path, ec);
}

TEST_CASE("Core: stops its queue at shutdown even when the final config dump fails", "[core]") {
    TempCore core;
    // A change still to be dumped, and nowhere to dump it: the final dump at shutdown throws.
    TestHelper::on_loop(*core, [&] {
        core->database().conn().sql.exec("DROP TABLE config_dumps");
        core->configs.user_profile().set_name("Leia");
    });

    // Shutdown still goes, promptly. Whether the queue stopped before the members went cannot be
    // seen from here: destroying the loop drops its jobs either way.
    auto before = std::chrono::steady_clock::now();
    core.core.reset();
    CHECK(std::chrono::steady_clock::now() - before < 2s);
}

namespace {
// Waits, up to a bound, for Core's queue to run dry.
bool wait_until_dry(Core& core) {
    auto deadline = std::chrono::steady_clock::now() + 2s;
    while (core.work_pending() && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(1ms);
    return !core.work_pending();
}
}  // namespace

TEST_CASE("Core: work_pending counts a job from being queued until it finishes", "[core]") {
    TempCore core;
    REQUIRE(wait_until_dry(*core));

    std::promise<void> started, release;
    auto released = release.get_future().share();
    core->call_soon([&, released] {
        started.set_value();
        released.wait();
    });
    CHECK(core->work_pending());
    started.get_future().wait();
    CHECK(core->work_pending());

    core->call_soon([] {});
    release.set_value();
    CHECK(wait_until_dry(*core));

    // A delayed call is not work waiting for its turn.
    core->call_later(1h, [] {});
    CHECK_FALSE(core->work_pending());
}

TEST_CASE("Core: destroying it drops queued jobs, then writes the config dumps", "[core]") {
    TempCore core;
    REQUIRE(wait_until_dry(*core));

    // A job that changes a config and then holds the loop, so that the write the change queues for
    // itself, and the job queued after it, are still waiting when Core is destroyed.
    std::promise<void> started, release;
    auto released = release.get_future().share();
    std::atomic<bool> ran{false};
    core->call_soon([&, released] {
        core->configs.user_profile().set_name("Leia");
        started.set_value();
        released.wait();
    });
    core->call_soon([&] { ran = true; });
    started.get_future().wait();

    std::thread destroyer{[&] { core.core.reset(); }};
    // Long enough for the destructor to have dropped the queue and to be waiting on the loop.
    std::this_thread::sleep_for(200ms);
    release.set_value();
    destroyer.join();

    CHECK_FALSE(ran);

    core.core = std::make_unique<Core>(core.path);
    auto name = TestHelper::on_loop(*core, [&] {
        auto n = core->configs.user_profile().get_name();
        return n ? std::string{*n} : std::string{};
    });
    CHECK(name == "Leia");
}

TEST_CASE("Globals: hide_seed withholds the mnemonic but not the seed", "[core][globals]") {
    auto path = std::filesystem::temp_directory_path() /
                fmt::format("{}.db", session::random::unique_id("test_seed_hidden", 7));
    std::filesystem::remove(path);

    std::string id;
    std::vector<std::byte> raw_seed;
    {
        Core core{path};
        CHECK_FALSE(core.globals.seed_hidden());
        CHECK_NOTHROW(core.globals.seed_mnemonic());
        id = core.globals.session_id_hex();
        {
            auto acc = core.globals.account_seed();
            raw_seed.assign(acc.seed().begin(), acc.seed().end());
        }

        core.globals.hide_seed();
        CHECK(core.globals.seed_hidden());
        CHECK_THROWS_AS(core.globals.seed_mnemonic(), seed_hidden_error);
        CHECK_THROWS_AS(
                core.globals.seed_mnemonic(mnemonics::get_language("English"), true),
                seed_hidden_error);

        // libsession keeps deriving keys from the seed, so it stays readable.
        {
            auto acc = core.globals.account_seed();
            CHECK(std::vector<std::byte>(acc.seed().begin(), acc.seed().end()) == raw_seed);
        }
        CHECK(core.globals.session_id_hex() == id);

        // Hiding again is a no-op, not an error.
        CHECK_NOTHROW(core.globals.hide_seed());
        CHECK(core.globals.seed_hidden());
    }
    {
        // Stored in the database, so it survives a restart.
        Core core{path};
        CHECK(core.globals.session_id_hex() == id);
        CHECK(core.globals.seed_hidden());
        CHECK_THROWS_AS(core.globals.seed_mnemonic(), seed_hidden_error);
    }

    std::error_code ec;
    std::filesystem::remove(path, ec);
}

TEST_CASE("Globals: hide_seed needs an identity", "[core][globals]") {
    TempCore c{defer_account{}};
    REQUIRE_FALSE(c->globals.have_account());
    CHECK_FALSE(c->globals.seed_hidden());

    // A flag set now would apply to whichever account is created next.
    CHECK_THROWS_AS(c->globals.hide_seed(), no_account);
    CHECK_FALSE(c->globals.seed_hidden());

    c->globals.create_account(await);
    CHECK_FALSE(c->globals.seed_hidden());
    CHECK_NOTHROW(c->globals.seed_mnemonic());
}

TEST_CASE("Globals: a new seed does not inherit a hidden flag", "[core][globals]") {
    TempCore c;
    auto old_id = c->globals.session_id_hex();
    c->globals.hide_seed();
    REQUIRE(c->globals.seed_hidden());

    // Stands in for an application editing the database, or a damaged one: libsession never
    // removes the seed itself.
    TestHelper::db_conn(*c).prepared_exec("DELETE FROM globals WHERE key = '_seed'");
    c.core.reset();
    c.core = std::make_unique<Core>(c.path);

    REQUIRE(c->globals.have_account());
    CHECK(c->globals.session_id_hex() != old_id);
    CHECK_FALSE(c->globals.seed_hidden());
    CHECK_NOTHROW(c->globals.seed_mnemonic());
}

TEST_CASE("Globals: a seed stored by any path clears a leftover hidden flag", "[core][globals]") {
    constexpr auto seed = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"_hex_b;

    // A flag with no seed behind it, as an edited or damaged database might hold.
    TempCore c{defer_account{}};
    TestHelper::db_conn(*c).prepared_exec(
            "INSERT INTO globals (key, value) VALUES ('_seed_hidden', 1)");
    REQUIRE(c->globals.seed_hidden());

    SECTION("create_account") {
        c->globals.create_account(await);
    }
    SECTION("restore_account") {
        c->globals.restore_account(predefined_seed{seed}, await);
    }
    SECTION("the Core constructor") {
        c.core.reset();
        c.core = std::make_unique<Core>(c.path, predefined_seed{seed});
    }

    REQUIRE(c->globals.have_account());
    CHECK_FALSE(c->globals.seed_hidden());
    CHECK_NOTHROW(c->globals.seed_mnemonic());
}

TEST_CASE("Globals: an adopted seed is hidden from the start only when asked", "[core][globals]") {
    constexpr auto seed_bytes =
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"_hex_b;
    std::string id;
    {
        TempCore reference{predefined_seed{seed_bytes}};
        id = reference->globals.session_id_hex();
    }

    auto hide = GENERATE(false, true);
    predefined_seed seed{seed_bytes};
    seed.hidden = hide;

    auto check = [&](Core& core) {
        REQUIRE(core.globals.have_account());
        CHECK(core.globals.session_id_hex() == id);
        {
            auto acc = core.globals.account_seed();
            CHECK(std::ranges::equal(acc.seed(), seed_bytes));
        }
        CHECK(core.globals.seed_hidden() == hide);
        if (hide)
            CHECK_THROWS_AS(core.globals.seed_mnemonic(), seed_hidden_error);
        else
            CHECK_NOTHROW(core.globals.seed_mnemonic());
    };

    std::optional<TempCore> c;
    SECTION("restore_account") {
        c.emplace(defer_account{});
        REQUIRE_FALSE((*c)->globals.have_account());
        (*c)->globals.restore_account(seed, await);
    }
    SECTION("the Core constructor") {
        c.emplace(seed);
    }
    check(**c);

    c->core.reset();
    c->core = std::make_unique<Core>(c->path);
    check(**c);
}

TEST_CASE("Globals: a hidden seed is per database, not per account", "[core][globals]") {
    constexpr auto seed = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"_hex_b;

    TempCore hidden{predefined_seed{seed}};
    hidden->globals.hide_seed();
    REQUIRE(hidden->globals.seed_hidden());

    // The same account restored onto another database can still show its recovery password.
    TempCore other{predefined_seed{seed}};
    CHECK(other->globals.session_id_hex() == hidden->globals.session_id_hex());
    CHECK_FALSE(other->globals.seed_hidden());
    CHECK_NOTHROW(other->globals.seed_mnemonic());
}

TEST_CASE("Globals: libsession's own keys are refused by the public accessors", "[core][globals]") {
    auto path = std::filesystem::temp_directory_path() /
                fmt::format("{}.db", session::random::unique_id("test_reserved_keys", 7));
    std::filesystem::remove(path);

    std::string id;
    {
        Core core{path};
        id = core.globals.session_id_hex();
        core.globals.hide_seed();

        // Neither the flag nor the seed can be read, changed or removed from outside, which would
        // bring the recovery password back or hand the seed out in another form.
        for (std::string_view key : {"_seed_hidden"sv, "_seed"sv}) {
            CAPTURE(key);
            CHECK_THROWS_AS(core.globals.set(key, int64_t{0}), std::invalid_argument);
            CHECK_THROWS_AS(core.globals.set(key, 0.0), std::invalid_argument);
            CHECK_THROWS_AS(core.globals.set(key, "false"sv), std::invalid_argument);
            CHECK_THROWS_AS(
                    core.globals.set(key, std::span<const std::byte>{}), std::invalid_argument);
            CHECK_THROWS_AS(core.globals.erase(key), std::invalid_argument);
            CHECK_THROWS_AS(core.globals.get_integer(key), std::invalid_argument);
            CHECK_THROWS_AS(core.globals.get_real(key), std::invalid_argument);
            CHECK_THROWS_AS(core.globals.get_text(key), std::invalid_argument);
            CHECK_THROWS_AS(core.globals.get_blob(key), std::invalid_argument);
            CHECK_THROWS_AS(core.globals.get_blob_secure(key), std::invalid_argument);
            std::array<std::byte, 32> to{};
            CHECK_THROWS_AS(core.globals.get_blob_to(key, to), std::invalid_argument);
            CHECK_THROWS_AS(core.globals.get(key), std::invalid_argument);
            CHECK_THROWS_AS(core.globals.get_secure(key), std::invalid_argument);
        }
        CHECK(core.globals.seed_hidden());
        CHECK_THROWS_AS(core.globals.seed_mnemonic(), seed_hidden_error);

        // Keys without the prefix are untouched.
        CHECK_NOTHROW(core.globals.set("seed_hidden", int64_t{0}));
        CHECK(core.globals.get_integer("seed_hidden") == 0);
    }
    {
        // The seed was not erased, so the same account loads rather than a new one inheriting the
        // flag; and the flag is still set.
        Core core{path};
        CHECK(core.globals.session_id_hex() == id);
        CHECK(core.globals.seed_hidden());
        CHECK_THROWS_AS(core.globals.seed_mnemonic(), seed_hidden_error);
    }

    std::error_code ec;
    std::filesystem::remove(path, ec);
}
