#include <atomic>
#include <catch2/catch_test_macros.hpp>
#include <session/config/user_profile.hpp>
#include <session/core.hpp>
#include <string>

#include "test_helper.hpp"

using namespace session;
using namespace session::core;
using namespace std::literals;

namespace {

std::string stored_name(TempCore& c) {
    c.core.reset();
    c.core = std::make_unique<Core>(c.path);
    return TestHelper::on_loop(*c, [&] {
        auto name = c->configs.user_profile().get_name();
        return name ? std::string{*name} : std::string{};
    });
}

}  // namespace

TEST_CASE("Core: shutdown runs what is queued, then stops its queue", "[core][shutdown]") {
    TempCore c;

    // A job that queues another, as a response handler queuing its continuation does: the drain
    // has to wait for that too.
    std::atomic<bool> first{false}, second{false};
    c->call_soon([&] {
        c->configs.user_profile().set_name("Leia");
        first = true;
        c->call_soon([&] { second = true; });
    });

    CHECK_FALSE(c->shutdown());

    CHECK(first);
    CHECK(second);
    CHECK_FALSE(TestHelper::queue_running(*c));
    CHECK_THROWS_AS(c->call_soon([] {}), std::runtime_error);

    CHECK(stored_name(c) == "Leia");
}

TEST_CASE("Core: shutting down again does nothing more", "[core][shutdown]") {
    TempCore c;
    CHECK_FALSE(c->shutdown());
    CHECK_FALSE(c->shutdown(0ms));
    CHECK_FALSE(TestHelper::queue_running(*c));
}

TEST_CASE("Core: a failing config dump does not stop the shutdown", "[core][shutdown]") {
    // A change still to be dumped, and nowhere to dump it: both the change's own write and the
    // final dump at shutdown throw.  The queue has to be stopped regardless.
    TempCore c;
    TestHelper::on_loop(*c, [&] {
        c->database().conn().sql.exec("DROP TABLE config_dumps");
        c->configs.user_profile().set_name("Leia");
    });

    SECTION("shut down") {
        CHECK_FALSE(c->shutdown());
        CHECK_FALSE(TestHelper::queue_running(*c));
    }
    SECTION("destroyed") {
        c.core.reset();
    }
}

TEST_CASE("Core: a blocking shutdown is refused on Core's own threads", "[core][shutdown]") {
    TempCore c;
    auto refused = [&](quic::Loop& loop) {
        return loop.call_get([&] {
            try {
                c->shutdown();
            } catch (const std::logic_error&) {
                return true;
            }
            return false;
        });
    };
    CHECK(refused(c->loop()));
    CHECK(refused(*c->disk_loop()));
    CHECK(TestHelper::queue_running(*c));
}

TEST_CASE("Core: winding down or resuming once shut down does nothing", "[core][shutdown]") {
    TempCore c;
    CHECK_FALSE(c->shutdown());
    CHECK_NOTHROW(c->wind_down());
    CHECK_NOTHROW(c->resume());
    CHECK(c->loop().call_get([&] { return c->state(); }) == core::run_state::shutting_down);
}
