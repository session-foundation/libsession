// Two Clients on one database, like an app and its notification or share extension.  Each is a Core
// with its own connection pool and its own configs in memory; they share nothing but the file.

#include <session/config/local.hpp>
#include <session/config/user_groups.hpp>

#include "config_helpers.hpp"

using namespace client_test;

namespace {

std::string profile_name(Client& c) {
    return TestHelper::on_loop(c.core, [&] {
        return std::string{c.core.configs.user_profile().get_name().value_or("")};
    });
}

const std::string contact_x = "05" + std::string(64, 'a');
const std::string contact_y = "05" + std::string(64, 'b');

template <typename F>
auto on(Client& c, F&& f) {
    return TestHelper::on_loop(c.core, std::forward<F>(f));
}

// Changes a config the way the app would, then writes the dumps as a settle would, so each step is
// stored before the other Client does anything.
template <typename F>
void change(Client& c, F&& f) {
    on(c, std::forward<F>(f));
    on(c, [&] { c.core.configs.store_dumps(); });
}

// Goes through the Client rather than editing the config directly.  The Client rebuilds a contact's
// config entry from its database row, so it would overwrite an entry edited behind its back.
void set_nickname(Client& c, const std::string& sid, std::string_view nickname) {
    c.dm(dm_from_hex(sid), await)->set_nickname(nickname, await);
    on(c, [&] { c.core.configs.store_dumps(); });
}

// Adds two contacts with nicknames, then pushes and confirms every account config.  The test then
// starts from a clean, published state rather than a new account's unpushed defaults.
void published_baseline(Client& c) {
    for (auto& sid : {contact_x, contact_y}) {
        c.open_dm(dm_from_hex(sid), await);
        set_nickname(c, sid, sid == contact_x ? "X0" : "Y0");
    }
    on(c, [&] {
        auto& cf = c.core.configs;
        for (config::ConfigBase* conf :
             {static_cast<config::ConfigBase*>(&cf.user_profile()),
              static_cast<config::ConfigBase*>(&cf.contacts()),
              static_cast<config::ConfigBase*>(&cf.convo_info_volatile()),
              static_cast<config::ConfigBase*>(&cf.user_groups())}) {
            auto [seqno, msgs, obsolete] = conf->push();
            conf->confirm_pushed(seqno, {"base-" + std::string{conf->encryption_domain()}});
        }
        cf.store_dumps();
    });
}

struct ProfileView {
    std::string name, pic;
    bool needs_push;
    int priority;
};

ProfileView profile(Client& c) {
    return on(c, [&] {
        const auto& p = c.core.configs.user_profile();
        return ProfileView{
                std::string{p.get_name().value_or("")},
                p.get_profile_pic().url,
                p.needs_push(),
                p.get_nts_priority()};
    });
}

std::string nickname(Client& c, std::string_view sid) {
    return on(c, [&] {
        auto entry = c.core.configs.contacts().get(sid);
        return entry ? entry->nickname : std::string{"(no contact)"};
    });
}

// Reads the stored dump directly.  A Client opened afterwards rebuilds contact entries from its
// rows at start-up, so it could show a change that the dump has lost.
std::string stored_nickname(Client& c, const std::string& sid) {
    return on(c, [&] {
        std::vector<std::byte> dump;
        auto conn = c.core.database().conn();
        for (auto data : conn.prepared_results<sqlite::blob>(
                     "SELECT data FROM config_dumps WHERE pubkey = ? AND type = 'Contacts'",
                     c.core.globals.session_id()))
            dump.assign(data.begin(), data.end());
        auto seed = c.core.globals.account_seed();
        config::Contacts contacts{seed.ed25519_secret(), dump};
        auto entry = contacts.get(sid);
        return entry ? entry->nickname : std::string{"(no contact)"};
    });
}

const std::vector<std::byte> pic_key(32, std::byte{0x42});

// Every Client in these tests stands for one of two processes sharing the database file.
const core::shared_database SHARED{};

}  // namespace

TEST_CASE(
        "Shared database: changes the extension made while the app was closed reach the app",
        "[client][configs][shared-db]") {
    TempClient app{SHARED};
    app->set_display_name("Before", await);
    auto from_other = profile_from_another_device(
            *app, [](config::UserProfile& p) { p.set_name("Renamed elsewhere"); });

    // Either a rename merged in from another device's push, or a change the extension made itself
    // and could not push.  In the second case the extension's dump is the only copy of the change.
    bool merged = GENERATE(true, false);
    // The app closes its database, as it does when it leaves the screen, and opens it again when it
    // comes back.
    app.client.reset();
    {
        auto ext = std::make_unique<Client>(app.path, SHARED);
        if (merged)
            merge_profile(*ext, from_other);
        else
            ext->set_display_name("Changed in extension", await);
        on(*ext, [&] { ext->core.configs.store_dumps(); });
    }
    app.reopen(SHARED);

    auto expect = merged ? "Renamed elsewhere" : "Changed in extension";
    CHECK(profile_name(*app) == expect);

    // A change the app makes afterwards keeps the extension's change.
    change(*app, [&] { app->core.configs.user_profile().set_nts_priority(3); });
    app.reopen(SHARED);
    CHECK(profile_name(*app) == expect);
    CHECK(profile(*app).priority == 3);
    if (!merged)
        // Not pushed yet, so the app's next push carries the extension's change.
        CHECK(profile(*app).needs_push);
}

TEST_CASE(
        "Shared database: the app takes up what the extension merged, and keeps it",
        "[client][configs][shared-db]") {
    // Both are open at once, as the app and its extension are while the app is in front.
    TempClient app{SHARED};
    app->set_display_name("Before", await);
    auto from_other = profile_from_another_device(
            *app, [](config::UserProfile& p) { p.set_name("Renamed elsewhere"); });
    {
        auto ext = std::make_unique<Client>(app.path, SHARED);
        merge_profile(*ext, from_other);
        on(*ext, [&] { ext->core.configs.store_dumps(); });
    }
    // The app takes this up the next time it uses the config, without waiting until it writes a
    // change of its own.
    CHECK(profile_name(*app) == "Renamed elsewhere");

    change(*app, [&] { app->core.configs.user_profile().set_nts_priority(3); });
    app.reopen(SHARED);
    CHECK(profile_name(*app) == "Renamed elsewhere");
}

TEST_CASE(
        "Shared database: a change still in memory when the other process writes keeps both",
        "[client][configs][shared-db]") {
    TempClient app{SHARED};
    app->set_display_name("Before", await);
    auto ext = std::make_unique<Client>(app.path, SHARED);

    on(*app, [&] {
        // The app makes a change but has not written it yet; the settle writes it on a later
        // turn...
        app->core.configs.user_profile().set_nts_priority(3);
        // ...and meanwhile the extension writes a change of its own, built on the state the app
        // last wrote.
        on(*ext, [&] {
            ext->core.configs.user_profile().set_name("From the extension");
            ext->core.configs.store_dumps();
        });
    });

    // The app's write took the extension's state and put its own change on top of it.
    CHECK(profile_name(*app) == "From the extension");
    CHECK(profile(*app).priority == 3);
    CHECK(profile_name(*ext) == "From the extension");
    CHECK(profile(*ext).priority == 3);
    ext.reset();
    app.reopen(SHARED);
    CHECK(profile_name(*app) == "From the extension");
    CHECK(profile(*app).priority == 3);
}

// How many messages the conversation with `sid` holds, or -1 for no conversation.
int64_t messages_with(Client& c, const b33& sid) {
    return on(c, [&] {
        auto conn = c.core.database().conn();
        auto convo = conn.prepared_maybe_get<int64_t>(
                "SELECT c.id FROM conversations c JOIN accounts a ON a.id = c.dm"
                " WHERE a.session_id = ?",
                sid);
        if (!convo)
            return int64_t{-1};
        return conn.prepared_get<int64_t>(
                "SELECT count(*) FROM messages WHERE conversation = ?", *convo);
    });
}

TEST_CASE(
        "Shared database: a contact one process stores survives the other reconciling contacts",
        "[client][configs][shared-db]") {
    TempClient app{SHARED};
    published_baseline(*app);
    auto renamed = contacts_update_from_another_device(*app, [](config::Contacts& c) {
        auto x = c.get_or_construct(contact_x);
        x.nickname = "X1";
        c.set(x);
    });
    auto ext = std::make_unique<Client>(app.path, SHARED);
    SenderKeys stranger;

    on(*ext, [&] {
        // The extension stores a first message from someone new, which makes them a contact.  The
        // contact row commits with the message, and the config entry naming them is written
        // later...
        deliver(*ext, stranger, "hello", from_epoch_ms(1000), "stranger1");
        // ...but before that, the app merges a Contacts change from another device, which
        // reconciles its contact rows against its config.
        merge_contacts(*app, renamed);
    });

    CHECK(nickname(*app, contact_x) == "X1");
    CHECK(messages_with(*app, stranger.session_id) == 1);
    CHECK(messages_with(*ext, stranger.session_id) == 1);
}

// The nickname stored on `sid`'s contact row, or "(no contact)".
std::string row_nickname(Client& c, const std::string& sid) {
    return on(c, [&] {
        auto conn = c.core.database().conn();
        auto raw = oxenc::from_hex(sid);
        auto row = conn.prepared_maybe_get<std::optional<std::string>>(
                "SELECT ct.nickname FROM contacts ct JOIN accounts a ON a.id = ct.account"
                " WHERE a.session_id = ?",
                std::as_bytes(std::span{raw}));
        return row ? row->value_or("") : std::string{"(no contact)"};
    });
}

// Sets X's nickname to X1 with a write that fails in the way `fail` arranges, then checks that the
// configs do not keep that change, and do not lose a change made before it.
void check_failed_row_change(TempClient& c, const std::string& fail) {
    c->open_dm(dm_from_hex(contact_x), await);
    set_nickname(*c, contact_x, "X0");

    // A change made in the configs themselves, kept unwritten by a batch, as a retrieve keeps what
    // it merges.  The failed write carries this change too, and must not lose it.
    std::optional<core::Configs::Batch> held;
    on(*c, [&] {
        held.emplace(c->core.configs);
        c->core.configs.user_profile().set_name("Unwritten");
        auto conn = c->core.database().conn();
        conn.sql.exec(fail);
    });

    CHECK_THROWS(c->dm(dm_from_hex(contact_x), await)->set_nickname("X1", await));

    on(*c, [&] {
        auto conn = c->core.database().conn();
        conn.sql.exec("DROP TRIGGER fail_write");
        held.reset();
    });
    CHECK(row_nickname(*c, contact_x) == "X0");
    CHECK(nickname(*c, contact_x) == "X0");

    on(*c, [&] { c->core.configs.store_dumps(); });
    // A new turn of the loop, which takes up anything stored that this process does not know about
    // yet.
    CHECK(profile_name(*c) == "Unwritten");
    CHECK(stored_nickname(*c, contact_x) == "X0");
}

// Adds a trigger that makes committing any change to a contact fail.  The trigger adds a row that
// breaks a reference, and that reference is only checked at commit.
const std::string fail_commit =
        "CREATE TEMP TABLE fk_parent (id INTEGER PRIMARY KEY);"
        "CREATE TEMP TABLE fk_child (p INTEGER REFERENCES fk_parent(id)"
        " DEFERRABLE INITIALLY DEFERRED);"
        "CREATE TEMP TRIGGER fail_write AFTER UPDATE ON contacts"
        " BEGIN INSERT INTO fk_child VALUES (1); END";

TEST_CASE(
        "Shared database: a row change that fails leaves the configs as the rows are",
        "[client][configs][shared-db]") {
    SECTION("its commit fails, with the option") {
        TempClient c{SHARED};
        check_failed_row_change(c, fail_commit);
    }
    SECTION("its commit fails, without the option") {
        TempClient c;
        check_failed_row_change(c, fail_commit);
    }
    SECTION("its Contacts dump cannot be written, after UserProfile's was") {
        TempClient c{SHARED};
        check_failed_row_change(
                c,
                "CREATE TEMP TRIGGER fail_write BEFORE UPDATE ON config_dumps"
                " WHEN NEW.type = 'Contacts' BEGIN SELECT RAISE(ABORT, 'no dump'); END");
    }
}

TEST_CASE(
        "Shared database: a contact the other process removed this turn is stored again with a "
        "message from them",
        "[client][configs][shared-db]") {
    TempClient app{SHARED};
    published_baseline(*app);
    SenderKeys them;
    auto them_hex = oxenc::to_hex(them.session_id);
    deliver(*app, them, "first", from_epoch_ms(1000), "them1");
    auto ext = std::make_unique<Client>(app.path, SHARED);
    auto renamed = contacts_update_from_another_device(*app, [](config::Contacts& c) {
        auto x = c.get_or_construct(contact_x);
        x.nickname = "X1";
        c.set(x);
    });

    on(*app, [&] {
        // A config is handed out first, so this turn has already taken up what was stored...
        app->core.configs.contacts();
        // ...before the other process removes them, conversation and all...
        ext->dm(ConversationId::dm(them.session_id), await)->delete_contact(await);
        // ...and a message from them arrives in the same turn, which makes them a contact again,
        // with an entry identical to the one this process still holds.
        deliver(*app, them, "second", from_epoch_ms(2000), "them2");
    });

    CHECK(stored_nickname(*app, them_hex) != "(no contact)");

    // A later reconcile of contacts, in either process, keeps them.
    merge_contacts(*app, renamed);
    CHECK(messages_with(*app, them.session_id) == 1);
    CHECK(messages_with(*ext, them.session_id) == 1);
}

TEST_CASE(
        "Shared database: without the option, nothing looks for another process's changes",
        "[client][configs][shared-db]") {
    // As on a platform where only one process uses the database: the stored dumps are never read
    // again.
    TempClient app;
    app->set_display_name("Before", await);
    auto from_other = profile_from_another_device(
            *app, [](config::UserProfile& p) { p.set_name("Renamed elsewhere"); });
    {
        auto ext = std::make_unique<Client>(app.path);
        merge_profile(*ext, from_other);
        on(*ext, [&] { ext->core.configs.store_dumps(); });
    }
    CHECK(profile_name(*app) == "Before");
}

TEST_CASE(
        "Shared database: taking up each other's unpushed changes moves the seqno once",
        "[client][configs][shared-db]") {
    TempClient a{SHARED};
    published_baseline(*a);
    auto b = std::make_unique<Client>(a.path, SHARED);
    auto seqno = [](Client& c) {
        return on(c, [&] { return c.core.configs.user_profile().seqno(); });
    };
    auto start = seqno(*a);

    // Six changes within one push window, alternating between the processes, each taking up the
    // other's dirty dump before making its own change.  That is as many changes as the merge's lag,
    // which moving the seqno on every take-up would exceed.
    for (int i = 1; i <= 6; i++) {
        auto& c = i % 2 ? *a : *b;
        change(c, [&] { c.core.configs.user_profile().set_nts_priority(i); });
    }

    CHECK(seqno(*a) == start + 1);
    CHECK(seqno(*b) == start + 1);
    CHECK(profile(*a).priority == 6);
    CHECK(profile(*b).priority == 6);
}

TEST_CASE(
        "Shared database: a write that rolls back leaves the change to be written again",
        "[client][configs][shared-db]") {
    TempClient app{SHARED};
    app->set_display_name("Before", await);
    auto ext = std::make_unique<Client>(app.path, SHARED);
    change(*ext, [&] { ext->core.configs.user_profile().set_nts_priority(2); });

    on(*app, [&] {
        auto& cf = app->core.configs;
        cf.user_profile().set_name("Unwritten");
        cf.local().set_setting("some_toggle", true);
        // Local's dump is written after UserProfile's, in the same transaction.  Make Local's write
        // fail, so the transaction rolls back UserProfile's too: neither counts as written.
        auto c = app->core.database().conn();
        for (auto when : {"INSERT", "UPDATE"})
            c.sql.exec(fmt::format(
                    "CREATE TEMP TRIGGER no_local_{0} BEFORE {0} ON config_dumps "
                    "WHEN NEW.type = 'Local' BEGIN SELECT RAISE(ABORT, 'no dump'); END",
                    when));
        CHECK_THROWS(cf.store_dumps());
        c.sql.exec("DROP TRIGGER no_local_INSERT");
        c.sql.exec("DROP TRIGGER no_local_UPDATE");
        CHECK(cf.user_profile().needs_dump());
        cf.store_dumps();
    });

    ext.reset();
    app.reopen(SHARED);
    CHECK(profile_name(*app) == "Unwritten");
    CHECK(profile(*app).priority == 2);
}

TEST_CASE(
        "Shared database: two live Clients change different fields of one config",
        "[client][configs][shared-db]") {
    TempClient a{SHARED};
    published_baseline(*a);
    auto b = std::make_unique<Client>(a.path, SHARED);

    SECTION("UserProfile: A's name, then B's picture") {
        change(*a, [&] { a->core.configs.user_profile().set_name("Name from A"); });
        change(*b,
               [&] { b->core.configs.user_profile().set_profile_pic("http://b/pic", pic_key); });
        CHECK(profile(*b).name == "Name from A");
        CHECK(profile(*b).pic == "http://b/pic");
        {
            auto fresh = std::make_unique<Client>(a.path, SHARED);
            CHECK(profile(*fresh).name == "Name from A");
            CHECK(profile(*fresh).pic == "http://b/pic");
        }

        // A's copy learns of B's change when A next writes that config.
        change(*a, [&] { a->core.configs.user_profile().set_nts_priority(2); });
        CHECK(profile(*a).name == "Name from A");
        CHECK(profile(*a).pic == "http://b/pic");
        auto fresh = std::make_unique<Client>(a.path, SHARED);
        CHECK(profile(*fresh).pic == "http://b/pic");
    }

    SECTION("Contacts: A's nickname for X, then B's for Y") {
        set_nickname(*a, contact_x, "X by A");
        set_nickname(*b, contact_y, "Y by B");
        CHECK(nickname(*b, contact_x) == "X by A");
        CHECK(nickname(*b, contact_y) == "Y by B");
        CHECK(stored_nickname(*a, contact_x) == "X by A");
        CHECK(stored_nickname(*a, contact_y) == "Y by B");
    }
}

TEST_CASE(
        "Shared database: two live Clients change different configs",
        "[client][configs][shared-db]") {
    TempClient a{SHARED};
    published_baseline(*a);
    auto b = std::make_unique<Client>(a.path, SHARED);

    change(*a, [&] { a->core.configs.user_profile().set_name("Name from A"); });
    set_nickname(*b, contact_x, "X by B");
    CHECK(stored_nickname(*a, contact_x) == "X by B");
    auto fresh = std::make_unique<Client>(a.path, SHARED);
    CHECK(profile(*fresh).name == "Name from A");
    CHECK(nickname(*fresh, contact_x) == "X by B");
}

TEST_CASE(
        "Shared database: two live Clients change the same field", "[client][configs][shared-db]") {
    TempClient a{SHARED};
    published_baseline(*a);
    auto b = std::make_unique<Client>(a.path, SHARED);

    // Two changes to one field at the same seqno are resolved by hash order, not by which was
    // written last.  So either name may win, but every reader agrees on which, and nothing else is
    // lost.
    change(*a, [&] { a->core.configs.user_profile().set_name("Name from A"); });
    change(*b, [&] { b->core.configs.user_profile().set_name("Name from B"); });
    auto seen_b = profile(*b).name;
    CHECK((seen_b == "Name from A" || seen_b == "Name from B"));
    {
        auto fresh = std::make_unique<Client>(a.path, SHARED);
        CHECK(profile(*fresh).name == seen_b);
    }

    change(*a, [&] { a->core.configs.user_profile().set_nts_priority(2); });
    {
        auto fresh = std::make_unique<Client>(a.path, SHARED);
        CHECK(profile(*fresh).name == profile(*a).name);
    }

    change(*b, [&] { b->core.configs.user_profile().set_profile_pic("http://b/pic", pic_key); });
    auto fresh = std::make_unique<Client>(a.path, SHARED);
    CHECK(profile(*fresh).name == profile(*b).name);
    CHECK(profile(*fresh).pic == "http://b/pic");
    CHECK(profile(*fresh).priority == 2);
    CHECK(profile(*fresh).needs_push);
}

TEST_CASE(
        "Shared database: an unpushed change survives the other live Client's write",
        "[client][configs][shared-db]") {
    TempClient a{SHARED};
    published_baseline(*a);
    auto b = std::make_unique<Client>(a.path, SHARED);

    SECTION("B writes a change of its own") {
        change(*a, [&] { a->core.configs.user_profile().set_name("Name from A"); });
        change(*b,
               [&] { b->core.configs.user_profile().set_profile_pic("http://b/pic", pic_key); });
        auto fresh = std::make_unique<Client>(a.path, SHARED);
        CHECK(profile(*fresh).name == "Name from A");
        CHECK(profile(*fresh).pic == "http://b/pic");
        CHECK(profile(*fresh).needs_push);
        CHECK(profile(*b).needs_push);
    }

    SECTION("B's push is confirmed after A wrote") {
        // B pushes its change, and A writes its own while B's push is still in flight.
        auto pushed = on(*b, [&] {
            auto& p = b->core.configs.user_profile();
            p.set_profile_pic("http://b/pic", pic_key);
            auto [seqno, msgs, obsolete] = p.push();
            b->core.configs.store_dumps();
            return seqno;
        });
        change(*a, [&] { a->core.configs.user_profile().set_name("Name from A"); });

        // The confirmation marks B clean, and writing that clean state must not erase A's change.
        change(*b, [&] { b->core.configs.user_profile().confirm_pushed(pushed, {"b-pushed"}); });
        CHECK(profile(*b).name == "Name from A");
        CHECK(profile(*b).needs_push);
        auto fresh = std::make_unique<Client>(a.path, SHARED);
        CHECK(profile(*fresh).name == "Name from A");
        CHECK(profile(*fresh).pic == "http://b/pic");
        CHECK(profile(*fresh).needs_push);
    }
}
