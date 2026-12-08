#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <session/config/namespaces.hpp>
#include <session/types.hpp>
#include <span>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "component.hpp"
#include "swarm_message.hpp"

namespace session::config {
class ConfigBase;
class Contacts;
class ConvoInfoVolatile;
class Local;
class UserGroups;
class UserProfile;
}  // namespace session::config

namespace session {
class TestHelper;
}  // namespace session

namespace session::core {

/// This account's synced configuration: what it knows about itself, its contacts and its
/// conversations, in the form its other devices share.
///
/// Core owns these because everything mechanical about them is Core's work -- retrieving them from
/// their namespaces, merging, keeping the dumps, pushing what changed -- and none of that requires
/// knowing what a contact or a conversation actually is.  Deciding what the contents *mean*, and
/// reconciling them into something queryable, belongs to the layer above, which reads these objects
/// and is told when they change.
///
/// The configs are built on first use rather than during init(), because they are encrypted to the
/// account key and a Core opened with `defer_account` does not have one yet.  Nothing can reach
/// them before an account exists in any case: a network cannot be attached without one, so neither
/// receiving nor pushing can run, and a direct caller gets the same `no_account` any other
/// account-dependent call would throw.
///
/// **Every method here belongs to Core's loop**, with no exceptions of the kind Globals has: there
/// is no self-contained query on this class.  The accessors hand out a reference into an object
/// that `merge()` rewrites on the loop as received configs arrive, and building them is itself
/// lazy, so a caller on another thread races either the construction or the merge.  A debug build
/// asserts it.
///
/// An application does not reach these directly.  `session::client::Client` wraps the parts it
/// needs -- `display_name()` and the rest of "our own account" -- and does the hop for the caller;
/// anything else wanting a config from another thread does the same thing, rather than reading one
/// from where it happens to be standing.
class Configs : public detail::CoreComponent {
    friend class session::TestHelper;
    friend class Core;

    std::unique_ptr<config::UserProfile> _user_profile;
    std::unique_ptr<config::Contacts> _contacts;
    std::unique_ptr<config::ConvoInfoVolatile> _convo_info_volatile;
    std::unique_ptr<config::UserGroups> _user_groups;
    std::unique_ptr<config::Local> _local;

    bool _loaded = false;

    // Set from Core's `shared_database` option, which means another process may change the stored
    // dumps.  Without it, nothing checks for such changes.
    bool _shared = false;

    // Each config's dump as this process last loaded, took up or wrote it, keyed by type.  An app
    // and its notification extension can share one database, and each keeps its own copy of the
    // configs in memory.  If the stored dump no longer matches the one here, the other process
    // wrote it.
    std::unordered_map<std::string, std::vector<std::byte>> _known_dumps;

    // While a write transaction that this process opened is still open, this holds two things: the
    // dumps it has recorded as known, which go into `_known_dumps` when it commits, and the configs
    // whose dumps it wrote, which are marked as needing a dump again if it rolls back.
    std::optional<std::unordered_map<std::string, std::vector<std::byte>>> _known_pending;
    std::vector<config::ConfigBase*> _written;

    // Depth of nested Batch guards.
    int _batch_depth = 0;

    // Namespaces a merge has altered since the last time the application was told, deduplicated.
    // Held rather than reported immediately so that one retrieve carrying several config namespaces
    // produces one notification of a settled state rather than several of partial ones.
    std::vector<config::Namespace> _changed;

    // Writes the dumps of everything that changed and schedules a push if one is owed -- unless a
    // Batch is holding it back, in which case releasing that Batch is what runs it.
    void _flush();

    // Debounce state: when the current run of changes began, and when the last one arrived.
    std::chrono::steady_clock::time_point _burst_started{};
    std::chrono::steady_clock::time_point _last_change{};
    bool _push_scheduled = false;
    bool _push_in_flight = false;

    // The network's callbacks outlive this component and are owned by the Network rather than by
    // Core's job queue, so cancelling the queue cannot reach them: they capture a weak reference
    // to this and do nothing if it has expired.  That is what stops a push completing into a
    // destroyed Core -- the queue only takes over once the callback has safely got that far.
    std::shared_ptr<int> _alive = std::make_shared<int>(0);

    // Which subrequests belong to which config, so that a result can be matched back to the config
    // whose push produced it.  A sequence answers positionally, so this is the only link.
    struct Pending {
        config::ConfigBase* conf;
        config::seqno_t seqno;
        // The value of `_take_ups` for `conf` when the push was sent.
        uint64_t take_ups;
        size_t first;
        size_t count;
    };

    // How many times each config has changed by taking up another process's dump.  If a config
    // takes up the other process's whole state while a push of ours is out, it then holds the
    // other's message at the same seqno as ours.  State and seqno alone then cannot tell whether an
    // answer is for the message the config now holds; this count can.
    std::unordered_map<const config::ConfigBase*, uint64_t> _take_ups;

    // Confirms `p`'s push with the hashes the swarm returned for it, unless its config has taken up
    // another process's dump since.  In that case the message we pushed is no longer the one the
    // config holds, so the config stays marked as needing a push, to push the message it does hold.
    void _confirm(const Pending& p, std::unordered_set<std::string> hashes);

    // Queues a flush for the next turn of the loop, once however many times it is called before
    // then.  Every accessor that hands out a config calls this; see the note above them.
    void _schedule_settle();
    bool _settle_scheduled = false;

    void _schedule_push();
    void _arm_push_timer(std::chrono::milliseconds delay);
    void _push_if_due();
    void _send_push();

    // Applies a config push's answer.  Split out from the callback that receives it because that
    // one arrives on the Network's own loop, and all of this is Configs' state: the callback
    // checks it is still alive and hands this to Core's queue.
    void _handle_push_response(
            std::vector<Pending> pending,
            bool success,
            bool timeout,
            int16_t status,
            std::optional<std::string> resp);

    // Constructs the configs from their stored dumps, or empty if there are none.  Requires an
    // account; throws globals::no_account if there is not one yet.
    void _load();

    // Writes `conf`'s dump if it has changed since the last write.  If another process wrote that
    // dump in the meantime, `_take_up` takes theirs up first, so writing ours does not erase
    // theirs.  With a shared database, this must run inside a write transaction.
    void _store(config::ConfigBase& conf);

    // The stored dump of `type`, if another process has changed it since this one last read or
    // wrote it.
    std::optional<std::vector<std::byte>> _changed_dump(std::string_view type);

    // Merges a dump another process wrote into this process's copy of the same config.
    //
    // `type` names the config, `ours` is this process's copy of it, and `stored` is the dump the
    // other process wrote.  The result is their state with our unsaved changes kept on top: the
    // changes made since this process last read or wrote that dump (see `ConfigBase::take_up`).
    //
    // Call it inside a write transaction, so the other process cannot write again before our write
    // lands.  It is safe without one in two cases: when we have no unsaved changes, and when our
    // next write checks for a newer dump and takes that up too.
    void _take_up(
            std::string_view type, config::ConfigBase& ours, std::span<const std::byte> stored);

    // The dump of `type` as this process last read, took up or wrote it, or null if there is none.
    const std::vector<std::byte>* _known(const std::string& type) const;

    // Records `dump` as the known dump for `type`.  That happens at once, or, inside a write
    // transaction this process opened (`_in_write_transaction`), when that transaction commits.
    void _set_known(const std::string& type, std::vector<std::byte> dump);

    // Runs `_take_up` for every config whose stored dump another process has changed.
    void _refresh();

    // Runs `f` in an IMMEDIATE write transaction, or in the caller's if one is open.
    template <typename F>
    void _in_write_transaction(F&& f);

    // Runs `f` and then `commit`.  What `f` records as known is held back until `commit` returns,
    // and if either throws, the configs `f` wrote are marked as needing a dump again.
    template <typename F, typename Commit>
    void _until_commit(F&& f, Commit&& commit);

    // What every accessor does before handing out a config: loads the configs, takes up another
    // process's changes (at the first config handed out in each turn of the loop), and schedules
    // the settle.
    void _hand_out();

    // Calls `f` with the member holding the config whose dump is stored as `type`, if any.
    template <typename F>
    void _slot(std::string_view type, F&& f);

    // The configs that have somewhere to be pushed to, which is every one except Local.
    //
    // Local already reports needs_push() as false unconditionally, so this is not what stops it
    // being pushed -- it is what stops that from being the only thing that does.  The push path
    // asks "which configs go to a swarm", and answering that by trusting each config to decline
    // would make a config with no destination indistinguishable from one with nothing to say.
    std::vector<config::ConfigBase*> _pushable();

  public:
    // Both defined where the config types are complete, so that this header can forward-declare
    // them rather than making every consumer of core.hpp parse all five.  The constructor needs it
    // as much as the destructor does: its cleanup path has to be able to destroy the members.
    explicit Configs(Core& core);
    ~Configs();

    config::UserProfile& user_profile();
    config::Contacts& contacts();
    config::ConvoInfoVolatile& convo_info_volatile();
    config::UserGroups& user_groups();

    /// Device-local settings.  Shares the config machinery -- and so gets dumped and reloaded like
    /// the rest -- but is never pushed anywhere and never merges anything.
    config::Local& local();

    /// Every config, for the operations that do not care which is which.
    std::vector<config::ConfigBase*> all();

    /// The config kept in the given namespace, or nullptr if that namespace holds none.
    ///
    /// A fixed mapping rather than a search over `storage_namespace()`, deliberately: Local reports
    /// UserProfile's namespace as a stand-in for the one it does not have, so a search would find
    /// two configs for namespace 2 and the answer would depend on the order it looked.
    config::ConfigBase* for_namespace(config::Namespace ns);

    /// Merges config messages retrieved from `ns` into the config kept there, and dumps the result
    /// if the merge changed it.
    ///
    /// A merge can leave the config needing a push even when nothing local changed, since resolving
    /// a conflict between two other devices produces a new state that only this device holds.
    void merge(config::Namespace ns, std::span<const SwarmMessage> messages);

    /// Holds back dumping until a run of changes is finished.
    ///
    /// A config is dumped when it changes, which is right when nobody knows any better -- but a
    /// caller working through a batch of messages does know better, and dumping between them writes
    /// intermediate states nobody will ever read.  Holding one of these says "there is more
    /// coming"; releasing it says "now".
    ///
    /// This is what keeps the timer honest.  Debouncing is a guess at where a batch ended, and a
    /// guess is only needed where nothing knows: with a batch held across the work, dumping happens
    /// once at a boundary that is *known*, and the timer is left to cover only the changes that
    /// arrive with no such boundary to see.
    ///
    /// Nests: `merge()` holds one itself, so a caller already holding one across several merges
    /// still gets a single flush at the end.  With a shared database (`core::shared_database`), a
    /// merge is the exception: it writes its config at once, inside the transaction where it took
    /// up the stored dump.  Only local changes are held back.  Neither copyable nor movable, so it
    /// cannot outlive the scope it was declared in.
    class Batch {
        Configs& _configs;

      public:
        explicit Batch(Configs& configs);
        ~Batch();
        Batch(const Batch&) = delete;
        Batch& operator=(const Batch&) = delete;
    };

    [[nodiscard]] Batch batch() { return Batch{*this}; }

    /// Writes the dump of every config that has changed since it was last written.  Immediate: a
    /// held Batch does not defer this, since asking for it explicitly is the point.
    ///
    /// Another process using the same database may have written a dump since this one loaded or
    /// wrote it.  So each stored dump is compared with the last one this process saw, and if it
    /// changed, our changes are put on top of it before ours is written.  All of this happens in
    /// one IMMEDIATE transaction, so no other write can land between the comparison and ours.
    void store_dumps();

    /// Commits a change to rows that config entries are built from, together with those entries.
    /// The caller has made the row change in a write transaction it opened; `sync` rebuilds the
    /// entries from the rows, and `commit` commits that transaction.
    ///
    /// With a shared database, `sync` runs after taking up what the other process stored, and the
    /// dumps are written before `commit`.  This matters because the other process reconciles its
    /// rows against the stored dumps, and treats a row it can see with no entry in them as one
    /// removed on another device: it would delete a contact this process had just stored, along
    /// with its messages.  What the write records as known counts only once `commit` returns.  If
    /// anything throws, the configs it wrote are marked as needing a dump again, and the exception
    /// is rethrown.
    ///
    /// Without a shared database, this runs `sync` and then `commit`, and the settle writes the
    /// dumps as usual.
    void commit_with_rows(const std::function<void()>& sync, const std::function<void()>& commit);

    /// With a shared database, takes up every stored dump another process has written since this
    /// one last read or wrote it.  Without one, does nothing.
    ///
    /// Call it when reconciling rows against the configs, inside the write transaction and before
    /// reading them.  The other process writes its rows and its dumps in one transaction, so a dump
    /// read after taking the lock covers every row the reconcile can see.
    void take_up_stored();

    /// Whether any config holds changes that have not reached the swarm.
    bool needs_push();

    /// How long a push waits for changes to stop arriving before going out, and the longest it will
    /// wait once they started.  A run of changes coalesces into one request rather than one per
    /// change; the cap is what stops a steady trickle deferring the push indefinitely.
    ///
    /// Settable mostly so a test does not have to spend real seconds proving it.
    std::chrono::milliseconds push_debounce = std::chrono::seconds{2};
    std::chrono::milliseconds push_max_delay = std::chrono::seconds{10};

    /// Writes the defaults a brand-new account starts with.
    ///
    /// Only for an account created here.  Restoring one deliberately does not come through here:
    /// the real values are about to arrive from the swarm, and writing local ones first would put
    /// them in competition with what the account already says.
    void initialise_new_account();

    /// Set false to stop config changes from ever leaving this device.
    ///
    /// For working against a real account without risking it: everything else carries on as normal
    /// -- changes are held, dumped, and reported as owed by needs_push() -- but nothing is sent, so
    /// nothing this device does can reach the account's other devices or overwrite what they hold.
    ///
    /// Deliberately not a pretence that the push happened: `needs_push()` keeps saying yes, so the
    /// state is visibly unpublished rather than looking settled.  Turning it back on lets the next
    /// push carry everything accumulated since.
    bool push_enabled = true;

    /// Pushes whatever is owed immediately, rather than waiting out the debounce.
    ///
    /// Everything dirty goes in one `sequence` request: a store per config message, then a single
    /// delete naming every hash those stores obsolete.  Only what this account owns goes in it --
    /// a group's configs live under a different pubkey and are pushed separately even if their
    /// swarm turns out to be the same one, because a request that carried both would tell that
    /// swarm the two belong to the same person.
    ///
    /// Does nothing if a push is already in flight; the one in flight re-checks when it completes.
    void push_now();
};

}  // namespace session::core
