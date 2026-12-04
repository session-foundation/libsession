#pragma once

#include <atomic>
#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <oxen/quic/loop.hpp>
#include <stdexcept>
#include <utility>

namespace session {

/// A `quic::JobQueue` that knows whether it has work, and can drop that work immediately.
///
/// `pending()` counts the jobs queued and not yet finished with, the one running included.  A job
/// that queues another adds the second before it leaves the count itself, so a chain of jobs never
/// reads as zero part-way through.  Delayed calls and timers are not counted: they are standing
/// arrangements rather than work waiting for its turn.  Safe to read from any thread.
///
/// Queues that hand jobs to one another share one count, by building each of the others with the
/// first (`CountedJobQueue{loop, first}`).  Counted separately, a job moving from one to another
/// could fall between the reads of their counts, and the work would read as finished while it was
/// still queued.  Each queue still has its own `drop()`.
///
/// `drop()` makes every job, delayed call and timer that has not started yet skip instead of
/// running, from the moment it returns.  `stop()` cannot do that on its own: it has to run on the
/// loop, so a stop asked for from another thread waits for the batch of jobs the loop is working
/// through, and that batch runs to the end.  After `drop()`, a `call_get()` whose job is skipped
/// throws to its caller rather than returning.
///
/// Only the parts of `quic::JobQueue` that Core and Client use are passed through.
class CountedJobQueue {
    using Count = std::atomic<size_t>;
    using Flag = std::atomic<bool>;

    // Both shared with every job, so that a job destroyed after the queue is gone still has
    // somewhere to leave the count.  The count is shared with the queues counted alongside this
    // one, too.
    std::shared_ptr<Count> _count;
    std::shared_ptr<Flag> _dropping = std::make_shared<Flag>(false);

    oxen::quic::JobQueue _jq;

    // In the count for as long as it exists.  Held by a job through a shared_ptr, because a queued
    // job is copied on its way out of the queue: the count drops when the last copy is gone,
    // whether the job ran or was dropped.
    struct Token {
        std::shared_ptr<Count> count;
        explicit Token(std::shared_ptr<Count> c) : count{std::move(c)} { ++*count; }
        ~Token() { --*count; }
        Token(const Token&) = delete;
        Token& operator=(const Token&) = delete;
    };

    // `f`, skipped once the queue is dropping.
    template <typename F>
    auto _unless_dropped(F f) {
        return [dropping = _dropping, f = std::move(f)]() mutable {
            if (!*dropping)
                f();
        };
    }

  public:
    explicit CountedJobQueue(oxen::quic::Loop& loop) :
            _count{std::make_shared<Count>(0)}, _jq{loop} {}

    /// A queue on `loop` whose jobs are counted with `count_with`'s: `pending()` on either reports
    /// both.  See the class note.
    CountedJobQueue(oxen::quic::Loop& loop, const CountedJobQueue& count_with) :
            _count{count_with._count}, _jq{loop} {}

    /// Jobs queued and not yet finished with, on this queue and those counted with it.  See the
    /// class note.
    size_t pending() const { return _count->load(); }

    /// Skips everything not yet started on this queue, from now on.  See the class note.
    void drop() { *_dropping = true; }

    bool inside() const { return _jq.inside(); }
    bool is_running() { return _jq.is_running(); }
    void stop() { _jq.stop(); }

    template <std::invocable<> F>
    void call_soon(F f) {
        _jq.call_soon([token = std::make_shared<Token>(_count),
                       f = _unless_dropped(std::move(f))]() mutable { f(); });
    }

    template <std::invocable<> F>
    void call(F&& f) {
        if (inside())
            f();
        else
            call_soon(std::forward<F>(f));
    }

    template <typename F>
    decltype(auto) call_get(F&& f) {
        if (inside())
            return f();
        // Counted for as long as the caller is blocked here, which is until the job has finished.
        Token token{_count};
        return _jq.call_get([this, &f]() -> decltype(auto) {
            if (*_dropping)
                throw std::runtime_error{"The job queue dropped this job"};
            return f();
        });
    }

    void call_later(std::chrono::microseconds delay, std::function<void()> f) {
        _jq.call_later(delay, _unless_dropped(std::move(f)));
    }

    oxen::quic::TimerID add_timer(std::chrono::microseconds interval, std::function<void()> f) {
        return _jq.add_timer(interval, _unless_dropped(std::move(f)));
    }

    bool remove(oxen::quic::TimerID id) { return _jq.remove(id); }
};

}  // namespace session
