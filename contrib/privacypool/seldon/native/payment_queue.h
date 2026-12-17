// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
#ifndef NEURAI_SELDON_PAYMENT_QUEUE_H
#define NEURAI_SELDON_PAYMENT_QUEUE_H

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <mutex>

namespace seldon_storage {
// One active RPC plus bounded FIFO waiters. The queue retains only tickets.
// The caller owns its request for the entire synchronous RPC. Never hold a
// chain, wallet, mempool or scheduler lock when entering.
class PaymentQueue {
public:
    enum class Result { Admitted, Full, Timeout };
    class Ticket;

private:
    std::mutex guard;
    std::condition_variable changed;
    std::deque<Ticket*> line;

    void Leave(Ticket* ticket)
    {
        std::lock_guard<std::mutex> lock(guard);
        const auto it = std::find(line.begin(), line.end(), ticket);
        if (it != line.end()) {
            line.erase(it);
            changed.notify_all();
        }
    }

public:
    static size_t Capacity(int64_t workers)
    {
        // Leave at least one HTTP worker outside the payment queue when
        // possible. A single worker can run a payment but cannot queue.
        return workers <= 2 ? 1 : std::min<int64_t>(workers - 1, 17);
    }

    class Ticket {
        friend class PaymentQueue;
        PaymentQueue* owner{nullptr};

    public:
        Ticket() = default;
        Ticket(const Ticket&) = delete;
        Ticket& operator=(const Ticket&) = delete;
        ~Ticket()
        {
            if (owner) owner->Leave(this);
        }
    };

    template<typename Check>
    Result Enter(Ticket& ticket, size_t capacity, std::chrono::milliseconds timeout, Check check)
    {
        using Clock = std::chrono::steady_clock;
        const auto deadline = Clock::now() + timeout;
        std::unique_lock<std::mutex> lock(guard);
        check();
        if (line.size() >= capacity) return Result::Full;
        line.push_back(&ticket);
        ticket.owner = this;
        while (line.front() != &ticket) {
            changed.wait_until(lock, std::min(deadline, Clock::now() + std::chrono::milliseconds(25)));
            check();
            if (Clock::now() >= deadline) return Result::Timeout;
        }
        return Result::Admitted;
    }

    // Zero for an active payment or a scan that has no ticket.
    size_t Position(const Ticket& ticket)
    {
        std::lock_guard<std::mutex> lock(guard);
        const auto it = std::find(line.begin(), line.end(), &ticket);
        return it == line.end() ? 0 : size_t(it - line.begin());
    }

    void Wake() { changed.notify_all(); }
};
} // namespace seldon_storage
#endif
