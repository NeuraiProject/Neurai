// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
#ifndef NEURAI_SELDON_PAYMENT_CLIENT_H
#define NEURAI_SELDON_PAYMENT_CLIENT_H

#ifdef __linux__
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>

namespace seldon_storage {
// A worker must never dereference libevent state while sleeping. Duplicate
// the descriptor on the event loop so an unrelated connection cannot reuse
// its number. No socket data is consumed. A close racing submission still
// has an uncertain outcome and must be reconciled by the caller.
class PaymentClient {
    static constexpr int INACTIVE = -2;
    int fd{INACTIVE};
    static inline thread_local int current{INACTIVE};

public:
    PaymentClient() = default;
    PaymentClient(const PaymentClient&) = delete;
    PaymentClient& operator=(const PaymentClient&) = delete;
    ~PaymentClient()
    {
        if (fd >= 0) close(fd);
    }

    void Watch(int socket)
    {
        fd = socket < 0 ? -1 : fcntl(socket, F_DUPFD_CLOEXEC, 0);
    }

    class Scope {
        const int previous{current};
    public:
        explicit Scope(const PaymentClient& client) { current = client.fd; }
        ~Scope() { current = previous; }
    };

    static bool Disconnected()
    {
        if (current == INACTIVE) return false;
        if (current < 0) return true;
        pollfd item{current, POLLRDHUP, 0};
        const int result = poll(&item, 1, 0);
        return result < 0 || (item.revents & (POLLRDHUP | POLLERR | POLLHUP | POLLNVAL));
    }
};
} // namespace seldon_storage
#endif
#endif
