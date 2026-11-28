/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include "security_event.h"

#include <cstdint>
#include <functional>
#include <mutex>
#include <vector>

namespace spectre::core {

class EventBus {
public:
    using Callback = std::function<void(const SecurityEvent&)>;
    using SubscriptionId = std::uint64_t;

    SubscriptionId subscribe(Callback callback);
    bool unsubscribe(SubscriptionId id);
    void publish(const SecurityEvent& event);
    [[nodiscard]] std::size_t subscriber_count() const;

private:
    struct Subscription {
        SubscriptionId id{0};
        Callback callback;
    };

    mutable std::mutex mutex_;
    std::vector<Subscription> subscriptions_;
    SubscriptionId next_id_{1};
};

} // namespace spectre::core
