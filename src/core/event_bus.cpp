/*
 * SPDX-License-Identifier: MIT
 */
#include "event_bus.h"

#include <algorithm>

namespace spectre::core {

EventBus::SubscriptionId EventBus::subscribe(Callback callback) {
    if (!callback) return 0;
    std::lock_guard<std::mutex> lock(mutex_);
    const auto id = next_id_++;
    subscriptions_.push_back({id, std::move(callback)});
    return id;
}

bool EventBus::unsubscribe(SubscriptionId id) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = std::remove_if(subscriptions_.begin(), subscriptions_.end(), [id](const auto& sub) {
        return sub.id == id;
    });
    const bool removed = it != subscriptions_.end();
    subscriptions_.erase(it, subscriptions_.end());
    return removed;
}

void EventBus::publish(const SecurityEvent& event) {
    std::vector<Callback> callbacks;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        callbacks.reserve(subscriptions_.size());
        for (const auto& subscription : subscriptions_) callbacks.push_back(subscription.callback);
    }
    for (const auto& callback : callbacks) callback(event);
}

std::size_t EventBus::subscriber_count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return subscriptions_.size();
}

} // namespace spectre::core
