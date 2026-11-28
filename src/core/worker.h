/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <atomic>
#include <functional>
#include <mutex>
#include <string>
#include <thread>

namespace spectre::core {

class CancellationToken {
public:
    void cancel() { cancelled_.store(true, std::memory_order_release); }
    void reset() { cancelled_.store(false, std::memory_order_release); }
    [[nodiscard]] bool cancelled() const { return cancelled_.load(std::memory_order_acquire); }

private:
    std::atomic<bool> cancelled_{false};
};

class Worker {
public:
    using WorkItem = std::function<void(CancellationToken&)>;

    Worker() = default;
    ~Worker();

    Worker(const Worker&) = delete;
    Worker& operator=(const Worker&) = delete;

    bool start(WorkItem work);
    void request_cancel();
    void stop();
    [[nodiscard]] bool running() const;
    [[nodiscard]] bool finished() const;
    [[nodiscard]] std::string error() const;

private:
    std::thread thread_;
    CancellationToken token_;
    std::atomic<bool> running_{false};
    std::atomic<bool> finished_{true};
    mutable std::mutex error_mutex_;
    std::string error_;
};

} // namespace spectre::core
