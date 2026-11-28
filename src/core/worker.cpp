/*
 * SPDX-License-Identifier: MIT
 */
#include "worker.h"
#include <exception>

namespace spectre::core {

Worker::~Worker() {
    stop();
}

bool Worker::start(WorkItem work) {
    if (!work || running()) return false;
    if (thread_.joinable()) thread_.join();
    token_.reset();
    {
        std::lock_guard<std::mutex> lock(error_mutex_);
        error_.clear();
    }
    finished_.store(false, std::memory_order_release);
    running_.store(true, std::memory_order_release);
    try {
        thread_ = std::thread([this, work = std::move(work)]() mutable {
            std::string failure;
            try {
                work(token_);
            }
            catch (const std::exception& exception) {
                failure = std::string("background work failed: ") + exception.what();
            }
            catch (...) {
                failure = "background work failed unexpectedly";
            }
            if (!failure.empty()) {
                std::lock_guard<std::mutex> lock(error_mutex_);
                error_ = std::move(failure);
            }
            running_.store(false, std::memory_order_release);
            finished_.store(true, std::memory_order_release);
        });
    }
    catch (...) {
        running_.store(false, std::memory_order_release);
        finished_.store(true, std::memory_order_release);
        return false;
    }
    return true;
}

void Worker::request_cancel() { token_.cancel(); }

void Worker::stop() {
    token_.cancel();
    if (thread_.joinable()) thread_.join();
}

bool Worker::running() const {
    return running_.load(std::memory_order_acquire);
}

bool Worker::finished() const {
    return finished_.load(std::memory_order_acquire);
}

std::string Worker::error() const {
    std::lock_guard<std::mutex> lock(error_mutex_);
    return error_;
}

} // namespace spectre::core
