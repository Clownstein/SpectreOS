/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace spectre::core {
class CancellationToken;

class Sha256 {
public:
    Sha256();

    void update(const std::uint8_t* data, std::size_t size);
    void update(const std::string& text);
    std::array<std::uint8_t, 32> final();

private:
    void process_block(const std::uint8_t* block);

    std::array<std::uint32_t, 8> state_{};
    std::array<std::uint8_t, 64> buffer_{};
    std::size_t buffer_size_{0};
    std::uint64_t bit_length_{0};
    bool finalized_{false};
};

std::string sha256_hex(const std::string& text);
std::string sha256_hex(const std::uint8_t* data, std::size_t size);
bool sha256_file_hex(const std::string& path, std::string& digest, std::string& error);
bool sha256_file_hex_bounded(const std::string& path, std::uint64_t max_bytes,
                             std::string& digest, std::uint64_t& size, std::string& error,
                             const CancellationToken* cancellation = nullptr);
std::string hex_encode(const std::uint8_t* data, std::size_t size);

} // namespace spectre::core
