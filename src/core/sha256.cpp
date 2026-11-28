/*
 * SPDX-License-Identifier: MIT
 */
#include "sha256.h"
#include "worker.h"

#include <fstream>
#include <filesystem>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace spectre::core {
namespace {

constexpr std::array<std::uint32_t, 64> kRoundConstants = {{
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
    0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
    0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
    0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
}};

std::uint32_t rotate_right(std::uint32_t value, unsigned bits) {
    return (value >> bits) | (value << (32U - bits));
}

std::uint32_t load_be32(const std::uint8_t* data) {
    return (static_cast<std::uint32_t>(data[0]) << 24U) |
           (static_cast<std::uint32_t>(data[1]) << 16U) |
           (static_cast<std::uint32_t>(data[2]) << 8U) |
           static_cast<std::uint32_t>(data[3]);
}

} // namespace

Sha256::Sha256() {
    state_ = {{
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U,
    }};
}

void Sha256::update(const std::uint8_t* data, std::size_t size) {
    if (finalized_ || !data || size == 0) return;
    bit_length_ += static_cast<std::uint64_t>(size) * 8U;

    while (size > 0) {
        const std::size_t space = buffer_.size() - buffer_size_;
        const std::size_t take = size < space ? size : space;
        for (std::size_t index = 0; index < take; ++index) buffer_[buffer_size_ + index] = data[index];
        buffer_size_ += take;
        data += take;
        size -= take;
        if (buffer_size_ == buffer_.size()) {
            process_block(buffer_.data());
            buffer_size_ = 0;
        }
    }
}

void Sha256::update(const std::string& text) {
    update(reinterpret_cast<const std::uint8_t*>(text.data()), text.size());
}

std::array<std::uint8_t, 32> Sha256::final() {
    if (!finalized_) {
        const std::uint64_t original_bit_length = bit_length_;
        const std::uint8_t one = 0x80U;
        update(&one, 1);
        const std::uint8_t zero = 0;
        while (buffer_size_ != 56) update(&zero, 1);

        for (int index = 0; index < 8; ++index) {
            buffer_[buffer_size_++] = static_cast<std::uint8_t>((original_bit_length >> ((7 - index) * 8U)) & 0xffU);
        }
        process_block(buffer_.data());
        buffer_size_ = 0;
        finalized_ = true;
    }

    std::array<std::uint8_t, 32> digest{};
    for (std::size_t word = 0; word < state_.size(); ++word) {
        digest[word * 4U] = static_cast<std::uint8_t>((state_[word] >> 24U) & 0xffU);
        digest[word * 4U + 1U] = static_cast<std::uint8_t>((state_[word] >> 16U) & 0xffU);
        digest[word * 4U + 2U] = static_cast<std::uint8_t>((state_[word] >> 8U) & 0xffU);
        digest[word * 4U + 3U] = static_cast<std::uint8_t>(state_[word] & 0xffU);
    }
    return digest;
}

void Sha256::process_block(const std::uint8_t* block) {
    std::uint32_t words[64];
    for (int index = 0; index < 16; ++index) words[index] = load_be32(block + index * 4);
    for (int index = 16; index < 64; ++index) {
        const std::uint32_t s0 = rotate_right(words[index - 15], 7) ^
                                 rotate_right(words[index - 15], 18) ^
                                 (words[index - 15] >> 3U);
        const std::uint32_t s1 = rotate_right(words[index - 2], 17) ^
                                 rotate_right(words[index - 2], 19) ^
                                 (words[index - 2] >> 10U);
        words[index] = words[index - 16] + s0 + words[index - 7] + s1;
    }

    std::uint32_t a = state_[0];
    std::uint32_t b = state_[1];
    std::uint32_t c = state_[2];
    std::uint32_t d = state_[3];
    std::uint32_t e = state_[4];
    std::uint32_t f = state_[5];
    std::uint32_t g = state_[6];
    std::uint32_t h = state_[7];

    for (int index = 0; index < 64; ++index) {
        const std::uint32_t sum1 = rotate_right(e, 6) ^ rotate_right(e, 11) ^ rotate_right(e, 25);
        const std::uint32_t choice = (e & f) ^ ((~e) & g);
        const std::uint32_t temp1 = h + sum1 + choice + kRoundConstants[index] + words[index];
        const std::uint32_t sum0 = rotate_right(a, 2) ^ rotate_right(a, 13) ^ rotate_right(a, 22);
        const std::uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        const std::uint32_t temp2 = sum0 + majority;
        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state_[0] += a;
    state_[1] += b;
    state_[2] += c;
    state_[3] += d;
    state_[4] += e;
    state_[5] += f;
    state_[6] += g;
    state_[7] += h;
}

std::string hex_encode(const std::uint8_t* data, std::size_t size) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string output;
    output.reserve(size * 2U);
    for (std::size_t index = 0; index < size; ++index) {
        output.push_back(digits[(data[index] >> 4U) & 0x0fU]);
        output.push_back(digits[data[index] & 0x0fU]);
    }
    return output;
}

std::string sha256_hex(const std::string& text) {
    Sha256 hash;
    hash.update(text);
    const auto digest = hash.final();
    return hex_encode(digest.data(), digest.size());
}

std::string sha256_hex(const std::uint8_t* data, std::size_t size) {
    Sha256 hash;
    hash.update(data, size);
    const auto digest = hash.final();
    return hex_encode(digest.data(), digest.size());
}

bool sha256_file_hex(const std::string& path, std::string& digest, std::string& error) {
    digest.clear();
    error.clear();
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        error = "unable to open file for hashing: " + path;
        return false;
    }
    Sha256 hash;
    std::array<char, 4096> buffer{};
    while (input) {
        input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const auto count = input.gcount();
        if (count > 0) hash.update(reinterpret_cast<const std::uint8_t*>(buffer.data()), static_cast<std::size_t>(count));
    }
    if (input.bad()) {
        error = "failed while reading file for hashing: " + path;
        return false;
    }
    const auto value = hash.final();
    digest = hex_encode(value.data(), value.size());
    return true;
}

bool sha256_file_hex_bounded(const std::string& path, std::uint64_t max_bytes,
                             std::string& digest, std::uint64_t& size, std::string& error,
                             const CancellationToken* cancellation) {
    digest.clear(); size = 0; error.clear();
    Sha256 hash;
    std::array<std::uint8_t, 16384> buffer{};
#ifdef _WIN32
    const auto native = std::filesystem::path(path);
    HANDLE file = CreateFileW(native.c_str(), GENERIC_READ | FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
                              nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (file == INVALID_HANDLE_VALUE) { error = "unable to open file for hashing: " + path; return false; }
    struct Handle { HANDLE value{nullptr}; ~Handle() { if (value) CloseHandle(value); } } handle{file};
    BY_HANDLE_FILE_INFORMATION before{};
    if (GetFileType(file) != FILE_TYPE_DISK || !GetFileInformationByHandle(file, &before) ||
        (before.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))) {
        error = "hash input is linked or not a regular file"; return false;
    }
    for (;;) {
        if (cancellation && cancellation->cancelled()) { error = "file hashing cancelled"; return false; }
        DWORD read_count = 0;
        if (!ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()), &read_count, nullptr)) {
            error = "failed while reading file for hashing"; return false;
        }
        const auto count = static_cast<std::uint64_t>(read_count);
        if (!count) break;
        if (count > max_bytes - size) { error = "file exceeds the hashing size limit"; return false; }
        size += count;
        hash.update(buffer.data(), static_cast<std::size_t>(count));
    }
    BY_HANDLE_FILE_INFORMATION after{};
    const auto initial_size = (static_cast<std::uint64_t>(before.nFileSizeHigh) << 32) | before.nFileSizeLow;
    if (!GetFileInformationByHandle(file, &after) || size != initial_size || before.nFileSizeHigh != after.nFileSizeHigh ||
        before.nFileSizeLow != after.nFileSizeLow || before.ftLastWriteTime.dwHighDateTime != after.ftLastWriteTime.dwHighDateTime ||
        before.ftLastWriteTime.dwLowDateTime != after.ftLastWriteTime.dwLowDateTime) {
        error = "file changed during hashing"; return false;
    }
#else
    const int fd = ::open(path.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) { error = "unable to open file for hashing: " + path; return false; }
    struct Descriptor { int value; ~Descriptor() { ::close(value); } } descriptor{fd};
    struct stat before{};
    if (::fstat(fd, &before) != 0 || !S_ISREG(before.st_mode)) { error = "hash input is not a regular file"; return false; }
    for (;;) {
        if (cancellation && cancellation->cancelled()) { error = "file hashing cancelled"; return false; }
        const auto read_count = ::read(fd, buffer.data(), buffer.size());
        if (read_count < 0 && errno == EINTR) continue;
        if (read_count < 0) { error = "failed while reading file for hashing"; return false; }
        if (!read_count) break;
        const auto count = static_cast<std::uint64_t>(read_count);
        if (count > max_bytes - size) { error = "file exceeds the hashing size limit"; return false; }
        size += count;
        hash.update(buffer.data(), static_cast<std::size_t>(count));
    }
    struct stat after{};
    if (::fstat(fd, &after) != 0 || before.st_size < 0 || size != static_cast<std::uint64_t>(before.st_size) ||
        before.st_size != after.st_size || before.st_mtime != after.st_mtime || before.st_ctime != after.st_ctime
#if defined(__linux__)
        || before.st_mtim.tv_nsec != after.st_mtim.tv_nsec || before.st_ctim.tv_nsec != after.st_ctim.tv_nsec
#endif
        ) { error = "file changed during hashing"; return false; }
#endif
    const auto value = hash.final();
    digest = hex_encode(value.data(), value.size());
    return true;
}

} // namespace spectre::core
