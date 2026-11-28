// SPDX-License-Identifier: MIT
#include "live_capture.h"
#include "worker.h"
#include "confined_file.h"

#include <cstring>
#include <algorithm>
#include <fstream>
#include <filesystem>

#ifdef __linux__
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <sys/ioctl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace spectre::core {
namespace {

constexpr std::size_t kMaxPcapPackets = 4096;
constexpr std::size_t kMaxPcapBytes = 64U * 1024U * 1024U;

void append_u16_le(std::vector<std::uint8_t>& out, std::uint16_t value) {
    out.push_back(static_cast<std::uint8_t>(value & 0xff));
    out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xff));
}

void append_u32_le(std::vector<std::uint8_t>& out, std::uint32_t value) {
    out.push_back(static_cast<std::uint8_t>(value & 0xff));
    out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xff));
    out.push_back(static_cast<std::uint8_t>((value >> 16) & 0xff));
    out.push_back(static_cast<std::uint8_t>((value >> 24) & 0xff));
}

} // namespace

std::string live_capture_capability_summary() {
#ifdef __linux__
    return "linux af_packet: explicit Ethernet interface and root or CAP_NET_RAW required";
#else
    return "live capture unsupported on this desktop platform";
#endif
}

bool valid_capture_interface_name(const std::string& name) {
    if (name.empty() || name.size() > 15 || name == "." || name == "..") return false;
    return std::all_of(name.begin(), name.end(), [](unsigned char ch) {
        return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
               (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.';
    });
}

bool CaptureConfirmation::confirm(const std::string& interface_name, std::chrono::steady_clock::time_point now) {
    if (!valid_capture_interface_name(interface_name)) { reset(); return false; }
    if (pending_ == interface_name && now <= deadline_) { reset(); return true; }
    pending_ = interface_name;
    deadline_ = now + std::chrono::seconds(30);
    return false;
}

void CaptureConfirmation::reset() { pending_.clear(); deadline_ = {}; }

bool load_capture_interface_file(const std::string& path, std::string& name, std::string& error) {
    name.clear(); error.clear();
    const std::filesystem::path selection(path);
    std::uint64_t size = 0; std::string digest;
    if (!read_confined_bundle_file(selection.parent_path(), selection.filename().string(), 18, &name, size, digest, error)) {
        error = "unable to read capture interface selection safely: " + error; return false;
    }
    if (!name.empty() && name.back() == '\n') name.pop_back();
    if (!name.empty() && name.back() == '\r') name.pop_back();
    if (!valid_capture_interface_name(name)) { name.clear(); error = "invalid capture interface name"; return false; }
    return true;
}

std::vector<std::uint8_t> build_pcap_file_bytes(const std::vector<CapturedPacket>& packets) {
    if (packets.size() > kMaxPcapPackets) return {};
    std::size_t output_size = 24;
    for (const auto& packet : packets) {
        if (packet.bytes.size() > 65535 || packet.timestamp_ms / 1000 > UINT32_MAX ||
            packet.bytes.size() > kMaxPcapBytes - output_size ||
            16 > kMaxPcapBytes - output_size - packet.bytes.size()) return {};
        output_size += 16 + packet.bytes.size();
    }
    std::vector<std::uint8_t> out;
    out.reserve(output_size);
    append_u32_le(out, 0xa1b2c3d4u); // little-endian magic as written bytes
    append_u16_le(out, 2);
    append_u16_le(out, 4);
    append_u32_le(out, 0); // timezone offset
    append_u32_le(out, 0); // timestamp accuracy
    append_u32_le(out, 65535); // snaplen
    append_u32_le(out, 1); // LINKTYPE_ETHERNET
    for (const auto& packet : packets) {
        const auto seconds = static_cast<std::uint32_t>(packet.timestamp_ms / 1000);
        const auto micros = static_cast<std::uint32_t>((packet.timestamp_ms % 1000) * 1000);
        const auto length = static_cast<std::uint32_t>(packet.bytes.size());
        append_u32_le(out, seconds);
        append_u32_le(out, micros);
        append_u32_le(out, length);
        append_u32_le(out, std::max(length, packet.original_length));
        out.insert(out.end(), packet.bytes.begin(), packet.bytes.end());
    }
    return out;
}

LiveCaptureResult capture_live_packets(const LiveCaptureOptions& options) {
    LiveCaptureResult result;
    if (options.cancellation && options.cancellation->cancelled()) {
        result.error = "capture cancelled"; return result;
    }
    if (!valid_capture_interface_name(options.interface_name) || options.timeout_ms == 0 || options.timeout_ms > 30000 ||
        options.max_packets == 0 || options.max_packets > 4096 || options.max_packet_bytes == 0 ||
        options.max_packet_bytes > 65535 ||
        options.max_packets > (64U * 1024U * 1024U - 24U) / (options.max_packet_bytes + 16U)) {
        result.error = "invalid capture interface or limits";
        return result;
    }
#ifdef __linux__
    result.backend = "linux af_packet";
    const unsigned interface_index = if_nametoindex(options.interface_name.c_str());
    if (!interface_index) { result.error = "selected capture interface not found"; return result; }
    // Protocol zero receives nothing until bind selects the approved interface.
    const int socket_fd = ::socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
    if (socket_fd < 0) {
        result.error = errno == EPERM || errno == EACCES
                           ? "live capture requires root or CAP_NET_RAW"
                           : std::string("af_packet socket failed: ") + std::strerror(errno);
        return result;
    }
    ifreq request{};
    std::strncpy(request.ifr_name, options.interface_name.c_str(), sizeof(request.ifr_name) - 1);
    if (::ioctl(socket_fd, SIOCGIFHWADDR, &request) != 0 || request.ifr_hwaddr.sa_family != ARPHRD_ETHER ||
        if_nametoindex(options.interface_name.c_str()) != interface_index) {
        result.error = "selected interface is unavailable or is not Ethernet";
        ::close(socket_fd); return result;
    }
    sockaddr_ll address{};
    address.sll_family = AF_PACKET;
    address.sll_protocol = htons(ETH_P_ALL);
    address.sll_ifindex = static_cast<int>(interface_index);
    if (::bind(socket_fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
        result.error = std::string("unable to bind selected capture interface: ") + std::strerror(errno);
        ::close(socket_fd); return result;
    }

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(options.timeout_ms);
    std::vector<std::uint8_t> buffer(options.max_packet_bytes);
    while (result.packets.size() < options.max_packets) {
        if (options.cancellation && options.cancellation->cancelled()) {
            result.packets.clear(); result.error = "capture cancelled"; break;
        }
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) break;
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        const auto wait_ms = options.cancellation ? std::min<std::int64_t>(remaining, 100) : remaining;
        pollfd descriptor{socket_fd, POLLIN, 0};
        const int ready = ::poll(&descriptor, 1, static_cast<int>(wait_ms));
        if (ready == 0) continue;
        if (ready < 0) {
            if (errno == EINTR) continue;
            result.packets.clear(); result.error = std::string("capture wait failed: ") + std::strerror(errno); break;
        }
        if (!(descriptor.revents & POLLIN)) {
            result.packets.clear(); result.error = "capture socket became unavailable"; break;
        }
        const ssize_t count = ::recv(socket_fd, buffer.data(), buffer.size(), MSG_TRUNC);
        if (count < 0) {
            if (errno == EINTR) continue;
            result.packets.clear(); result.error = std::string("capture read failed: ") + std::strerror(errno); break;
        }
        if (count == 0) continue;
        CapturedPacket packet;
        packet.bytes.assign(buffer.begin(), buffer.begin() + std::min<std::size_t>(static_cast<std::size_t>(count), buffer.size()));
        packet.original_length = static_cast<std::uint32_t>(count);
        const auto epoch = std::chrono::system_clock::now().time_since_epoch();
        packet.timestamp_ms = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(epoch).count());
        result.packets.push_back(std::move(packet));
    }
    ::close(socket_fd);
    if (result.packets.empty() && result.error.empty()) {
        result.error = "no packets observed within the capture window";
    }
#else
    result.backend = "unsupported";
    result.error = "live capture unsupported on this desktop platform";
#endif
    return result;
}

} // namespace spectre::core
