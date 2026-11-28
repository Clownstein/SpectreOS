/*
 * SPDX-License-Identifier: MIT
 */
#include "pcap_analyzer.h"
#include "confined_file.h"
#include "worker.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <filesystem>
#include <map>
#include <iomanip>
#include <set>
#include <sstream>

namespace spectre::core {
namespace {

std::uint16_t read_be16(const std::uint8_t* data) {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(data[0]) << 8U) | data[1]);
}

std::uint32_t read_u32(const std::uint8_t* data, bool little_endian) {
    if (little_endian) {
        return static_cast<std::uint32_t>(data[0]) |
               (static_cast<std::uint32_t>(data[1]) << 8U) |
               (static_cast<std::uint32_t>(data[2]) << 16U) |
               (static_cast<std::uint32_t>(data[3]) << 24U);
    }
    return (static_cast<std::uint32_t>(data[0]) << 24U) |
           (static_cast<std::uint32_t>(data[1]) << 16U) |
           (static_cast<std::uint32_t>(data[2]) << 8U) |
           static_cast<std::uint32_t>(data[3]);
}

std::string mac_text(const std::uint8_t* data) {
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (int index = 0; index < 6; ++index) {
        if (index) out << ':';
        out << std::setw(2) << static_cast<int>(data[index]);
    }
    return out.str();
}

std::string ipv4_text(const std::uint8_t* data) {
    std::ostringstream out;
    out << static_cast<int>(data[0]) << '.' << static_cast<int>(data[1]) << '.'
        << static_cast<int>(data[2]) << '.' << static_cast<int>(data[3]);
    return out.str();
}

std::string ipv6_text(const std::uint8_t* data) {
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (int group = 0; group < 8; ++group) {
        if (group) out << ':';
        out << std::setw(4) << read_be16(data + group * 2);
    }
    return out.str();
}

// Hard caps keep hostile or busy captures from exhausting memory or CPU on
// the embedded target; truncation is reported rather than silently dropped.
constexpr std::size_t kMaxEndpoints = 2048;
constexpr std::size_t kMaxConversations = 2048;
constexpr std::uint64_t kMaxAnalyzedPcapRecords = 8192;
constexpr std::uint64_t kMaxPcapFileBytes = 64ULL * 1024ULL * 1024ULL;

void add_endpoint(PcapAnalysis& analysis, const std::string& address) {
    if (address.empty()) return;
    const auto existing = analysis.endpoint_index.find(address);
    if (existing != analysis.endpoint_index.end()) {
        ++analysis.endpoints[existing->second].packets;
        return;
    }
    if (analysis.endpoints.size() >= kMaxEndpoints) {
        ++analysis.endpoints_truncated;
        return;
    }
    PcapEndpoint endpoint;
    endpoint.address = address;
    endpoint.packets = 1;
    analysis.endpoint_index.emplace(address, analysis.endpoints.size());
    analysis.endpoints.push_back(std::move(endpoint));
}

std::string endpoint_with_port(const std::string& address, std::uint16_t port) {
    if (port == 0) return address;
    const bool ipv6 = address.find(':') != std::string::npos;
    std::ostringstream endpoint;
    if (ipv6) endpoint << '[' << address << "]:" << port;
    else endpoint << address << ':' << port;
    return endpoint.str();
}

void add_conversation(PcapAnalysis& analysis,
                      const std::string& a,
                      const std::string& b,
                      const std::string& protocol = {}) {
    if (a.empty() || b.empty() || a == b) return;
    auto first = a;
    auto second = b;
    if (second < first) std::swap(first, second);
    auto conversation = first + " <-> " + second;
    if (!protocol.empty()) conversation += " " + protocol;
    if (analysis.conversation_index.count(conversation) != 0) return;
    if (analysis.conversations.size() >= kMaxConversations) {
        ++analysis.conversations_truncated;
        return;
    }
    analysis.conversation_index.insert(conversation);
    analysis.conversations.push_back(std::move(conversation));
}

bool printable_hostname(const std::string& value) {
    if (value.empty() || value.size() > 253) return false;
    return std::all_of(value.begin(), value.end(), [](unsigned char ch) {
        return std::isalnum(ch) || ch == '-' || ch == '.' || ch == '_';
    });
}

bool parse_dns_query_name(const std::uint8_t* data, std::size_t length, std::string& query) {
    query.clear();
    if (length < 12) return false;
    const auto question_count = read_be16(data + 4);
    if (question_count == 0) return false;

    std::size_t position = 12;
    std::size_t end_position = 0;
    bool jumped = false;
    int jumps = 0;
    for (int steps = 0; steps < 96; ++steps) {
        if (position >= length) return false;
        const auto label_length = data[position];
        if (label_length == 0) {
            if (!jumped) end_position = position + 1;
            break;
        }
        if ((label_length & 0xc0U) == 0xc0U) {
            if (position + 1 >= length || ++jumps > 8) return false;
            const auto pointer = static_cast<std::size_t>(((label_length & 0x3fU) << 8U) | data[position + 1]);
            if (pointer >= length) return false;
            if (!jumped) end_position = position + 2;
            jumped = true;
            position = pointer;
            continue;
        }
        if ((label_length & 0xc0U) != 0 || label_length > 63) return false;
        if (position + 1 + label_length > length) return false;
        if (!query.empty()) query.push_back('.');
        for (std::size_t index = 0; index < label_length; ++index) {
            const char ch = static_cast<char>(data[position + 1 + index]);
            if (!std::isprint(static_cast<unsigned char>(ch))) return false;
            query.push_back(ch);
        }
        position += 1 + label_length;
    }
    if (end_position == 0 || end_position + 4 > length) return false;
    return printable_hostname(query);
}

bool parse_tls_client_hello(const std::uint8_t* data, std::size_t length, std::string& server_name) {
    server_name.clear();
    if (length < 9) return false;
    if (data[0] != 0x16) return false;
    const auto record_length = read_be16(data + 3);
    if (record_length < 4 || length < static_cast<std::size_t>(5) + record_length) return false;
    if (data[5] != 0x01) return false;
    const auto handshake_length = (static_cast<std::size_t>(data[6]) << 16U) |
                                  (static_cast<std::size_t>(data[7]) << 8U) |
                                  static_cast<std::size_t>(data[8]);
    const std::size_t record_end = 5 + record_length;
    const std::size_t handshake_end = 9 + handshake_length;
    if (handshake_end > record_end || handshake_end > length) return false;

    std::size_t position = 9;
    if (position + 34 > handshake_end) return false;
    position += 2 + 32;
    if (position + 1 > handshake_end) return false;
    const auto session_length = data[position++];
    if (position + session_length + 2 > handshake_end) return false;
    position += session_length;
    const auto cipher_length = read_be16(data + position);
    position += 2;
    if ((cipher_length % 2) != 0 || position + cipher_length + 1 > handshake_end) return false;
    position += cipher_length;
    const auto compression_length = data[position++];
    if (position + compression_length > handshake_end) return false;
    position += compression_length;
    if (position == handshake_end) return true;
    if (position + 2 > handshake_end) return false;
    const auto extensions_length = read_be16(data + position);
    position += 2;
    if (position + extensions_length > handshake_end) return false;
    const auto extensions_end = position + extensions_length;

    while (position + 4 <= extensions_end) {
        const auto extension_type = read_be16(data + position);
        const auto extension_length = read_be16(data + position + 2);
        position += 4;
        if (position + extension_length > extensions_end) return false;
        if (extension_type == 0 && extension_length >= 5) {
            const auto list_length = read_be16(data + position);
            if (list_length + 2 <= extension_length) {
                std::size_t name_position = position + 2;
                const auto list_end = name_position + list_length;
                while (name_position + 3 <= list_end) {
                    const auto name_type = data[name_position];
                    const auto name_length = read_be16(data + name_position + 1);
                    name_position += 3;
                    if (name_position + name_length > list_end) break;
                    if (name_type == 0) {
                        server_name.assign(reinterpret_cast<const char*>(data + name_position), name_length);
                        if (!printable_hostname(server_name)) server_name.clear();
                        return true;
                    }
                    name_position += name_length;
                }
            }
        }
        position += extension_length;
    }
    return true;
}

void analyze_ip_packet(const std::uint8_t* packet,
                       std::size_t length,
                       std::uint16_t ethertype,
                       PcapAnalysis& analysis,
                       PcapPacketRecord* record) {
    if (ethertype == 0x0800) {
        if (length < 20) {
            ++analysis.malformed_count;
            return;
        }
        const auto version = static_cast<std::uint8_t>(packet[0] >> 4U);
        const auto header_length = static_cast<std::size_t>(packet[0] & 0x0fU) * 4U;
        if (version != 4 || header_length < 20 || length < header_length) {
            ++analysis.malformed_count;
            return;
        }
        ++analysis.ipv4_count;
        const auto protocol = packet[9];
        const auto source = ipv4_text(packet + 12);
        const auto destination = ipv4_text(packet + 16);
        add_endpoint(analysis, source);
        add_endpoint(analysis, destination);
        if (record) {
            record->source = source;
            record->destination = destination;
            record->protocol = protocol == 6 ? "TCP" : protocol == 17 ? "UDP" : "IPv4";
        }

        if ((protocol == 6 || protocol == 17) && length >= header_length + 4) {
            const auto source_port = read_be16(packet + header_length);
            const auto destination_port = read_be16(packet + header_length + 2);
            if (protocol == 6) ++analysis.tcp_count;
            else ++analysis.udp_count;
            const bool dns = source_port == 53 || destination_port == 53;
            if (dns) ++analysis.dns_count;
            bool tls_client_hello = false;
            std::string tls_server_name;
            std::string dns_query;

            if (protocol == 6 && length >= header_length + 20) {
                const auto tcp_header_length = static_cast<std::size_t>(packet[header_length + 12] >> 4U) * 4U;
                if (tcp_header_length >= 20 && length >= header_length + tcp_header_length) {
                    const auto* payload = packet + header_length + tcp_header_length;
                    const auto payload_length = length - header_length - tcp_header_length;
                    tls_client_hello = parse_tls_client_hello(payload, payload_length, tls_server_name);
                    if (tls_client_hello) ++analysis.tls_client_hello_count;
                }
            }
            else if (protocol == 17 && dns && length >= header_length + 8) {
                const auto* payload = packet + header_length + 8;
                const auto payload_length = length - header_length - 8;
                parse_dns_query_name(payload, payload_length, dns_query);
            }

            if (record) {
                record->source_port = source_port;
                record->destination_port = destination_port;
                record->dns = dns;
                record->dns_query = std::move(dns_query);
                record->tls_client_hello = tls_client_hello;
                record->tls_server_name = std::move(tls_server_name);
            }
            add_conversation(analysis,
                             endpoint_with_port(source, source_port),
                             endpoint_with_port(destination, destination_port),
                             protocol == 6 ? "TCP" : "UDP");
        }
        else add_conversation(analysis, source, destination, "IPv4");
        return;
    }

    if (ethertype == 0x86dd) {
        if (length < 40) {
            ++analysis.malformed_count;
            return;
        }
        ++analysis.ipv6_count;
        const auto next_header = packet[6];
        const auto source = ipv6_text(packet + 8);
        const auto destination = ipv6_text(packet + 24);
        add_endpoint(analysis, source);
        add_endpoint(analysis, destination);
        if (record) {
            record->source = source;
            record->destination = destination;
            record->protocol = next_header == 6 ? "TCP" : next_header == 17 ? "UDP" : "IPv6";
        }
        if ((next_header == 6 || next_header == 17) && length >= 44) {
            const auto source_port = read_be16(packet + 40);
            const auto destination_port = read_be16(packet + 42);
            if (next_header == 6) ++analysis.tcp_count;
            else ++analysis.udp_count;
            const bool dns = source_port == 53 || destination_port == 53;
            if (dns) ++analysis.dns_count;
            bool tls_client_hello = false;
            std::string tls_server_name;
            std::string dns_query;

            if (next_header == 6 && length >= 60) {
                const auto tcp_header_length = static_cast<std::size_t>(packet[52] >> 4U) * 4U;
                if (tcp_header_length >= 20 && length >= 40 + tcp_header_length) {
                    const auto* payload = packet + 40 + tcp_header_length;
                    const auto payload_length = length - 40 - tcp_header_length;
                    tls_client_hello = parse_tls_client_hello(payload, payload_length, tls_server_name);
                    if (tls_client_hello) ++analysis.tls_client_hello_count;
                }
            }
            else if (next_header == 17 && dns && length >= 48) {
                const auto* payload = packet + 48;
                const auto payload_length = length - 48;
                parse_dns_query_name(payload, payload_length, dns_query);
            }

            if (record) {
                record->source_port = source_port;
                record->destination_port = destination_port;
                record->dns = dns;
                record->dns_query = std::move(dns_query);
                record->tls_client_hello = tls_client_hello;
                record->tls_server_name = std::move(tls_server_name);
            }
            add_conversation(analysis,
                             endpoint_with_port(source, source_port),
                             endpoint_with_port(destination, destination_port),
                             next_header == 6 ? "TCP" : "UDP");
        }
        else add_conversation(analysis, source, destination, "IPv6");
    }
}

struct PcapFormat {
    bool little_endian{false};
    bool nanosecond_resolution{false};
};

bool parse_pcap_header(const std::uint8_t* header, PcapFormat& format, std::string& error) {
    if (header[0] == 0xd4 && header[1] == 0xc3 && header[2] == 0xb2 && header[3] == 0xa1)
        format.little_endian = true;
    else if (header[0] == 0xa1 && header[1] == 0xb2 && header[2] == 0xc3 && header[3] == 0xd4)
        format.little_endian = false;
    else if (header[0] == 0x4d && header[1] == 0x3c && header[2] == 0xb2 && header[3] == 0xa1) {
        format.little_endian = true;
        format.nanosecond_resolution = true;
    }
    else if (header[0] == 0xa1 && header[1] == 0xb2 && header[2] == 0x3c && header[3] == 0x4d)
        format.nanosecond_resolution = true;
    else {
        error = "unsupported pcap magic";
        return false;
    }
    const auto link_type = read_u32(header + 20, format.little_endian) & 0xffffU;
    if (link_type != 1) {
        error = "only Ethernet pcaps are supported by the initial analyzer";
        return false;
    }
    return true;
}

void analyze_pcap_record(const std::uint8_t* packet, std::uint32_t captured_length,
                         std::uint32_t original_length, std::uint32_t seconds,
                         std::uint32_t fraction, const PcapFormat& format,
                         PcapAnalysis& analysis) {
    ++analysis.packet_count;
    const auto fraction_us = format.nanosecond_resolution ? fraction / 1000U : fraction;
    const auto timestamp_us = static_cast<std::uint64_t>(seconds) * 1000000ULL + fraction_us;
    if (!analysis.first_timestamp_us) analysis.first_timestamp_us = timestamp_us;
    analysis.last_timestamp_us = timestamp_us;
    if (captured_length < original_length) ++analysis.malformed_count;

    if (captured_length >= 14) {
        ++analysis.ethernet_count;
        auto ethertype = read_be16(packet + 12);
        std::size_t network_offset = 14;
        if ((ethertype == 0x8100 || ethertype == 0x88a8) && captured_length >= 18) {
            ethertype = read_be16(packet + 16);
            network_offset = 18;
        }
        if (captured_length > network_offset) {
            PcapPacketRecord record;
            record.index = analysis.packet_count;
            record.timestamp_us = timestamp_us;
            record.captured_length = captured_length;
            analyze_ip_packet(packet + network_offset, captured_length - network_offset, ethertype, analysis, &record);
            if (!record.source.empty() && analysis.packets.size() < 1000) {
                const auto prefix_size = static_cast<std::size_t>(captured_length < 32 ? captured_length : 32);
                record.prefix.assign(packet, packet + prefix_size);
                analysis.packets.push_back(std::move(record));
            }
        }
    }
    else ++analysis.malformed_count;
}

class PcapStreamParser {
public:
    PcapStreamParser(PcapAnalysis& analysis, std::string& error)
        : analysis_(analysis), error_(error) {}

    bool feed(const std::uint8_t* data, std::size_t size) {
        std::size_t offset = 0;
        while (offset < size) {
            if (!format_ready_) {
                const auto amount = std::min(size - offset, global_header_.size() - global_used_);
                std::copy_n(data + offset, amount, global_header_.data() + global_used_);
                global_used_ += amount;
                offset += amount;
                if (global_used_ == global_header_.size()) {
                    if (!parse_pcap_header(global_header_.data(), format_, error_)) return false;
                    format_ready_ = true;
                }
                continue;
            }

            if (!record_ready_) {
                const auto amount = std::min(size - offset, record_header_.size() - record_header_used_);
                std::copy_n(data + offset, amount, record_header_.data() + record_header_used_);
                record_header_used_ += amount;
                offset += amount;
                if (record_header_used_ != record_header_.size()) continue;

                if (analysis_.packet_count >= kMaxAnalyzedPcapRecords) {
                    error_ = "pcap exceeds the 8,192 packet analysis limit";
                    return false;
                }
                seconds_ = read_u32(record_header_.data(), format_.little_endian);
                fraction_ = read_u32(record_header_.data() + 4, format_.little_endian);
                expected_packet_size_ = read_u32(record_header_.data() + 8, format_.little_endian);
                original_length_ = read_u32(record_header_.data() + 12, format_.little_endian);
                if (expected_packet_size_ > 65535U) {
                    error_ = "pcap record length is invalid or exceeds the Ethernet frame bound";
                    return false;
                }
                packet_.resize(expected_packet_size_);
                packet_used_ = 0;
                record_ready_ = true;
                record_header_used_ = 0;
                if (expected_packet_size_ == 0) finish_record();
                continue;
            }

            const auto amount = std::min(size - offset,
                static_cast<std::size_t>(expected_packet_size_) - packet_used_);
            std::copy_n(data + offset, amount, packet_.data() + packet_used_);
            packet_used_ += amount;
            offset += amount;
            if (packet_used_ == expected_packet_size_) finish_record();
        }
        return true;
    }

    bool finish() {
        if (!format_ready_) {
            error_ = "pcap is smaller than the global header";
            return false;
        }
        if (record_ready_) {
            error_ = "pcap record payload is truncated";
            return false;
        }
        if (record_header_used_ != 0) ++analysis_.malformed_count;
        if (analysis_.packet_count == 0) {
            error_ = "pcap contains no complete packets";
            return false;
        }
        return true;
    }

private:
    void finish_record() {
        analyze_pcap_record(packet_.data(), expected_packet_size_, original_length_,
                            seconds_, fraction_, format_, analysis_);
        packet_.clear();
        expected_packet_size_ = 0;
        packet_used_ = 0;
        record_ready_ = false;
    }

    PcapAnalysis& analysis_;
    std::string& error_;
    std::array<std::uint8_t, 24> global_header_{};
    std::array<std::uint8_t, 16> record_header_{};
    std::size_t global_used_{0};
    std::size_t record_header_used_{0};
    std::size_t packet_used_{0};
    std::uint32_t expected_packet_size_{0};
    std::uint32_t seconds_{0};
    std::uint32_t fraction_{0};
    std::uint32_t original_length_{0};
    std::vector<std::uint8_t> packet_;
    PcapFormat format_{};
    bool format_ready_{false};
    bool record_ready_{false};
};

} // namespace

bool analyze_pcap_bytes(const std::vector<std::uint8_t>& bytes,
                        PcapAnalysis& analysis,
                        std::string& error) {
    analysis = PcapAnalysis{};
    error.clear();
    if (bytes.size() > kMaxPcapFileBytes) {
        error = "pcap exceeds the 64 MiB analysis limit";
        return false;
    }
    if (bytes.size() < 24) {
        error = "pcap is smaller than the global header";
        return false;
    }

    PcapFormat format;
    if (!parse_pcap_header(bytes.data(), format, error)) return false;

    std::size_t offset = 24;
    while (offset < bytes.size()) {
        if (bytes.size() - offset < 16) {
            ++analysis.malformed_count;
            break;
        }
        const auto seconds = read_u32(bytes.data() + offset, format.little_endian);
        const auto fraction = read_u32(bytes.data() + offset + 4, format.little_endian);
        const auto captured_length = read_u32(bytes.data() + offset + 8, format.little_endian);
        const auto original_length = read_u32(bytes.data() + offset + 12, format.little_endian);
        offset += 16;
        if (captured_length > 65535U) {
            error = "pcap record exceeds the Ethernet frame bound";
            analysis = PcapAnalysis{};
            return false;
        }
        if (captured_length > bytes.size() - offset) {
            ++analysis.malformed_count;
            break;
        }
        if (analysis.packet_count >= kMaxAnalyzedPcapRecords) {
            analysis = PcapAnalysis{};
            error = "pcap exceeds the 8,192 packet analysis limit";
            return false;
        }
        const auto* packet = bytes.data() + offset;
        analyze_pcap_record(packet, captured_length, original_length, seconds, fraction, format, analysis);
        offset += captured_length;
    }

    if (analysis.packet_count == 0) {
        error = "pcap contains no complete packets";
        return false;
    }
    return true;
}

bool analyze_pcap_file(const std::string& path,
                       PcapAnalysis& analysis,
                       std::string& error,
                       const CancellationToken* cancellation) {
    analysis = PcapAnalysis{};
    error.clear();
    const std::filesystem::path input(path);
    if (input.filename().empty()) { error = "pcap path has no file name"; return false; }
    PcapStreamParser parser(analysis, error);
    std::uint64_t size = 0;
    std::string digest;
    const auto sink = [&](const std::uint8_t* data, std::size_t count, std::string& sink_error) {
        if (!parser.feed(data, count)) {
            sink_error = error.empty() ? "pcap parser rejected input" : error;
            return false;
        }
        return true;
    };
    if (!read_confined_bundle_file(input.parent_path(), input.filename().string(), kMaxPcapFileBytes,
                                   nullptr, size, digest, error, cancellation, sink)) {
        analysis = PcapAnalysis{};
        return false;
    }
    if (size == 0) { error = "pcap is empty"; return false; }
    if (!parser.finish()) {
        analysis = PcapAnalysis{};
        return false;
    }
    return true;
}

std::string pcap_analysis_summary(const PcapAnalysis& analysis) {
    std::ostringstream summary;
    summary << analysis.packet_count << " packets, "
            << analysis.endpoints.size() << " endpoints, "
            << analysis.conversations.size() << " conversations, DNS " << analysis.dns_count;
    if (analysis.tls_client_hello_count) summary << ", TLS hellos " << analysis.tls_client_hello_count;
    if (analysis.malformed_count) summary << ", malformed/truncated " << analysis.malformed_count;
    if (analysis.endpoints_truncated) summary << ", endpoint table full (+" << analysis.endpoints_truncated << ')';
    if (analysis.conversations_truncated) summary << ", conversation table full (+" << analysis.conversations_truncated << ')';
    return summary.str();
}

std::vector<PcapEndpointSummary> summarize_pcap_endpoints(const PcapAnalysis& analysis, std::size_t limit) {
    std::map<std::string, PcapEndpointSummary> by_address;
    for (const auto& packet : analysis.packets) {
        for (const auto* address : {&packet.source, &packet.destination}) {
            if (address->empty()) continue;
            auto& endpoint = by_address[*address];
            endpoint.address = *address;
            ++endpoint.packets;
            endpoint.bytes += packet.captured_length;
        }
    }
    std::vector<PcapEndpointSummary> endpoints;
    endpoints.reserve(by_address.size());
    for (auto& item : by_address) endpoints.push_back(std::move(item.second));
    std::sort(endpoints.begin(), endpoints.end(), [](const auto& left, const auto& right) {
        if (left.bytes != right.bytes) return left.bytes > right.bytes;
        return left.address < right.address;
    });
    if (endpoints.size() > limit) endpoints.resize(limit);
    return endpoints;
}

std::vector<PcapConversationSummary> summarize_pcap_conversations(const PcapAnalysis& analysis, std::size_t limit) {
    std::map<std::string, PcapConversationSummary> by_key;
    for (const auto& packet : analysis.packets) {
        if (packet.source.empty() || packet.destination.empty()) continue;
        auto first = endpoint_with_port(packet.source, packet.source_port);
        auto second = endpoint_with_port(packet.destination, packet.destination_port);
        if (second < first) std::swap(first, second);
        const auto key = first + " <-> " + second + " " + packet.protocol;
        auto& conversation = by_key[key];
        conversation.key = key;
        conversation.protocol = packet.protocol;
        if (conversation.packets == 0) conversation.first_packet_index = packet.index;
        ++conversation.packets;
        conversation.bytes += packet.captured_length;
        conversation.last_packet_index = packet.index;
        if (packet.dns) ++conversation.dns_packets;
    }
    std::vector<PcapConversationSummary> conversations;
    conversations.reserve(by_key.size());
    for (auto& item : by_key) conversations.push_back(std::move(item.second));
    std::sort(conversations.begin(), conversations.end(), [](const auto& left, const auto& right) {
        if (left.bytes != right.bytes) return left.bytes > right.bytes;
        return left.key < right.key;
    });
    if (conversations.size() > limit) conversations.resize(limit);
    return conversations;
}

std::string pcap_packet_protocol_tree(const PcapPacketRecord& packet) {
    std::string tree = "eth";
    if (!packet.source.empty()) tree += packet.source.find(':') == std::string::npos ? " > ipv4" : " > ipv6";
    if (!packet.protocol.empty() && packet.protocol != "IPv4" && packet.protocol != "IPv6") {
        std::string lower = packet.protocol;
        std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char ch) {
            return static_cast<char>(std::tolower(ch));
        });
        tree += " > " + lower;
    }
    if (packet.dns) tree += " > dns";
    if (packet.tls_client_hello) tree += " > tls";
    return tree;
}

std::string pcap_packet_hex_preview(const PcapPacketRecord& packet, std::size_t max_bytes) {
    std::ostringstream hex;
    hex << std::hex << std::setfill('0');
    const auto count = packet.prefix.size() < max_bytes ? packet.prefix.size() : max_bytes;
    for (std::size_t index = 0; index < count; ++index) {
        if (index) hex << ' ';
        hex << std::setw(2) << static_cast<int>(packet.prefix[index]);
    }
    if (packet.prefix.size() > count) hex << " ..";
    return hex.str();
}

} // namespace spectre::core
