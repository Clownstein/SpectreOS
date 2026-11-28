/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace spectre::core {

class CancellationToken;

struct PcapEndpoint {
    std::string address;
    std::string mac;
    std::uint32_t packets{0};
};

struct PcapEndpointSummary {
    std::string address;
    std::uint64_t packets{0};
    std::uint64_t bytes{0};
};

struct PcapConversationSummary {
    std::string key;
    std::string protocol;
    std::uint64_t packets{0};
    std::uint64_t bytes{0};
    std::uint64_t first_packet_index{0};
    std::uint64_t last_packet_index{0};
    std::uint64_t dns_packets{0};
};

struct PcapPacketRecord {
    std::uint64_t index{0};
    std::uint64_t timestamp_us{0};
    std::uint32_t captured_length{0};
    std::string source;
    std::string destination;
    std::string protocol;
    std::uint16_t source_port{0};
    std::uint16_t destination_port{0};
    bool dns{false};
    std::string dns_query;
    bool tls_client_hello{false};
    std::string tls_server_name;
    std::vector<std::uint8_t> prefix;
};

struct PcapAnalysis {
    std::uint64_t packet_count{0};
    std::uint64_t ethernet_count{0};
    std::uint64_t ipv4_count{0};
    std::uint64_t ipv6_count{0};
    std::uint64_t tcp_count{0};
    std::uint64_t udp_count{0};
    std::uint64_t dns_count{0};
    std::uint64_t tls_client_hello_count{0};
    std::uint64_t malformed_count{0};
    std::uint64_t first_timestamp_us{0};
    std::uint64_t last_timestamp_us{0};
    std::vector<PcapEndpoint> endpoints;
    std::vector<PcapPacketRecord> packets;
    std::vector<std::string> conversations;
    // Number of distinct endpoints/conversations dropped because the bounded
    // tables were full; non-zero means the analysis is a truncated view.
    std::uint64_t endpoints_truncated{0};
    std::uint64_t conversations_truncated{0};
    // Hash indexes keep insertion O(1): linear scans over these vectors made
    // captures with many distinct endpoints quadratic in cost. They are
    // implementation details of the analyzer, not display data.
    std::unordered_map<std::string, std::size_t> endpoint_index;
    std::unordered_set<std::string> conversation_index;
};

bool analyze_pcap_bytes(const std::vector<std::uint8_t>& bytes,
                        PcapAnalysis& analysis,
                        std::string& error);

bool analyze_pcap_file(const std::string& path,
                       PcapAnalysis& analysis,
                       std::string& error,
                       const CancellationToken* cancellation = nullptr);

std::string pcap_analysis_summary(const PcapAnalysis& analysis);
std::vector<PcapEndpointSummary> summarize_pcap_endpoints(const PcapAnalysis& analysis, std::size_t limit = 8);
std::vector<PcapConversationSummary> summarize_pcap_conversations(const PcapAnalysis& analysis, std::size_t limit = 8);
std::string pcap_packet_protocol_tree(const PcapPacketRecord& packet);
std::string pcap_packet_hex_preview(const PcapPacketRecord& packet, std::size_t max_bytes = 16);

} // namespace spectre::core
