/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include "event_bus.h"
#include "investigation_database.h"
#include "trust_fixture.h"

#include <cstddef>
#include <chrono>
#include <string>

namespace spectre::core {
class CancellationToken;

struct TrustImportResult {
    std::size_t devices{0};
    std::size_t devices_upserted{0};
    std::size_t new_events{0};
    std::size_t changed_devices{0};
    bool database_persisted{false};
    std::vector<UsbDeviceRecord> current_devices;
};

struct UsbBaselineDiff {
    std::size_t added{0}, not_seen{0}, changed{0};
};
UsbBaselineDiff compare_usb_baseline(const std::vector<UsbDeviceRecord>& baseline,
                                     const std::vector<UsbDeviceRecord>& current);
std::string usb_snapshot_digest(const std::vector<UsbDeviceRecord>& devices);

// The approval is a short-lived review of one exact source, baseline and observation.
class UsbBaselineApproval {
public:
    void arm(const std::string& source, const std::string& baseline_id,
             const std::vector<UsbDeviceRecord>& devices, std::chrono::steady_clock::time_point now);
    bool confirm(const std::string& source, const std::string& baseline_id,
                 const std::vector<UsbDeviceRecord>& devices, std::chrono::steady_clock::time_point now);
    void reset();
private:
    std::string source_, baseline_id_, digest_;
    std::chrono::steady_clock::time_point deadline_{};
};

class TrustImportService {
public:
    TrustImportService(EventBus& event_bus, InvestigationDatabase* database);

    bool import_text(const std::string& text,
                     const std::string& source,
                     TrustImportResult& result,
                     std::string& error,
                     const CancellationToken* cancellation = nullptr);

    bool import_file(const std::string& path, const std::string& source,
                     TrustImportResult& result, std::string& error,
                     const CancellationToken* cancellation = nullptr);

    bool import_inventory(const TrustFixture& inventory, const std::string& source,
                          TrustImportResult& result, std::string& error,
                          const CancellationToken* cancellation = nullptr);

private:
    EventBus& event_bus_;
    InvestigationDatabase* database_;
};

std::string usb_device_json(const TrustUsbDevice& device, const std::string& source);

} // namespace spectre::core
