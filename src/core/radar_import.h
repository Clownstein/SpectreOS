/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include "event_bus.h"
#include "investigation_database.h"
#include "radar_fixture.h"

#include <cstddef>
#include <string>

namespace spectre::core {
class CancellationToken;

struct RadarImportResult {
    std::size_t hosts{0};
    std::size_t devices_upserted{0};
    std::size_t new_events{0};
    bool database_persisted{false};
    std::vector<DeviceRecord> current_devices;
};

class RadarImportService {
public:
    RadarImportService(EventBus& event_bus, InvestigationDatabase* database);

    bool import_text(const std::string& text,
                     const std::string& source,
                     RadarImportResult& result,
                     std::string& error,
                     const CancellationToken* cancellation = nullptr);

private:
    EventBus& event_bus_;
    InvestigationDatabase* database_;
};

std::string radar_device_json(const RadarHost& host, const std::string& source);

} // namespace spectre::core
