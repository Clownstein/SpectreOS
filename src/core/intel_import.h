/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include "event_bus.h"
#include "intel_fixture.h"
#include "investigation_database.h"

#include <cstddef>
#include <functional>
#include <string>

namespace spectre::core {
class CancellationToken;
using IntelProgress = std::function<void(const std::string&)>;
constexpr std::int64_t kMaxStoredIntelAdvisories = 100000;
constexpr std::int64_t kMaxStoredIntelCorrelations = 250000;
struct IntelStorageLimits {
    std::int64_t advisories{kMaxStoredIntelAdvisories};
    std::int64_t correlations{kMaxStoredIntelCorrelations};
};

struct IntelImportResult {
    std::size_t advisories{0};
    std::size_t advisories_upserted{0};
    std::size_t correlations{0};
    bool new_import_event{false};
    bool database_persisted{false};
    std::string notification_error;
};

class IntelImportService {
public:
    IntelImportService(EventBus& event_bus, InvestigationDatabase* database, IntelStorageLimits limits = {});

    bool import_text(const std::string& text,
                     const std::string& source,
                     IntelImportResult& result,
                     std::string& error,
                     const CancellationToken* cancellation = nullptr,
                     const IntelProgress& progress = {});
    bool import_file(const std::string& path,
                     const std::string& source,
                     IntelImportResult& result,
                     std::string& error,
                     const CancellationToken* cancellation = nullptr,
                     const IntelProgress& progress = {});

private:
    EventBus& event_bus_;
    InvestigationDatabase* database_;
    IntelStorageLimits limits_;
};

std::size_t count_advisory_asset_correlations(InvestigationDatabase& database,
                                              const std::vector<AdvisoryRecord>& advisories);
} // namespace spectre::core
