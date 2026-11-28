/*
 * SPDX-License-Identifier: MIT
 */
#include "investigation_database.h"
#include "private_file.h"
#include "worker.h"

#include <sqlite3.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <filesystem>
#include <limits>
#include <thread>

namespace spectre::core {
namespace {

// The Cardputer Zero image keeps a fixed-size root filesystem. Bound the
// database independently of the available volume so event history cannot
// consume all storage; existing databases larger than this remain readable.
constexpr std::int64_t kMaxDatabasePages = 16384; // 64 MiB at 4 KiB/page
constexpr std::int64_t kWalCheckpointPages = 256;
constexpr std::int64_t kMaxJournalBytes = 4 * 1024 * 1024;

constexpr const char* kMigrationV1 = R"SQL(
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    module TEXT NOT NULL,
    severity TEXT NOT NULL,
    event_type TEXT NOT NULL,
    timestamp_ms INTEGER NOT NULL,
    summary TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    source TEXT NOT NULL DEFAULT '',
    correlation_id TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp_ms DESC);
CREATE INDEX IF NOT EXISTS idx_events_module ON events(module);
CREATE INDEX IF NOT EXISTS idx_events_correlation ON events(correlation_id);
CREATE TABLE IF NOT EXISTS observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    subject TEXT NOT NULL,
    data_json TEXT NOT NULL DEFAULT '{}',
    created_at_ms INTEGER NOT NULL,
    FOREIGN KEY(event_id) REFERENCES events(event_id)
);
CREATE INDEX IF NOT EXISTS idx_observations_subject ON observations(subject);
)SQL";

constexpr const char* kMigrationV2 = R"SQL(
CREATE TABLE IF NOT EXISTS devices (
    device_key TEXT PRIMARY KEY,
    ip TEXT NOT NULL DEFAULT '',
    mac TEXT NOT NULL DEFAULT '',
    hostname TEXT NOT NULL DEFAULT '',
    vendor TEXT NOT NULL DEFAULT '',
    first_seen_ms INTEGER NOT NULL,
    last_seen_ms INTEGER NOT NULL,
    source TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_devices_ip ON devices(ip);
CREATE INDEX IF NOT EXISTS idx_devices_mac ON devices(mac);
CREATE INDEX IF NOT EXISTS idx_devices_last_seen ON devices(last_seen_ms DESC);
)SQL";

constexpr const char* kMigrationV3 = R"SQL(
CREATE TABLE IF NOT EXISTS baselines (
    baseline_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    source TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS baseline_devices (
    baseline_id TEXT NOT NULL,
    device_key TEXT NOT NULL,
    ip TEXT NOT NULL DEFAULT '',
    mac TEXT NOT NULL DEFAULT '',
    hostname TEXT NOT NULL DEFAULT '',
    vendor TEXT NOT NULL DEFAULT '',
    first_seen_ms INTEGER NOT NULL,
    last_seen_ms INTEGER NOT NULL,
    source TEXT NOT NULL DEFAULT '',
    PRIMARY KEY(baseline_id, device_key),
    FOREIGN KEY(baseline_id) REFERENCES baselines(baseline_id)
);
CREATE INDEX IF NOT EXISTS idx_baselines_created ON baselines(created_at_ms DESC);
)SQL";

constexpr const char* kMigrationV4 = R"SQL(
CREATE TABLE IF NOT EXISTS cases (
    case_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    description TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_cases_updated ON cases(updated_at_ms DESC);
)SQL";

constexpr const char* kMigrationV5 = R"SQL(
CREATE TABLE IF NOT EXISTS usb_devices (
    device_key TEXT PRIMARY KEY,
    path TEXT NOT NULL DEFAULT '',
    vendor_id TEXT NOT NULL,
    product_id TEXT NOT NULL,
    manufacturer TEXT NOT NULL DEFAULT '',
    product TEXT NOT NULL DEFAULT '',
    serial TEXT NOT NULL DEFAULT '',
    device_class TEXT NOT NULL DEFAULT '',
    first_seen_ms INTEGER NOT NULL,
    last_seen_ms INTEGER NOT NULL,
    source TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_usb_devices_ids ON usb_devices(vendor_id, product_id);
CREATE INDEX IF NOT EXISTS idx_usb_devices_last_seen ON usb_devices(last_seen_ms DESC);
)SQL";

constexpr const char* kMigrationV6 = R"SQL(
CREATE TABLE IF NOT EXISTS evidence_manifests (
    manifest_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL DEFAULT 'default',
    created_at_ms INTEGER NOT NULL,
    export_path TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    chain_hash TEXT NOT NULL,
    event_count INTEGER NOT NULL,
    case_count INTEGER NOT NULL,
    source TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_evidence_manifests_created ON evidence_manifests(created_at_ms DESC);
)SQL";

constexpr const char* kMigrationV7 = R"SQL(
CREATE TABLE IF NOT EXISTS advisories (
    advisory_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT '',
    product TEXT NOT NULL DEFAULT '',
    version_hint TEXT NOT NULL DEFAULT '',
    published_at TEXT NOT NULL DEFAULT '',
    retrieved_at TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    reference TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_advisories_product ON advisories(product);
CREATE INDEX IF NOT EXISTS idx_advisories_severity ON advisories(severity);
)SQL";

constexpr const char* kMigrationV8 = R"SQL(
CREATE TABLE IF NOT EXISTS evidence_items (
    evidence_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL DEFAULT 'default',
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL,
    source TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_evidence_items_created ON evidence_items(created_at_ms DESC);
CREATE INDEX IF NOT EXISTS idx_evidence_items_kind ON evidence_items(kind);
)SQL";

constexpr const char* kMigrationV9 = R"SQL(
CREATE TABLE IF NOT EXISTS playbook_runs (
    run_id TEXT PRIMARY KEY,
    playbook_id TEXT NOT NULL,
    started_at_ms INTEGER NOT NULL,
    finished_at_ms INTEGER NOT NULL,
    steps_total INTEGER NOT NULL,
    steps_passed INTEGER NOT NULL,
    status TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_playbook_runs_started ON playbook_runs(started_at_ms DESC);
)SQL";

constexpr const char* kMigrationV10 = R"SQL(
CREATE TABLE IF NOT EXISTS packet_annotations (
    annotation_id TEXT PRIMARY KEY,
    capture_id TEXT NOT NULL,
    packet_index INTEGER NOT NULL,
    note TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    source TEXT NOT NULL DEFAULT '',
    UNIQUE(capture_id, packet_index, note)
);
CREATE INDEX IF NOT EXISTS idx_packet_annotations_capture ON packet_annotations(capture_id, packet_index);
)SQL";

constexpr const char* kMigrationV11 = R"SQL(
CREATE TABLE IF NOT EXISTS case_notes (
    note_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL DEFAULT 'default',
    event_id TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    source TEXT NOT NULL DEFAULT '',
    UNIQUE(case_id, event_id, note)
);
CREATE INDEX IF NOT EXISTS idx_case_notes_case ON case_notes(case_id, created_at_ms DESC);
)SQL";

constexpr const char* kMigrationV12 = R"SQL(
CREATE TABLE IF NOT EXISTS file_anchors (
    anchor_id TEXT PRIMARY KEY,
    path TEXT NOT NULL UNIQUE,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    first_seen_ms INTEGER NOT NULL,
    last_seen_ms INTEGER NOT NULL,
    status TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_file_anchors_last_seen ON file_anchors(last_seen_ms DESC);
)SQL";

constexpr const char* kMigrationV13 = R"SQL(
CREATE TABLE IF NOT EXISTS advisory_correlations (
    correlation_id TEXT PRIMARY KEY,
    advisory_id TEXT NOT NULL,
    asset_type TEXT NOT NULL,
    asset_key TEXT NOT NULL,
    matched_field TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    source TEXT NOT NULL DEFAULT '',
    UNIQUE(advisory_id, asset_type, asset_key)
);
CREATE INDEX IF NOT EXISTS idx_advisory_correlations_advisory ON advisory_correlations(advisory_id);
CREATE INDEX IF NOT EXISTS idx_advisory_correlations_asset ON advisory_correlations(asset_type, asset_key);
)SQL";

constexpr const char* kMigrationV14 = R"SQL(
CREATE TABLE IF NOT EXISTS module_approvals (
    approval_id TEXT PRIMARY KEY,
    module_id TEXT NOT NULL,
    action_id TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    approved INTEGER NOT NULL DEFAULT 0,
    requested_at_ms INTEGER NOT NULL,
    approved_at_ms INTEGER NOT NULL DEFAULT 0,
    source TEXT NOT NULL DEFAULT '',
    UNIQUE(module_id, action_id, manifest_sha256)
);
CREATE INDEX IF NOT EXISTS idx_module_approvals_module ON module_approvals(module_id, action_id);
)SQL";

constexpr const char* kMigrationV15 = R"SQL(
CREATE TABLE IF NOT EXISTS usb_baselines (
    baseline_id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at_ms INTEGER NOT NULL, source TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_usb_baselines_source ON usb_baselines(source, created_at_ms);
CREATE TABLE IF NOT EXISTS usb_baseline_devices (
    baseline_id TEXT NOT NULL REFERENCES usb_baselines(baseline_id), device_key TEXT NOT NULL,
    path TEXT NOT NULL, vendor_id TEXT NOT NULL, product_id TEXT NOT NULL, manufacturer TEXT NOT NULL,
    product TEXT NOT NULL, serial TEXT NOT NULL, device_class TEXT NOT NULL,
    first_seen_ms INTEGER NOT NULL, last_seen_ms INTEGER NOT NULL, source TEXT NOT NULL,
    PRIMARY KEY(baseline_id, device_key)
);
)SQL";

constexpr const char* kMigrationV16 = R"SQL(
CREATE TABLE IF NOT EXISTS playbook_steps (
    run_id TEXT NOT NULL REFERENCES playbook_runs(run_id), ordinal INTEGER NOT NULL,
    step_id TEXT NOT NULL, title TEXT NOT NULL, passed INTEGER NOT NULL, message TEXT NOT NULL,
    PRIMARY KEY(run_id, ordinal), UNIQUE(run_id, step_id)
);
)SQL";

constexpr const char* kAdvisoryFtsSetup = R"SQL(
CREATE VIRTUAL TABLE IF NOT EXISTS advisories_fts USING fts5(title, product, summary, reference, content='advisories', content_rowid='rowid');
CREATE TRIGGER IF NOT EXISTS advisories_fts_insert AFTER INSERT ON advisories BEGIN
    INSERT INTO advisories_fts(rowid,title,product,summary,reference) VALUES(new.rowid,new.title,new.product,new.summary,new.reference);
END;
CREATE TRIGGER IF NOT EXISTS advisories_fts_update AFTER UPDATE ON advisories BEGIN
    INSERT INTO advisories_fts(advisories_fts,rowid,title,product,summary,reference) VALUES('delete',old.rowid,old.title,old.product,old.summary,old.reference);
    INSERT INTO advisories_fts(rowid,title,product,summary,reference) VALUES(new.rowid,new.title,new.product,new.summary,new.reference);
END;
INSERT INTO advisories_fts(rowid,title,product,summary,reference)
SELECT rowid,title,product,summary,reference FROM advisories
WHERE rowid NOT IN (SELECT rowid FROM advisories_fts);
)SQL";

constexpr const char* kAdvisorySearchFallbackSetup = R"SQL(
CREATE TABLE IF NOT EXISTS advisories_search (
    advisory_id TEXT PRIMARY KEY,
    search_text TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_advisories_search_text ON advisories_search(search_text);
CREATE TRIGGER IF NOT EXISTS advisories_search_insert AFTER INSERT ON advisories BEGIN
    INSERT OR IGNORE INTO advisories_search(advisory_id,search_text) VALUES(new.advisory_id,'');
    UPDATE advisories_search SET search_text=lower(new.title || ' ' || new.product || ' ' || new.summary || ' ' || new.reference)
    WHERE advisory_id=new.advisory_id;
END;
CREATE TRIGGER IF NOT EXISTS advisories_search_update AFTER UPDATE ON advisories BEGIN
    INSERT OR IGNORE INTO advisories_search(advisory_id,search_text) VALUES(new.advisory_id,'');
    UPDATE advisories_search SET search_text=lower(new.title || ' ' || new.product || ' ' || new.summary || ' ' || new.reference)
    WHERE advisory_id=new.advisory_id;
END;
INSERT OR IGNORE INTO advisories_search(advisory_id,search_text)
SELECT advisory_id,lower(title || ' ' || product || ' ' || summary || ' ' || reference) FROM advisories;
)SQL";

bool table_exists(sqlite3* db, const char* name) {
    if (!db || !name) return false;
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db, "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1", -1, &statement, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(statement,1,name,-1,SQLITE_TRANSIENT);
    const bool exists = sqlite3_step(statement) == SQLITE_ROW;
    sqlite3_finalize(statement);
    return exists;
}

std::string sqlite_error(sqlite3* db) {
    if (!db) return "database is not open";
    const char* message = sqlite3_errmsg(db);
    return message ? message : "unknown sqlite error";
}

const char* text_column(sqlite3_stmt* statement, int column) {
    const auto* text = sqlite3_column_text(statement, column);
    return text ? reinterpret_cast<const char*>(text) : "";
}

bool bounded_db_text(const std::string& value, std::size_t maximum, bool allow_empty = true) {
    return (allow_empty || !value.empty()) && value.size() <= maximum &&
           value.find('\0') == std::string::npos;
}

sqlite3_int64 bounded_sql_limit(std::size_t requested, std::size_t maximum = 512) {
    return static_cast<sqlite3_int64>(std::min(requested, maximum));
}

sqlite3_int64 bounded_sql_offset(std::size_t requested) {
    constexpr auto maximum = static_cast<std::uint64_t>(std::numeric_limits<sqlite3_int64>::max());
    if (static_cast<std::uint64_t>(requested) > maximum) return std::numeric_limits<sqlite3_int64>::max();
    return static_cast<sqlite3_int64>(requested);
}

} // namespace

InvestigationDatabase::~InvestigationDatabase() {
    close();
}

bool InvestigationDatabase::open(const std::string& path, std::string& error) {
    close();
    error.clear();
    if (path.empty()) {
        error = "investigation database path is empty";
        return false;
    }
    if (path != ":memory:" && !prepare_private_file(std::filesystem::path(path), error)) return false;
    if (sqlite3_open_v2(path.c_str(), &db_, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nullptr) != SQLITE_OK) {
        error = sqlite_error(db_);
        close();
        return false;
    }

    const std::string pragmas = "PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=1500; "
        "PRAGMA cache_size=-2048; PRAGMA temp_store=FILE; PRAGMA max_page_count=" +
        std::to_string(kMaxDatabasePages) + "; PRAGMA wal_autocheckpoint=" +
        std::to_string(kWalCheckpointPages) + "; PRAGMA journal_size_limit=" +
        std::to_string(kMaxJournalBytes) + ";";
    if (!exec(pragmas.c_str(), error)) {
        close();
        return false;
    }
    return true;
}

void InvestigationDatabase::close() {
    if (db_) {
        sqlite3_close_v2(db_);
        db_ = nullptr;
    }
}

bool InvestigationDatabase::is_open() const {
    return db_ != nullptr;
}

bool InvestigationDatabase::begin_transaction(std::string& error) {
    if (!db_) { error = "database is not open"; return false; }
    return exec("BEGIN IMMEDIATE", error);
}

bool InvestigationDatabase::commit_transaction(std::string& error) {
    if (!db_) { error = "database is not open"; return false; }
    return exec("COMMIT", error);
}

void InvestigationDatabase::rollback_transaction() {
    if (db_) { std::string ignored; exec("ROLLBACK", ignored); }
}

bool InvestigationDatabase::write_snapshot(const std::string& path, std::string& error, const CancellationToken* cancellation) const {
    error.clear();
    if (cancellation && cancellation->cancelled()) { error = "database snapshot cancelled"; return false; }
    if (!db_) { error = "database is not open"; return false; }
    std::error_code ec;
    if (std::filesystem::exists(path, ec) || ec) {
        error = "snapshot destination already exists or cannot be inspected";
        return false;
    }
    if (!prepare_private_file(std::filesystem::path(path), error)) return false;
    sqlite3* destination = nullptr;
    if (sqlite3_open_v2(path.c_str(), &destination, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) != SQLITE_OK) {
        error = sqlite_error(destination);
        if (destination) sqlite3_close(destination);
        return false;
    }
    sqlite3_backup* backup = sqlite3_backup_init(destination, "main", db_, "main");
    int status = backup ? SQLITE_OK : sqlite3_errcode(destination);
    const auto busy_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (backup && status == SQLITE_OK) {
        if (cancellation && cancellation->cancelled()) { error = "database snapshot cancelled"; status = SQLITE_ABORT; break; }
        status = sqlite3_backup_step(backup, 128);
        if (status == SQLITE_BUSY || status == SQLITE_LOCKED) {
            if (std::chrono::steady_clock::now() >= busy_deadline) {
                error = "database snapshot timed out waiting for concurrent access";
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            status = SQLITE_OK;
        }
    }
    if (backup) {
        const int finish_status = sqlite3_backup_finish(backup);
        if (status == SQLITE_DONE && finish_status != SQLITE_OK) status = finish_status;
    }
    if (status != SQLITE_DONE && error.empty()) error = "database snapshot failed: " + sqlite_error(destination);
    if (sqlite3_close(destination) != SQLITE_OK && error.empty()) error = "unable to close database snapshot";
    return error.empty();
}

std::int64_t InvestigationDatabase::export_table_count(const std::string& table, std::string& error) const {
    struct Query { const char* table; const char* sql; };
    static const Query queries[] = {
        {"events", "SELECT COUNT(*) FROM events"}, {"cases", "SELECT COUNT(*) FROM cases"},
        {"evidence_items", "SELECT COUNT(*) FROM evidence_items"}, {"devices", "SELECT COUNT(*) FROM devices"},
        {"usb_devices", "SELECT COUNT(*) FROM usb_devices"}, {"advisories", "SELECT COUNT(*) FROM advisories"},
        {"advisory_correlations", "SELECT COUNT(*) FROM advisory_correlations"},
        {"packet_annotations", "SELECT COUNT(*) FROM packet_annotations"}, {"case_notes", "SELECT COUNT(*) FROM case_notes"},
        {"baselines", "SELECT COUNT(*) FROM baselines"}, {"playbook_runs", "SELECT COUNT(*) FROM playbook_runs"},
        {"module_approvals", "SELECT COUNT(*) FROM module_approvals"},
        {"observations", "SELECT COUNT(*) FROM observations"},
        {"baseline_devices", "SELECT COUNT(*) FROM baseline_devices"},
        {"usb_baselines", "SELECT COUNT(*) FROM usb_baselines"},
        {"usb_baseline_devices", "SELECT COUNT(*) FROM usb_baseline_devices"},
        {"playbook_steps", "SELECT COUNT(*) FROM playbook_steps"},
        {"file_anchors", "SELECT COUNT(*) FROM file_anchors"},
        {"evidence_manifests", "SELECT COUNT(*) FROM evidence_manifests"},
        {"schema_migrations", "SELECT COUNT(*) FROM schema_migrations"}};
    const char* sql = nullptr;
    for (const auto& query : queries) if (table == query.table) sql = query.sql;
    if (!db_ || !sql) { error = "invalid export table"; return -1; }
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) {
        error = sqlite_error(db_); return -1;
    }
    const int status = sqlite3_step(statement);
    const std::int64_t count = status == SQLITE_ROW ? sqlite3_column_int64(statement, 0) : std::int64_t{-1};
    if (status != SQLITE_ROW) error = sqlite_error(db_);
    sqlite3_finalize(statement);
    return count;
}

bool InvestigationDatabase::get_storage_bounds(std::int64_t& current_bytes,
                                                  std::int64_t& maximum_bytes,
                                                  std::string& error) const {
    current_bytes = 0;
    maximum_bytes = 0;
    error.clear();
    if (!db_) { error = "database is not open"; return false; }
    const auto pragma_value = [&](const char* pragma, std::int64_t& value) {
        sqlite3_stmt* statement = nullptr;
        const std::string sql = std::string("PRAGMA ") + pragma;
        if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &statement, nullptr) != SQLITE_OK) {
            error = sqlite_error(db_);
            return false;
        }
        const int status = sqlite3_step(statement);
        const bool ok = status == SQLITE_ROW;
        if (ok) value = sqlite3_column_int64(statement, 0);
        else error = sqlite_error(db_);
        sqlite3_finalize(statement);
        return ok;
    };
    std::int64_t page_size = 0;
    std::int64_t page_count = 0;
    std::int64_t max_pages = 0;
    if (!pragma_value("page_size", page_size) || !pragma_value("page_count", page_count) ||
        !pragma_value("max_page_count", max_pages) || page_size <= 0 || page_count < 0 || max_pages <= 0 ||
        page_count > std::numeric_limits<std::int64_t>::max() / page_size ||
        max_pages > std::numeric_limits<std::int64_t>::max() / page_size) {
        if (error.empty()) error = "database storage bounds are invalid";
        return false;
    }
    current_bytes = page_count * page_size;
    maximum_bytes = max_pages * page_size;
    return true;
}

bool InvestigationDatabase::migrate(std::string& error) {
    if (!db_) {
        error = "database is not open";
        return false;
    }
    if (!exec(kMigrationV1, error)) return false;
    if (!exec(kMigrationV2, error)) return false;
    if (!exec(kMigrationV3, error)) return false;
    if (!exec(kMigrationV4, error)) return false;
    if (!exec(kMigrationV5, error)) return false;
    if (!exec(kMigrationV6, error)) return false;
    if (!exec(kMigrationV7, error)) return false;
    if (!exec(kMigrationV8, error)) return false;
    if (!exec(kMigrationV9, error)) return false;
    if (!exec(kMigrationV10, error)) return false;
    if (!exec(kMigrationV11, error)) return false;
    if (!exec(kMigrationV12, error)) return false;
    if (!exec(kMigrationV13, error)) return false;
    if (!exec(kMigrationV14, error)) return false;
    if (!exec(kMigrationV15, error)) return false;
    if (!exec(kMigrationV16, error)) return false;
    if (!ensure_advisory_search(error)) return false;

    for (int version = 1; version <= kSchemaVersion; ++version) {
        sqlite3_stmt* statement = nullptr;
        if (sqlite3_prepare_v2(db_, "INSERT OR IGNORE INTO schema_migrations(version, applied_at_ms) VALUES(?1, ?2)", -1, &statement, nullptr) != SQLITE_OK) {
            error = sqlite_error(db_);
            return false;
        }
        sqlite3_bind_int(statement, 1, version);
        sqlite3_bind_int64(statement, 2, unix_time_ms());
        if (sqlite3_step(statement) != SQLITE_DONE) {
            error = sqlite_error(db_);
            sqlite3_finalize(statement);
            return false;
        }
        sqlite3_finalize(statement);
    }
    return true;
}

bool InvestigationDatabase::insert_event(const SecurityEvent& event, std::string& error) {
    error.clear();
    if (!db_) {
        error = "database is not open";
        return false;
    }
    if (!bounded_db_text(event.event_id, 128, false) ||
        !bounded_db_text(event.event_type, 128, false) ||
        !bounded_db_text(event.summary, 4096, false) ||
        !bounded_db_text(event.details_json, 32768) ||
        !bounded_db_text(event.source, 512) ||
        !bounded_db_text(event.correlation_id, 512)) {
        error = "event contains an empty, oversized, or NUL-terminated field";
        return false;
    }

    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "INSERT OR IGNORE INTO events(event_id,module,severity,event_type,timestamp_ms,summary,details_json,source,correlation_id) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) {
        error = sqlite_error(db_);
        return false;
    }

    sqlite3_bind_text(statement, 1, event.event_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 2, module_name(event.module), -1, SQLITE_STATIC);
    sqlite3_bind_text(statement, 3, severity_name(event.severity), -1, SQLITE_STATIC);
    sqlite3_bind_text(statement, 4, event.event_type.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(statement, 5, event.timestamp_ms);
    sqlite3_bind_text(statement, 6, event.summary.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 7, event.details_json.empty() ? "{}" : event.details_json.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 8, event.source.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 9, event.correlation_id.c_str(), -1, SQLITE_TRANSIENT);

    const bool ok = sqlite3_step(statement) == SQLITE_DONE;
    if (!ok) error = sqlite_error(db_);
    sqlite3_finalize(statement);
    return ok;
}

bool InvestigationDatabase::event_exists(const std::string& event_id) const {
    if (!db_ || !bounded_db_text(event_id, 128, false)) return false;
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT 1 FROM events WHERE event_id=?1 LIMIT 1", -1, &statement, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(statement, 1, event_id.c_str(), -1, SQLITE_TRANSIENT);
    const bool exists = sqlite3_step(statement) == SQLITE_ROW;
    sqlite3_finalize(statement);
    return exists;
}

bool InvestigationDatabase::find_latest_event(Module module, const std::string& event_type,
                                               SecurityEvent& event, bool& found,
                                               std::string& error) const {
    event = SecurityEvent{};
    found = false;
    error.clear();
    if (!db_) { error = "database is not open"; return false; }
    if (!bounded_db_text(event_type, 128, false)) { error = "event type is invalid"; return false; }
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "SELECT event_id,module,severity,event_type,timestamp_ms,summary,details_json,source,correlation_id "
        "FROM events WHERE module=?1 AND event_type=?2 ORDER BY timestamp_ms DESC,rowid DESC LIMIT 1";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) {
        error = sqlite_error(db_);
        return false;
    }
    sqlite3_bind_text(statement, 1, module_name(module), -1, SQLITE_STATIC);
    sqlite3_bind_text(statement, 2, event_type.c_str(), -1, SQLITE_TRANSIENT);
    const int status = sqlite3_step(statement);
    if (status == SQLITE_ROW) {
        found = true;
        event.event_id = text_column(statement, 0);
        parse_module(text_column(statement, 1), event.module);
        parse_severity(text_column(statement, 2), event.severity);
        event.event_type = text_column(statement, 3);
        event.timestamp_ms = sqlite3_column_int64(statement, 4);
        event.summary = text_column(statement, 5);
        event.details_json = text_column(statement, 6);
        event.source = text_column(statement, 7);
        event.correlation_id = text_column(statement, 8);
    } else if (status != SQLITE_DONE) error = sqlite_error(db_);
    sqlite3_finalize(statement);
    return error.empty();
}

bool InvestigationDatabase::insert_observation(const std::string& event_id,
                                               const std::string& kind,
                                               const std::string& subject,
                                               const std::string& data_json,
                                               std::string& error) {
    error.clear();
    if (!db_) {
        error = "database is not open";
        return false;
    }
    if (!bounded_db_text(event_id, 128, false) || !bounded_db_text(kind, 128, false) ||
        !bounded_db_text(subject, 512, false) || !bounded_db_text(data_json, 32768)) {
        error = "observation contains an empty, oversized, or NUL-terminated field";
        return false;
    }
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "INSERT INTO observations(event_id,kind,subject,data_json,created_at_ms) VALUES(?1,?2,?3,?4,?5)";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) {
        error = sqlite_error(db_);
        return false;
    }
    sqlite3_bind_text(statement, 1, event_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 2, kind.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 3, subject.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 4, data_json.empty() ? "{}" : data_json.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(statement, 5, unix_time_ms());
    const bool ok = sqlite3_step(statement) == SQLITE_DONE;
    if (!ok) error = sqlite_error(db_);
    sqlite3_finalize(statement);
    return ok;
}

bool InvestigationDatabase::upsert_device(const DeviceRecord& device, std::string& error) {
    error.clear();
    if (!db_) {
        error = "database is not open";
        return false;
    }
    if (!bounded_db_text(device.device_key, 256, false) || !bounded_db_text(device.ip, 64) ||
        !bounded_db_text(device.mac, 32) || !bounded_db_text(device.hostname, 256) ||
        !bounded_db_text(device.vendor, 256) || !bounded_db_text(device.source, 512)) {
        error = "device contains an empty, oversized, or NUL-terminated field";
        return false;
    }
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "INSERT INTO devices(device_key,ip,mac,hostname,vendor,first_seen_ms,last_seen_ms,source) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8) "
        "ON CONFLICT(device_key) DO UPDATE SET "
        "ip=excluded.ip, mac=excluded.mac, hostname=excluded.hostname, vendor=excluded.vendor, "
        "last_seen_ms=excluded.last_seen_ms, source=excluded.source";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) {
        error = sqlite_error(db_);
        return false;
    }
    sqlite3_bind_text(statement, 1, device.device_key.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 2, device.ip.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 3, device.mac.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 4, device.hostname.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 5, device.vendor.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(statement, 6, device.first_seen_ms);
    sqlite3_bind_int64(statement, 7, device.last_seen_ms);
    sqlite3_bind_text(statement, 8, device.source.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(statement) == SQLITE_DONE;
    if (!ok) error = sqlite_error(db_);
    sqlite3_finalize(statement);
    return ok;
}

bool InvestigationDatabase::create_baseline(const BaselineRecord& baseline,
                                             const std::vector<DeviceRecord>& devices,
                                             std::string& error,
                                             const SecurityEvent* event) {
    error.clear();
    if (!db_) {
        error = "database is not open";
        return false;
    }
    if (!bounded_db_text(baseline.baseline_id, 128, false) ||
        !bounded_db_text(baseline.name, 256, false) || !bounded_db_text(baseline.source, 512) ||
        devices.size() > 4096) {
        error = "baseline contains an empty or oversized field or too many devices";
        return false;
    }
    for (const auto& device : devices) {
        if (!bounded_db_text(device.device_key, 256, false) || !bounded_db_text(device.ip, 64) ||
            !bounded_db_text(device.mac, 32) || !bounded_db_text(device.hostname, 256) ||
            !bounded_db_text(device.vendor, 256) || !bounded_db_text(device.source, 512)) {
            error = "baseline device contains an empty or oversized field";
            return false;
        }
    }
    if (!exec("BEGIN IMMEDIATE TRANSACTION", error)) return false;

    bool ok = false;
    sqlite3_stmt* statement = nullptr;
    constexpr const char* baseline_sql =
        "INSERT INTO baselines(baseline_id,name,created_at_ms,source) VALUES(?1,?2,?3,?4)";
    if (sqlite3_prepare_v2(db_, baseline_sql, -1, &statement, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(statement, 1, baseline.baseline_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 2, baseline.name.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(statement, 3, baseline.created_at_ms);
        sqlite3_bind_text(statement, 4, baseline.source.c_str(), -1, SQLITE_TRANSIENT);
        ok = sqlite3_step(statement) == SQLITE_DONE;
    }
    if (statement) sqlite3_finalize(statement);
    if (!ok) {
        error = sqlite_error(db_);
        exec("ROLLBACK", error);
        return false;
    }

    constexpr const char* device_sql =
        "INSERT INTO baseline_devices(baseline_id,device_key,ip,mac,hostname,vendor,first_seen_ms,last_seen_ms,source) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)";
    for (const auto& device : devices) {
        statement = nullptr;
        if (sqlite3_prepare_v2(db_, device_sql, -1, &statement, nullptr) != SQLITE_OK) {
            error = sqlite_error(db_);
            exec("ROLLBACK", error);
            return false;
        }
        sqlite3_bind_text(statement, 1, baseline.baseline_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 2, device.device_key.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 3, device.ip.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 4, device.mac.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 5, device.hostname.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 6, device.vendor.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(statement, 7, device.first_seen_ms);
        sqlite3_bind_int64(statement, 8, device.last_seen_ms);
        sqlite3_bind_text(statement, 9, device.source.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(statement) != SQLITE_DONE) {
            error = sqlite_error(db_);
            sqlite3_finalize(statement);
            exec("ROLLBACK", error);
            return false;
        }
        sqlite3_finalize(statement);
    }

    if (event && !insert_event(*event, error)) { rollback_transaction(); return false; }
    if (!exec("COMMIT", error)) { rollback_transaction(); return false; }
    return true;
}

bool InvestigationDatabase::latest_baseline(BaselineRecord& baseline) const {
    baseline = BaselineRecord{};
    if (!db_) return false;
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "SELECT baseline_id,name,created_at_ms,source FROM baselines ORDER BY created_at_ms DESC LIMIT 1";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) return false;
    const bool found = sqlite3_step(statement) == SQLITE_ROW;
    if (found) {
        baseline.baseline_id = text_column(statement, 0);
        baseline.name = text_column(statement, 1);
        baseline.created_at_ms = sqlite3_column_int64(statement, 2);
        baseline.source = text_column(statement, 3);
    }
    sqlite3_finalize(statement);
    return found;
}

bool InvestigationDatabase::latest_baseline_for_source(const std::string& source, BaselineRecord& baseline,
                                                        bool& found, std::string& error) const {
    baseline = BaselineRecord{}; found = false; error.clear();
    if (!db_) { error = "database is not open"; return false; }
    if (!bounded_db_text(source, 512)) { error = "baseline source is invalid"; return false; }
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql = "SELECT baseline_id,name,created_at_ms,source FROM baselines "
                                "WHERE source=?1 ORDER BY created_at_ms DESC,rowid DESC LIMIT 1";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) { error = sqlite_error(db_); return false; }
    sqlite3_bind_text(statement, 1, source.c_str(), -1, SQLITE_TRANSIENT);
    const int status = sqlite3_step(statement);
    if (status == SQLITE_ROW) {
        found = true;
        baseline.baseline_id = text_column(statement, 0);
        baseline.name = text_column(statement, 1);
        baseline.created_at_ms = sqlite3_column_int64(statement, 2);
        baseline.source = text_column(statement, 3);
    } else if (status != SQLITE_DONE) error = sqlite_error(db_);
    sqlite3_finalize(statement);
    return error.empty();
}

std::int64_t InvestigationDatabase::count_baseline_devices(const std::string& baseline_id, std::string& error) const {
    error.clear();
    if (!db_) { error = "database is not open"; return -1; }
    if (!bounded_db_text(baseline_id, 128, false)) { error = "baseline id is invalid"; return -1; }
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM baseline_devices WHERE baseline_id=?1", -1, &statement, nullptr) != SQLITE_OK) {
        error = sqlite_error(db_); return -1;
    }
    sqlite3_bind_text(statement, 1, baseline_id.c_str(), -1, SQLITE_TRANSIENT);
    const int status = sqlite3_step(statement);
    const std::int64_t count = status == SQLITE_ROW ? sqlite3_column_int64(statement, 0) : std::int64_t{-1};
    if (status != SQLITE_ROW) error = sqlite_error(db_);
    sqlite3_finalize(statement);
    return count;
}

std::vector<DeviceRecord> InvestigationDatabase::list_baseline_devices(const std::string& baseline_id,
                                                                        std::size_t limit) const {
    std::vector<DeviceRecord> devices;
    if (!db_) return devices;
    if (!bounded_db_text(baseline_id, 128, false)) return devices;
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "SELECT device_key,ip,mac,hostname,vendor,first_seen_ms,last_seen_ms,source "
        "FROM baseline_devices WHERE baseline_id=?1 ORDER BY device_key LIMIT ?2";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) return devices;
    sqlite3_bind_text(statement, 1, baseline_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(statement, 2, bounded_sql_limit(limit, 4096));
    while (sqlite3_step(statement) == SQLITE_ROW) {
        DeviceRecord device;
        device.device_key = text_column(statement, 0);
        device.ip = text_column(statement, 1);
        device.mac = text_column(statement, 2);
        device.hostname = text_column(statement, 3);
        device.vendor = text_column(statement, 4);
        device.first_seen_ms = sqlite3_column_int64(statement, 5);
        device.last_seen_ms = sqlite3_column_int64(statement, 6);
        device.source = text_column(statement, 7);
        devices.push_back(std::move(device));
    }
    sqlite3_finalize(statement);
    return devices;
}

std::int64_t InvestigationDatabase::count_baselines() const {
    if (!db_) return -1;
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM baselines", -1, &statement, nullptr) != SQLITE_OK) return -1;
    std::int64_t count = -1;
    if (sqlite3_step(statement) == SQLITE_ROW) count = sqlite3_column_int64(statement, 0);
    sqlite3_finalize(statement);
    return count;
}

bool InvestigationDatabase::ensure_default_case(std::string& error) {
    error.clear();
    if (!db_) {
        error = "database is not open";
        return false;
    }
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "INSERT OR IGNORE INTO cases(case_id,title,status,created_at_ms,updated_at_ms,description) "
        "VALUES('default','General Investigation','open',?1,?1,"
        "'Default local case for persisted SPECTRE OS events')";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) {
        error = sqlite_error(db_);
        return false;
    }
    sqlite3_bind_int64(statement, 1, unix_time_ms());
    const bool ok = sqlite3_step(statement) == SQLITE_DONE;
    if (!ok) error = sqlite_error(db_);
    sqlite3_finalize(statement);
    return ok;
}

bool InvestigationDatabase::create_case(const CaseRecord& record, std::string& error, bool* inserted) {
    error.clear();
    if (inserted) *inserted = false;
    if (!db_) { error = "database is not open"; return false; }
    if (!bounded_db_text(record.case_id, 128, false) ||
        !bounded_db_text(record.title, 256, false) ||
        !bounded_db_text(record.description, 2048) ||
        (record.status != "open" && record.status != "closed") ||
        record.created_at_ms <= 0 || record.updated_at_ms < record.created_at_ms) {
        error = "case fields are invalid or exceed their limits";
        return false;
    }
    const auto count = count_cases();
    if (count < 0) { error = "unable to count cases"; return false; }
    if (count >= 4096) { error = "case storage limit exceeded"; return false; }
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "INSERT OR IGNORE INTO cases(case_id,title,status,created_at_ms,updated_at_ms,description) "
        "VALUES(?1,?2,?3,?4,?5,?6)";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) {
        error = sqlite_error(db_); return false;
    }
    sqlite3_bind_text(statement, 1, record.case_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 2, record.title.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 3, record.status.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(statement, 4, record.created_at_ms);
    sqlite3_bind_int64(statement, 5, record.updated_at_ms);
    sqlite3_bind_text(statement, 6, record.description.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(statement) == SQLITE_DONE;
    if (!ok) error = sqlite_error(db_);
    else if (inserted) *inserted = sqlite3_changes(db_) == 1;
    sqlite3_finalize(statement);
    return ok;
}

bool InvestigationDatabase::set_case_status(const std::string& case_id, const std::string& status,
                                            std::int64_t updated_at_ms, std::string& error) {
    error.clear();
    if (!db_) { error = "database is not open"; return false; }
    if (!bounded_db_text(case_id, 128, false) ||
        (status != "open" && status != "closed") || updated_at_ms <= 0) {
        error = "case status update is invalid"; return false;
    }
    CaseRecord current;
    bool found = false;
    if (!find_case(case_id, current, found, error)) return false;
    if (!found) { error = "case not found"; return false; }
    if (updated_at_ms < current.created_at_ms) { error = "case status timestamp precedes case creation"; return false; }
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql = "UPDATE cases SET status=?1,updated_at_ms=?2 WHERE case_id=?3";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) {
        error = sqlite_error(db_); return false;
    }
    sqlite3_bind_text(statement, 1, status.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(statement, 2, updated_at_ms);
    sqlite3_bind_text(statement, 3, case_id.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(statement) == SQLITE_DONE;
    if (!ok) error = sqlite_error(db_);
    else if (sqlite3_changes(db_) != 1) { error = "case not found"; }
    sqlite3_finalize(statement);
    return ok && error.empty();
}

bool InvestigationDatabase::find_case(const std::string& case_id, CaseRecord& record,
                                      bool& found, std::string& error) const {
    error.clear();
    found = false;
    if (!db_) { error = "database is not open"; return false; }
    if (!bounded_db_text(case_id, 128, false)) { error = "case id is invalid"; return false; }
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "SELECT case_id,title,status,created_at_ms,updated_at_ms,description FROM cases WHERE case_id=?1 LIMIT 1";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) {
        error = sqlite_error(db_); return false;
    }
    sqlite3_bind_text(statement, 1, case_id.c_str(), -1, SQLITE_TRANSIENT);
    const int status = sqlite3_step(statement);
    if (status == SQLITE_ROW) {
        record.case_id = text_column(statement, 0);
        record.title = text_column(statement, 1);
        record.status = text_column(statement, 2);
        record.created_at_ms = sqlite3_column_int64(statement, 3);
        record.updated_at_ms = sqlite3_column_int64(statement, 4);
        record.description = text_column(statement, 5);
        found = true;
    } else if (status != SQLITE_DONE) {
        error = sqlite_error(db_);
    }
    sqlite3_finalize(statement);
    return error.empty();
}

std::vector<CaseRecord> InvestigationDatabase::list_cases(std::size_t limit, std::size_t offset) const {
    std::vector<CaseRecord> cases;
    if (!db_) return cases;
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "SELECT case_id,title,status,created_at_ms,updated_at_ms,description "
        "FROM cases ORDER BY updated_at_ms DESC,rowid DESC LIMIT ?1 OFFSET ?2";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) return cases;
    sqlite3_bind_int64(statement, 1, bounded_sql_limit(limit));
    sqlite3_bind_int64(statement, 2, bounded_sql_offset(offset));
    while (sqlite3_step(statement) == SQLITE_ROW) {
        CaseRecord record;
        record.case_id = text_column(statement, 0);
        record.title = text_column(statement, 1);
        record.status = text_column(statement, 2);
        record.created_at_ms = sqlite3_column_int64(statement, 3);
        record.updated_at_ms = sqlite3_column_int64(statement, 4);
        record.description = text_column(statement, 5);
        cases.push_back(std::move(record));
    }
    sqlite3_finalize(statement);
    return cases;
}

std::int64_t InvestigationDatabase::count_cases() const {
    if (!db_) return -1;
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM cases", -1, &statement, nullptr) != SQLITE_OK) return -1;
    std::int64_t count = -1;
    if (sqlite3_step(statement) == SQLITE_ROW) count = sqlite3_column_int64(statement, 0);
    sqlite3_finalize(statement);
    return count;
}


bool InvestigationDatabase::create_usb_baseline(const BaselineRecord& baseline,
                                                const std::vector<UsbDeviceRecord>& devices,
                                                std::string& error, const SecurityEvent* event,
                                                const std::string& expected_baseline_id) {
    error.clear();
    if (!db_ || !bounded_db_text(baseline.baseline_id, 128, false) ||
        !bounded_db_text(baseline.name, 256, false) || !bounded_db_text(baseline.source, 512, false) ||
        devices.size() > 2048) { error = "invalid USB baseline or device count"; return false; }
    for (const auto& d : devices) {
        if (!bounded_db_text(d.device_key, 256, false) || !bounded_db_text(d.path, 1024) ||
            !bounded_db_text(d.vendor_id, 32) || !bounded_db_text(d.product_id, 32) ||
            !bounded_db_text(d.manufacturer, 256) || !bounded_db_text(d.product, 256) ||
            !bounded_db_text(d.serial, 256) || !bounded_db_text(d.device_class, 64) ||
            !bounded_db_text(d.source, 512) || d.source != baseline.source) {
            error = "USB baseline source or device fields are invalid"; return false;
        }
    }
    if (!begin_transaction(error)) return false;
    struct Guard { InvestigationDatabase* db{nullptr}; bool active = true; ~Guard() { if (db && active) db->rollback_transaction(); } } guard{this};
    BaselineRecord latest; bool found = false;
    if (!latest_usb_baseline_for_source(baseline.source, latest, found, error)) return false;
    if ((found ? latest.baseline_id : std::string{}) != expected_baseline_id) {
        error = "USB baseline changed during review"; return false;
    }
    sqlite3_stmt* stmt = nullptr;
    const char* sql = "INSERT INTO usb_baselines(baseline_id,name,created_at_ms,source) VALUES(?1,?2,?3,?4)";
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) { error = sqlite_error(db_); return false; }
    sqlite3_bind_text(stmt, 1, baseline.baseline_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, baseline.name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 3, baseline.created_at_ms);
    sqlite3_bind_text(stmt, 4, baseline.source.c_str(), -1, SQLITE_TRANSIENT);
    int status = sqlite3_step(stmt);
    if (status != SQLITE_DONE) error = sqlite_error(db_);
    sqlite3_finalize(stmt);
    if (status != SQLITE_DONE) return false;
    sql = "INSERT INTO usb_baseline_devices VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)";
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) { error = sqlite_error(db_); return false; }
    for (const auto& d : devices) {
        sqlite3_bind_text(stmt, 1, baseline.baseline_id.c_str(), -1, SQLITE_TRANSIENT);
        const std::string* values[] = {&d.device_key,&d.path,&d.vendor_id,&d.product_id,&d.manufacturer,&d.product,&d.serial,&d.device_class};
        for (int i = 0; i < 8; ++i) sqlite3_bind_text(stmt, i + 2, values[i]->c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 10, d.first_seen_ms); sqlite3_bind_int64(stmt, 11, d.last_seen_ms);
        sqlite3_bind_text(stmt, 12, d.source.c_str(), -1, SQLITE_TRANSIENT);
        status = sqlite3_step(stmt);
        if (status != SQLITE_DONE) { error = sqlite_error(db_); break; }
        sqlite3_reset(stmt); sqlite3_clear_bindings(stmt);
    }
    sqlite3_finalize(stmt);
    if (status != SQLITE_DONE || (event && !insert_event(*event, error))) return false;
    if (!commit_transaction(error)) return false;
    guard.active = false;
    return true;
}

bool InvestigationDatabase::latest_usb_baseline_for_source(const std::string& source, BaselineRecord& baseline,
                                                            bool& found, std::string& error) const {
    baseline = {}; found = false; error.clear();
    if (!db_) { error = "database is not open"; return false; }
    if (!bounded_db_text(source, 512)) { error = "USB baseline source is invalid"; return false; }
    sqlite3_stmt* stmt = nullptr;
    const char* sql = "SELECT baseline_id,name,created_at_ms,source FROM usb_baselines WHERE source=?1 ORDER BY created_at_ms DESC,rowid DESC LIMIT 1";
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) { error = sqlite_error(db_); return false; }
    sqlite3_bind_text(stmt, 1, source.c_str(), -1, SQLITE_TRANSIENT);
    const int status = sqlite3_step(stmt);
    if (status == SQLITE_ROW) {
        found = true; baseline.baseline_id = text_column(stmt, 0); baseline.name = text_column(stmt, 1);
        baseline.created_at_ms = sqlite3_column_int64(stmt, 2); baseline.source = text_column(stmt, 3);
    } else if (status != SQLITE_DONE) error = sqlite_error(db_);
    sqlite3_finalize(stmt); return error.empty();
}

bool InvestigationDatabase::list_usb_baseline_devices(const std::string& baseline_id,
                                                        std::vector<UsbDeviceRecord>& devices, std::string& error) const {
    devices.clear(); error.clear();
    if (!db_) { error = "database is not open"; return false; }
    if (!bounded_db_text(baseline_id, 128, false)) { error = "USB baseline id is invalid"; return false; }
    sqlite3_stmt* stmt = nullptr;
    const char* sql = "SELECT device_key,path,vendor_id,product_id,manufacturer,product,serial,device_class,first_seen_ms,last_seen_ms,source FROM usb_baseline_devices WHERE baseline_id=?1 ORDER BY device_key";
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) { error = sqlite_error(db_); return false; }
    sqlite3_bind_text(stmt, 1, baseline_id.c_str(), -1, SQLITE_TRANSIENT);
    int status;
    while ((status = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (devices.size() >= 2048) {
            error = "USB baseline device count exceeds the supported limit";
            devices.clear();
            break;
        }
        UsbDeviceRecord d;
        d.device_key=text_column(stmt,0); d.path=text_column(stmt,1); d.vendor_id=text_column(stmt,2);
        d.product_id=text_column(stmt,3); d.manufacturer=text_column(stmt,4); d.product=text_column(stmt,5);
        d.serial=text_column(stmt,6); d.device_class=text_column(stmt,7);
        d.first_seen_ms=sqlite3_column_int64(stmt,8); d.last_seen_ms=sqlite3_column_int64(stmt,9); d.source=text_column(stmt,10);
        devices.push_back(std::move(d));
    }
    if (status != SQLITE_DONE && error.empty()) { error = sqlite_error(db_); devices.clear(); }
    sqlite3_finalize(stmt); return error.empty();
}

bool InvestigationDatabase::upsert_usb_device(const UsbDeviceRecord& device, std::string& error) {
    error.clear();
    if (!db_) {
        error = "database is not open";
        return false;
    }
    if (!bounded_db_text(device.device_key, 256, false) || !bounded_db_text(device.path, 1024) ||
        !bounded_db_text(device.vendor_id, 32) || !bounded_db_text(device.product_id, 32) ||
        !bounded_db_text(device.manufacturer, 256) || !bounded_db_text(device.product, 256) ||
        !bounded_db_text(device.serial, 256) || !bounded_db_text(device.device_class, 64) ||
        !bounded_db_text(device.source, 512)) {
        error = "USB device contains an empty, oversized, or NUL-terminated field";
        return false;
    }
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "INSERT INTO usb_devices(device_key,path,vendor_id,product_id,manufacturer,product,serial,device_class,first_seen_ms,last_seen_ms,source) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11) "
        "ON CONFLICT(device_key) DO UPDATE SET "
        "path=excluded.path, vendor_id=excluded.vendor_id, product_id=excluded.product_id, "
        "manufacturer=excluded.manufacturer, product=excluded.product, serial=excluded.serial, "
        "device_class=excluded.device_class, last_seen_ms=excluded.last_seen_ms, source=excluded.source";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) {
        error = sqlite_error(db_);
        return false;
    }
    sqlite3_bind_text(statement, 1, device.device_key.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 2, device.path.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 3, device.vendor_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 4, device.product_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 5, device.manufacturer.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 6, device.product.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 7, device.serial.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 8, device.device_class.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(statement, 9, device.first_seen_ms);
    sqlite3_bind_int64(statement, 10, device.last_seen_ms);
    sqlite3_bind_text(statement, 11, device.source.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(statement) == SQLITE_DONE;
    if (!ok) error = sqlite_error(db_);
    sqlite3_finalize(statement);
    return ok;
}

bool InvestigationDatabase::find_usb_device(const std::string& device_key, UsbDeviceRecord& device) const {
    bool found = false;
    std::string error;
    return find_usb_device_checked(device_key, device, found, error) && found;
}

bool InvestigationDatabase::find_usb_device_checked(const std::string& device_key, UsbDeviceRecord& device,
                                                    bool& found, std::string& error) const {
    device = UsbDeviceRecord{}; found = false; error.clear();
    if (!db_) { error = "database is not open"; return false; }
    if (!bounded_db_text(device_key, 256, false)) { error = "USB device key is invalid"; return false; }
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "SELECT device_key,path,vendor_id,product_id,manufacturer,product,serial,device_class,first_seen_ms,last_seen_ms,source FROM usb_devices WHERE device_key=?1";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) { error = sqlite_error(db_); return false; }
    sqlite3_bind_text(statement,1,device_key.c_str(),-1,SQLITE_TRANSIENT);
    const int status = sqlite3_step(statement);
    found = status == SQLITE_ROW;
    if (found) {
        device.device_key=text_column(statement,0); device.path=text_column(statement,1);
        device.vendor_id=text_column(statement,2); device.product_id=text_column(statement,3);
        device.manufacturer=text_column(statement,4); device.product=text_column(statement,5);
        device.serial=text_column(statement,6); device.device_class=text_column(statement,7);
        device.first_seen_ms=sqlite3_column_int64(statement,8); device.last_seen_ms=sqlite3_column_int64(statement,9);
        device.source=text_column(statement,10);
    }
    else if (status != SQLITE_DONE) error = sqlite_error(db_);
    sqlite3_finalize(statement);
    return error.empty();
}

std::vector<UsbDeviceRecord> InvestigationDatabase::list_usb_devices(std::size_t limit, std::size_t offset) const {
    std::vector<UsbDeviceRecord> devices;
    if (!db_) return devices;
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "SELECT device_key,path,vendor_id,product_id,manufacturer,product,serial,device_class,first_seen_ms,last_seen_ms,source "
        "FROM usb_devices ORDER BY last_seen_ms DESC,rowid DESC LIMIT ?1 OFFSET ?2";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) return devices;
    sqlite3_bind_int64(statement, 1, bounded_sql_limit(limit, 4096));
    sqlite3_bind_int64(statement, 2, bounded_sql_offset(offset));
    while (sqlite3_step(statement) == SQLITE_ROW) {
        UsbDeviceRecord device;
        device.device_key = text_column(statement, 0);
        device.path = text_column(statement, 1);
        device.vendor_id = text_column(statement, 2);
        device.product_id = text_column(statement, 3);
        device.manufacturer = text_column(statement, 4);
        device.product = text_column(statement, 5);
        device.serial = text_column(statement, 6);
        device.device_class = text_column(statement, 7);
        device.first_seen_ms = sqlite3_column_int64(statement, 8);
        device.last_seen_ms = sqlite3_column_int64(statement, 9);
        device.source = text_column(statement, 10);
        devices.push_back(std::move(device));
    }
    sqlite3_finalize(statement);
    return devices;
}

std::int64_t InvestigationDatabase::count_usb_devices() const {
    if (!db_) return -1;
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM usb_devices", -1, &statement, nullptr) != SQLITE_OK) return -1;
    std::int64_t count = -1;
    if (sqlite3_step(statement) == SQLITE_ROW) count = sqlite3_column_int64(statement, 0);
    sqlite3_finalize(statement);
    return count;
}


bool InvestigationDatabase::insert_evidence_manifest(const EvidenceManifestRecord& manifest, std::string& error) {
    error.clear();
    if (!db_) {
        error = "database is not open";
        return false;
    }
    if (!bounded_db_text(manifest.manifest_id, 128, false) ||
        !bounded_db_text(manifest.case_id, 128, false) || !bounded_db_text(manifest.export_path, 4096, false) ||
        !bounded_db_text(manifest.manifest_sha256, 128, false) ||
        !bounded_db_text(manifest.chain_hash, 128, false) || !bounded_db_text(manifest.source, 512) ||
        manifest.event_count < 0 || manifest.case_count < 0) {
        error = "evidence manifest contains invalid or oversized fields";
        return false;
    }
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "INSERT INTO evidence_manifests(manifest_id,case_id,created_at_ms,export_path,manifest_sha256,chain_hash,event_count,case_count,source) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) {
        error = sqlite_error(db_);
        return false;
    }
    sqlite3_bind_text(statement, 1, manifest.manifest_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 2, manifest.case_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(statement, 3, manifest.created_at_ms);
    sqlite3_bind_text(statement, 4, manifest.export_path.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 5, manifest.manifest_sha256.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 6, manifest.chain_hash.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(statement, 7, manifest.event_count);
    sqlite3_bind_int64(statement, 8, manifest.case_count);
    sqlite3_bind_text(statement, 9, manifest.source.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(statement) == SQLITE_DONE;
    if (!ok) error = sqlite_error(db_);
    sqlite3_finalize(statement);
    return ok;
}

std::vector<EvidenceManifestRecord> InvestigationDatabase::list_evidence_manifests(std::size_t limit) const {
    std::vector<EvidenceManifestRecord> manifests;
    if (!db_) return manifests;
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "SELECT manifest_id,case_id,created_at_ms,export_path,manifest_sha256,chain_hash,event_count,case_count,source "
        "FROM evidence_manifests ORDER BY created_at_ms DESC LIMIT ?1";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) return manifests;
    sqlite3_bind_int64(statement, 1, bounded_sql_limit(limit));
    while (sqlite3_step(statement) == SQLITE_ROW) {
        EvidenceManifestRecord manifest;
        manifest.manifest_id = text_column(statement, 0);
        manifest.case_id = text_column(statement, 1);
        manifest.created_at_ms = sqlite3_column_int64(statement, 2);
        manifest.export_path = text_column(statement, 3);
        manifest.manifest_sha256 = text_column(statement, 4);
        manifest.chain_hash = text_column(statement, 5);
        manifest.event_count = sqlite3_column_int64(statement, 6);
        manifest.case_count = sqlite3_column_int64(statement, 7);
        manifest.source = text_column(statement, 8);
        manifests.push_back(std::move(manifest));
    }
    sqlite3_finalize(statement);
    return manifests;
}

std::int64_t InvestigationDatabase::count_evidence_manifests() const {
    if (!db_) return -1;
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM evidence_manifests", -1, &statement, nullptr) != SQLITE_OK) return -1;
    std::int64_t count = -1;
    if (sqlite3_step(statement) == SQLITE_ROW) count = sqlite3_column_int64(statement, 0);
    sqlite3_finalize(statement);
    return count;
}


bool InvestigationDatabase::upsert_advisory(const AdvisoryRecord& advisory, std::string& error) {
    error.clear();
    if (!db_) {
        error = "database is not open";
        return false;
    }
    if (!bounded_db_text(advisory.advisory_id, 128, false) ||
        !bounded_db_text(advisory.title, 512, false) || !bounded_db_text(advisory.severity, 32) ||
        !bounded_db_text(advisory.product, 256) || !bounded_db_text(advisory.version_hint, 256) ||
        !bounded_db_text(advisory.published_at, 64) || !bounded_db_text(advisory.retrieved_at, 64) ||
        !bounded_db_text(advisory.source, 512) || !bounded_db_text(advisory.summary, 8192) ||
        !bounded_db_text(advisory.reference, 2048)) {
        error = "advisory contains an empty, oversized, or NUL-terminated field";
        return false;
    }

    bool exists = false;
    sqlite3_stmt* exists_statement = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT 1 FROM advisories WHERE advisory_id=?1", -1, &exists_statement, nullptr) != SQLITE_OK) {
        error = sqlite_error(db_);
        return false;
    }
    sqlite3_bind_text(exists_statement, 1, advisory.advisory_id.c_str(), -1, SQLITE_TRANSIENT);
    exists = sqlite3_step(exists_statement) == SQLITE_ROW;
    sqlite3_finalize(exists_statement);

    sqlite3_stmt* statement = nullptr;
    constexpr const char* insert_sql =
        "INSERT INTO advisories(advisory_id,title,severity,product,version_hint,published_at,retrieved_at,source,summary,reference) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)";
    constexpr const char* update_sql =
        "UPDATE advisories SET title=?2,severity=?3,product=?4,version_hint=?5,published_at=?6,retrieved_at=?7,source=?8,summary=?9,reference=?10 "
        "WHERE advisory_id=?1";
    if (sqlite3_prepare_v2(db_, exists ? update_sql : insert_sql, -1, &statement, nullptr) != SQLITE_OK) {
        error = sqlite_error(db_);
        return false;
    }
    sqlite3_bind_text(statement, 1, advisory.advisory_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 2, advisory.title.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 3, advisory.severity.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 4, advisory.product.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 5, advisory.version_hint.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 6, advisory.published_at.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 7, advisory.retrieved_at.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 8, advisory.source.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 9, advisory.summary.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 10, advisory.reference.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(statement) == SQLITE_DONE;
    if (!ok) error = sqlite_error(db_);
    sqlite3_finalize(statement);
    return ok;
}

std::vector<AdvisoryRecord> InvestigationDatabase::list_advisories(std::size_t limit, std::size_t offset) const {
    std::vector<AdvisoryRecord> advisories;
    if (!db_) return advisories;
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "SELECT advisory_id,title,severity,product,version_hint,published_at,retrieved_at,source,summary,reference "
        "FROM advisories ORDER BY advisory_id LIMIT ?1 OFFSET ?2";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) return advisories;
    sqlite3_bind_int64(statement, 1, bounded_sql_limit(limit));
    sqlite3_bind_int64(statement, 2, bounded_sql_offset(offset));
    while (sqlite3_step(statement) == SQLITE_ROW) {
        AdvisoryRecord advisory;
        advisory.advisory_id = text_column(statement, 0);
        advisory.title = text_column(statement, 1);
        advisory.severity = text_column(statement, 2);
        advisory.product = text_column(statement, 3);
        advisory.version_hint = text_column(statement, 4);
        advisory.published_at = text_column(statement, 5);
        advisory.retrieved_at = text_column(statement, 6);
        advisory.source = text_column(statement, 7);
        advisory.summary = text_column(statement, 8);
        advisory.reference = text_column(statement, 9);
        advisories.push_back(std::move(advisory));
    }
    sqlite3_finalize(statement);
    return advisories;
}

bool InvestigationDatabase::insert_advisory_correlation(const AdvisoryCorrelationRecord& correlation, std::string& error, bool* inserted) {
    error.clear();
    if (inserted) *inserted = false;
    if (!db_) { error = "database is not open"; return false; }
    if (!bounded_db_text(correlation.correlation_id, 128, false) ||
        !bounded_db_text(correlation.advisory_id, 128, false) ||
        !bounded_db_text(correlation.asset_type, 64, false) ||
        !bounded_db_text(correlation.asset_key, 512, false) ||
        !bounded_db_text(correlation.matched_field, 64, false) ||
        !bounded_db_text(correlation.source, 512)) {
        error = "advisory correlation contains an empty, oversized, or NUL-terminated field";
        return false;
    }
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "INSERT INTO advisory_correlations(correlation_id,advisory_id,asset_type,asset_key,matched_field,created_at_ms,source) VALUES(?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(advisory_id,asset_type,asset_key) DO NOTHING";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) { error = sqlite_error(db_); return false; }
    sqlite3_bind_text(statement,1,correlation.correlation_id.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_text(statement,2,correlation.advisory_id.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_text(statement,3,correlation.asset_type.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_text(statement,4,correlation.asset_key.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_text(statement,5,correlation.matched_field.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_int64(statement,6,correlation.created_at_ms);
    sqlite3_bind_text(statement,7,correlation.source.c_str(),-1,SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(statement) == SQLITE_DONE;
    if (!ok) error = sqlite_error(db_);
    else if (inserted) *inserted = sqlite3_changes(db_) > 0;
    sqlite3_finalize(statement);
    return ok;
}

std::vector<AdvisoryCorrelationRecord> InvestigationDatabase::list_advisory_correlations(std::size_t limit, std::size_t offset) const {
    std::vector<AdvisoryCorrelationRecord> correlations;
    if (!db_) return correlations;
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "SELECT correlation_id,advisory_id,asset_type,asset_key,matched_field,created_at_ms,source FROM advisory_correlations ORDER BY created_at_ms DESC,rowid DESC LIMIT ?1 OFFSET ?2";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) return correlations;
    sqlite3_bind_int64(statement,1,bounded_sql_limit(limit));
    sqlite3_bind_int64(statement,2,bounded_sql_offset(offset));
    while (sqlite3_step(statement) == SQLITE_ROW) {
        AdvisoryCorrelationRecord correlation;
        correlation.correlation_id=text_column(statement,0); correlation.advisory_id=text_column(statement,1);
        correlation.asset_type=text_column(statement,2); correlation.asset_key=text_column(statement,3);
        correlation.matched_field=text_column(statement,4); correlation.created_at_ms=sqlite3_column_int64(statement,5);
        correlation.source=text_column(statement,6); correlations.push_back(std::move(correlation));
    }
    sqlite3_finalize(statement);
    return correlations;
}

std::int64_t InvestigationDatabase::count_advisory_correlations() const {
    if (!db_) return -1;
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM advisory_correlations", -1, &statement, nullptr) != SQLITE_OK) return -1;
    std::int64_t count = -1;
    if (sqlite3_step(statement) == SQLITE_ROW) count = sqlite3_column_int64(statement, 0);
    sqlite3_finalize(statement);
    return count;
}

std::vector<AdvisoryRecord> InvestigationDatabase::search_advisories(const std::string& query, std::size_t limit) const {
    std::vector<AdvisoryRecord> advisories;
    if (!db_ || !bounded_db_text(query, 512)) return advisories;

    std::string trimmed = query;
    const auto first = trimmed.find_first_not_of(" \t\r\n");
    const auto last = trimmed.find_last_not_of(" \t\r\n");
    if (first == std::string::npos) return advisories;
    trimmed = trimmed.substr(first, last - first + 1);

    const bool use_fts = table_exists(db_, "advisories_fts");
    std::string fts_query;
    if (use_fts) {
        bool quote_open = false;
        for (const unsigned char ch : trimmed) {
            if (std::isalnum(ch) || ch == '_' || ch == '-' || ch == ':') {
                if (!quote_open) {
                    if (!fts_query.empty()) fts_query += " OR ";
                    fts_query += '"';
                    quote_open = true;
                }
                fts_query += static_cast<char>(ch);
            }
            else if (quote_open) {
                fts_query += '"';
                quote_open = false;
            }
        }
        if (quote_open) fts_query += '"';
        if (fts_query.empty()) return advisories;
    }

    sqlite3_stmt* statement = nullptr;
    constexpr const char* fts_sql =
        "SELECT a.advisory_id,a.title,a.severity,a.product,a.version_hint,a.published_at,a.retrieved_at,a.source,a.summary,a.reference "
        "FROM advisories a JOIN advisories_fts f ON a.rowid=f.rowid WHERE advisories_fts MATCH ?1 ORDER BY rank LIMIT ?2";
    constexpr const char* fallback_sql =
        "SELECT a.advisory_id,a.title,a.severity,a.product,a.version_hint,a.published_at,a.retrieved_at,a.source,a.summary,a.reference "
        "FROM advisories a JOIN advisories_search s ON a.advisory_id=s.advisory_id "
        "WHERE instr(s.search_text, lower(?1)) > 0 ORDER BY a.advisory_id LIMIT ?2";
    const char* sql = use_fts ? fts_sql : fallback_sql;
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) return advisories;
    sqlite3_bind_text(statement,1,(use_fts ? fts_query : trimmed).c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_int64(statement,2,bounded_sql_limit(limit));
    while (sqlite3_step(statement) == SQLITE_ROW) {
        AdvisoryRecord advisory;
        advisory.advisory_id = text_column(statement, 0);
        advisory.title = text_column(statement, 1);
        advisory.severity = text_column(statement, 2);
        advisory.product = text_column(statement, 3);
        advisory.version_hint = text_column(statement, 4);
        advisory.published_at = text_column(statement, 5);
        advisory.retrieved_at = text_column(statement, 6);
        advisory.source = text_column(statement, 7);
        advisory.summary = text_column(statement, 8);
        advisory.reference = text_column(statement, 9);
        advisories.push_back(std::move(advisory));
    }
    sqlite3_finalize(statement);
    return advisories;
}

std::int64_t InvestigationDatabase::count_advisories() const {
    if (!db_) return -1;
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM advisories", -1, &statement, nullptr) != SQLITE_OK) return -1;
    std::int64_t count = -1;
    if (sqlite3_step(statement) == SQLITE_ROW) count = sqlite3_column_int64(statement, 0);
    sqlite3_finalize(statement);
    return count;
}


bool InvestigationDatabase::insert_evidence_item(const EvidenceItemRecord& item, std::string& error, bool* inserted) {
    error.clear();
    if (inserted) *inserted = false;
    if (!db_) {
        error = "database is not open";
        return false;
    }
    if (!bounded_db_text(item.evidence_id, 128, false) || !bounded_db_text(item.case_id, 128, false) ||
        !bounded_db_text(item.kind, 64, false) || !bounded_db_text(item.title, 512, false) ||
        !bounded_db_text(item.path, 4096, false) || !bounded_db_text(item.sha256, 128, false) ||
        item.size_bytes < 0 || !bounded_db_text(item.source, 512) ||
        !bounded_db_text(item.metadata_json, 32768)) {
        error = "evidence record contains an invalid size or empty, oversized, or NUL-terminated field";
        return false;
    }
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "INSERT OR IGNORE INTO evidence_items(evidence_id,case_id,kind,title,path,sha256,size_bytes,created_at_ms,source,metadata_json) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) {
        error = sqlite_error(db_);
        return false;
    }
    sqlite3_bind_text(statement, 1, item.evidence_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 2, item.case_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 3, item.kind.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 4, item.title.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 5, item.path.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 6, item.sha256.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(statement, 7, item.size_bytes);
    sqlite3_bind_int64(statement, 8, item.created_at_ms);
    sqlite3_bind_text(statement, 9, item.source.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 10, item.metadata_json.empty() ? "{}" : item.metadata_json.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(statement) == SQLITE_DONE;
    if (ok && inserted) *inserted = sqlite3_changes(db_) > 0;
    if (!ok) error = sqlite_error(db_);
    sqlite3_finalize(statement);
    return ok;
}

bool InvestigationDatabase::find_evidence_item(const std::string& evidence_id,
                                                EvidenceItemRecord& item, bool& found,
                                                std::string& error) const {
    item = EvidenceItemRecord{};
    found = false;
    error.clear();
    if (!db_) { error = "database is not open"; return false; }
    if (!bounded_db_text(evidence_id, 128, false)) { error = "evidence id is invalid"; return false; }
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "SELECT evidence_id,case_id,kind,title,path,sha256,size_bytes,created_at_ms,source,metadata_json "
        "FROM evidence_items WHERE evidence_id=?1 LIMIT 1";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) {
        error = sqlite_error(db_);
        return false;
    }
    sqlite3_bind_text(statement, 1, evidence_id.c_str(), -1, SQLITE_TRANSIENT);
    const int status = sqlite3_step(statement);
    if (status == SQLITE_ROW) {
        found = true;
        item.evidence_id = text_column(statement, 0);
        item.case_id = text_column(statement, 1);
        item.kind = text_column(statement, 2);
        item.title = text_column(statement, 3);
        item.path = text_column(statement, 4);
        item.sha256 = text_column(statement, 5);
        item.size_bytes = sqlite3_column_int64(statement, 6);
        item.created_at_ms = sqlite3_column_int64(statement, 7);
        item.source = text_column(statement, 8);
        item.metadata_json = text_column(statement, 9);
    } else if (status != SQLITE_DONE) error = sqlite_error(db_);
    sqlite3_finalize(statement);
    return error.empty();
}

bool InvestigationDatabase::set_evidence_item_export_path(const std::string& evidence_id,
                                                            const std::string& bundle_relative_path,
                                                            std::string& error) {
    error.clear();
    if (!db_) { error = "database is not open"; return false; }
    if (!bounded_db_text(evidence_id, 128, false) || !bounded_db_text(bundle_relative_path, 1024, false) ||
        bundle_relative_path.rfind("evidence/", 0) != 0 || bundle_relative_path.find("//") != std::string::npos) {
        error = "invalid bundle-relative evidence path";
        return false;
    }
    std::size_t component_start = 0;
    while (component_start < bundle_relative_path.size()) {
        const auto component_end = bundle_relative_path.find('/', component_start);
        const auto component = bundle_relative_path.substr(component_start,
            component_end == std::string::npos ? std::string::npos : component_end - component_start);
        if (component.empty() || component == "." || component == ".." ||
            !std::all_of(component.begin(), component.end(), [](unsigned char ch) {
                return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                       (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-';
            })) {
            error = "invalid bundle-relative evidence path";
            return false;
        }
        if (component_end == std::string::npos) break;
        component_start = component_end + 1;
    }
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql = "UPDATE evidence_items SET path=?1 WHERE evidence_id=?2";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) {
        error = sqlite_error(db_);
        return false;
    }
    sqlite3_bind_text(statement, 1, bundle_relative_path.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 2, evidence_id.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(statement) == SQLITE_DONE && sqlite3_changes(db_) == 1;
    if (!ok) error = sqlite3_errcode(db_) == SQLITE_OK ? "evidence item for export path was not found" : sqlite_error(db_);
    sqlite3_finalize(statement);
    return ok;
}

std::vector<EvidenceItemRecord> InvestigationDatabase::list_evidence_items(std::size_t limit, std::size_t offset) const {
    std::vector<EvidenceItemRecord> items;
    if (!db_) return items;
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "SELECT evidence_id,case_id,kind,title,path,sha256,size_bytes,created_at_ms,source,metadata_json "
        "FROM evidence_items ORDER BY created_at_ms DESC,rowid DESC LIMIT ?1 OFFSET ?2";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) return items;
    sqlite3_bind_int64(statement, 1, bounded_sql_limit(limit));
    sqlite3_bind_int64(statement, 2, bounded_sql_offset(offset));
    while (sqlite3_step(statement) == SQLITE_ROW) {
        EvidenceItemRecord item;
        item.evidence_id = text_column(statement, 0);
        item.case_id = text_column(statement, 1);
        item.kind = text_column(statement, 2);
        item.title = text_column(statement, 3);
        item.path = text_column(statement, 4);
        item.sha256 = text_column(statement, 5);
        item.size_bytes = sqlite3_column_int64(statement, 6);
        item.created_at_ms = sqlite3_column_int64(statement, 7);
        item.source = text_column(statement, 8);
        item.metadata_json = text_column(statement, 9);
        items.push_back(std::move(item));
    }
    sqlite3_finalize(statement);
    return items;
}

std::int64_t InvestigationDatabase::count_evidence_items() const {
    if (!db_) return -1;
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM evidence_items", -1, &statement, nullptr) != SQLITE_OK) return -1;
    std::int64_t count = -1;
    if (sqlite3_step(statement) == SQLITE_ROW) count = sqlite3_column_int64(statement, 0);
    sqlite3_finalize(statement);
    return count;
}


bool InvestigationDatabase::upsert_file_anchor(const FileAnchorRecord& anchor, std::string& error) {
    error.clear();
    if (!db_) { error = "database is not open"; return false; }
    if (!bounded_db_text(anchor.anchor_id, 128, false) || !bounded_db_text(anchor.path, 4096, false) ||
        !bounded_db_text(anchor.sha256, 128, false) || !bounded_db_text(anchor.status, 64, false) ||
        !bounded_db_text(anchor.source, 512) || anchor.size_bytes < 0) {
        error = "file anchor contains invalid or oversized fields";
        return false;
    }
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "INSERT INTO file_anchors(anchor_id,path,sha256,size_bytes,first_seen_ms,last_seen_ms,status,source) VALUES(?1,?2,?3,?4,?5,?6,?7,?8) "
        "ON CONFLICT(path) DO UPDATE SET last_seen_ms=excluded.last_seen_ms,status=excluded.status,source=excluded.source";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) { error = sqlite_error(db_); return false; }
    sqlite3_bind_text(statement,1,anchor.anchor_id.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_text(statement,2,anchor.path.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_text(statement,3,anchor.sha256.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_int64(statement,4,anchor.size_bytes);
    sqlite3_bind_int64(statement,5,anchor.first_seen_ms);
    sqlite3_bind_int64(statement,6,anchor.last_seen_ms);
    sqlite3_bind_text(statement,7,anchor.status.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_text(statement,8,anchor.source.c_str(),-1,SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(statement) == SQLITE_DONE;
    if (!ok) error = sqlite_error(db_);
    sqlite3_finalize(statement);
    return ok;
}

bool InvestigationDatabase::find_file_anchor(const std::string& path, FileAnchorRecord& anchor) const {
    bool found = false;
    std::string error;
    return find_file_anchor_checked(path, anchor, found, error) && found;
}

bool InvestigationDatabase::find_file_anchor_checked(const std::string& path, FileAnchorRecord& anchor,
                                                       bool& found, std::string& error) const {
    anchor = FileAnchorRecord{}; found = false; error.clear();
    if (!db_) { error = "database is not open"; return false; }
    if (!bounded_db_text(path, 4096, false)) { error = "file anchor path is invalid"; return false; }
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "SELECT anchor_id,path,sha256,size_bytes,first_seen_ms,last_seen_ms,status,source FROM file_anchors WHERE path=?1";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) { error = sqlite_error(db_); return false; }
    sqlite3_bind_text(statement,1,path.c_str(),-1,SQLITE_TRANSIENT);
    const int status = sqlite3_step(statement);
    found = status == SQLITE_ROW;
    if (found) {
        anchor.anchor_id=text_column(statement,0); anchor.path=text_column(statement,1);
        anchor.sha256=text_column(statement,2); anchor.size_bytes=sqlite3_column_int64(statement,3);
        anchor.first_seen_ms=sqlite3_column_int64(statement,4); anchor.last_seen_ms=sqlite3_column_int64(statement,5);
        anchor.status=text_column(statement,6); anchor.source=text_column(statement,7);
    }
    else if (status != SQLITE_DONE) error = sqlite_error(db_);
    sqlite3_finalize(statement);
    return error.empty();
}

std::vector<FileAnchorRecord> InvestigationDatabase::list_file_anchors(std::size_t limit, std::size_t offset) const {
    std::vector<FileAnchorRecord> anchors;
    if (!db_) return anchors;
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "SELECT anchor_id,path,sha256,size_bytes,first_seen_ms,last_seen_ms,status,source FROM file_anchors ORDER BY last_seen_ms DESC,rowid LIMIT ?1 OFFSET ?2";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) return anchors;
    sqlite3_bind_int64(statement,1,bounded_sql_limit(limit));
    sqlite3_bind_int64(statement,2,bounded_sql_offset(offset));
    while (sqlite3_step(statement) == SQLITE_ROW) {
        FileAnchorRecord anchor;
        anchor.anchor_id=text_column(statement,0); anchor.path=text_column(statement,1);
        anchor.sha256=text_column(statement,2); anchor.size_bytes=sqlite3_column_int64(statement,3);
        anchor.first_seen_ms=sqlite3_column_int64(statement,4); anchor.last_seen_ms=sqlite3_column_int64(statement,5);
        anchor.status=text_column(statement,6); anchor.source=text_column(statement,7);
        anchors.push_back(std::move(anchor));
    }
    sqlite3_finalize(statement);
    return anchors;
}

bool InvestigationDatabase::set_file_anchor_export_identity(const std::string& anchor_id,
                                                               const std::string& export_id,
                                                               const std::string& export_path,
                                                               std::string& error) {
    error.clear();
    if (!db_) { error = "database is not open"; return false; }
    if (!bounded_db_text(anchor_id, 128, false) || !bounded_db_text(export_id, 128, false) ||
        !bounded_db_text(export_path, 256, false) || export_path.rfind("local-anchor/", 0) != 0 ||
        export_path != "local-anchor/" + export_id || export_id.rfind("export-anchor-", 0) != 0 ||
        export_id.size() != std::string("export-anchor-").size() + 64 ||
        !std::all_of(export_id.begin() + static_cast<std::ptrdiff_t>(std::string("export-anchor-").size()),
                     export_id.end(), [](unsigned char ch) {
                         return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
                     })) {
        error = "invalid portable file-anchor identity";
        return false;
    }
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql = "UPDATE file_anchors SET anchor_id=?1,path=?2 WHERE anchor_id=?3";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) { error = sqlite_error(db_); return false; }
    sqlite3_bind_text(statement, 1, export_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 2, export_path.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 3, anchor_id.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(statement) == SQLITE_DONE && sqlite3_changes(db_) == 1;
    if (!ok) error = sqlite3_errcode(db_) == SQLITE_OK ? "file anchor for export identity was not found" : sqlite_error(db_);
    sqlite3_finalize(statement);
    return ok;
}

bool InvestigationDatabase::set_security_event_export_fields(const std::string& event_id,
                                                                const std::string& summary,
                                                                const std::string& details_json,
                                                                const std::string& correlation_id,
                                                                std::string& error) {
    error.clear();
    if (!db_) { error = "database is not open"; return false; }
    if (!bounded_db_text(event_id, 128, false) || !bounded_db_text(summary, 4096) ||
        !bounded_db_text(details_json, 65536) || !bounded_db_text(correlation_id, 256)) {
        error = "invalid portable event metadata";
        return false;
    }
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql = "UPDATE events SET summary=?1,details_json=?2,correlation_id=?3 WHERE event_id=?4";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) { error = sqlite_error(db_); return false; }
    sqlite3_bind_text(statement, 1, summary.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 2, details_json.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 3, correlation_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 4, event_id.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(statement) == SQLITE_DONE && sqlite3_changes(db_) == 1;
    if (!ok) error = sqlite3_errcode(db_) == SQLITE_OK ? "event for export metadata rewrite was not found" : sqlite_error(db_);
    sqlite3_finalize(statement);
    return ok;
}

bool InvestigationDatabase::enable_secure_delete_for_export(std::string& error) {
    error.clear();
    if (!db_) { error = "database is not open"; return false; }
    return exec("PRAGMA secure_delete=ON;", error);
}

bool InvestigationDatabase::anonymize_evidence_manifest_paths_for_export(std::string& error) {
    error.clear();
    if (!db_) { error = "database is not open"; return false; }
    // This method is called only on the private export snapshot. Keep the live
    // store's local paths unchanged while removing host-specific paths from a
    // bundle that may be copied elsewhere.
    return exec("UPDATE evidence_manifests "
                "SET export_path='local-export/' || lower(hex(randomblob(16)))", error);
}

std::int64_t InvestigationDatabase::count_file_anchors() const {
    if (!db_) return -1;
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM file_anchors", -1, &statement, nullptr) != SQLITE_OK) return -1;
    std::int64_t count = -1;
    if (sqlite3_step(statement) == SQLITE_ROW) count = sqlite3_column_int64(statement, 0);
    sqlite3_finalize(statement);
    return count;
}

bool InvestigationDatabase::insert_case_note(const CaseNoteRecord& note, std::string& error, bool* inserted) {
    error.clear();
    if (inserted) *inserted = false;
    if (!db_) { error = "database is not open"; return false; }
    if (!bounded_db_text(note.note_id, 128, false) || !bounded_db_text(note.case_id, 128, false) ||
        !bounded_db_text(note.event_id, 128) || !bounded_db_text(note.note, 8192, false) ||
        !bounded_db_text(note.source, 128)) {
        error = "case note fields are empty, oversized, or contain a NUL byte";
        return false;
    }
    CaseRecord target_case;
    bool case_found = false;
    if (!find_case(note.case_id, target_case, case_found, error)) return false;
    if (!case_found) { error = "case note references an unknown case"; return false; }
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "INSERT OR IGNORE INTO case_notes(note_id,case_id,event_id,note,created_at_ms,source) VALUES(?1,?2,?3,?4,?5,?6)";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) { error = sqlite_error(db_); return false; }
    sqlite3_bind_text(statement,1,note.note_id.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_text(statement,2,note.case_id.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_text(statement,3,note.event_id.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_text(statement,4,note.note.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_int64(statement,5,note.created_at_ms);
    sqlite3_bind_text(statement,6,note.source.c_str(),-1,SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(statement) == SQLITE_DONE;
    if (!ok) error = sqlite_error(db_);
    else if (inserted) *inserted = sqlite3_changes(db_) > 0;
    sqlite3_finalize(statement);
    return ok;
}

std::vector<CaseNoteRecord> InvestigationDatabase::list_case_notes(const std::string& case_id, std::size_t limit, std::size_t offset) const {
    std::vector<CaseNoteRecord> notes;
    if (!db_ || !bounded_db_text(case_id, 128, false)) return notes;
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "SELECT note_id,case_id,event_id,note,created_at_ms,source FROM case_notes WHERE case_id=?1 ORDER BY created_at_ms DESC,rowid DESC LIMIT ?2 OFFSET ?3";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) return notes;
    sqlite3_bind_text(statement,1,case_id.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_int64(statement,2,bounded_sql_limit(limit));
    sqlite3_bind_int64(statement,3,bounded_sql_offset(offset));
    while (sqlite3_step(statement) == SQLITE_ROW) {
        CaseNoteRecord note;
        note.note_id=text_column(statement,0); note.case_id=text_column(statement,1);
        note.event_id=text_column(statement,2); note.note=text_column(statement,3);
        note.created_at_ms=sqlite3_column_int64(statement,4); note.source=text_column(statement,5);
        notes.push_back(std::move(note));
    }
    sqlite3_finalize(statement);
    return notes;
}

std::int64_t InvestigationDatabase::count_case_notes(const std::string& case_id) const {
    if (!db_ || !bounded_db_text(case_id, 128, false)) return -1;
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql = "SELECT COUNT(*) FROM case_notes WHERE case_id=?1";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) return -1;
    sqlite3_bind_text(statement,1,case_id.c_str(),-1,SQLITE_TRANSIENT);
    std::int64_t count = -1;
    if (sqlite3_step(statement) == SQLITE_ROW) count = sqlite3_column_int64(statement, 0);
    sqlite3_finalize(statement);
    return count;
}

bool InvestigationDatabase::insert_packet_annotation(const PacketAnnotationRecord& annotation, std::string& error, bool* inserted) {
    error.clear();
    if (inserted) *inserted = false;
    if (!db_) { error = "database is not open"; return false; }
    if (!bounded_db_text(annotation.annotation_id, 128, false) ||
        !bounded_db_text(annotation.capture_id, 128, false) || annotation.packet_index < 0 ||
        !bounded_db_text(annotation.note, 4096, false) || !bounded_db_text(annotation.source, 512)) {
        error = "packet annotation contains invalid or oversized fields";
        return false;
    }
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "INSERT OR IGNORE INTO packet_annotations(annotation_id,capture_id,packet_index,note,created_at_ms,source) VALUES(?1,?2,?3,?4,?5,?6)";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) { error = sqlite_error(db_); return false; }
    sqlite3_bind_text(statement,1,annotation.annotation_id.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_text(statement,2,annotation.capture_id.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_int64(statement,3,annotation.packet_index);
    sqlite3_bind_text(statement,4,annotation.note.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_int64(statement,5,annotation.created_at_ms);
    sqlite3_bind_text(statement,6,annotation.source.c_str(),-1,SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(statement) == SQLITE_DONE;
    if (!ok) error = sqlite_error(db_);
    else if (inserted) *inserted = sqlite3_changes(db_) > 0;
    sqlite3_finalize(statement);
    return ok;
}

std::vector<PacketAnnotationRecord> InvestigationDatabase::list_packet_annotations(const std::string& capture_id, std::size_t limit) const {
    std::vector<PacketAnnotationRecord> annotations;
    if (!db_ || !bounded_db_text(capture_id, 128, false)) return annotations;
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "SELECT annotation_id,capture_id,packet_index,note,created_at_ms,source FROM packet_annotations WHERE capture_id=?1 ORDER BY packet_index ASC LIMIT ?2";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) return annotations;
    sqlite3_bind_text(statement,1,capture_id.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_int64(statement,2,bounded_sql_limit(limit));
    while (sqlite3_step(statement) == SQLITE_ROW) {
        PacketAnnotationRecord annotation;
        annotation.annotation_id=text_column(statement,0); annotation.capture_id=text_column(statement,1);
        annotation.packet_index=sqlite3_column_int64(statement,2); annotation.note=text_column(statement,3);
        annotation.created_at_ms=sqlite3_column_int64(statement,4); annotation.source=text_column(statement,5);
        annotations.push_back(std::move(annotation));
    }
    sqlite3_finalize(statement);
    return annotations;
}

std::int64_t InvestigationDatabase::count_packet_annotations(const std::string& capture_id) const {
    if (!db_ || !bounded_db_text(capture_id, 128, false)) return -1;
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql = "SELECT COUNT(*) FROM packet_annotations WHERE capture_id=?1";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) return -1;
    sqlite3_bind_text(statement,1,capture_id.c_str(),-1,SQLITE_TRANSIENT);
    std::int64_t count = -1;
    if (sqlite3_step(statement) == SQLITE_ROW) count = sqlite3_column_int64(statement, 0);
    sqlite3_finalize(statement);
    return count;
}

bool InvestigationDatabase::insert_playbook_run(const PlaybookRunRecord& run, std::string& error) {
    error.clear();
    if (!db_) { error = "database is not open"; return false; }
    if (!bounded_db_text(run.run_id, 128, false) || !bounded_db_text(run.playbook_id, 128, false) ||
        !bounded_db_text(run.status, 64, false) || run.steps_total < 0 || run.steps_passed < 0 ||
        run.steps_total > 256 || run.steps_passed > run.steps_total) {
        error = "playbook run contains invalid or oversized fields";
        return false;
    }
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "INSERT INTO playbook_runs(run_id,playbook_id,started_at_ms,finished_at_ms,steps_total,steps_passed,status) VALUES(?1,?2,?3,?4,?5,?6,?7)";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) { error = sqlite_error(db_); return false; }
    sqlite3_bind_text(statement,1,run.run_id.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_text(statement,2,run.playbook_id.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_int64(statement,3,run.started_at_ms);
    sqlite3_bind_int64(statement,4,run.finished_at_ms);
    sqlite3_bind_int64(statement,5,run.steps_total);
    sqlite3_bind_int64(statement,6,run.steps_passed);
    sqlite3_bind_text(statement,7,run.status.c_str(),-1,SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(statement) == SQLITE_DONE;
    if (!ok) error = sqlite_error(db_);
    sqlite3_finalize(statement);
    return ok;
}

bool InvestigationDatabase::insert_playbook_step(const PlaybookStepRecord& step, std::string& error) {
    error.clear();
    if (!db_) { error = "database is not open"; return false; }
    if (!bounded_db_text(step.run_id, 128, false) || step.ordinal < 0 || step.ordinal >= 256 ||
        !bounded_db_text(step.step_id, 128, false) || !bounded_db_text(step.title, 256, false) ||
        !bounded_db_text(step.message, 4096)) {
        error = "playbook step contains invalid or oversized fields";
        return false;
    }
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql = "INSERT INTO playbook_steps(run_id,ordinal,step_id,title,passed,message) VALUES(?1,?2,?3,?4,?5,?6)";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) { error = sqlite_error(db_); return false; }
    sqlite3_bind_text(statement, 1, step.run_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(statement, 2, step.ordinal);
    sqlite3_bind_text(statement, 3, step.step_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 4, step.title.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(statement, 5, step.passed ? 1 : 0);
    sqlite3_bind_text(statement, 6, step.message.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(statement) == SQLITE_DONE;
    if (!ok) error = sqlite_error(db_);
    sqlite3_finalize(statement); return ok;
}

bool InvestigationDatabase::list_playbook_steps(const std::string& run_id, std::vector<PlaybookStepRecord>& steps, std::string& error) const {
    steps.clear(); error.clear();
    if (!db_) { error = "database is not open"; return false; }
    if (!bounded_db_text(run_id, 128, false)) { error = "playbook run id is invalid"; return false; }
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql = "SELECT run_id,ordinal,step_id,title,passed,message FROM playbook_steps WHERE run_id=?1 ORDER BY ordinal";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) { error = sqlite_error(db_); return false; }
    sqlite3_bind_text(statement, 1, run_id.c_str(), -1, SQLITE_TRANSIENT);
    int status = SQLITE_OK;
    while ((status = sqlite3_step(statement)) == SQLITE_ROW) {
        if (steps.size() >= 256) {
            error = "playbook step count exceeds the supported limit";
            steps.clear();
            break;
        }
        PlaybookStepRecord step;
        step.run_id = text_column(statement, 0); step.ordinal = sqlite3_column_int64(statement, 1);
        step.step_id = text_column(statement, 2); step.title = text_column(statement, 3);
        step.passed = sqlite3_column_int(statement, 4) != 0; step.message = text_column(statement, 5);
        steps.push_back(std::move(step));
    }
    if (status != SQLITE_DONE && error.empty()) { error = sqlite_error(db_); steps.clear(); }
    sqlite3_finalize(statement); return error.empty();
}

std::vector<PlaybookRunRecord> InvestigationDatabase::list_playbook_runs(std::size_t limit, std::size_t offset) const {
    std::vector<PlaybookRunRecord> runs;
    if (!db_) return runs;
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql = "SELECT run_id,playbook_id,started_at_ms,finished_at_ms,steps_total,steps_passed,status FROM playbook_runs ORDER BY started_at_ms DESC,rowid DESC LIMIT ?1 OFFSET ?2";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) return runs;
    sqlite3_bind_int64(statement,1,bounded_sql_limit(limit));
    sqlite3_bind_int64(statement,2,bounded_sql_offset(offset));
    while (sqlite3_step(statement) == SQLITE_ROW) {
        PlaybookRunRecord run;
        run.run_id=text_column(statement,0); run.playbook_id=text_column(statement,1);
        run.started_at_ms=sqlite3_column_int64(statement,2); run.finished_at_ms=sqlite3_column_int64(statement,3);
        run.steps_total=sqlite3_column_int64(statement,4); run.steps_passed=sqlite3_column_int64(statement,5);
        run.status=text_column(statement,6); runs.push_back(std::move(run));
    }
    sqlite3_finalize(statement);
    return runs;
}

std::vector<BaselineRecord> InvestigationDatabase::list_baselines(std::size_t limit, std::size_t offset) const {
    std::vector<BaselineRecord> baselines;
    if (!db_) return baselines;
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql = "SELECT baseline_id,name,created_at_ms,source FROM baselines ORDER BY created_at_ms DESC,rowid DESC LIMIT ?1 OFFSET ?2";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) return baselines;
    sqlite3_bind_int64(statement,1,bounded_sql_limit(limit));
    sqlite3_bind_int64(statement,2,bounded_sql_offset(offset));
    while (sqlite3_step(statement) == SQLITE_ROW) {
        BaselineRecord baseline;
        baseline.baseline_id=text_column(statement,0); baseline.name=text_column(statement,1);
        baseline.created_at_ms=sqlite3_column_int64(statement,2); baseline.source=text_column(statement,3);
        baselines.push_back(std::move(baseline));
    }
    sqlite3_finalize(statement);
    return baselines;
}

std::vector<ModuleApprovalRecord> InvestigationDatabase::list_module_approvals(std::size_t limit, std::size_t offset) const {
    std::vector<ModuleApprovalRecord> approvals;
    if (!db_) return approvals;
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql = "SELECT approval_id,module_id,action_id,manifest_sha256,approved,requested_at_ms,approved_at_ms,source FROM module_approvals ORDER BY requested_at_ms DESC,rowid DESC LIMIT ?1 OFFSET ?2";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) return approvals;
    sqlite3_bind_int64(statement,1,bounded_sql_limit(limit));
    sqlite3_bind_int64(statement,2,bounded_sql_offset(offset));
    while (sqlite3_step(statement) == SQLITE_ROW) {
        ModuleApprovalRecord approval;
        approval.approval_id=text_column(statement,0); approval.module_id=text_column(statement,1);
        approval.action_id=text_column(statement,2); approval.manifest_sha256=text_column(statement,3);
        approval.approved=sqlite3_column_int(statement,4)!=0;
        approval.requested_at_ms=sqlite3_column_int64(statement,5);
        approval.approved_at_ms=sqlite3_column_int64(statement,6);
        approval.source=text_column(statement,7);
        approvals.push_back(std::move(approval));
    }
    sqlite3_finalize(statement);
    return approvals;
}

std::vector<PacketAnnotationRecord> InvestigationDatabase::list_all_packet_annotations(std::size_t limit, std::size_t offset) const {
    std::vector<PacketAnnotationRecord> annotations;
    if (!db_) return annotations;
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql = "SELECT annotation_id,capture_id,packet_index,note,created_at_ms,source FROM packet_annotations ORDER BY created_at_ms DESC,rowid DESC LIMIT ?1 OFFSET ?2";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) return annotations;
    sqlite3_bind_int64(statement,1,bounded_sql_limit(limit));
    sqlite3_bind_int64(statement,2,bounded_sql_offset(offset));
    while (sqlite3_step(statement) == SQLITE_ROW) {
        PacketAnnotationRecord annotation;
        annotation.annotation_id=text_column(statement,0); annotation.capture_id=text_column(statement,1);
        annotation.packet_index=sqlite3_column_int64(statement,2); annotation.note=text_column(statement,3);
        annotation.created_at_ms=sqlite3_column_int64(statement,4); annotation.source=text_column(statement,5);
        annotations.push_back(std::move(annotation));
    }
    sqlite3_finalize(statement);
    return annotations;
}

bool InvestigationDatabase::upsert_module_approval(const ModuleApprovalRecord& approval, std::string& error) {
    error.clear();
    if (!db_) { error = "database is not open"; return false; }
    if (!bounded_db_text(approval.approval_id, 128, false) ||
        !bounded_db_text(approval.module_id, 128, false) ||
        !bounded_db_text(approval.action_id, 128, false) ||
        !bounded_db_text(approval.manifest_sha256, 128, false) ||
        !bounded_db_text(approval.source, 512)) {
        error = "module approval contains invalid or oversized fields";
        return false;
    }
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "INSERT INTO module_approvals(approval_id,module_id,action_id,manifest_sha256,approved,requested_at_ms,approved_at_ms,source) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8) "
        "ON CONFLICT(module_id,action_id,manifest_sha256) DO UPDATE SET "
        "approved=excluded.approved,requested_at_ms=excluded.requested_at_ms,approved_at_ms=excluded.approved_at_ms,source=excluded.source";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) { error = sqlite_error(db_); return false; }
    sqlite3_bind_text(statement,1,approval.approval_id.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_text(statement,2,approval.module_id.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_text(statement,3,approval.action_id.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_text(statement,4,approval.manifest_sha256.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_int(statement,5,approval.approved ? 1 : 0);
    sqlite3_bind_int64(statement,6,approval.requested_at_ms);
    sqlite3_bind_int64(statement,7,approval.approved_at_ms);
    sqlite3_bind_text(statement,8,approval.source.c_str(),-1,SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(statement) == SQLITE_DONE;
    if (!ok) error = sqlite_error(db_);
    sqlite3_finalize(statement);
    return ok;
}

bool InvestigationDatabase::find_module_approval(const std::string& module_id,
                                                 const std::string& action_id,
                                                 const std::string& manifest_sha256,
                                                 ModuleApprovalRecord& approval) const {
    if (!db_ || !bounded_db_text(module_id, 128, false) ||
        !bounded_db_text(action_id, 128, false) || !bounded_db_text(manifest_sha256, 128, false)) return false;
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "SELECT approval_id,module_id,action_id,manifest_sha256,approved,requested_at_ms,approved_at_ms,source "
        "FROM module_approvals WHERE module_id=?1 AND action_id=?2 AND manifest_sha256=?3 LIMIT 1";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(statement,1,module_id.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_text(statement,2,action_id.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_text(statement,3,manifest_sha256.c_str(),-1,SQLITE_TRANSIENT);
    const bool found = sqlite3_step(statement) == SQLITE_ROW;
    if (found) {
        approval.approval_id = text_column(statement,0);
        approval.module_id = text_column(statement,1);
        approval.action_id = text_column(statement,2);
        approval.manifest_sha256 = text_column(statement,3);
        approval.approved = sqlite3_column_int(statement,4) != 0;
        approval.requested_at_ms = sqlite3_column_int64(statement,5);
        approval.approved_at_ms = sqlite3_column_int64(statement,6);
        approval.source = text_column(statement,7);
    }
    sqlite3_finalize(statement);
    return found;
}

std::int64_t InvestigationDatabase::count_events() const {
    if (!db_) return -1;
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM events", -1, &statement, nullptr) != SQLITE_OK) return -1;
    std::int64_t count = -1;
    if (sqlite3_step(statement) == SQLITE_ROW) count = sqlite3_column_int64(statement, 0);
    sqlite3_finalize(statement);
    return count;
}

bool InvestigationDatabase::event_rowid_watermark(std::int64_t& rowid, std::string& error) const {
    error.clear();
    rowid = 0;
    if (!db_) { error = "database is not open"; return false; }
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT COALESCE(MAX(rowid),0) FROM events", -1, &statement, nullptr) != SQLITE_OK) {
        error = sqlite_error(db_);
        return false;
    }
    const int status = sqlite3_step(statement);
    if (status == SQLITE_ROW) rowid = sqlite3_column_int64(statement, 0);
    else error = sqlite_error(db_);
    sqlite3_finalize(statement);
    return error.empty();
}

bool InvestigationDatabase::list_events_between_rowids(std::int64_t after_rowid,
                                                         std::int64_t through_rowid,
                                                         std::size_t limit,
                                                         std::vector<SecurityEvent>& events,
                                                         std::int64_t& last_rowid,
                                                         std::string& error) const {
    events.clear();
    error.clear();
    last_rowid = after_rowid;
    if (!db_) { error = "database is not open"; return false; }
    if (after_rowid < 0 || through_rowid < after_rowid || limit == 0 || limit > 256) {
        error = "invalid event rowid page";
        return false;
    }
    if (after_rowid == through_rowid) return true;
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "SELECT rowid,event_id,module,severity,event_type,timestamp_ms,summary,details_json,source,correlation_id "
        "FROM events WHERE rowid>?1 AND rowid<=?2 ORDER BY rowid ASC LIMIT ?3";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) {
        error = sqlite_error(db_);
        return false;
    }
    sqlite3_bind_int64(statement, 1, after_rowid);
    sqlite3_bind_int64(statement, 2, through_rowid);
    sqlite3_bind_int64(statement, 3, bounded_sql_limit(limit));
    int status = SQLITE_OK;
    while ((status = sqlite3_step(statement)) == SQLITE_ROW) {
        last_rowid = sqlite3_column_int64(statement, 0);
        SecurityEvent event;
        event.event_id = text_column(statement, 1);
        parse_module(text_column(statement, 2), event.module);
        parse_severity(text_column(statement, 3), event.severity);
        event.event_type = text_column(statement, 4);
        event.timestamp_ms = sqlite3_column_int64(statement, 5);
        event.summary = text_column(statement, 6);
        event.details_json = text_column(statement, 7);
        event.source = text_column(statement, 8);
        event.correlation_id = text_column(statement, 9);
        events.push_back(std::move(event));
    }
    if (status != SQLITE_DONE) {
        error = sqlite_error(db_);
        events.clear();
        last_rowid = after_rowid;
    }
    sqlite3_finalize(statement);
    return error.empty();
}

std::int64_t InvestigationDatabase::count_devices() const {
    if (!db_) return -1;
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM devices", -1, &statement, nullptr) != SQLITE_OK) return -1;
    std::int64_t count = -1;
    if (sqlite3_step(statement) == SQLITE_ROW) count = sqlite3_column_int64(statement, 0);
    sqlite3_finalize(statement);
    return count;
}

std::vector<SecurityEvent> InvestigationDatabase::list_events(std::size_t limit, std::size_t offset) const {
    std::vector<SecurityEvent> events;
    if (!db_) return events;
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "SELECT event_id,module,severity,event_type,timestamp_ms,summary,details_json,source,correlation_id "
        "FROM events ORDER BY timestamp_ms DESC,rowid DESC LIMIT ?1 OFFSET ?2";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) return events;
    sqlite3_bind_int64(statement, 1, bounded_sql_limit(limit));
    sqlite3_bind_int64(statement, 2, bounded_sql_offset(offset));

    while (sqlite3_step(statement) == SQLITE_ROW) {
        SecurityEvent event;
        event.event_id = text_column(statement, 0);
        parse_module(text_column(statement, 1), event.module);
        parse_severity(text_column(statement, 2), event.severity);
        event.event_type = text_column(statement, 3);
        event.timestamp_ms = sqlite3_column_int64(statement, 4);
        event.summary = text_column(statement, 5);
        event.details_json = text_column(statement, 6);
        event.source = text_column(statement, 7);
        event.correlation_id = text_column(statement, 8);
        events.push_back(std::move(event));
    }
    sqlite3_finalize(statement);
    return events;
}

std::vector<DeviceRecord> InvestigationDatabase::list_devices(std::size_t limit, std::size_t offset) const {
    std::vector<DeviceRecord> devices;
    if (!db_) return devices;
    sqlite3_stmt* statement = nullptr;
    constexpr const char* sql =
        "SELECT device_key,ip,mac,hostname,vendor,first_seen_ms,last_seen_ms,source "
        "FROM devices ORDER BY last_seen_ms DESC,rowid DESC LIMIT ?1 OFFSET ?2";
    if (sqlite3_prepare_v2(db_, sql, -1, &statement, nullptr) != SQLITE_OK) return devices;
    sqlite3_bind_int64(statement, 1, bounded_sql_limit(limit, 4096));
    sqlite3_bind_int64(statement, 2, bounded_sql_offset(offset));
    while (sqlite3_step(statement) == SQLITE_ROW) {
        DeviceRecord device;
        device.device_key = text_column(statement, 0);
        device.ip = text_column(statement, 1);
        device.mac = text_column(statement, 2);
        device.hostname = text_column(statement, 3);
        device.vendor = text_column(statement, 4);
        device.first_seen_ms = sqlite3_column_int64(statement, 5);
        device.last_seen_ms = sqlite3_column_int64(statement, 6);
        device.source = text_column(statement, 7);
        devices.push_back(std::move(device));
    }
    sqlite3_finalize(statement);
    return devices;
}

std::string InvestigationDatabase::last_error() const {
    return sqlite_error(db_);
}

bool InvestigationDatabase::ensure_advisory_search(std::string& error) const {
    if (!db_) {
        error = "database is not open";
        return false;
    }
    std::string fts_error;
    if (exec(kAdvisoryFtsSetup, fts_error)) return true;
    if (fts_error.find("no such module") == std::string::npos) {
        error = fts_error;
        return false;
    }
    return exec(kAdvisorySearchFallbackSetup, error);
}

bool InvestigationDatabase::exec(const char* sql, std::string& error) const {
    char* sqlite_message = nullptr;
    if (sqlite3_exec(db_, sql, nullptr, nullptr, &sqlite_message) != SQLITE_OK) {
        error = sqlite_message ? sqlite_message : sqlite_error(db_);
        sqlite3_free(sqlite_message);
        return false;
    }
    return true;
}

} // namespace spectre::core
