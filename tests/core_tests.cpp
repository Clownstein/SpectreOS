/*
 * SPDX-License-Identifier: MIT
 */
#include "event_bus.h"
#include "forensic_export.h"
#include "confined_file.h"
#include "firmware_analysis.h"
#include "firmware_acquisition.h"
#include "investigation_database.h"
#include "module_manifest.h"
#include "module_registry.h"
#include "module_runtime.h"
#include "network_inventory.h"
#include "lab_playbook.h"
#include "live_capture.h"
#include "deception_listener.h"
#include "ipc_transport.h"
#include "intel_fixture.h"
#include "intel_import.h"
#include "radar_fixture.h"
#include "radar_import.h"
#include "pcap_analyzer.h"
#include "packet_evidence.h"
#include "private_file.h"
#include "radar_baseline.h"
#include "trust_fixture.h"
#include "trust_import.h"
#include "trust_hash.h"
#include "usb_inventory.h"
#include "worker.h"
#include "zclaw_client.h"
#include "sha256.h"
#include "system_evidence.h"
#include <sqlite3.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <cstdlib>
#include <atomic>
#include <chrono>
#include <iostream>
#include <sstream>
#include <thread>
#include <string>
#include <stdexcept>
#include <vector>
#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#else
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#endif
#include <thread>

namespace {

int failures = 0;

void check(bool condition, const char* expression, int line) {
    if (!condition) {
        ++failures;
        std::cerr << "FAIL line " << line << ": " << expression << '\n';
    }
}

#define CHECK(expr) check((expr), #expr, __LINE__)

void test_event_model() {
    using spectre::core::Module;
    using spectre::core::Severity;
    Module module = Module::System;
    Severity severity = Severity::Info;
    CHECK(spectre::core::parse_module("radar", module));
    CHECK(module == Module::Radar);
    CHECK(spectre::core::parse_severity("HIGH", severity));
    CHECK(severity == Severity::High);
    CHECK(!spectre::core::parse_module("offensive", module));
    const std::string escape_input = std::string("a\"b") + '\n';
    const std::string expected_escaped = std::string("a\\\"") + "b\\n";
    CHECK(spectre::core::json_escape(escape_input) == expected_escaped);
    const auto id_a = spectre::core::make_event_id();
    const auto id_b = spectre::core::make_event_id();
    CHECK(id_a != id_b);
}

void test_event_bus() {
    spectre::core::EventBus bus;
    int received = 0;
    spectre::core::SecurityEvent event;
    event.event_id = spectre::core::make_event_id("test");
    event.module = spectre::core::Module::Radar;
    event.severity = spectre::core::Severity::Medium;
    event.event_type = "host.observed";
    event.timestamp_ms = spectre::core::unix_time_ms();
    event.summary = "fixture host observed";

    const auto subscription = bus.subscribe([&](const auto& item) {
        CHECK(item.event_id == event.event_id);
        CHECK(item.module == spectre::core::Module::Radar);
        ++received;
    });
    CHECK(subscription != 0);
    CHECK(bus.subscriber_count() == 1);
    bus.publish(event);
    CHECK(received == 1);
    CHECK(bus.unsubscribe(subscription));
    bus.publish(event);
    CHECK(received == 1);
}

void test_worker_cancellation() {
    spectre::core::Worker worker;
    bool observed_cancel = false;
    CHECK(worker.start([&](spectre::core::CancellationToken& token) {
        while (!token.cancelled()) std::this_thread::yield();
        observed_cancel = true;
    }));
    CHECK(worker.running());
    worker.stop();
    CHECK(!worker.running());
    CHECK(worker.finished());
    CHECK(observed_cancel);
}

void test_worker_exception_recovery() {
    spectre::core::Worker worker;
    CHECK(worker.start([](spectre::core::CancellationToken&) {
        throw std::runtime_error("synthetic worker failure");
    }));
    for (int attempt = 0; attempt < 1000 && !worker.finished(); ++attempt)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    CHECK(worker.finished());
    CHECK(!worker.running());
    CHECK(worker.error().find("synthetic worker failure") != std::string::npos);
    worker.stop();
    CHECK(worker.start([](spectre::core::CancellationToken&) {}));
    for (int attempt = 0; attempt < 1000 && !worker.finished(); ++attempt)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    CHECK(worker.finished());
    CHECK(worker.error().empty());
    worker.stop();
}

void test_private_file_permissions() {
    namespace fs = std::filesystem;
    namespace core = spectre::core;
    const auto root = fs::temp_directory_path() / core::make_event_id("private-file-test");
    std::string error;
    CHECK(core::create_private_directory(root, error));
    const auto private_dir = root / "private";
    CHECK(core::create_private_directory(private_dir, error));
    CHECK(core::secure_private_directory(private_dir, error));
    CHECK(!core::create_private_directory(private_dir, error));
    const auto path = private_dir / "evidence.bin";
    {
        core::PrivateFileWriter writer;
        const std::string payload = "private evidence";
        CHECK(writer.create(path, error));
        CHECK(writer.write(payload.data(), payload.size(), error));
        CHECK(writer.close(error));
    }
    CHECK(core::prepare_private_file(path, error));
    {
        core::PrivateFileWriter duplicate;
        CHECK(!duplicate.create(path, error));
    }
#ifndef _WIN32
    struct stat directory_status {};
    struct stat file_status {};
    CHECK(::stat(private_dir.string().c_str(), &directory_status) == 0);
    CHECK((directory_status.st_mode & 0777) == 0700);
    CHECK(directory_status.st_uid == ::geteuid());
    CHECK(::stat(path.string().c_str(), &file_status) == 0);
    CHECK((file_status.st_mode & 0777) == 0600);
    CHECK(file_status.st_uid == ::geteuid());
    CHECK(file_status.st_nlink == 1);
    const auto fifo_path = private_dir / "not-a-regular-file";
    CHECK(::mkfifo(fifo_path.string().c_str(), 0600) == 0);
    CHECK(!core::prepare_private_file(fifo_path, error));
    CHECK(!error.empty());
#else
    HANDLE process_token = nullptr;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &process_token) != 0);
    DWORD sid_size = 0;
    GetTokenInformation(process_token, TokenUser, nullptr, 0, &sid_size);
    std::vector<unsigned char> sid_storage(sid_size);
    CHECK(sid_size != 0 && GetTokenInformation(process_token, TokenUser, sid_storage.data(), sid_size, &sid_size) != 0);
    CloseHandle(process_token);
    if (sid_size != 0) {
        PSID expected_user = reinterpret_cast<TOKEN_USER*>(sid_storage.data())->User.Sid;
        HANDLE file = CreateFileW(path.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
                                  nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        CHECK(file != INVALID_HANDLE_VALUE);
        if (file != INVALID_HANDLE_VALUE) {
            PSID owner = nullptr;
            PACL dacl = nullptr;
            PSECURITY_DESCRIPTOR descriptor = nullptr;
            CHECK(GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                 &owner, nullptr, &dacl, nullptr, &descriptor) == ERROR_SUCCESS);
            CHECK(owner && EqualSid(owner, expected_user));
            SECURITY_DESCRIPTOR_CONTROL control = 0;
            DWORD revision = 0;
            CHECK(descriptor && GetSecurityDescriptorControl(descriptor, &control, &revision) != 0);
            CHECK((control & SE_DACL_PROTECTED) != 0);
            CHECK(dacl && dacl->AceCount > 0);
            if (dacl) {
                for (DWORD index = 0; index < dacl->AceCount; ++index) {
                    void* raw = nullptr;
                    CHECK(GetAce(dacl, index, &raw) != 0);
                    if (!raw) continue;
                    auto* header = static_cast<ACE_HEADER*>(raw);
                    CHECK(header->AceType == ACCESS_ALLOWED_ACE_TYPE);
                    CHECK((header->AceFlags & INHERITED_ACE) == 0);
                    if (header->AceType == ACCESS_ALLOWED_ACE_TYPE) {
                        auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
                        CHECK(EqualSid(&ace->SidStart, expected_user));
                    }
                }
            }
            if (descriptor) LocalFree(descriptor);
            CloseHandle(file);
        }
    }
#endif
    std::error_code remove_error;
    fs::remove_all(root, remove_error);
}

void test_database() {
    spectre::core::InvestigationDatabase db;
    std::string error;
    CHECK(db.open(":memory:", error));
    if (!error.empty()) std::cerr << error << '\n';
    CHECK(db.migrate(error));
    if (!error.empty()) std::cerr << error << '\n';

    spectre::core::SecurityEvent event;
    event.event_id = spectre::core::make_event_id("db");
    event.module = spectre::core::Module::Radar;
    event.severity = spectre::core::Severity::Low;
    event.event_type = "fixture.imported";
    event.timestamp_ms = spectre::core::unix_time_ms();
    event.summary = "offline fixture imported";
    event.details_json = spectre::core::make_details_json("fixture", "home_lab");
    event.source = "fixture";
    event.correlation_id = "fixture-home-lab";
    CHECK(db.insert_event(event, error));
    if (!error.empty()) std::cerr << error << '\n';
    CHECK(db.count_events() == 1);
    CHECK(db.list_events(20, static_cast<std::size_t>(-1)).empty());
    auto oversized_event = event;
    oversized_event.event_id = spectre::core::make_event_id("db-oversized");
    oversized_event.summary.assign(4097, 'x');
    CHECK(!db.insert_event(oversized_event, error));
    CHECK(db.count_events() == 1);
    CHECK(!db.set_security_event_export_fields(event.event_id, std::string("bad\0summary", 11), "{}", "", error));
    CHECK(!db.event_exists(std::string(129, 'x')));
    const auto events = db.list_events();
    CHECK(events.size() == 1);
    if (!events.empty()) {
        CHECK(events.front().event_id == event.event_id);
        CHECK(events.front().module == spectre::core::Module::Radar);
        CHECK(events.front().correlation_id == "fixture-home-lab");
    }

    spectre::core::DeviceRecord device;
    device.device_key = "02:00:00:00:00:10";
    device.ip = "192.0.2.10";
    device.mac = device.device_key;
    device.hostname = "gateway";
    device.vendor = "fixture";
    device.first_seen_ms = event.timestamp_ms;
    device.last_seen_ms = event.timestamp_ms;
    device.source = "unit-test";
    CHECK(db.upsert_device(device, error));
    if (!error.empty()) std::cerr << error << '\n';
    CHECK(db.count_devices() == 1);

    spectre::core::UsbDeviceRecord oversized_usb;
    oversized_usb.device_key = "usb-test";
    oversized_usb.path.assign(1025, 'x');
    CHECK(!db.upsert_usb_device(oversized_usb, error));
    CHECK(db.count_usb_devices() == 0);

    spectre::core::AdvisoryRecord oversized_advisory;
    oversized_advisory.advisory_id = "advisory-test";
    oversized_advisory.title.assign(513, 'x');
    CHECK(!db.upsert_advisory(oversized_advisory, error));
    CHECK(db.count_advisories() == 0);

    spectre::core::AdvisoryCorrelationRecord oversized_correlation;
    oversized_correlation.correlation_id = "correlation-test";
    oversized_correlation.advisory_id = "advisory-test";
    oversized_correlation.asset_type = "device";
    oversized_correlation.asset_key.assign(513, 'x');
    oversized_correlation.matched_field = "vendor";
    CHECK(!db.insert_advisory_correlation(oversized_correlation, error));
    CHECK(db.count_advisory_correlations() == 0);
    device.hostname = "gateway-renamed";
    CHECK(db.upsert_device(device, error));
    CHECK(db.count_devices() == 1);
    const auto devices = db.list_devices();
    CHECK(devices.size() == 1);
    if (!devices.empty()) CHECK(devices.front().hostname == "gateway-renamed");
    CHECK(db.insert_observation(event.event_id, "network.device", device.device_key, "{}", error));
    CHECK(!db.insert_observation(event.event_id, "network.device", std::string(513, 'x'), "{}", error));
    CHECK(db.event_exists(event.event_id));
    spectre::core::SecurityEvent latest_import;
    bool latest_import_found = false;
    CHECK(db.find_latest_event(event.module, event.event_type, latest_import, latest_import_found, error));
    CHECK(latest_import_found && latest_import.event_id == event.event_id);
    CHECK(!db.find_latest_event(event.module, std::string("bad\0type", 8), latest_import, latest_import_found, error));

    auto oversized_device = device;
    oversized_device.device_key.assign(257, 'x');
    CHECK(!db.upsert_device(oversized_device, error));
    CHECK(db.count_devices() == 1);

    spectre::core::BaselineRecord baseline;
    baseline.baseline_id = "baseline-unit";
    baseline.name = "unit baseline";
    baseline.created_at_ms = event.timestamp_ms;
    baseline.source = "unit-test";
    CHECK(db.create_baseline(baseline, {device}, error));
    if (!error.empty()) std::cerr << error << '\n';
    CHECK(db.count_baselines() == 1);
    CHECK(db.count_baseline_devices(std::string(129, 'x'), error) == -1);
    CHECK(error.find("baseline id is invalid") != std::string::npos);
    spectre::core::BaselineRecord latest;
    CHECK(db.latest_baseline(latest));
    CHECK(latest.baseline_id == baseline.baseline_id);
    const auto baseline_devices = db.list_baseline_devices(latest.baseline_id);
    CHECK(baseline_devices.size() == 1);

    auto current_devices = baseline_devices;
    current_devices.front().hostname = "gateway-changed";
    spectre::core::DeviceRecord added = device;
    added.device_key = "02:00:00:00:00:20";
    added.mac = added.device_key;
    added.hostname = "new-device";
    current_devices.push_back(added);
    const auto diff = spectre::core::compare_device_sets(baseline_devices, current_devices);
    CHECK(diff.changed_count() == 1);
    CHECK(diff.added_count() == 1);
    CHECK(diff.removed_count() == 0);
    CHECK(!diff.empty());

    spectre::core::EvidenceItemRecord item;
    item.evidence_id = "evidence-unit";
    item.case_id = "default";
    item.kind = "photo";
    item.title = "unit evidence";
    item.path = "unit.png";
    item.sha256 = spectre::core::sha256_hex("unit");
    item.size_bytes = 4;
    item.created_at_ms = event.timestamp_ms;
    item.source = "unit-test";
    bool item_inserted = false;
    CHECK(db.insert_evidence_item(item, error, &item_inserted));
    CHECK(item_inserted);
    CHECK(db.insert_evidence_item(item, error, &item_inserted));
    CHECK(!item_inserted);
    CHECK(db.count_evidence_items() == 1);
    const auto evidence_items = db.list_evidence_items();
    CHECK(evidence_items.size() == 1);
    if (!evidence_items.empty()) CHECK(evidence_items.front().sha256 == item.sha256);
    spectre::core::EvidenceItemRecord queried_evidence;
    bool queried_evidence_found = false;
    CHECK(db.find_evidence_item(item.evidence_id, queried_evidence, queried_evidence_found, error));
    CHECK(queried_evidence_found && queried_evidence.sha256 == item.sha256);
    CHECK(!db.find_evidence_item(std::string(129, 'x'), queried_evidence, queried_evidence_found, error));
    CHECK(!db.set_evidence_item_export_path(item.evidence_id, std::string("evidence/\0hidden", 16), error));

    CHECK(db.ensure_default_case(error));
    if (!error.empty()) std::cerr << error << '\n';
    CHECK(db.count_cases() == 1);
    CHECK(db.ensure_default_case(error));
    CHECK(db.count_cases() == 1);
    const auto cases = db.list_cases();
    CHECK(cases.size() == 1);
    if (!cases.empty()) {
        CHECK(cases.front().case_id == "default");
        CHECK(cases.front().status == "open");
        CHECK(cases.front().title.find("General") != std::string::npos);
    }
    spectre::core::CaseRecord created_case;
    created_case.case_id = "case-unit-custom";
    created_case.title = "Custom investigation";
    created_case.description = "Operator-created case";
    created_case.status = "open";
    created_case.created_at_ms = event.timestamp_ms + 1;
    created_case.updated_at_ms = created_case.created_at_ms;
    bool case_inserted = false;
    CHECK(db.create_case(created_case, error, &case_inserted));
    CHECK(case_inserted);
    CHECK(db.create_case(created_case, error, &case_inserted));
    CHECK(!case_inserted);
    spectre::core::CaseRecord fetched_case;
    bool case_found = false;
    CHECK(db.find_case(created_case.case_id, fetched_case, case_found, error));
    CHECK(case_found && fetched_case.title == created_case.title);
    CHECK(db.set_case_status(created_case.case_id, "closed", created_case.updated_at_ms + 1, error));
    CHECK(db.find_case(created_case.case_id, fetched_case, case_found, error));
    CHECK(case_found && fetched_case.status == "closed");
    CHECK(!db.set_case_status(created_case.case_id, "open", created_case.created_at_ms - 1, error));
    CHECK(error.find("precedes") != std::string::npos);
    CHECK(!db.set_case_status(created_case.case_id, "deleted", created_case.updated_at_ms + 2, error));
    CHECK(!error.empty());
    CHECK(db.count_cases() == 2);

    spectre::core::CaseNoteRecord note;
    note.note_id = "case-note-unit";
    note.case_id = "default";
    note.event_id = event.event_id;
    note.note = "unit snapshot note";
    note.created_at_ms = event.timestamp_ms + 1;
    note.source = "unit-test";
    bool note_inserted = false;
    CHECK(db.insert_case_note(note, error, &note_inserted));
    CHECK(note_inserted);
    note_inserted = true;
    CHECK(db.insert_case_note(note, error, &note_inserted));
    CHECK(!note_inserted);
    CHECK(db.count_case_notes("default") == 1);
    auto invalid_note = note;
    invalid_note.note_id = "orphan-note";
    invalid_note.case_id = "missing-case";
    CHECK(!db.insert_case_note(invalid_note, error));
    CHECK(error.find("unknown case") != std::string::npos);
    invalid_note = note;
    invalid_note.note_id = "nul-note";
    invalid_note.note = std::string("visible\0hidden", 14);
    CHECK(!db.insert_case_note(invalid_note, error));
    CHECK(!error.empty());
    invalid_note.note_id = "large-note";
    invalid_note.note.assign(8193, 'x');
    CHECK(!db.insert_case_note(invalid_note, error));
    CHECK(!error.empty());
    spectre::core::PlaybookRunRecord oversized_run;
    oversized_run.run_id = "oversized-run";
    oversized_run.playbook_id = "fixture-playbook";
    oversized_run.steps_total = 257;
    oversized_run.status = "failed";
    CHECK(!db.insert_playbook_run(oversized_run, error));
    spectre::core::PlaybookStepRecord oversized_step;
    oversized_step.run_id = "oversized-run";
    oversized_step.ordinal = 256;
    oversized_step.step_id = "last";
    oversized_step.title = "Last step";
    CHECK(!db.insert_playbook_step(oversized_step, error));
    const auto notes = db.list_case_notes("default");
    CHECK(notes.size() == 1);
    if (!notes.empty()) {
        CHECK(notes.front().note == "unit snapshot note");
        CHECK(notes.front().event_id == event.event_id);
    }
    for (int index = 0; index < 513; ++index) {
        auto paged_event = event;
        const auto page_seed = "db-page-" + std::to_string(index);
        paged_event.event_id = spectre::core::make_event_id(page_seed.c_str());
        CHECK(db.insert_event(paged_event, error));
    }
    CHECK(db.list_events(static_cast<std::size_t>(-1)).size() == 512);
    db.close();
}

void test_radar_fixture() {
    const std::string fixture_text = R"FIXTURE(
name=Unit fixture
captured_at=2026-01-01T00:00:00Z
host
ip=192.0.2.10
mac=02:00:00:00:00:10
hostname=gateway
end
host
ip=192.0.2.20
mac=02:00:00:00:00:20
hostname=cardputer-zero
end
)FIXTURE";
    spectre::core::RadarFixture fixture;
    std::string error;
    CHECK(spectre::core::parse_radar_fixture(fixture_text, fixture, error));
    if (!error.empty()) std::cerr << error << '\n';
    CHECK(fixture.hosts.size() == 2);
    CHECK(fixture.hosts.front().hostname == "gateway");
    CHECK(spectre::core::radar_fixture_summary(fixture).find("2 hosts") != std::string::npos);

    spectre::core::RadarFixture invalid;
    CHECK(!spectre::core::parse_radar_fixture("host\nend\n", invalid, error));
    CHECK(!error.empty());
    CHECK(!spectre::core::parse_radar_fixture("host\nip=192.0.2.1\nip=192.0.2.2\nend\n", invalid, error));
    CHECK(!spectre::core::parse_radar_fixture("host\nip=192.0.2.1\nunknown=value\nend\n", invalid, error));
    CHECK(!spectre::core::parse_radar_fixture("name=first\nname=second\nhost\nip=192.0.2.1\nend\n", invalid, error));
    CHECK(!spectre::core::parse_radar_fixture("unknown=value\nhost\nip=192.0.2.1\nend\n", invalid, error));
    CHECK(!spectre::core::parse_radar_fixture(std::string(65537, '\n'), invalid, error));
    CHECK(error.find("too many lines") != std::string::npos);
}

void test_radar_import_service() {
    const std::string fixture_text = R"FIXTURE(
name=Import unit fixture
host
ip=198.51.100.10
mac=02:00:00:00:10:10
hostname=sensor
vendor=fixture-vendor
end
host
ip=198.51.100.20
mac=02:00:00:00:10:20
hostname=workstation
end
)FIXTURE";

    spectre::core::EventBus bus;
    int published = 0;
    bus.subscribe([&](const auto&) { ++published; });

    spectre::core::InvestigationDatabase db;
    std::string error;
    CHECK(db.open(":memory:", error));
    CHECK(db.migrate(error));

    spectre::core::RadarImportService service(bus, &db);
    spectre::core::RadarImportResult result;
    CHECK(service.import_text(fixture_text, "unit-fixture", result, error));
    if (!error.empty()) std::cerr << error << '\n';
    CHECK(result.hosts == 2);
    CHECK(result.devices_upserted == 2);
    CHECK(result.new_events == 3);
    CHECK(published == 3);
    CHECK(db.count_devices() == 2);
    CHECK(db.count_events() == 3);

    spectre::core::CancellationToken radar_cancelled;
    radar_cancelled.cancel();
    spectre::core::RadarImportResult cancelled_import;
    CHECK(!service.import_text(fixture_text, "cancelled-source", cancelled_import, error, &radar_cancelled));
    CHECK(error.find("cancelled") != std::string::npos);
    CHECK(db.count_devices() == 2 && db.count_events() == 3 && published == 3);

    spectre::core::RadarImportResult second;
    CHECK(service.import_text(fixture_text, "unit-fixture", second, error));
    CHECK(second.new_events == 0);
    CHECK(second.devices_upserted == 2);
    CHECK(published == 3);
    CHECK(db.count_events() == 3);
    CHECK(result.current_devices.size() == 2);
    const auto other_source = std::string("radar-v2:passive:wlan0");
    spectre::core::RadarImportResult other;
    CHECK(service.import_text(fixture_text, other_source, other, error));
    CHECK(other.current_devices.size() == 2);
    CHECK(db.count_devices() == 4);
    CHECK(other.current_devices.front().device_key != result.current_devices.front().device_key);
    auto current = result.current_devices;
    current.pop_back();
    const auto diff = spectre::core::compare_device_sets(result.current_devices, current);
    CHECK(diff.removed_count() == 1);
    CHECK(diff.added_count() == 0);

    spectre::core::BaselineRecord fixture_baseline;
    fixture_baseline.baseline_id = "fixture-baseline-scoped";
    fixture_baseline.source = "unit-fixture";
    fixture_baseline.name = "fixture";
    fixture_baseline.created_at_ms = 1;
    CHECK(db.create_baseline(fixture_baseline, result.current_devices, error));
    auto live_baseline = fixture_baseline;
    live_baseline.baseline_id = "live-baseline-scoped";
    live_baseline.source = other_source;
    CHECK(db.create_baseline(live_baseline, other.current_devices, error));
    bool found = false;
    spectre::core::BaselineRecord selected;
    CHECK(db.latest_baseline_for_source("unit-fixture", selected, found, error));
    CHECK(found && selected.baseline_id == fixture_baseline.baseline_id);
    CHECK(db.count_baseline_devices(fixture_baseline.baseline_id, error) == 2);
    CHECK(db.latest_baseline_for_source("unknown-source", selected, found, error));
    CHECK(!found);
    std::vector<spectre::core::DeviceRecord> many_devices;
    for (int index = 0; index < 1001; ++index) {
        auto device = result.current_devices.front();
        device.device_key += "-" + std::to_string(index);
        many_devices.push_back(std::move(device));
    }
    auto large_baseline = fixture_baseline;
    large_baseline.baseline_id = "large-radar-baseline";
    large_baseline.source = "large-source";
    CHECK(db.create_baseline(large_baseline, many_devices, error));
    CHECK(db.count_baseline_devices(large_baseline.baseline_id, error) == 1001);
    CHECK(db.list_baseline_devices(large_baseline.baseline_id, 2000).size() == 1001);

    spectre::core::RadarBaselineApproval approval;
    const auto start = std::chrono::steady_clock::now();
    approval.arm("unit-fixture", fixture_baseline.baseline_id, current, start);
    auto changed = current;
    changed.front().ip = "198.51.100.99";
    CHECK(!approval.confirm("unit-fixture", fixture_baseline.baseline_id, changed, start));
    approval.arm("unit-fixture", fixture_baseline.baseline_id, current, start);
    CHECK(!approval.confirm(other_source, fixture_baseline.baseline_id, current, start));
    approval.arm("unit-fixture", fixture_baseline.baseline_id, current, start);
    CHECK(!approval.confirm("unit-fixture", fixture_baseline.baseline_id, current, start + std::chrono::seconds(91)));
    approval.arm("unit-fixture", fixture_baseline.baseline_id, current, start);
    CHECK(approval.confirm("unit-fixture", fixture_baseline.baseline_id, current, start + std::chrono::seconds(1)));
    CHECK(!approval.confirm("unit-fixture", fixture_baseline.baseline_id, current, start + std::chrono::seconds(2)));
    CHECK(!service.import_text("host\nip=1\nend\nhost\nip=1\nend\n", "duplicate", other, error));
    CHECK(db.count_devices() == 4);
    db.close();

    const auto root = std::filesystem::temp_directory_path() / spectre::core::make_event_id("radar-tx-test");
    std::filesystem::create_directories(root);
    const auto db_path = (root / "investigation.db").string();
    spectre::core::InvestigationDatabase failing_db;
    CHECK(failing_db.open(db_path, error));
    CHECK(failing_db.migrate(error));
    sqlite3* raw = nullptr;
    CHECK(sqlite3_open(db_path.c_str(), &raw) == SQLITE_OK);
    if (raw) {
        CHECK(sqlite3_exec(raw, "CREATE TRIGGER reject_radar_device BEFORE INSERT ON devices "
                           "WHEN NEW.ip='198.51.100.20' BEGIN SELECT RAISE(ABORT,'test failure'); END; "
                           "CREATE TRIGGER reject_baseline_event BEFORE INSERT ON events "
                           "WHEN NEW.event_type='radar.baseline.created' BEGIN SELECT RAISE(ABORT,'test failure'); END;",
                           nullptr, nullptr, nullptr) == SQLITE_OK);
        sqlite3_close(raw);
    }
    spectre::core::EventBus failed_bus;
    int failed_events = 0;
    failed_bus.subscribe([&](const auto&) { ++failed_events; });
    spectre::core::RadarImportService failing_service(failed_bus, &failing_db);
    CHECK(!failing_service.import_text(fixture_text, "test", other, error));
    CHECK(failing_db.count_devices() == 0);
    CHECK(failing_db.count_events() == 0);
    CHECK(failed_events == 0);
    spectre::core::SecurityEvent failed_event;
    failed_event.event_id = "baseline-test-event";
    failed_event.event_type = "radar.baseline.created";
    failed_event.summary = "baseline test";
    CHECK(!failing_db.create_baseline(fixture_baseline, result.current_devices, error, &failed_event));
    CHECK(failing_db.count_baselines() == 0);
    failing_db.close();
    std::error_code cleanup_error;
    std::filesystem::remove_all(root, cleanup_error);
}

void append_u16_le(std::vector<std::uint8_t>& bytes, std::uint16_t value) {
    bytes.push_back(static_cast<std::uint8_t>(value & 0xffU));
    bytes.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xffU));
}

void append_u32_le(std::vector<std::uint8_t>& bytes, std::uint32_t value) {
    for (int shift = 0; shift < 32; shift += 8) bytes.push_back(static_cast<std::uint8_t>((value >> shift) & 0xffU));
}

void append_u16_be(std::vector<std::uint8_t>& bytes, std::uint16_t value) {
    bytes.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xffU));
    bytes.push_back(static_cast<std::uint8_t>(value & 0xffU));
}

void append_u32_be(std::vector<std::uint8_t>& bytes, std::uint32_t value) {
    for (int shift = 24; shift >= 0; shift -= 8) bytes.push_back(static_cast<std::uint8_t>((value >> shift) & 0xffU));
}

std::vector<std::uint8_t> make_dns_query_payload() {
    return {
        0x12,0x34, 0x01,0x00, 0x00,0x01, 0x00,0x00, 0x00,0x00, 0x00,0x00,
        0x07,'e','x','a','m','p','l','e', 0x03,'c','o','m', 0x00,
        0x00,0x01, 0x00,0x01
    };
}

std::vector<std::uint8_t> make_tls_client_hello_payload(const std::string& hostname) {
    std::vector<std::uint8_t> body{0x03, 0x03};
    body.insert(body.end(), 32, 0x00);
    body.push_back(0x00);
    append_u16_be(body, 2);
    append_u16_be(body, 0x1301);
    body.push_back(0x01);
    body.push_back(0x00);

    std::vector<std::uint8_t> name_entry{0x00};
    append_u16_be(name_entry, static_cast<std::uint16_t>(hostname.size()));
    name_entry.insert(name_entry.end(), hostname.begin(), hostname.end());
    std::vector<std::uint8_t> server_name_list;
    append_u16_be(server_name_list, static_cast<std::uint16_t>(name_entry.size()));
    server_name_list.insert(server_name_list.end(), name_entry.begin(), name_entry.end());
    std::vector<std::uint8_t> extensions;
    append_u16_be(extensions, 0x0000);
    append_u16_be(extensions, static_cast<std::uint16_t>(server_name_list.size()));
    extensions.insert(extensions.end(), server_name_list.begin(), server_name_list.end());
    append_u16_be(body, static_cast<std::uint16_t>(extensions.size()));
    body.insert(body.end(), extensions.begin(), extensions.end());

    std::vector<std::uint8_t> handshake{0x01};
    handshake.push_back(static_cast<std::uint8_t>((body.size() >> 16U) & 0xffU));
    handshake.push_back(static_cast<std::uint8_t>((body.size() >> 8U) & 0xffU));
    handshake.push_back(static_cast<std::uint8_t>(body.size() & 0xffU));
    handshake.insert(handshake.end(), body.begin(), body.end());

    std::vector<std::uint8_t> record{0x16, 0x03, 0x01};
    append_u16_be(record, static_cast<std::uint16_t>(handshake.size()));
    record.insert(record.end(), handshake.begin(), handshake.end());
    return record;
}

std::vector<std::uint8_t> make_ipv4_transport_frame(std::uint8_t protocol,
                                                     std::uint16_t source_port,
                                                     std::uint16_t destination_port,
                                                     const std::vector<std::uint8_t>& payload,
                                                     std::uint8_t destination_last_octet) {
    const std::uint16_t transport_length = static_cast<std::uint16_t>((protocol == 17 ? 8 : 20) + payload.size());
    const std::uint16_t ip_length = static_cast<std::uint16_t>(20 + transport_length);
    std::vector<std::uint8_t> frame{
        0xaa,0xbb,0xcc,0x00,0x00,0x01,
        0x02,0x00,0x00,0x00,0x10,0x10,
        0x08,0x00,
        0x45,0x00,
    };
    append_u16_be(frame, ip_length);
    frame.insert(frame.end(), {0x00,0x01, 0x00,0x00, 0x40,protocol, 0x00,0x00,
                               198,51,100,10,
                               198,51,100,destination_last_octet});
    append_u16_be(frame, source_port);
    append_u16_be(frame, destination_port);
    if (protocol == 17) {
        append_u16_be(frame, transport_length);
        append_u16_be(frame, 0);
    }
    else {
        append_u32_be(frame, 1);
        append_u32_be(frame, 0);
        frame.insert(frame.end(), {0x50, 0x18});
        append_u16_be(frame, 8192);
        append_u16_be(frame, 0);
        append_u16_be(frame, 0);
    }
    frame.insert(frame.end(), payload.begin(), payload.end());
    return frame;
}

void append_pcap_record(std::vector<std::uint8_t>& bytes,
                        const std::vector<std::uint8_t>& frame,
                        std::uint32_t seconds) {
    append_u32_le(bytes, seconds);
    append_u32_le(bytes, 123456);
    append_u32_le(bytes, static_cast<std::uint32_t>(frame.size()));
    append_u32_le(bytes, static_cast<std::uint32_t>(frame.size()));
    bytes.insert(bytes.end(), frame.begin(), frame.end());
}

std::vector<std::uint8_t> make_test_pcap() {
    std::vector<std::uint8_t> bytes{0xd4, 0xc3, 0xb2, 0xa1};
    append_u16_le(bytes, 2);
    append_u16_le(bytes, 4);
    append_u32_le(bytes, 0);
    append_u32_le(bytes, 0);
    append_u32_le(bytes, 65535);
    append_u32_le(bytes, 1);

    append_pcap_record(bytes, make_ipv4_transport_frame(17, 12345, 53, make_dns_query_payload(), 20), 1767225600);
    append_pcap_record(bytes, make_ipv4_transport_frame(6, 12346, 443, make_tls_client_hello_payload("example.com"), 20), 1767225601);
    return bytes;
}

void test_pcap_analyzer() {
    spectre::core::PcapAnalysis analysis;
    std::string error;
    CHECK(spectre::core::analyze_pcap_bytes(make_test_pcap(), analysis, error));
    CHECK(analysis.packet_count == 2);
    CHECK(analysis.ethernet_count == 2);
    CHECK(analysis.ipv4_count == 2);
    CHECK(analysis.udp_count == 1);
    CHECK(analysis.tcp_count == 1);
    CHECK(analysis.dns_count == 1);
    CHECK(analysis.tls_client_hello_count == 1);
    CHECK(analysis.endpoints.size() == 2);
    CHECK(analysis.conversations.size() == 2);
    CHECK(analysis.packets.size() == 2);
    if (!analysis.packets.empty()) {
        CHECK(analysis.packets.front().protocol == "UDP");
        CHECK(analysis.packets.front().source == "198.51.100.10");
        CHECK(analysis.packets.front().destination_port == 53);
        CHECK(analysis.packets.front().dns);
        CHECK(analysis.packets.front().dns_query == "example.com");
        CHECK(analysis.packets.front().prefix.size() == 32);
        CHECK(spectre::core::pcap_packet_protocol_tree(analysis.packets.front()) == "eth > ipv4 > udp > dns");
        CHECK(spectre::core::pcap_packet_hex_preview(analysis.packets.front(), 4) == "aa bb cc 00 ..");
    }
    if (analysis.packets.size() > 1) {
        const auto& tls_packet = analysis.packets[1];
        CHECK(tls_packet.protocol == "TCP");
        CHECK(tls_packet.destination_port == 443);
        CHECK(tls_packet.tls_client_hello);
        CHECK(tls_packet.tls_server_name == "example.com");
        CHECK(spectre::core::pcap_packet_protocol_tree(tls_packet) == "eth > ipv4 > tcp > tls");
    }
    const auto endpoint_summaries = spectre::core::summarize_pcap_endpoints(analysis);
    CHECK(endpoint_summaries.size() == 2);
    if (!endpoint_summaries.empty()) CHECK(endpoint_summaries.front().bytes > 0);
    const auto conversation_summaries = spectre::core::summarize_pcap_conversations(analysis);
    CHECK(conversation_summaries.size() == 2);
    if (!conversation_summaries.empty()) {
        CHECK(conversation_summaries.front().packets == 1);
        const auto dns_conversation = std::find_if(conversation_summaries.begin(), conversation_summaries.end(), [](const auto& row) {
            return row.dns_packets == 1 && row.key.find("198.51.100.10:12345") != std::string::npos;
        });
        CHECK(dns_conversation != conversation_summaries.end());
    }
    CHECK(spectre::core::pcap_analysis_summary(analysis).find("2 packets") != std::string::npos);

    const auto pcap_path = std::filesystem::temp_directory_path() /
        ("spectre-streamed-pcap-" + spectre::core::make_event_id("test") + ".pcap");
    const auto pcap_bytes = make_test_pcap();
    {
        std::ofstream output(pcap_path, std::ios::binary);
        output.write(reinterpret_cast<const char*>(pcap_bytes.data()), static_cast<std::streamsize>(pcap_bytes.size()));
    }
    spectre::core::PcapAnalysis streamed;
    CHECK(spectre::core::analyze_pcap_file(pcap_path.string(), streamed, error));
    CHECK(streamed.packet_count == analysis.packet_count);
    CHECK(streamed.dns_count == analysis.dns_count);
    CHECK(streamed.tls_client_hello_count == analysis.tls_client_hello_count);
    std::error_code pcap_cleanup_error;
    std::filesystem::remove(pcap_path, pcap_cleanup_error);

    const std::vector<std::uint8_t> invalid{1,2,3};
    CHECK(!spectre::core::analyze_pcap_bytes(invalid, analysis, error));
    CHECK(!error.empty());
    auto oversized_record = make_test_pcap();
    oversized_record.resize(24);
    append_u32_le(oversized_record, 0);
    append_u32_le(oversized_record, 0);
    append_u32_le(oversized_record, 0xffffffffU);
    append_u32_le(oversized_record, 0xffffffffU);
    CHECK(!spectre::core::analyze_pcap_bytes(oversized_record, analysis, error));
    CHECK(error.find("frame bound") != std::string::npos);
    const auto oversized_path = std::filesystem::temp_directory_path() /
        ("spectre-oversized-pcap-" + spectre::core::make_event_id("test") + ".pcap");
    {
        std::ofstream output(oversized_path, std::ios::binary);
        output.write(reinterpret_cast<const char*>(oversized_record.data()), static_cast<std::streamsize>(oversized_record.size()));
    }
    CHECK(!spectre::core::analyze_pcap_file(oversized_path.string(), analysis, error));
    CHECK(error.find("record length is invalid") != std::string::npos);
    std::filesystem::remove(oversized_path, pcap_cleanup_error);

    // A small capture can contain millions of zero-length records. Bound CPU
    // work as well as input bytes and discard partial output on limit breach.
    auto many_records = make_test_pcap();
    many_records.resize(24);
    constexpr std::size_t pcap_record_cap = 8192;
    many_records.reserve(24 + (pcap_record_cap + 1) * 16);
    for (std::size_t index = 0; index <= pcap_record_cap; ++index) {
        many_records.insert(many_records.end(), 16, 0);
    }
    CHECK(!spectre::core::analyze_pcap_bytes(many_records, analysis, error));
    CHECK(error.find("8,192 packet analysis limit") != std::string::npos);
    CHECK(analysis.packet_count == 0);
}


void test_trust_fixture() {
    const std::string fixture_text = R"FIXTURE(
name=USB unit fixture
device
path=/sys/bus/usb/devices/1-1
vendor_id=046d
product_id=c31c
manufacturer=Logitech
product=USB Keyboard
serial=KB-001
class=hid
end
device
path=/sys/bus/usb/devices/1-2
vendor_id=0781
product_id=5567
product=Flash Drive
serial=FD-001
class=mass-storage
end
)FIXTURE";
    spectre::core::TrustFixture fixture;
    std::string error;
    CHECK(spectre::core::parse_trust_fixture(fixture_text, fixture, error));
    if (!error.empty()) std::cerr << error << '\n';
    CHECK(fixture.devices.size() == 2);
    CHECK(fixture.devices.front().device_class == "hid");
    CHECK(spectre::core::usb_device_key(fixture.devices.front()) == "046d:c31c:KB-001");
    CHECK(spectre::core::usb_device_hint(fixture.devices.front()) == "input-capable");
    CHECK(spectre::core::trust_fixture_summary(fixture).find("2 devices") != std::string::npos);

    spectre::core::TrustFixture invalid;
    CHECK(!spectre::core::parse_trust_fixture("device\nend\n", invalid, error));
    CHECK(!error.empty());
    CHECK(!spectre::core::parse_trust_fixture("device\npath=/x\nvendor_id=zzzz\nproduct_id=1234\nend\n", invalid, error));
    CHECK(!spectre::core::parse_trust_fixture("device\npath=/x\nvendor_id=1234\nvendor_id=5678\nproduct_id=1234\nend\n", invalid, error));
    CHECK(!spectre::core::parse_trust_fixture("name=first\nname=second\ndevice\npath=/x\nvendor_id=1234\nproduct_id=5678\nend\n", invalid, error));
    CHECK(!spectre::core::parse_trust_fixture(std::string(65537, '\n'), invalid, error));
    CHECK(error.find("too many lines") != std::string::npos);
}

void test_trust_import_service() {
    const std::string fixture_text = R"FIXTURE(
name=USB import unit fixture
device
path=/sys/bus/usb/devices/1-1
vendor_id=046d
product_id=c31c
manufacturer=Logitech
product=USB Keyboard
serial=KB-001
class=hid
end
device
path=/sys/bus/usb/devices/1-2
vendor_id=0fe6
product_id=9700
product=USB Ethernet
serial=NET-001
class=network
end
)FIXTURE";

    spectre::core::EventBus bus;
    int published = 0;
    bus.subscribe([&](const auto&) { ++published; });

    spectre::core::InvestigationDatabase db;
    std::string error;
    CHECK(db.open(":memory:", error));
    CHECK(db.migrate(error));

    spectre::core::TrustImportService service(bus, &db);
    spectre::core::TrustImportResult result;
    CHECK(service.import_text(fixture_text, "unit-usb-fixture", result, error));
    if (!error.empty()) std::cerr << error << '\n';
    CHECK(result.devices == 2);
    CHECK(result.devices_upserted == 2);
    CHECK(result.new_events == 3);
    CHECK(published == 3);
    CHECK(db.count_usb_devices() == 2);
    CHECK(db.count_events() == 3);
    const auto devices = db.list_usb_devices();
    CHECK(devices.size() == 2);
    if (!devices.empty()) CHECK(devices.front().vendor_id.size() == 4);

    const auto keyboard = std::find_if(result.current_devices.begin(), result.current_devices.end(),
                                       [](const auto& device) { return device.serial == "KB-001"; });
    CHECK(keyboard != result.current_devices.end());
    const auto keyboard_key = keyboard == result.current_devices.end() ? std::string{} : keyboard->device_key;
    spectre::core::UsbDeviceRecord original_keyboard;
    CHECK(db.find_usb_device(keyboard_key, original_keyboard));

    auto descriptor_changed = result.current_devices;
    if (!descriptor_changed.empty()) {
        descriptor_changed.front().vendor_id = "ffff";
        CHECK(spectre::core::compare_usb_baseline(result.current_devices, descriptor_changed).changed == 1);
        descriptor_changed.front() = result.current_devices.front();
        descriptor_changed.front().product_id = "ffff";
        CHECK(spectre::core::compare_usb_baseline(result.current_devices, descriptor_changed).changed == 1);
    }

    spectre::core::TrustImportResult second;
    CHECK(service.import_text(fixture_text, "unit-usb-fixture", second, error));
    CHECK(second.new_events == 0);
    CHECK(second.devices_upserted == 2);
    CHECK(published == 3);
    CHECK(db.count_events() == 3);

    std::string changed_fixture = fixture_text;
    const auto product_pos = changed_fixture.find("product=USB Keyboard");
    CHECK(product_pos != std::string::npos);
    changed_fixture.replace(product_pos, std::string("product=USB Keyboard").size(), "product=Keyboard Remapper");
    spectre::core::TrustImportResult changed;
    CHECK(service.import_text(changed_fixture, "unit-usb-fixture", changed, error));
    CHECK(changed.changed_devices == 1);
    CHECK(changed.new_events == 2);
    CHECK(db.count_events() == 5);
    spectre::core::UsbDeviceRecord changed_keyboard;
    CHECK(db.find_usb_device(keyboard_key, changed_keyboard));
    CHECK(changed_keyboard.product == "Keyboard Remapper");
    CHECK(changed_keyboard.first_seen_ms == original_keyboard.first_seen_ms);
    CHECK(service.import_text(fixture_text, "unit-usb-fixture", second, error));
    CHECK(second.changed_devices == 1);
    CHECK(service.import_text(changed_fixture, "unit-usb-fixture", second, error));
    CHECK(second.changed_devices == 1);
    spectre::core::TrustImportResult other_source;
    CHECK(service.import_text(fixture_text, "unit-usb-live", other_source, error));
    CHECK(db.count_usb_devices() == 4);
    const auto other_first = other_source.current_devices.begin();
    const auto result_first = result.current_devices.begin();
    CHECK(other_first != other_source.current_devices.end());
    CHECK(result_first != result.current_devices.end());
    if (other_first != other_source.current_devices.end() &&
        result_first != result.current_devices.end()) {
        CHECK(other_first->device_key != result_first->device_key);
    }
    const auto import_root = std::filesystem::temp_directory_path() / spectre::core::make_event_id("usb-import-boundary");
    std::filesystem::create_directories(import_root);
    const auto import_file = import_root / "inventory.fixture";
    { std::ofstream output(import_file, std::ios::binary); output << fixture_text; }
    const auto import_link = import_root / "inventory-link.fixture";
    std::error_code import_link_error;
    std::filesystem::create_symlink(import_file, import_link, import_link_error);
    if (!import_link_error) {
        spectre::core::TrustImportService file_service(bus, nullptr);
        CHECK(!file_service.import_file(import_link.string(), "unit-usb-file", other_source, error));
    }
    std::error_code import_cleanup_error;
    std::filesystem::remove_all(import_root, import_cleanup_error);
    spectre::core::TrustFixture empty;
    empty.name = "empty live inventory";
    CHECK(service.import_inventory(empty, "unit-usb-live", other_source, error));
    CHECK(other_source.devices == 0);
    CHECK(db.count_usb_devices() == 4);
    spectre::core::TrustFixture hostile;
    hostile.name = "hostile";
    hostile.devices.push_back(spectre::core::TrustUsbDevice{"/x", "1234", "abcd", "", "bad\nend", "", "hid"});
    CHECK(!service.import_inventory(hostile, "unit-usb-live", other_source, error));
    CHECK(db.count_usb_devices() == 4);
    spectre::core::BaselineRecord usb_baseline{"usb-test-1", "test", 1, "unit-usb-fixture"};
    CHECK(db.create_usb_baseline(usb_baseline, result.current_devices, error));
    spectre::core::BaselineRecord loaded;
    bool found = false;
    CHECK(db.latest_usb_baseline_for_source("unit-usb-fixture", loaded, found, error));
    CHECK(found && loaded.baseline_id == usb_baseline.baseline_id);
    std::vector<spectre::core::UsbDeviceRecord> saved;
    CHECK(db.list_usb_baseline_devices(loaded.baseline_id, saved, error));
    CHECK(saved.size() == 2);
    std::vector<spectre::core::UsbDeviceRecord> invalid_saved;
    CHECK(!db.list_usb_baseline_devices(std::string(129, 'x'), invalid_saved, error));
    CHECK(error.find("USB baseline id is invalid") != std::string::npos);
    auto diff = spectre::core::compare_usb_baseline(saved, changed.current_devices);
    CHECK(diff.changed == 1 && diff.added == 0 && diff.not_seen == 0);
    diff = spectre::core::compare_usb_baseline(saved, {});
    CHECK(diff.not_seen == 2);
    CHECK(db.latest_usb_baseline_for_source("unit-usb-live", loaded, found, error));
    CHECK(!found);
    spectre::core::UsbBaselineApproval approval;
    const auto now = std::chrono::steady_clock::now();
    approval.arm("unit-usb-fixture", usb_baseline.baseline_id, result.current_devices, now);
    CHECK(!approval.confirm("unit-usb-fixture", usb_baseline.baseline_id, changed.current_devices, now));
    approval.arm("unit-usb-fixture", usb_baseline.baseline_id, result.current_devices, now);
    CHECK(!approval.confirm("unit-usb-fixture", usb_baseline.baseline_id, result.current_devices, now + std::chrono::seconds(91)));
    approval.arm("unit-usb-fixture", usb_baseline.baseline_id, result.current_devices, now);
    CHECK(approval.confirm("unit-usb-fixture", usb_baseline.baseline_id, result.current_devices, now));
    spectre::core::BaselineRecord second_baseline{"usb-test-2", "test", 2, "unit-usb-fixture"};
    CHECK(!db.create_usb_baseline(second_baseline, changed.current_devices, error, nullptr, "stale"));
    CHECK(db.create_usb_baseline(second_baseline, changed.current_devices, error, nullptr, usb_baseline.baseline_id));
    CHECK(db.list_usb_baseline_devices(usb_baseline.baseline_id, saved, error));
    CHECK(spectre::core::compare_usb_baseline(saved, changed.current_devices).changed == 1);
    spectre::core::BaselineRecord invalid_baseline{"usb-test-invalid", "test", 3, "unit-usb-fixture"};
    auto duplicates = changed.current_devices;
    duplicates.push_back(duplicates.front());
    CHECK(!db.create_usb_baseline(invalid_baseline, duplicates, error, nullptr, second_baseline.baseline_id));
    CHECK(db.latest_usb_baseline_for_source("unit-usb-fixture", loaded, found, error));
    CHECK(found && loaded.baseline_id == second_baseline.baseline_id);
    spectre::core::BaselineRecord empty_baseline{"usb-test-empty", "test", 4, "unit-usb-live"};
    CHECK(db.create_usb_baseline(empty_baseline, {}, error));
    CHECK(db.list_usb_baseline_devices(empty_baseline.baseline_id, saved, error));
    CHECK(saved.empty());
    db.close();

    const auto root = std::filesystem::temp_directory_path() / spectre::core::make_event_id("usb-tx-test");
    std::filesystem::create_directories(root);
    const auto db_path = (root / "investigation.db").string();
    spectre::core::InvestigationDatabase failing_db;
    CHECK(failing_db.open(db_path, error));
    CHECK(failing_db.migrate(error));
    sqlite3* raw = nullptr;
    CHECK(sqlite3_open(db_path.c_str(), &raw) == SQLITE_OK);
    if (raw) {
        CHECK(sqlite3_exec(raw, "CREATE TRIGGER reject_usb BEFORE INSERT ON usb_devices "
                           "WHEN NEW.product='USB Ethernet' BEGIN SELECT RAISE(ABORT,'test failure'); END;",
                           nullptr, nullptr, nullptr) == SQLITE_OK);
        sqlite3_close(raw);
    }
    spectre::core::EventBus failing_bus;
    int failure_events = 0;
    failing_bus.subscribe([&](const auto&) { ++failure_events; });
    spectre::core::TrustImportService failing_service(failing_bus, &failing_db);
    CHECK(!failing_service.import_text(fixture_text, "unit-usb", other_source, error));
    CHECK(failing_db.count_usb_devices() == 0);
    CHECK(failing_db.count_events() == 0);
    CHECK(failure_events == 0);
    spectre::core::CancellationToken cancelled;
    cancelled.cancel();
    CHECK(!failing_service.import_inventory(empty, "unit-usb", other_source, error, &cancelled));
    CHECK(failing_db.count_events() == 0);
    failing_db.close();
    std::error_code cleanup_error;
    std::filesystem::remove_all(root, cleanup_error);
}


void test_sha256() {
    CHECK(spectre::core::sha256_hex("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    CHECK(spectre::core::sha256_hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    const std::string long_input(100000, 'a');
    CHECK(spectre::core::sha256_hex(long_input).size() == 64);
}

void test_forensic_export() {
    spectre::core::InvestigationDatabase db;
    std::string error;
    CHECK(db.open(":memory:", error));
    CHECK(db.migrate(error));
    CHECK(db.ensure_default_case(error));
    spectre::core::CaseRecord export_case;
    export_case.case_id = "case-forensic-export";
    export_case.title = "Forensic export case";
    export_case.status = "open";
    export_case.created_at_ms = spectre::core::unix_time_ms();
    export_case.updated_at_ms = export_case.created_at_ms;
    CHECK(db.create_case(export_case, error));

    spectre::core::SecurityEvent event;
    event.event_id = "forensic-test-event";
    event.module = spectre::core::Module::Forensic;
    event.severity = spectre::core::Severity::Info;
    event.event_type = "forensic.test";
    event.timestamp_ms = spectre::core::unix_time_ms();
    event.summary = "export test event";
    event.details_json = "{}";
    event.source = "unit-test";
    CHECK(db.insert_event(event, error));
    for (int index = 0; index < 33; ++index) {
        spectre::core::CaseNoteRecord note;
        note.note_id = "forensic-export-note-" + std::to_string(index);
        note.case_id = "default";
        note.event_id = event.event_id;
        note.note = "paged note " + std::to_string(index);
        note.created_at_ms = event.timestamp_ms + index;
        note.source = "unit-test";
        CHECK(db.insert_case_note(note, error));
    }

    const auto root = std::filesystem::temp_directory_path() /
        ("spectre-forensic-test-" + spectre::core::make_event_id("run"));
    std::filesystem::create_directories(root);
    const auto payload_path = root / "payload.bin";
    {
        std::ofstream payload(payload_path, std::ios::binary);
        payload << "evidence";
    }
    spectre::core::EvidenceItemRecord payload_item;
    payload_item.evidence_id = "export-payload";
    payload_item.case_id = "default";
    payload_item.kind = "photo";
    payload_item.title = "payload";
    payload_item.path = payload_path.string();
    payload_item.sha256 = spectre::core::sha256_hex("evidence");
    payload_item.size_bytes = 8;
    payload_item.created_at_ms = event.timestamp_ms;
    payload_item.source = "unit-test";
    bool payload_inserted = false;
    CHECK(db.insert_evidence_item(payload_item, error, &payload_inserted));
    CHECK(payload_inserted);

    spectre::core::ForensicExportResult result;
    CHECK(spectre::core::export_forensic_bundle(db, root.string(), result, error, nullptr, {}, export_case.case_id));
    if (!error.empty()) std::cerr << error << '\n';
    CHECK(result.event_count == 1);
    CHECK(result.case_count == 2);
    CHECK(result.case_id == export_case.case_id);
    CHECK(result.files.size() == 14);
    CHECK(result.table_counts.at("events") == 1);
    CHECK(result.manifest_sha256.size() == 64);
    CHECK(result.chain_hash == spectre::core::compute_evidence_chain_hash(result.files));
    CHECK(std::filesystem::exists(result.manifest_path));
    {
        std::ifstream input(result.manifest_path, std::ios::binary);
        const std::string contents((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
        CHECK(contents.find("\"complete\": true") != std::string::npos);
        CHECK(contents.find("\"table_counts\"") != std::string::npos);
        CHECK(contents.find("\"case_id\": \"case-forensic-export\"") != std::string::npos);
    }
    CHECK(db.count_evidence_manifests() == 1);
    // Bundle metadata must use a portable payload path and must not disclose
    // the exporting user's local data directory. The source DB stays intact.
    const auto exported_evidence_json = std::filesystem::path(result.export_directory) / "evidence_items.json";
    {
        std::ifstream input(exported_evidence_json, std::ios::binary);
        const std::string contents((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
        CHECK(contents.find(payload_path.string()) == std::string::npos);
        CHECK(contents.find(payload_path.filename().string()) == std::string::npos);
        CHECK(contents.find("evidence/") != std::string::npos);
    }
    const auto source_evidence = db.list_evidence_items(10, 0);
    CHECK(source_evidence.size() == 1);
    if (!source_evidence.empty()) CHECK(source_evidence.front().path == payload_path.string());
    spectre::core::InvestigationDatabase portable_snapshot;
    CHECK(portable_snapshot.open((std::filesystem::path(result.export_directory) / "investigation.sqlite3").string(), error));
    const auto exported_evidence = portable_snapshot.list_evidence_items(10, 0);
    CHECK(exported_evidence.size() == 1);
    if (!exported_evidence.empty()) {
        CHECK(exported_evidence.front().path.rfind("evidence/", 0) == 0);
        CHECK(exported_evidence.front().path.find(payload_path.string()) == std::string::npos);
        CHECK(exported_evidence.front().path.find(payload_path.filename().string()) == std::string::npos);
    }
    portable_snapshot.close();
    const auto manifests = db.list_evidence_manifests();
    CHECK(manifests.size() == 1);
    if (!manifests.empty()) {
        CHECK(manifests.front().manifest_id == result.manifest_id);
        CHECK(manifests.front().manifest_sha256 == result.manifest_sha256);
        CHECK(manifests.front().case_id == export_case.case_id);
        CHECK(manifests.front().export_path == result.export_directory);
    }

    spectre::core::ForensicVerificationResult verification;
    CHECK(spectre::core::verify_forensic_bundle(result.export_directory, verification, error));
    CHECK(verification.files_checked == 14);
    CHECK(verification.chain_valid);
    CHECK(verification.mismatches.empty());
    CHECK(!verification.manifest_authenticated);
    CHECK(verification.manifest_sha256 == result.manifest_sha256);
    CHECK(spectre::core::verify_forensic_bundle(result.export_directory, verification, error, result.manifest_sha256));
    CHECK(verification.manifest_authenticated);
    const auto incomplete_copy = root / "incomplete-copy";
    std::filesystem::copy(result.export_directory, incomplete_copy,
                          std::filesystem::copy_options::recursive);
    {
        const auto incomplete_manifest = incomplete_copy / "manifest.json";
        std::ifstream input(incomplete_manifest, std::ios::binary);
        std::string contents((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
        const auto complete_marker = contents.find("\"complete\": true");
        CHECK(complete_marker != std::string::npos);
        if (complete_marker != std::string::npos) {
            contents.replace(complete_marker, std::string("\"complete\": true").size(), "\"complete\": false");
            std::ofstream output(incomplete_manifest, std::ios::binary | std::ios::trunc);
            output << contents;
        }
    }
    CHECK(!spectre::core::verify_forensic_bundle(incomplete_copy.string(), verification, error));
    CHECK(error.find("complete export") != std::string::npos);
    const auto legacy_copy = root / "legacy-copy";
    std::filesystem::copy(result.export_directory, legacy_copy,
                          std::filesystem::copy_options::recursive);
    {
        const auto legacy_manifest = legacy_copy / "manifest.json";
        std::ifstream input(legacy_manifest, std::ios::binary);
        std::string contents((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
        const auto complete_marker = contents.find("  \"complete\": true,\n");
        CHECK(complete_marker != std::string::npos);
        if (complete_marker != std::string::npos) {
            contents.erase(complete_marker, std::string("  \"complete\": true,\n").size());
            std::ofstream output(legacy_manifest, std::ios::binary | std::ios::trunc);
            output << contents;
        }
    }
    CHECK(spectre::core::verify_forensic_bundle(legacy_copy.string(), verification, error));
    CHECK(verification.chain_valid);
    spectre::core::CancellationToken export_cancelled;
    export_cancelled.cancel();
    spectre::core::ForensicExportResult cancelled_result;
    CHECK(!spectre::core::export_forensic_bundle(db, root.string(), cancelled_result, error, &export_cancelled));
    CHECK(error.find("cancelled") != std::string::npos);
    CHECK(cancelled_result.export_directory.empty());
    CHECK(db.count_evidence_manifests() == 1);
    CHECK(!spectre::core::verify_forensic_bundle(result.export_directory, verification, error, result.manifest_sha256, &export_cancelled));
    CHECK(error.find("cancelled") != std::string::npos);
    CHECK(!db.write_snapshot((root / "cancelled.sqlite3").string(), error, &export_cancelled));
    CHECK(!std::filesystem::exists(root / "cancelled.sqlite3"));
    spectre::core::CancellationToken interrupted;
    bool reached_copy = false;
    spectre::core::ForensicExportResult interrupted_result;
    CHECK(!spectre::core::export_forensic_bundle(db, root.string(), interrupted_result, error, &interrupted,
        [&](const std::string& stage) {
            if (stage == "Copying evidence payloads") { reached_copy = true; interrupted.cancel(); }
        }));
    CHECK(reached_copy);
    CHECK(error.find("cancelled") != std::string::npos);
    CHECK(!interrupted_result.export_directory.empty());
    CHECK(!std::filesystem::exists(interrupted_result.export_directory));
    CHECK(db.count_evidence_manifests() == 1);
    CHECK(!spectre::core::verify_forensic_bundle(result.export_directory, verification, error, std::string(64, '0')));
    CHECK(error.find("trusted digest") != std::string::npos);

    const auto altered_copy = root / "altered-copy";
    std::filesystem::copy(result.export_directory, altered_copy,
                          std::filesystem::copy_options::recursive);
    {
        std::ofstream altered(altered_copy / "events.json", std::ios::binary | std::ios::app);
        altered << "tampered";
    }
    spectre::core::ForensicVerificationResult tampered;
    CHECK(!spectre::core::verify_forensic_bundle(altered_copy.string(), tampered, error));
    CHECK(!tampered.mismatches.empty());

    const auto extra_copy = root / "extra-copy";
    std::filesystem::copy(result.export_directory, extra_copy,
                          std::filesystem::copy_options::recursive);
    { std::ofstream extra(extra_copy / "unregistered.txt", std::ios::binary); extra << "unregistered content"; }
    spectre::core::ForensicVerificationResult extra_file;
    CHECK(!spectre::core::verify_forensic_bundle(extra_copy.string(), extra_file, error));
    CHECK(std::any_of(extra_file.mismatches.begin(), extra_file.mismatches.end(), [](const std::string& mismatch) {
        return mismatch.find("unregistered.txt") != std::string::npos;
    }));

    // Exports must include records beyond the former 500-row limit and keep
    // a usable full database snapshot alongside the JSON views.
    for (int index = 0; index < 510; ++index) {
        event.event_id = "export-many-" + std::to_string(index);
        event.summary = "paged event [value]";
        CHECK(db.insert_event(event, error));
    }
    spectre::core::ForensicExportResult large;
    CHECK(spectre::core::export_forensic_bundle(db, root.string(), large, error));
    if (!error.empty()) std::cerr << error << '\n';
    CHECK(large.event_count == 511);
    CHECK(large.table_counts.at("events") == 511);
    const auto count_occurrences = [](const std::filesystem::path& path, const std::string& marker) {
        std::ifstream input(path, std::ios::binary);
        const std::string contents((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
        std::size_t count = 0;
        for (std::size_t position = 0; (position = contents.find(marker, position)) != std::string::npos;
             position += marker.size()) ++count;
        return count;
    };
    CHECK(count_occurrences(std::filesystem::path(large.export_directory) / "events.json", "\"event_id\":") == 511);
    CHECK(count_occurrences(std::filesystem::path(large.export_directory) / "events.json", "paged event [value]") == 510);
    CHECK(count_occurrences(std::filesystem::path(large.export_directory) / "case_notes.json", "\"note_id\":") == 33);
    spectre::core::InvestigationDatabase snapshot;
    CHECK(snapshot.open((std::filesystem::path(large.export_directory) / "investigation.sqlite3").string(), error));
    CHECK(snapshot.count_events() == 511);
    const auto portable_manifests = snapshot.list_evidence_manifests(10);
    CHECK(portable_manifests.size() == 1);
    if (!portable_manifests.empty()) {
        CHECK(portable_manifests.front().export_path.rfind("local-export/", 0) == 0);
        CHECK(portable_manifests.front().export_path.find(root.string()) == std::string::npos);
    }
    snapshot.close();
    spectre::core::ForensicVerificationResult large_verification;
    CHECK(spectre::core::verify_forensic_bundle(large.export_directory, large_verification, error));

    // TRUST anchors and their event details must not export host-local paths
    // or filenames. The private source database retains both for rechecking.
    spectre::core::FileAnchorRecord local_anchor;
    local_anchor.anchor_id = "file-anchor-" + spectre::core::sha256_hex(payload_path.string()).substr(0, 24);
    local_anchor.path = payload_path.string();
    local_anchor.sha256 = payload_item.sha256;
    local_anchor.size_bytes = payload_item.size_bytes;
    local_anchor.first_seen_ms = event.timestamp_ms;
    local_anchor.last_seen_ms = event.timestamp_ms;
    local_anchor.status = "created";
    local_anchor.source = "unit-test";
    CHECK(db.upsert_file_anchor(local_anchor, error));
    spectre::core::SecurityEvent anchor_event;
    anchor_event.event_id = "forensic-local-path-anchor-event";
    anchor_event.module = spectre::core::Module::Trust;
    anchor_event.severity = spectre::core::Severity::Low;
    anchor_event.event_type = "trust.file_anchor.created";
    anchor_event.timestamp_ms = event.timestamp_ms;
    anchor_event.summary = "File trust anchor created: " + payload_path.filename().string();
    anchor_event.details_json = std::string("{\"path\":\"") + spectre::core::json_escape(payload_path.string()) +
        "\",\"expected_sha256\":\"" + local_anchor.sha256 + "\",\"observed_sha256\":\"" +
        local_anchor.sha256 + "\"}";
    anchor_event.source = "unit-test";
    anchor_event.correlation_id = local_anchor.anchor_id;
    CHECK(db.insert_event(anchor_event, error));
    spectre::core::ForensicExportResult private_path_export;
    CHECK(spectre::core::export_forensic_bundle(db, root.string(), private_path_export, error));
    if (!error.empty()) std::cerr << error << '\n';
    spectre::core::InvestigationDatabase private_path_snapshot;
    CHECK(private_path_snapshot.open((std::filesystem::path(private_path_export.export_directory) / "investigation.sqlite3").string(), error));
    const auto portable_anchors = private_path_snapshot.list_file_anchors(10, 0);
    CHECK(portable_anchors.size() == 1);
    if (!portable_anchors.empty()) {
        CHECK(portable_anchors.front().path.rfind("local-anchor/", 0) == 0);
        CHECK(portable_anchors.front().anchor_id.rfind("export-anchor-", 0) == 0);
        CHECK(portable_anchors.front().path.find(payload_path.string()) == std::string::npos);
    }
    const auto exported_events = private_path_snapshot.list_events(1024, 0);
    const auto portable_event = std::find_if(exported_events.begin(), exported_events.end(), [](const auto& candidate) {
        return candidate.event_id == "forensic-local-path-anchor-event";
    });
    CHECK(portable_event != exported_events.end());
    if (portable_event != exported_events.end()) {
        CHECK(portable_event->summary == "File trust anchor created");
        CHECK(portable_event->details_json.find(spectre::core::json_escape(payload_path.string())) == std::string::npos);
        CHECK(portable_event->details_json.find(payload_path.filename().string()) == std::string::npos);
        if (!portable_anchors.empty()) CHECK(portable_event->correlation_id == portable_anchors.front().anchor_id);
    }
    private_path_snapshot.close();
    spectre::core::FileAnchorRecord source_anchor;
    CHECK(db.find_file_anchor(payload_path.string(), source_anchor));
    CHECK(source_anchor.anchor_id == local_anchor.anchor_id);
    CHECK(source_anchor.path == payload_path.string());
    const auto source_events = db.list_events(1024, 0);
    const auto source_anchor_event = std::find_if(source_events.begin(), source_events.end(), [](const auto& candidate) {
        return candidate.event_id == "forensic-local-path-anchor-event";
    });
    CHECK(source_anchor_event != source_events.end());
    if (source_anchor_event != source_events.end()) {
        CHECK(source_anchor_event->details_json.find(spectre::core::json_escape(payload_path.string())) != std::string::npos);
        CHECK(source_anchor_event->correlation_id == local_anchor.anchor_id);
    }
    const auto sqlite_export_path = std::filesystem::path(private_path_export.export_directory) / "investigation.sqlite3";
    std::ifstream exported_sqlite(sqlite_export_path, std::ios::binary);
    const std::string exported_sqlite_bytes((std::istreambuf_iterator<char>(exported_sqlite)), std::istreambuf_iterator<char>());
    CHECK(exported_sqlite_bytes.find(payload_path.string()) == std::string::npos);
    CHECK(exported_sqlite_bytes.find(payload_path.filename().string()) == std::string::npos);
    std::ifstream exported_events_file(std::filesystem::path(private_path_export.export_directory) / "events.json", std::ios::binary);
    const std::string exported_events_text((std::istreambuf_iterator<char>(exported_events_file)), std::istreambuf_iterator<char>());
    CHECK(exported_events_text.find(payload_path.string()) == std::string::npos);
    CHECK(exported_events_text.find(spectre::core::json_escape(payload_path.string())) == std::string::npos);
    CHECK(exported_events_text.find(payload_path.filename().string()) == std::string::npos);

    // An altered evidence file must not be silently included in a bundle.
    { std::ofstream changed(payload_path, std::ios::binary | std::ios::trunc); changed << "changed"; }
    spectre::core::ForensicExportResult bad;
    CHECK(!spectre::core::export_forensic_bundle(db, root.string(), bad, error));
    CHECK(error.find("does not match") != std::string::npos);
    // A malicious stored digest must never be used as an export path.
    auto invalid_item = payload_item;
    invalid_item.evidence_id = "invalid-digest";
    invalid_item.sha256 = "../../escape";
    CHECK(db.insert_evidence_item(invalid_item, error));
    { std::ofstream restored(payload_path, std::ios::binary | std::ios::trunc); restored << "evidence"; }
    CHECK(!spectre::core::export_forensic_bundle(db, root.string(), bad, error));
    CHECK(error.find("invalid digest") != std::string::npos);
    db.close();
}

void test_concurrent_forensic_export_snapshot() {
    namespace fs = std::filesystem;
    namespace core = spectre::core;
    const auto root = fs::temp_directory_path() / core::make_event_id("forensic-concurrent-test");
    std::string error;
    CHECK(core::create_private_directory(root, error));
    const auto database_path = (root / "investigation.db").string();
    core::InvestigationDatabase source_database;
    CHECK(source_database.open(database_path, error));
    CHECK(source_database.migrate(error));
    CHECK(source_database.ensure_default_case(error));

    std::atomic<int> inserted{0};
    std::atomic<bool> writer_ready{false};
    std::atomic<bool> writer_done{false};
    std::string writer_error;
    std::thread writer([&] {
        core::InvestigationDatabase concurrent_writer;
        if (!concurrent_writer.open(database_path, writer_error)) {
            writer_done.store(true);
            return;
        }
        writer_ready.store(true);
        for (int index = 0; index < 400; ++index) {
            core::SecurityEvent event;
            event.event_id = "concurrent-export-" + std::to_string(index);
            event.module = core::Module::Forensic;
            event.severity = core::Severity::Info;
            event.event_type = "forensic.concurrent-test";
            event.timestamp_ms = core::unix_time_ms();
            event.summary = "event written during bundle creation";
            event.details_json = "{}";
            event.source = "unit-test";
            if (!concurrent_writer.insert_event(event, writer_error)) break;
            inserted.fetch_add(1);
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        concurrent_writer.close();
        writer_done.store(true);
    });

    for (int wait = 0; wait < 1000 && !writer_ready.load() && !writer_done.load(); ++wait)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    CHECK(writer_ready.load());
    for (int wait = 0; wait < 1000 && inserted.load() < 5 && !writer_done.load(); ++wait)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    CHECK(inserted.load() >= 5);

    core::ForensicExportResult result;
    CHECK(core::export_forensic_bundle(source_database, (root / "exports").string(), result, error));
    writer.join();
    CHECK(writer_error.empty());
    CHECK(inserted.load() == 400);

    core::InvestigationDatabase snapshot;
    CHECK(snapshot.open((fs::path(result.export_directory) / "investigation.sqlite3").string(), error));
    const auto snapshot_events = snapshot.count_events();
    CHECK(snapshot_events == result.table_counts.at("events"));
    CHECK(snapshot_events >= 5);
    CHECK(snapshot_events < inserted.load());
    snapshot.close();

    std::ifstream events_file(fs::path(result.export_directory) / "events.json", std::ios::binary);
    const std::string events_json((std::istreambuf_iterator<char>(events_file)), std::istreambuf_iterator<char>());
    std::size_t json_event_count = 0;
    for (std::size_t position = 0; (position = events_json.find("\"event_id\":", position)) != std::string::npos;
         position += 11) ++json_event_count;
    CHECK(json_event_count == static_cast<std::size_t>(snapshot_events));

    source_database.close();
    std::error_code cleanup_error;
    fs::remove_all(root, cleanup_error);
}


void test_forensic_manifest_validation() {
    namespace fs = std::filesystem;
    namespace core = spectre::core;
    const auto root = fs::temp_directory_path() / core::make_event_id("manifest-test");
    fs::create_directories(root);
    const auto bundle = root / "bundle";
    fs::create_directory(bundle);
    const auto payload = bundle / "data.bin";
    { std::ofstream out(payload, std::ios::binary); out << "payload"; }
    core::EvidenceFileRecord file{"data.bin", 7, core::sha256_hex("payload")};
    const auto chain = core::compute_evidence_chain_hash({file});
    const auto entry = std::string("{\"path\":\"data.bin\",\"size_bytes\":7,\"sha256\":\"") + file.sha256 + "\"}";
    auto write_manifest = [&](const std::string& contents) {
        std::ofstream out(bundle / "manifest.json", std::ios::binary | std::ios::trunc);
        out << contents;
    };
    const auto prefix = std::string("{\"schema_version\":1,\"chain_hash\":\"") + chain + "\",\"files\":";
    write_manifest(prefix + "[" + entry + "]}");
    core::ForensicVerificationResult verification;
    std::string error;
    // A legacy schema-v1 bundle without snapshot metadata remains readable.
    CHECK(core::verify_forensic_bundle(bundle.string(), verification, error));
    CHECK(verification.files_checked == 1);
    const auto trusted = core::sha256_hex(prefix + "[" + entry + "]}");
    CHECK(core::verify_forensic_bundle(bundle.string(), verification, error, trusted));
    CHECK(verification.manifest_authenticated);

    // Changing metadata leaves the file chain intact but must fail when a
    // separately trusted manifest digest is supplied.
    write_manifest(prefix + "[" + entry + "],\"note\":\"modified\"}");
    CHECK(core::verify_forensic_bundle(bundle.string(), verification, error));
    CHECK(!verification.manifest_authenticated);
    CHECK(!core::verify_forensic_bundle(bundle.string(), verification, error, trusted));
    CHECK(!verification.manifest_authenticated);

    write_manifest(prefix + "[] ,\"other\":" + entry + "}");
    CHECK(!core::verify_forensic_bundle(bundle.string(), verification, error));
    write_manifest(prefix + "[" + entry + "," + entry + "]}");
    CHECK(!core::verify_forensic_bundle(bundle.string(), verification, error));
    const auto case_alias = std::string("{\"path\":\"DATA.BIN\",\"size_bytes\":7,\"sha256\":\"") + file.sha256 + "\"}";
    write_manifest(prefix + "[" + entry + "," + case_alias + "]}");
    CHECK(!core::verify_forensic_bundle(bundle.string(), verification, error));
    write_manifest(prefix + "[{\"path\":\"data.bin\",\"pa\\u0074h\":\"data.bin\",\"size_bytes\":7,\"sha256\":\"" + file.sha256 + "\"}]}");
    CHECK(!core::verify_forensic_bundle(bundle.string(), verification, error));
    write_manifest(prefix + "[{\"path\":\"\\u002e\\u002e/escape\",\"size_bytes\":7,\"sha256\":\"" + file.sha256 + "\"}]}");
    CHECK(!core::verify_forensic_bundle(bundle.string(), verification, error));
    CHECK(error.find("outside") != std::string::npos);
    write_manifest(prefix + "[{\"path\":\"data.bin\",\"size_bytes\":7.5,\"sha256\":\"" + file.sha256 + "\"}]}");
    CHECK(!core::verify_forensic_bundle(bundle.string(), verification, error));
    write_manifest(prefix + "[" + entry + "]} trailing");
    CHECK(!core::verify_forensic_bundle(bundle.string(), verification, error));

    const auto outside = root / "outside.bin";
    { std::ofstream out(outside, std::ios::binary); out << "outside"; }
    std::error_code link_error;
    fs::create_hard_link(outside, bundle / "linked.bin", link_error);
    if (!link_error) {
        core::EvidenceFileRecord linked{"linked.bin", 7, core::sha256_hex("outside")};
        const auto linked_chain = core::compute_evidence_chain_hash({linked});
        write_manifest("{\"schema_version\":1,\"chain_hash\":\"" + linked_chain +
                       "\",\"files\":[{\"path\":\"linked.bin\",\"size_bytes\":7,\"sha256\":\"" + linked.sha256 + "\"}]}");
        CHECK(!core::verify_forensic_bundle(bundle.string(), verification, error));
        CHECK(!verification.mismatches.empty());
        fs::remove(bundle / "linked.bin");
    }
    link_error.clear();
    fs::create_symlink(outside, bundle / "linked.bin", link_error);
    if (!link_error) {
        core::EvidenceFileRecord linked{"linked.bin", 7, core::sha256_hex("outside")};
        write_manifest("{\"schema_version\":1,\"chain_hash\":\"" + core::compute_evidence_chain_hash({linked}) +
                       "\",\"files\":[{\"path\":\"linked.bin\",\"size_bytes\":7,\"sha256\":\"" + linked.sha256 + "\"}]}");
        CHECK(!core::verify_forensic_bundle(bundle.string(), verification, error));
        CHECK(!verification.mismatches.empty());
    }
    std::error_code cleanup_error;
    fs::remove_all(root, cleanup_error);
}

#if !defined(_WIN32)
void test_confined_reader_rejects_symlinked_root_ancestor() {
    namespace fs = std::filesystem;
    const auto base = fs::temp_directory_path() / ("spectre-confined-root-" + std::to_string(std::rand()));
    const auto real_root = base / "real" / "root";
    std::error_code filesystem_error;
    fs::create_directories(real_root, filesystem_error);
    if (filesystem_error) { CHECK(false); return; }
    { std::ofstream file(real_root / "item.txt", std::ios::binary); file << "contents"; }
    const auto symlink_parent = base / "redirect";
    fs::create_directory_symlink(base / "real", symlink_parent, filesystem_error);
    if (filesystem_error) { std::error_code ignored; fs::remove_all(base, ignored); return; }

    std::string contents, digest, error;
    std::uint64_t size = 0;
    CHECK(!spectre::core::read_confined_bundle_file(symlink_parent / "root", "item.txt", 128,
        &contents, size, digest, error));
    CHECK(error.find("ancestor") != std::string::npos || error.find("link") != std::string::npos);
    std::error_code ignored;
    fs::remove_all(base, ignored);
}
#endif

void test_firmware_analysis() {
    namespace fs = std::filesystem;
    const auto path = fs::temp_directory_path() / ("spectre-firmware-" + std::to_string(std::rand()) + ".bin");
    std::vector<std::uint8_t> bytes{0x7f, 'E', 'L', 'F', 2, 1, 1, 0, 0,0,0,0,0,0,0,0, 2,0, 183,0};
    bytes.resize(64, 0);
    const std::string text = "unit-test firmware version 1.0";
    bytes.insert(bytes.end(), text.begin(), text.end());
    bytes.push_back(0);
    for (int value = 0; value < 64; ++value) bytes.push_back(static_cast<std::uint8_t>(value));
    {
        std::ofstream output(path, std::ios::binary);
        output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    }

    spectre::core::FirmwareAnalysis analysis;
    std::string error;
    CHECK(spectre::core::analyze_firmware_file(path.string(), analysis, error));
    if (!error.empty()) std::cerr << error << '\n';
    CHECK(analysis.format == "ELF");
    CHECK(analysis.architecture == "aarch64");
    CHECK(analysis.size_bytes == bytes.size());
    CHECK(analysis.sha256.size() == 64);
    CHECK(analysis.entropy_bits_per_byte > 2.0);
    CHECK(!analysis.printable_strings.empty());
    CHECK(spectre::core::firmware_analysis_summary(analysis).find("ELF/aarch64") != std::string::npos);

    bytes[5] = 2; bytes[18] = 0; bytes[19] = 183;
    { std::ofstream output(path, std::ios::binary | std::ios::trunc); output.write(reinterpret_cast<const char*>(bytes.data()), bytes.size()); }
    CHECK(spectre::core::analyze_firmware_file(path.string(), analysis, error));
    CHECK(analysis.architecture == "aarch64");
    bytes[4] = 1;
    { std::ofstream output(path, std::ios::binary | std::ios::trunc); output.write(reinterpret_cast<const char*>(bytes.data()), bytes.size()); }
    CHECK(spectre::core::analyze_firmware_file(path.string(), analysis, error));
    CHECK(analysis.architecture == "inconsistent-elf-class");
    bytes.resize(1024 * 1024 + 100, 0x41);
    { std::ofstream output(path, std::ios::binary | std::ios::trunc); output.write(reinterpret_cast<const char*>(bytes.data()), bytes.size()); }
    CHECK(spectre::core::analyze_firmware_file(path.string(), analysis, error));
    CHECK(analysis.truncated);
    CHECK(analysis.size_bytes == bytes.size());
    CHECK(analysis.sha256 == spectre::core::sha256_hex(bytes.data(), bytes.size()));

    const auto linked_path = path.string() + ".hardlink";
    std::error_code link_error;
    fs::create_hard_link(path, linked_path, link_error);
    if (!link_error) CHECK(!spectre::core::analyze_firmware_file(linked_path, analysis, error));
    spectre::core::CancellationToken cancelled;
    cancelled.cancel();
    CHECK(!spectre::core::analyze_firmware_file(path.string(), analysis, error, &cancelled));
    CHECK(error.find("cancelled") != std::string::npos);

    const auto missing = path.string() + ".missing";
    CHECK(!spectre::core::analyze_firmware_file(missing, analysis, error));
    CHECK(!error.empty());
    std::error_code cleanup_error;
    fs::remove(linked_path, cleanup_error);
    cleanup_error.clear();
    fs::remove(path, cleanup_error);
}

void test_firmware_acquisition() {
    namespace fs = std::filesystem;
    namespace core = spectre::core;
    const auto root = fs::temp_directory_path() / core::make_event_id("firmware-acquire-test");
    fs::create_directories(root);
    const auto source = root / "input.bin";
    const std::string original = "selected firmware bytes";
    { std::ofstream out(source, std::ios::binary); out << original; }
    const auto db_path = (root / "investigation.db").string();
    core::InvestigationDatabase db;
    std::string error;
    CHECK(db.open(db_path, error));
    CHECK(db.migrate(error));
    core::CaseRecord selected_case;
    selected_case.case_id = "case-firmware-test";
    selected_case.title = "Firmware acquisition case";
    selected_case.status = "open";
    selected_case.created_at_ms = core::unix_time_ms();
    selected_case.updated_at_ms = selected_case.created_at_ms;
    CHECK(db.create_case(selected_case, error));
    core::EventBus bus;
    int published = 0;
    bus.subscribe([&](const auto&) { ++published; });
    core::FirmwareAcquisitionResult result;
    const auto acquisition_root = root / "acquisitions";
    const auto count_acquisition_directories = [&]() {
        std::size_t count = 0;
        std::error_code ec;
        if (!fs::exists(acquisition_root, ec) || ec) return count;
        for (fs::directory_iterator it(acquisition_root, ec), end; !ec && it != end; it.increment(ec)) ++count;
        CHECK(!ec);
        return count;
    };
    const auto initial_acquisitions = count_acquisition_directories();
    std::error_code link_error;
    const auto linked_source = root / "linked-input.bin";
    fs::create_hard_link(source, linked_source, link_error);
    if (!link_error) {
        CHECK(!core::acquire_firmware_evidence(db, bus, linked_source.string(), root.string(), nullptr, result, error));
        CHECK(db.count_evidence_items() == 0 && db.count_events() == 0 && published == 0);
        CHECK(count_acquisition_directories() == initial_acquisitions);
        fs::remove(linked_source);
    }
    CHECK(core::acquire_firmware_evidence(db, bus, source.string(), root.string(), nullptr, result, error,
                                          selected_case.case_id));
    CHECK(result.evidence.sha256 == core::sha256_hex(original));
    CHECK(result.analysis.sha256 == result.evidence.sha256);
    CHECK(result.evidence.source == "local-firmware");
    CHECK(result.evidence.case_id == selected_case.case_id);
    CHECK(db.count_evidence_items() == 1);
    CHECK(db.count_events() == 1);
    CHECK(published == 1);
    CHECK(count_acquisition_directories() == initial_acquisitions + 1);
    const auto retained_path = result.evidence.path;
    { std::ofstream out(source, std::ios::binary | std::ios::trunc); out << "changed input"; }
    std::string retained_hash;
    CHECK(core::sha256_file_hex(retained_path, retained_hash, error));
    CHECK(retained_hash == core::sha256_hex(original));

    core::CancellationToken cancelled;
    cancelled.cancel();
    CHECK(!core::acquire_firmware_evidence(db, bus, source.string(), root.string(), &cancelled, result, error));
    CHECK(error.find("cancelled") != std::string::npos);
    CHECK(db.count_evidence_items() == 1);
    CHECK(count_acquisition_directories() == initial_acquisitions + 1);

    sqlite3* raw = nullptr;
    CHECK(sqlite3_open(db_path.c_str(), &raw) == SQLITE_OK);
    if (raw) {
        CHECK(sqlite3_exec(raw, "CREATE TRIGGER fail_lens_event BEFORE INSERT ON events "
                           "WHEN NEW.event_type='lens.firmware.analyzed' BEGIN SELECT RAISE(ABORT,'test failure'); END;",
                           nullptr, nullptr, nullptr) == SQLITE_OK);
        sqlite3_close(raw);
    }
    CHECK(!core::acquire_firmware_evidence(db, bus, source.string(), root.string(), nullptr, result, error));
    CHECK(db.count_evidence_items() == 1);
    CHECK(db.count_events() == 1);
    CHECK(published == 1);
    CHECK(count_acquisition_directories() == initial_acquisitions + 1);
    db.close();
    std::error_code cleanup_error;
    fs::remove_all(root, cleanup_error);
}

void test_file_hash_anchor_verification() {
    namespace fs = std::filesystem;
    const auto path = fs::temp_directory_path() / ("spectre-anchor-" + std::to_string(std::rand()) + ".txt");
    {
        std::ofstream output(path);
        output << "anchor-v1";
    }
    spectre::core::EventBus bus;
    spectre::core::InvestigationDatabase db;
    std::string error;
    CHECK(db.open(":memory:", error));
    CHECK(db.migrate(error));

    spectre::core::FileHashVerificationResult result;
    CHECK(spectre::core::verify_file_hash_anchor(path.string(), bus, &db, "unit-test", result, error));
    CHECK(result.status == "created");
    CHECK(result.anchor_created);
    CHECK(db.count_file_anchors() == 1);
    const auto initial_events = db.count_events();

    CHECK(spectre::core::verify_file_hash_anchor(path.string(), bus, &db, "unit-test", result, error));
    CHECK(result.status == "verified");
    CHECK(!result.changed);

    {
        std::ofstream output(path, std::ios::trunc);
        output << "anchor-v2";
    }
    CHECK(spectre::core::verify_file_hash_anchor(path.string(), bus, &db, "unit-test", result, error));
    CHECK(result.status == "changed");
    CHECK(result.changed);
    CHECK(!result.previous_digest.empty());
    CHECK(result.previous_digest != result.digest);
    const auto original_digest = result.previous_digest;
    CHECK(spectre::core::verify_file_hash_anchor(path.string(), bus, &db, "unit-test", result, error));
    CHECK(result.status == "changed");
    CHECK(result.previous_digest == original_digest);
    spectre::core::FileAnchorRecord anchor;
    CHECK(db.find_file_anchor(path.string(), anchor));
    CHECK(anchor.sha256 == original_digest);
    anchor.sha256 = result.digest;
    anchor.size_bytes = 999;
    CHECK(db.upsert_file_anchor(anchor, error));
    CHECK(db.find_file_anchor(path.string(), anchor));
    CHECK(anchor.sha256 == original_digest);
    CHECK(anchor.size_bytes != 999);
    { std::ofstream output(path, std::ios::trunc); output << "anchor-v1"; }
    CHECK(spectre::core::verify_file_hash_anchor(path.string(), bus, &db, "unit-test", result, error));
    CHECK(result.status == "verified");

    std::error_code ec;
    fs::remove(path, ec);
    CHECK(spectre::core::verify_file_hash_anchor(path.string(), bus, &db, "unit-test", result, error));
    CHECK(result.status == "missing");
    CHECK(db.find_file_anchor(path.string(), anchor));
    CHECK(anchor.sha256 == original_digest);
    CHECK(anchor.size_bytes == 9);
    CHECK(db.count_file_anchors() == 1);
    CHECK(db.count_events() > initial_events);
    spectre::core::CancellationToken cancelled;
    cancelled.cancel();
    const auto event_count = db.count_events();
    CHECK(!spectre::core::verify_file_hash_anchor(path.string(), bus, &db, "unit-test", result, error, &cancelled));
    CHECK(db.count_events() == event_count);
    db.close();

    const auto root = fs::temp_directory_path() / spectre::core::make_event_id("anchor-tx-test");
    fs::create_directories(root);
    const auto selected_path = root / "anchor.bin";
    const auto selection = root / "anchor-path.txt";
    { std::ofstream out(selected_path, std::ios::binary); out << "first"; }
    std::string limited_digest;
    std::uint64_t limited_size = 0;
    CHECK(!spectre::core::sha256_file_hex_bounded(selected_path.string(), 4, limited_digest, limited_size, error));
    { std::ofstream out(selection); out << selected_path.string() << '\n'; }
    std::string selected;
    CHECK(spectre::core::load_trust_anchor_selection(selection.string(), selected, error));
    CHECK(selected == selected_path.string());
    { std::ofstream out(selection, std::ios::trunc); out << "relative/path\n"; }
    CHECK(!spectre::core::load_trust_anchor_selection(selection.string(), selected, error));
    std::error_code hardlink_error;
    const auto linked_selection = root / "linked-selection.txt";
    fs::create_hard_link(selection, linked_selection, hardlink_error);
    if (!hardlink_error) CHECK(!spectre::core::load_trust_anchor_selection(linked_selection.string(), selected, error));
    const auto db_path = (root / "anchor.db").string();
    spectre::core::InvestigationDatabase transactional;
    CHECK(transactional.open(db_path, error));
    CHECK(transactional.migrate(error));
    CHECK(spectre::core::verify_file_hash_anchor(selected_path.string(), bus, &transactional, "unit-test", result, error));
    std::error_code symlink_error;
    const auto symlink_path = root / "link.bin";
    fs::create_symlink(selected_path, symlink_path, symlink_error);
    if (!symlink_error) {
        CHECK(!spectre::core::verify_file_hash_anchor(symlink_path.string(), bus, &transactional, "unit-test", result, error));
        CHECK(transactional.count_file_anchors() == 1);
    }
    sqlite3* raw = nullptr;
    CHECK(sqlite3_open(db_path.c_str(), &raw) == SQLITE_OK);
    if (raw) {
        CHECK(sqlite3_exec(raw, "CREATE TRIGGER fail_anchor_event BEFORE INSERT ON events "
                           "WHEN NEW.event_type='trust.file_anchor.changed' BEGIN SELECT RAISE(ABORT,'test failure'); END;",
                           nullptr, nullptr, nullptr) == SQLITE_OK);
        sqlite3_close(raw);
    }
    { std::ofstream out(selected_path, std::ios::binary | std::ios::trunc); out << "changed"; }
    CHECK(!spectre::core::verify_file_hash_anchor(selected_path.string(), bus, &transactional, "unit-test", result, error));
    CHECK(transactional.find_file_anchor(selected_path.string(), anchor));
    CHECK(anchor.status == "created");
    CHECK(anchor.sha256 == spectre::core::sha256_hex("first"));
    CHECK(transactional.count_events() == 1);
    transactional.close();
    fs::remove_all(root, ec);
}

void test_intel_import_service() {
    const std::string fixture_text = R"FIXTURE(
name=Intel unit fixture
retrieved_at=2026-01-01T00:00:00Z
advisory
id=SPECTRE-TEST-001
title=Test M5Stack advisory
severity=medium
product=M5Stack
summary=Synthetic test advisory
end
advisory
id=SPECTRE-TEST-002
title=Test unrelated advisory
severity=low
product=NoSuchProduct
summary=Synthetic test advisory
end
)FIXTURE";

    spectre::core::IntelFixture parsed;
    std::string error;
    CHECK(spectre::core::parse_intel_fixture(fixture_text, parsed, error));
    CHECK(parsed.advisories.size() == 2);
    CHECK(spectre::core::intel_fixture_summary(parsed).find("2 advisories") != std::string::npos);
    CHECK(!spectre::core::parse_intel_fixture(
        "name=first\nname=second\nadvisory\nid=SPECTRE-TEST-003\ntitle=Test advisory\nend\n", parsed, error));
    CHECK(error.find("duplicate advisory metadata") != std::string::npos);
    CHECK(!spectre::core::parse_intel_fixture(std::string(65537, '\n'), parsed, error));
    CHECK(error.find("too many lines") != std::string::npos);

    spectre::core::InvestigationDatabase db;
    CHECK(db.open(":memory:", error));
    CHECK(db.migrate(error));
    spectre::core::DeviceRecord device;
    device.device_key = "test-device";
    device.hostname = "cardputer-zero";
    device.vendor = "M5Stack";
    device.first_seen_ms = 1;
    device.last_seen_ms = 1;
    CHECK(db.upsert_device(device, error));

    spectre::core::EventBus bus;
    int published = 0;
    bus.subscribe([&](const auto&) { ++published; });
    spectre::core::IntelImportService service(bus, &db);
    spectre::core::IntelImportResult result;
    CHECK(service.import_text(fixture_text, "unit-intel", result, error));
    if (!error.empty()) std::cerr << error << '\n';
    CHECK(result.advisories == 2);
    CHECK(result.advisories_upserted == 2);
    CHECK(result.correlations == 1);
    CHECK(result.new_import_event);
    CHECK(published == 2);
    CHECK(db.count_advisories() == 2);
    CHECK(db.count_advisory_correlations() == 1);
    const auto correlations = db.list_advisory_correlations();
    CHECK(correlations.size() == 1);
    if (!correlations.empty()) {
        CHECK(correlations.front().advisory_id == "SPECTRE-TEST-001");
        CHECK(correlations.front().asset_type == "network.device");
    }
    const auto search_results = db.search_advisories("M5Stack");
    CHECK(search_results.size() == 1);
    if (!search_results.empty()) CHECK(search_results.front().advisory_id == "SPECTRE-TEST-001");
    const auto advisories = db.list_advisories();
    CHECK(advisories.size() == 2);
    if (!advisories.empty()) CHECK(advisories.front().retrieved_at == "2026-01-01T00:00:00Z");

    spectre::core::IntelImportResult second;
    const bool second_import_ok = service.import_text(fixture_text, "unit-intel", second, error);
    if (!error.empty()) std::cerr << "second intel import error: " << error << '\n';
    CHECK(second_import_ok);
    CHECK(!second.new_import_event);
    CHECK(published == 2);
    CHECK(db.count_events() == 2);
    CHECK(db.count_advisory_correlations() == 1);
    const auto import_dir = std::filesystem::temp_directory_path() / spectre::core::make_event_id("intel-import-test");
    std::filesystem::create_directories(import_dir);
    const auto import_path = import_dir / "advisories.txt";
    {
        std::ofstream out(import_path, std::ios::binary);
        out << fixture_text << "\n# revised input\n";
    }
    spectre::core::IntelImportResult local;
    CHECK(service.import_file(import_path.string(), "local-advisory-file:test", local, error));
    CHECK(local.new_import_event);
    const auto local_records = db.list_advisories();
    CHECK(!local_records.empty() && local_records.front().source == "local-advisory-file:test");
    CHECK(db.count_events() == 3);
    {
        std::ofstream out(import_path, std::ios::binary | std::ios::trunc);
        out << std::string(spectre::core::kMaxIntelImportBytes + 1, 'x');
    }
    CHECK(!service.import_file(import_path.string(), "local-advisory-file:test", local, error));
    CHECK(db.count_advisories() == 2);
    CHECK(db.count_events() == 3);
    CHECK(!service.import_text("advisory\nid=a\nid=b\ntitle=x\nend\n", "bad", local, error));
    CHECK(!service.import_text("advisory\nid=a\ntitle=x\nend\nadvisory\nid=a\ntitle=y\nend\n", "bad", local, error));
    spectre::core::CancellationToken interrupted;
    bool reached_correlation = false;
    const int published_before = published;
    CHECK(!service.import_text(fixture_text, "cancelled-source", local, error, &interrupted,
        [&](const std::string& stage) {
            if (stage == "Correlating assets") { reached_correlation = true; interrupted.cancel(); }
        }));
    CHECK(reached_correlation && error.find("cancelled") != std::string::npos);
    CHECK(db.count_advisories() == 2 && db.count_advisory_correlations() == 1);
    CHECK(db.count_events() == 3 && published == published_before);
    const auto after_cancel = db.list_advisories();
    CHECK(!after_cancel.empty() && after_cancel.front().source == "local-advisory-file:test");
    db.close();

    // These distinct advisory/asset tuples had identical concatenations in the
    // old identifier scheme and one match was silently ignored.
    spectre::core::InvestigationDatabase collision_db;
    CHECK(collision_db.open(":memory:", error));
    CHECK(collision_db.migrate(error));
    spectre::core::DeviceRecord first_asset; first_asset.device_key = "network.deviceX"; first_asset.vendor = "VendorFoo";
    spectre::core::DeviceRecord second_asset; second_asset.device_key = "X"; second_asset.vendor = "VendorBar";
    CHECK(collision_db.upsert_device(first_asset, error));
    CHECK(collision_db.upsert_device(second_asset, error));
    spectre::core::IntelImportService collision_service(bus, &collision_db);
    const std::string collision_input = "advisory\nid=a\ntitle=First\nproduct=VendorFoo\nend\n"
                                        "advisory\nid=anetwork.device\ntitle=Second\nproduct=VendorBar\nend\n";
    spectre::core::IntelImportService advisory_limited(bus, &collision_db, {1, 10});
    CHECK(!advisory_limited.import_text(collision_input, "limit-test", local, error));
    if (error.find("advisory storage limit") == std::string::npos) std::cerr << "unexpected advisory limit error: " << error << '\n';
    CHECK(error.find("advisory storage limit") != std::string::npos);
    CHECK(collision_db.count_advisories() == 0 && collision_db.count_advisory_correlations() == 0);
    CHECK(collision_db.count_events() == 0);
    spectre::core::IntelImportService correlation_limited(bus, &collision_db, {10, 1});
    CHECK(!correlation_limited.import_text(collision_input, "limit-test", local, error));
    if (error.find("correlation storage limit") == std::string::npos) std::cerr << "unexpected correlation limit error: " << error << '\n';
    CHECK(error.find("correlation storage limit") != std::string::npos);
    CHECK(collision_db.count_advisories() == 0 && collision_db.count_advisory_correlations() == 0);
    CHECK(collision_db.count_events() == 0);
    const bool collision_imported = collision_service.import_text(collision_input, "collision-test", local, error);
    if (!collision_imported) std::cerr << "collision import error: " << error << '\n';
    CHECK(collision_imported);
    CHECK(local.correlations == 2);
    CHECK(collision_db.count_advisory_correlations() == 2);
    collision_db.close();

    // A failure after the first upsert must roll back the entire import and
    // must not publish an event for data that was not committed.
    spectre::core::InvestigationDatabase transactional_db;
    const auto db_path = (import_dir / "transaction.db").string();
    CHECK(transactional_db.open(db_path, error));
    CHECK(transactional_db.migrate(error));
    sqlite3* connection = nullptr;
    CHECK(sqlite3_open(db_path.c_str(), &connection) == SQLITE_OK);
    if (connection) {
        CHECK(sqlite3_exec(connection, "CREATE TRIGGER reject_second BEFORE INSERT ON advisories "
                           "WHEN NEW.advisory_id='SPECTRE-TEST-002' BEGIN SELECT RAISE(ABORT,'test failure'); END;",
                           nullptr, nullptr, nullptr) == SQLITE_OK);
        sqlite3_close(connection);
    }
    spectre::core::EventBus rollback_bus;
    int rollback_published = 0;
    rollback_bus.subscribe([&](const auto&) { ++rollback_published; });
    spectre::core::IntelImportService rollback_service(rollback_bus, &transactional_db);
    CHECK(!rollback_service.import_text(fixture_text, "test", local, error));
    CHECK(transactional_db.count_advisories() == 0);
    CHECK(transactional_db.count_events() == 0);
    CHECK(rollback_published == 0);
    transactional_db.close();
    std::error_code remove_error;
    std::filesystem::remove_all(import_dir, remove_error);
}

void test_intel_event_notifications_are_paged() {
    spectre::core::InvestigationDatabase database;
    std::string error;
    CHECK(database.open(":memory:", error));
    CHECK(database.migrate(error));
    spectre::core::DeviceRecord device;
    device.device_key = "intel-page-device";
    device.vendor = "M5Stack";
    CHECK(database.upsert_device(device, error));

    std::ostringstream fixture;
    for (int index = 0; index < 130; ++index) {
        fixture << "advisory\nid=PAGE-" << index << "\ntitle=Paged advisory " << index
                << "\nproduct=M5Stack\nend\n";
    }
    spectre::core::EventBus bus;
    std::atomic<int> published{0};
    bus.subscribe([&](const auto&) { published.fetch_add(1); });
    spectre::core::IntelImportService service(bus, &database);
    spectre::core::IntelImportResult result;
    const auto fixture_text = fixture.str();
    const bool paged_imported = service.import_text(fixture_text, "paged-intel-test", result, error);
    if (!paged_imported) std::cerr << "paged import error: " << error << '\n';
    CHECK(paged_imported);
    CHECK(result.correlations == 130);
    CHECK(database.count_advisory_correlations() == 130);
    CHECK(database.count_events() == 131);
    CHECK(published.load() == 131);
    CHECK(result.notification_error.empty());

    spectre::core::IntelImportResult duplicate;
    CHECK(service.import_text(fixture_text, "paged-intel-test", duplicate, error));
    CHECK(!duplicate.new_import_event);
    CHECK(database.count_events() == 131);
    CHECK(published.load() == 131);
    database.close();
}


void test_lab_playbook() {
    const std::string text = R"PLAYBOOK(
id=unit-playbook
name=Unit Playbook
step
id=events
title=Events exist
check=events_present
end
step
id=devices
title=Devices exist
check=devices_present
end
)PLAYBOOK";
    spectre::core::LabPlaybook playbook;
    std::string error;
    CHECK(spectre::core::parse_lab_playbook(text, playbook, error));
    CHECK(playbook.steps.size() == 2);

    spectre::core::InvestigationDatabase db;
    CHECK(db.open(":memory:", error));
    CHECK(db.migrate(error));
    spectre::core::SecurityEvent event;
    event.event_id = "lab-test-event";
    event.module = spectre::core::Module::Lab;
    event.event_type = "lab.test";
    event.timestamp_ms = 1;
    event.summary = "test";
    CHECK(db.insert_event(event, error));
    spectre::core::DeviceRecord device;
    device.device_key = "lab-device";
    device.first_seen_ms = 1;
    device.last_seen_ms = 1;
    CHECK(db.upsert_device(device, error));

    spectre::core::LabRunResult result;
    CHECK(spectre::core::run_lab_playbook(playbook, db, result, error));
    if (!error.empty()) std::cerr << error << '\n';
    CHECK(result.run.status == "passed");
    CHECK(result.run.steps_passed == 2);
    CHECK(result.steps.size() == 2);
    std::vector<spectre::core::PlaybookStepRecord> stored_steps;
    CHECK(db.list_playbook_steps(result.run.run_id, stored_steps, error));
    CHECK(stored_steps.size() == 2);
    CHECK(stored_steps.size() == 2 && stored_steps[0].step_id == "events" && stored_steps[1].passed);
    CHECK(db.event_exists(result.run.run_id));
    const auto runs = db.list_playbook_runs();
    CHECK(runs.size() == 1);
    if (!runs.empty()) CHECK(runs.front().status == "passed");
    spectre::core::CancellationToken lab_cancelled;
    spectre::core::LabRunResult cancelled_run;
    CHECK(!spectre::core::run_lab_playbook(playbook, db, cancelled_run, error, "test", {}, &lab_cancelled,
        [&](const std::string& stage) { if (stage == "Checking devices") lab_cancelled.cancel(); }));
    CHECK(error.find("cancelled") != std::string::npos);
    CHECK(db.list_playbook_runs().size() == 1);
    CHECK(!db.event_exists(cancelled_run.run.run_id));
    auto duplicate_steps = playbook;
    duplicate_steps.steps[1].id = duplicate_steps.steps[0].id;
    CHECK(!spectre::core::run_lab_playbook(duplicate_steps, db, cancelled_run, error));
    CHECK(db.list_playbook_runs().size() == 1);
    CHECK(!db.event_exists(cancelled_run.run.run_id));

    spectre::core::PacketAnnotationRecord annotation;
    annotation.annotation_id = "test-packet-note";
    annotation.capture_id = "capture-test";
    annotation.packet_index = 4;
    annotation.note = "DNS transaction of interest";
    annotation.created_at_ms = 123456;
    annotation.source = "unit-test";
    bool inserted = false;
    CHECK(db.insert_packet_annotation(annotation, error, &inserted));
    CHECK(inserted);
    inserted = false;
    CHECK(db.insert_packet_annotation(annotation, error, &inserted));
    CHECK(!inserted);
    CHECK(db.count_packet_annotations("capture-test") == 1);
    const auto annotations = db.list_packet_annotations("capture-test");
    CHECK(annotations.size() == 1);
    if (!annotations.empty()) {
        CHECK(annotations.front().packet_index == 4);
        CHECK(annotations.front().note == annotation.note);
    }

    spectre::core::LabPlaybook invalid;
    CHECK(!spectre::core::parse_lab_playbook("step\nend\n", invalid, error));
    CHECK(!error.empty());
    CHECK(!spectre::core::parse_lab_playbook("id=x\nid=y\nname=x\nstep\nid=a\ntitle=a\ncheck=events_present\nend\n", invalid, error));
    CHECK(!spectre::core::parse_lab_playbook("id=x\nname=x\nunknown=y\nstep\nid=a\ntitle=a\ncheck=events_present\nend\n", invalid, error));
    CHECK(!spectre::core::parse_lab_playbook("id=x\nname=x\nstep\nid=a\ntitle=a\ncheck=events_present\nend\nstep\nid=a\ntitle=b\ncheck=devices_present\nend\n", invalid, error));
    db.close();
}


bool probe_loopback_available() {
    namespace ipc = spectre::core::ipc;
    ipc::TcpLineServer probe;
    std::string probe_error;
    if (!probe.start("127.0.0.1", 0, [](const std::string&) { return std::string(); }, probe_error)) {
        std::cerr << "SKIP socket-dependent checks: loopback unavailable (" << probe_error << ")" << '\n';
        return false;
    }
    probe.stop();
    return true;
}

void test_ipc_and_deception_listener() {
    namespace ipc = spectre::core::ipc;
    const auto fixed_http_response = spectre::core::deception_http_response();
    const auto http_body_start = fixed_http_response.find("\r\n\r\n");
    const auto content_length_start = fixed_http_response.find("Content-Length: ");
    CHECK(http_body_start != std::string::npos);
    CHECK(content_length_start != std::string::npos);
    if (http_body_start != std::string::npos && content_length_start != std::string::npos) {
        const auto length_value_start = content_length_start + std::string("Content-Length: ").size();
        const auto length_value_end = fixed_http_response.find("\r\n", length_value_start);
        const auto declared_length = std::stoul(fixed_http_response.substr(length_value_start,
                                                                            length_value_end - length_value_start));
        CHECK(declared_length == fixed_http_response.size() - http_body_start - 4);
    }
    const auto head_response = spectre::core::deception_http_response(true);
    const auto head_body_start = head_response.find("\r\n\r\n");
    CHECK(head_body_start != std::string::npos);
    if (head_body_start != std::string::npos) CHECK(head_body_start + 4 == head_response.size());
    if (!probe_loopback_available()) return;
    ipc::TcpLineServer server;
    std::string error;
    CHECK(server.start("127.0.0.1", 0, [](const std::string& line) {
        return line == "PING" ? "OK pong" : "ERROR";
    }, error));
    if (!error.empty()) std::cerr << error << '\n';
    CHECK(server.running());
    CHECK(server.port() != 0);

    std::string response;
    CHECK(ipc::send_tcp_line("127.0.0.1", server.port(), "PING", response, error));
    CHECK(response == "OK pong");
    server.stop();
    CHECK(!server.running());

    ipc::TcpLineServer slow_server;
    CHECK(slow_server.start("127.0.0.1", 0, [](const std::string&) {
        std::this_thread::sleep_for(std::chrono::milliseconds(150));
        return std::string("OK delayed");
    }, error));
    const auto timeout_start = std::chrono::steady_clock::now();
    CHECK(!ipc::send_tcp_line("127.0.0.1", slow_server.port(), "PING", response, error, 30));
    const auto timeout_elapsed = std::chrono::steady_clock::now() - timeout_start;
    CHECK(error.find("timed out") != std::string::npos);
    CHECK(timeout_elapsed < std::chrono::milliseconds(300));
    CHECK(!ipc::send_tcp_line("127.0.0.1", slow_server.port(), "PING\nSHUTDOWN", response, error));
    CHECK(error.find("one bounded line") != std::string::npos);
    slow_server.stop();

    ipc::TcpLineServer callback_failure_server;
    CHECK(callback_failure_server.start("127.0.0.1", 0,
        [](const std::string&) -> std::string { throw std::runtime_error("synthetic handler failure"); }, error));
    response.clear();
    CHECK(ipc::send_tcp_line("127.0.0.1", callback_failure_server.port(), "PING", response, error));
    CHECK(response == "ERROR request handler failed");
    CHECK(callback_failure_server.running());
    callback_failure_server.stop();

    ipc::TcpLineServer restart_after_setup_failure;
    CHECK(!restart_after_setup_failure.start("not-an-ip-address", 0,
                                              [](const std::string&) { return std::string("OK"); }, error));
    CHECK(!restart_after_setup_failure.running());
    restart_after_setup_failure.stop();
    CHECK(restart_after_setup_failure.start("127.0.0.1", 0,
                                            [](const std::string&) { return std::string("OK"); }, error));
    CHECK(restart_after_setup_failure.running());
    restart_after_setup_failure.stop();
    CHECK(!restart_after_setup_failure.running());

    std::atomic<int> connections{0};
    std::string peer;
    spectre::core::DeceptionListener listener;
    std::string probe_metadata;
    CHECK(listener.start("127.0.0.1", 0, [&](const std::string& next_peer, const std::string& metadata) {
        peer = next_peer;
        probe_metadata = metadata;
        ++connections;
    }, error));
    CHECK(listener.running());
    CHECK(listener.port() != 0);

    response.clear();
    CHECK(ipc::send_tcp_line("127.0.0.1", listener.port(), "probe", response, error));
    CHECK(response.find("SSH-2.0-SPECTRE-Decoy") == 0);
    for (int attempt = 0; attempt < 100 && connections.load() == 0; ++attempt) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    CHECK(connections.load() == 1);
    CHECK(peer.rfind("127.0.0.1:", 0) == 0);
    CHECK(probe_metadata == "protocol=unclassified");
    listener.stop();
    CHECK(!listener.running());

    spectre::core::DeceptionListener invalid_listener;
    CHECK(!invalid_listener.start("not-an-ip-address", 0, [](const std::string&, const std::string&) {}, error));
    CHECK(error.find("numeric IPv4") != std::string::npos);
    CHECK(!invalid_listener.running());
    invalid_listener.stop();
    CHECK(invalid_listener.start("127.0.0.1", 0, [](const std::string&, const std::string&) {}, error));
    CHECK(invalid_listener.running());
    invalid_listener.stop();
    CHECK(!invalid_listener.running());

    // HTTP probes receive the static HTTP decoy response instead of the SSH banner.
    spectre::core::DeceptionListener http_listener;
    CHECK(http_listener.start("127.0.0.1", 0, [](const std::string&, const std::string&) {}, error));
    response.clear();
    CHECK(ipc::send_tcp_line("127.0.0.1", http_listener.port(), "GET /admin HTTP/1.1", response, error));
    CHECK(response.rfind("HTTP/1.1 200 OK", 0) == 0);
    response.clear();
    CHECK(ipc::send_tcp_line("127.0.0.1", http_listener.port(), "HEAD /admin HTTP/1.1", response, error));
    CHECK(response.rfind("HTTP/1.1 200 OK", 0) == 0);
    response.clear();
    CHECK(ipc::send_tcp_line("127.0.0.1", http_listener.port(), "PATCH /admin HTTP/1.1", response, error));
    CHECK(response.rfind("HTTP/1.1 200 OK", 0) == 0);
    http_listener.stop();

    // A telemetry callback failure must not terminate the listener thread or
    // suppress the fixed response to the peer.
    spectre::core::DeceptionListener callback_failure_listener;
    CHECK(callback_failure_listener.start("127.0.0.1", 0,
        [](const std::string&, const std::string&) { throw std::runtime_error("synthetic callback failure"); }, error));
    response.clear();
    CHECK(ipc::send_tcp_line("127.0.0.1", callback_failure_listener.port(), "probe", response, error));
    CHECK(response.find("SSH-2.0-SPECTRE-Decoy") == 0);
    CHECK(callback_failure_listener.running());
    callback_failure_listener.stop();
}

void test_probe_metadata_classification() {
    using spectre::core::classify_probe_metadata;
    CHECK(classify_probe_metadata("GET /login?password=secret HTTP/1.1\r\nAuthorization: Basic secret") == "protocol=http method=GET");
    CHECK(classify_probe_metadata("POST /login HTTP/1.1\r\n\r\nuser=alice&password=hunter2") == "protocol=http method=POST");
    CHECK(classify_probe_metadata("SSH-2.0-client") == "protocol=ssh");
    CHECK(classify_probe_metadata("").empty());
    CHECK(classify_probe_metadata("a\rb\nc\x01\xff") == "protocol=unclassified");
}


void test_module_manifest_validation() {
    const std::string valid = R"JSON({
      "id":"example-home-lab",
      "version":"0.1.0",
      "display_name":"Example Home Lab Inspector",
      "permissions":["network.read_local","events.emit"],
      "hardware":["wifi"],
      "actions":[{"id":"inspect","title":"Inspect topology","kind":"inspect"}],
      "events":{"emits":["modules.example.observation"],"subscribes":["radar.device.new"]}
    })JSON";
    spectre::core::ModuleManifest manifest;
    auto validation = spectre::core::validate_module_manifest_text(valid, manifest);
    if (!validation.errors.empty()) std::cerr << validation.errors.front() << '\n';
    CHECK(validation.valid);
    CHECK(manifest.id == "example-home-lab");
    CHECK(manifest.actions.size() == 1);
    CHECK(manifest.emits.size() == 1);
    CHECK(spectre::core::module_manifest_summary(manifest).find("1 actions") != std::string::npos);

    spectre::core::ModuleManifest dangerous;
    validation = spectre::core::validate_module_manifest_text(R"JSON({
      "id":"bad","version":"0.1.0","display_name":"Bad",
      "permissions":["database.write"],
      "actions":[{"id":"run","title":"Run","kind":"command"}]
    })JSON", dangerous);
    CHECK(!validation.valid);
    CHECK(validation.errors.size() >= 2);

    spectre::core::ModuleManifest malformed;
    validation = spectre::core::validate_module_manifest_text("{\"id\":", malformed);
    CHECK(!validation.valid);
    CHECK(!validation.errors.empty());

    const std::string wrapped_timeout = R"JSON({
      "id":"timeout-test","version":"0.1.0","display_name":"Timeout Test",
      "permissions":["process.execute_restricted"],
      "actions":[{"id":"run","title":"Run","kind":"command","runtime":"python",
        "entry":"probe.py","timeout_ms":4294968296}]
    })JSON";
    validation = spectre::core::validate_module_manifest_text(wrapped_timeout, malformed);
    CHECK(!validation.valid);

    std::string invalid_identifier = "{\"id\":\"bad";
    invalid_identifier.push_back(static_cast<char>(0xff));
    invalid_identifier += "\",\"version\":\"0.1.0\",\"display_name\":\"Bad\",\"permissions\":[],\"actions\":[{\"id\":\"a\",\"title\":\"A\",\"kind\":\"inspect\"}]}";
    validation = spectre::core::validate_module_manifest_text(invalid_identifier, malformed);
    CHECK(!validation.valid);
}


void test_declarative_module_runtime_and_registry() {
    const std::string manifest_text = R"JSON({
      "id":"example-home-lab",
      "version":"0.1.0",
      "display_name":"Example Home Lab Inspector",
      "permissions":["network.read_local","events.emit"],
      "hardware":["wifi"],
      "actions":[
        {"id":"inspect","title":"Inspect topology","kind":"inspect"},
        {"id":"analyze","title":"Analyze events","kind":"analyze"},
        {"id":"report","title":"Create report","kind":"report"}
      ],
      "events":{"emits":["modules.example.observation"],"subscribes":["radar.device.new"]}
    })JSON";
    spectre::core::ModuleManifest manifest;
    const auto validation = spectre::core::validate_module_manifest_text(manifest_text, manifest);
    CHECK(validation.valid);

    const auto validate_generated_manifest = [](const std::string& permissions,
                                                const std::string& hardware,
                                                const std::string& actions,
                                                const std::string& events) {
        return std::string{"{\"id\":\"bounded-test\",\"version\":\"0.1.0\",\"display_name\":\"Bounded\",\"permissions\":"} +
               permissions + ",\"hardware\":" + hardware + ",\"actions\":" + actions +
               ",\"events\":{\"emits\":" + events + "}}";
    };
    const auto string_array = [](std::size_t count, std::size_t item_length = 4) {
        std::string array{"["};
        for (std::size_t index = 0; index < count; ++index) {
            if (index != 0) array.push_back(',');
            array += '\"' + std::string(item_length, 'a') + '\"';
        }
        array.push_back(']');
        return array;
    };
    const auto action_array = [](std::size_t count, const std::string& args = "[]") {
        std::string array{"["};
        for (std::size_t index = 0; index < count; ++index) {
            if (index != 0) array.push_back(',');
            const bool command = index == 0 && args != "[]";
            array += "{\"id\":\"action" + std::to_string(index) +
                     "\",\"title\":\"Action\",\"kind\":\"" + (command ? "command" : "inspect") + '\"';
            if (command) array += ",\"runtime\":\"python\",\"entry\":\"probe.py\",\"args\":" + args;
            array.push_back('}');
        }
        array.push_back(']');
        return array;
    };
    const std::string empty_array = "[]";
    spectre::core::ModuleManifest bounds_manifest;
    const auto bounded_text = validate_generated_manifest(empty_array, empty_array, action_array(1), empty_array);
    CHECK(spectre::core::validate_module_manifest_text(bounded_text, bounds_manifest).valid);
    const auto too_many_permissions = validate_generated_manifest(string_array(33), empty_array, action_array(1), empty_array);
    CHECK(!spectre::core::validate_module_manifest_text(too_many_permissions, bounds_manifest).valid);
    const auto too_many_hardware = validate_generated_manifest(empty_array, string_array(33), action_array(1), empty_array);
    CHECK(!spectre::core::validate_module_manifest_text(too_many_hardware, bounds_manifest).valid);
    const auto too_many_actions = validate_generated_manifest(empty_array, empty_array, action_array(33), empty_array);
    CHECK(!spectre::core::validate_module_manifest_text(too_many_actions, bounds_manifest).valid);
    const auto too_many_events = validate_generated_manifest(empty_array, empty_array, action_array(1), string_array(65));
    CHECK(!spectre::core::validate_module_manifest_text(too_many_events, bounds_manifest).valid);
    const auto too_many_args = validate_generated_manifest(empty_array, empty_array,
                                                           action_array(1, string_array(33)), empty_array);
    CHECK(!spectre::core::validate_module_manifest_text(too_many_args, bounds_manifest).valid);
    const auto long_args = validate_generated_manifest(empty_array, empty_array,
                                                       action_array(1, string_array(1, 257)), empty_array);
    const auto long_args_result = spectre::core::validate_module_manifest_text(long_args, bounds_manifest);
    CHECK(!long_args_result.valid);
    CHECK(bounds_manifest.actions.size() == 1 && bounds_manifest.actions.front().args.empty());
    const auto oversized_text_result = spectre::core::validate_module_manifest_text(
        std::string(spectre::core::kMaxModuleManifestBytes + 1, ' '), bounds_manifest);
    CHECK(!oversized_text_result.valid);
    CHECK(bounds_manifest.actions.empty() && bounds_manifest.permissions.empty());

    spectre::core::InvestigationDatabase db;
    std::string error;
    CHECK(db.open(":memory:", error));
    CHECK(db.migrate(error));
    spectre::core::SecurityEvent seed;
    seed.event_id = spectre::core::make_event_id("module-seed");
    seed.module = spectre::core::Module::Radar;
    seed.severity = spectre::core::Severity::Info;
    seed.event_type = "test.seed";
    seed.timestamp_ms = spectre::core::unix_time_ms();
    seed.summary = "seed event";
    CHECK(db.insert_event(seed, error));

    spectre::core::ModuleExecutionContext context;
    context.database = &db;
    auto result = spectre::core::execute_declarative_module_action(manifest, "inspect", context);
    CHECK(result.success);
    CHECK(result.summary.find("1 events") != std::string::npos);
    CHECK(result.events.empty());
    result = spectre::core::execute_declarative_module_action(manifest, "analyze", context);
    CHECK(result.success);
    CHECK(result.summary.find("radar=1") != std::string::npos);
    result = spectre::core::execute_declarative_module_action(manifest, "report", context);
    CHECK(result.success);
    CHECK(result.events.size() == 1);
    if (!result.events.empty()) {
        CHECK(result.events.front().event_type == "modules.example.observation");
        CHECK(result.events.front().module == spectre::core::Module::Modules);
        CHECK(db.insert_event(result.events.front(), error));
    }
    CHECK(spectre::core::execute_declarative_module_action(manifest, "missing", context).success == false);

    auto denied_manifest = manifest;
    denied_manifest.permissions.erase(std::remove(denied_manifest.permissions.begin(), denied_manifest.permissions.end(), "events.emit"), denied_manifest.permissions.end());
    CHECK(!spectre::core::execute_declarative_module_action(denied_manifest, "report", context).success);

    namespace fs = std::filesystem;
    const auto root = fs::temp_directory_path() / ("spectre-module-registry-" + std::to_string(std::rand()));
    fs::remove_all(root);
    fs::create_directories(root);
    {
        std::ofstream output(root / "valid.module.json");
        output << manifest_text;
    }
    {
        std::ofstream output(root / "invalid.module.json");
        output << R"JSON({"id":"bad","version":"0.1.0","display_name":"Bad","permissions":["database.write"],"actions":[{"id":"run","title":"Run","kind":"command"}]})JSON";
    }
    {
        std::ofstream output(root / "ignored.json");
        output << "{}";
    }
    const std::string executable_manifest_text = R"JSON({
      "id":"restricted-example",
      "version":"0.1.0",
      "display_name":"Restricted Example",
      "permissions":["network.read_local","events.emit","process.execute_restricted"],
      "actions":[{"id":"run","title":"Run restricted probe","kind":"command","runtime":"python","entry":"probe.py","args":["--local"],"timeout_ms":1000}],
      "events":{"emits":["modules.restricted.observation"]}
    })JSON";
    spectre::core::ModuleManifest executable_manifest;
    const auto executable_validation = spectre::core::validate_module_manifest_text(executable_manifest_text, executable_manifest);
    if (!executable_validation.errors.empty()) std::cerr << executable_validation.errors.front() << '\n';
    CHECK(executable_validation.valid);
    CHECK(executable_manifest.actions.front().kind == "command");
    CHECK(executable_manifest.actions.front().entry == "probe.py");
    const auto unapproved = spectre::core::execute_declarative_module_action(executable_manifest, "run", context);
    CHECK(!unapproved.success);
    CHECK(unapproved.error.find("approval") != std::string::npos);

    std::vector<spectre::core::SecurityEvent> output_events;
    std::string output_error;
    CHECK(spectre::core::parse_restricted_module_output(
        R"JSON({"events":[{"event_type":"modules.restricted.observation","severity":"low","summary":"local observation","details":"bounded"}]})JSON",
        executable_manifest,
        "run",
        output_events,
        output_error));
    CHECK(output_events.size() == 1);
    if (!output_events.empty()) {
        CHECK(output_events.front().severity == spectre::core::Severity::Low);
        CHECK(output_events.front().details_json.find("restricted") != std::string::npos);
    }
    CHECK(!spectre::core::parse_restricted_module_output(
        R"JSON({"events":[{"event_type":"undeclared.event","summary":"bad"}]})JSON",
        executable_manifest,
        "run",
        output_events,
        output_error));
    CHECK(!output_error.empty());
    const std::string oversized_module_output(64U * 1024U + 1U, ' ');
    CHECK(!spectre::core::parse_restricted_module_output(
        oversized_module_output, executable_manifest, "run", output_events, output_error));
    CHECK(output_events.empty());
    CHECK(output_error.find("64 KiB") != std::string::npos);

    const auto scan = spectre::core::scan_declarative_modules(root);
    CHECK(scan.error.empty());
    CHECK(scan.entries.size() == 2);
    const auto valid_count = static_cast<int>(std::count_if(scan.entries.begin(), scan.entries.end(), [](const auto& entry) { return entry.valid; }));
    CHECK(valid_count == 1);
    CHECK(spectre::core::summarize_module_registry_scan(scan).find("1/2") != std::string::npos);
    const auto fixture_entry = spectre::core::load_declarative_module(root / "valid.module.json");
    spectre::core::SelectedModuleAction selected;
    std::string selection_error;
    spectre::core::ModuleRegistryScan empty_scan;
    CHECK(spectre::core::select_module_action(empty_scan, empty_scan, fixture_entry, false, {}, selected, selection_error));
    CHECK(selected.source == "fixture" && selected.action_id == "inspect");
    fs::copy_file(root / "valid.module.json", root / "second.module.json");
    const auto multiple_user_scan = spectre::core::scan_declarative_modules(root);
    CHECK(!spectre::core::select_module_action(multiple_user_scan, empty_scan, fixture_entry, false, {}, selected, selection_error));
    CHECK(selection_error.find("multiple user modules") != std::string::npos);
    const std::string explicit_selection = "source=user\nmanifest=valid.module.json\naction=inspect\n";
    CHECK(spectre::core::select_module_action(multiple_user_scan, empty_scan, fixture_entry, true, explicit_selection, selected, selection_error));
    CHECK(selected.source == "user" && selected.action_id == "inspect");
    CHECK(!spectre::core::select_module_action(multiple_user_scan, empty_scan, fixture_entry, true,
        "source=user\nmanifest=..\\ignored.module.json\naction=inspect\n", selected, selection_error));
    CHECK(!spectre::core::select_module_action(multiple_user_scan, empty_scan, fixture_entry, true,
        "source=user\nmanifest=valid.module.json\naction=not-declared\n", selected, selection_error));
    std::error_code link_error;
    fs::create_hard_link(root / "ignored.json", root / "linked.module.json", link_error);
    if (!link_error) {
        const auto linked_scan = spectre::core::scan_declarative_modules(root);
        const auto linked = std::find_if(linked_scan.entries.begin(), linked_scan.entries.end(), [](const auto& entry) {
            return entry.path.filename() == "linked.module.json";
        });
        CHECK(linked != linked_scan.entries.end());
        CHECK(linked != linked_scan.entries.end() && !linked->valid);
    }
    const auto oversized_root = root / "oversized";
    fs::create_directories(oversized_root);
    for (int index = 0; index < 513; ++index) {
        std::ofstream(oversized_root / ("entry-" + std::to_string(index)));
    }
    const auto oversized_scan = spectre::core::scan_declarative_modules(oversized_root);
    CHECK(oversized_scan.error == "module directory exceeds 512 entries");
    fs::remove_all(root);
}

void test_database_files_are_private() {
    namespace fs = std::filesystem;
    namespace core = spectre::core;
    const auto root = fs::temp_directory_path() / core::make_event_id("private-db-test");
    std::error_code ec;
    std::string error;
    CHECK(core::create_private_directory(root, error));
    const auto database_path = root / "investigation.db";
    core::InvestigationDatabase database;
    CHECK(database.open(database_path.string(), error));
    if (database.is_open()) CHECK(database.migrate(error));
    std::int64_t current_database_bytes = 0;
    std::int64_t maximum_database_bytes = 0;
    CHECK(database.get_storage_bounds(current_database_bytes, maximum_database_bytes, error));
    CHECK(current_database_bytes > 0);
    CHECK(maximum_database_bytes > 0);
    if (maximum_database_bytes > 0) CHECK(maximum_database_bytes <= 64LL * 1024 * 1024);
#ifndef _WIN32
    struct stat database_status {};
    CHECK(::stat(database_path.string().c_str(), &database_status) == 0);
    CHECK((database_status.st_mode & 0777) == 0600);
    const auto wal_path = database_path.string() + "-wal";
    if (fs::exists(wal_path)) {
        struct stat wal_status {};
        CHECK(::stat(wal_path.c_str(), &wal_status) == 0);
        CHECK((wal_status.st_mode & 0777) == 0600);
        CHECK(wal_status.st_uid == ::geteuid());
    }
#endif
    database.close();
    fs::remove_all(root, ec);
}


void test_usb_inventory_probe() {
    namespace fs = std::filesystem;
    const auto root = fs::temp_directory_path() / ("spectre-usb-sysfs-" + std::to_string(std::rand()));
    std::error_code pre_clean_error;
    fs::remove_all(root, pre_clean_error);
    fs::create_directories(root / "1-1.2");
    fs::create_directories(root / "usb1");
    auto write = [&](const fs::path& path, const std::string& value) {
        std::ofstream output(path);
        output << value << '\n';
    };
    write(root / "1-1.2" / "idVendor", "046d");
    write(root / "1-1.2" / "idProduct", "c31c");
    write(root / "1-1.2" / "manufacturer", "Logitech");
    write(root / "1-1.2" / "product", "USB Keyboard");
    write(root / "1-1.2" / "serial", "KB-001");
    write(root / "1-1.2" / "bDeviceClass", "03");
    write(root / "usb1" / "idVendor", "1d6b");
    write(root / "usb1" / "idProduct", "0002");
    write(root / "usb1" / "product", "2.0 root hub");
    write(root / "usb1" / "bDeviceClass", "09");

    const auto probe = spectre::core::probe_usb_inventory(root.string());
    CHECK(probe.probed);
    CHECK(probe.devices.size() == 2);
    bool found_keyboard = false;
    for (const auto& device : probe.devices) {
        if (device.product == "USB Keyboard") {
            found_keyboard = true;
            CHECK(device.device_class == "hid");
            CHECK(device.vendor_id == "046d");
        }
    }
    CHECK(found_keyboard);
    const auto text = spectre::core::usb_inventory_as_fixture_text(probe);
    spectre::core::TrustFixture fixture;
    std::string error;
    CHECK(spectre::core::parse_trust_fixture(text, fixture, error));
    CHECK(fixture.devices.size() == probe.devices.size());
    const auto empty_root = root / "empty";
    fs::create_directories(empty_root);
    const auto empty = spectre::core::probe_usb_inventory(empty_root.string());
    CHECK(empty.probed && empty.devices.empty() && empty.error.empty());
    const auto unavailable = spectre::core::probe_usb_inventory((root / "missing").string());
    CHECK(!unavailable.probed && !unavailable.error.empty());
    write(root / "1-1.2" / "product", "keyboard\nend\ndevice");
    const auto malicious = spectre::core::probe_usb_inventory(root.string());
    CHECK(!malicious.probed && !malicious.error.empty());
    bool live = false;
    const auto mode = root / "mode.txt";
    CHECK(spectre::core::select_usb_inventory_mode(mode.string(), false, live, error) && !live);
    write(mode, "live");
    CHECK(spectre::core::select_usb_inventory_mode(mode.string(), false, live, error) && live);
    write(mode, "live\nfixture");
    CHECK(!spectre::core::select_usb_inventory_mode(mode.string(), false, live, error));
    std::error_code cleanup_error;
    fs::remove_all(root, cleanup_error);
}


void test_network_inventory_probe() {
    namespace fs = std::filesystem;
    const auto root = fs::temp_directory_path() / ("spectre-network-probe-" + std::to_string(std::rand()));
    fs::create_directories(root / "sys/class/net/wlan0");
    fs::create_directories(root / "sys/class/net/lo");
    fs::create_directories(root / "proc/net");
    auto write = [&](const fs::path& path, const std::string& value) {
        std::ofstream output(path);
        output << value << '\n';
    };
    write(root / "sys/class/net/wlan0/address", "02:00:00:00:00:20");
    write(root / "sys/class/net/wlan0/operstate", "up");
    write(root / "sys/class/net/lo/address", "00:00:00:00:00:00");
    write(root / "sys/class/net/lo/operstate", "unknown");
    write(root / "proc/net/arp",
          "IP address       HW type     Flags         HW address            Mask     Device\n"
          "192.0.2.1        0x1         0x2           02:00:00:00:00:10     *        wlan0\n"
          "192.0.2.2        0x1         0x2           02:00:00:00:00:11     *        lo\n"
          "192.0.2.3        0x1         0x0           02:00:00:00:00:12     *        wlan0\n"
          "192.0.2.99       0x1         0x0           00:00:00:00:00:00     *        wlan0\n"
          "bad              0x1         0x2           02:00:00:00:00:99     *        wlan0\n");

    const auto probe = spectre::core::probe_network_inventory(root.string());
    CHECK(probe.interfaces.size() == 2);
    CHECK(probe.neighbors.size() == 2);
    spectre::core::NetworkInventoryProbe selected;
    std::string select_error;
    CHECK(spectre::core::select_network_interface(probe, "wlan0", selected, select_error));
    CHECK(selected.neighbors.size() == 1);
    CHECK(!spectre::core::select_network_interface(probe, "missing0", selected, select_error));
    CHECK(spectre::core::select_network_interface(probe, "wlan0", selected, select_error));
    if (!selected.neighbors.empty()) {
        CHECK(selected.neighbors.front().ip == "192.0.2.1");
        CHECK(selected.neighbors.front().mac == "02:00:00:00:00:10");
        CHECK(selected.neighbors.front().interface_name == "wlan0");
    }
    const auto text = spectre::core::network_inventory_as_fixture_text(selected);
    spectre::core::RadarFixture fixture;
    std::string error;
    CHECK(spectre::core::parse_radar_fixture(text, fixture, error));
    CHECK(fixture.hosts.size() == 1);

    write(root / "proc/net/arp", "header\n" + std::string(1024U * 1024U, 'x') + "\n");
    const auto oversized_probe = spectre::core::probe_network_inventory(root.string());
    CHECK(oversized_probe.neighbors.empty());
    CHECK(oversized_probe.error.find("line exceeds the 4,096-byte limit") != std::string::npos);
}

void test_system_evidence_collection() {
    const auto report = spectre::core::collect_system_evidence_text();
    CHECK(report.find("SPECTRE volatile system evidence report") != std::string::npos);
    CHECK(report.find("collection_boundary=read-only") != std::string::npos);
    CHECK(report.find("network_interfaces:") != std::string::npos);
    CHECK(report.size() > 100);
    CHECK(report.size() <= 32U * 1024U);
}

} // namespace

void test_zclaw_client() {
    namespace zc = spectre::core;

    // Body building: documented payload shape with JSON escaping.
    const auto body = zc::build_zclaw_webhook_body("cache \"updated\"\nline2");
    CHECK(body.find("\"type\":\"message\"") != std::string::npos);
    CHECK(body.find("\\\"updated\\\"") != std::string::npos);
    CHECK(body.find("\\nline2") != std::string::npos);

    // Config parsing: enabled with valid keys.
    const auto config_path = (std::filesystem::temp_directory_path() /
        ("spectre-zclaw-test-" + zc::make_event_id("config") + ".conf")).string();
    std::string error;
    {
        zc::PrivateFileWriter writer;
        const std::string contents = "# comment\nenabled=true\nport=42617\nsecret=test-secret\n";
        CHECK(writer.create(config_path, error));
        CHECK(writer.write(contents.data(), contents.size(), error));
        CHECK(writer.close(error));
    }
    zc::ZclawClientConfig config;
    CHECK(zc::load_zclaw_client_config(config_path, config, error));
    CHECK(config.enabled);
    CHECK(config.port == 42617);
    CHECK(config.secret == "test-secret");
    CHECK(config.host == "127.0.0.1");

    // Enabled without a secret is rejected and force-disabled.
    {
        std::ofstream out(config_path, std::ios::binary | std::ios::trunc);
        out << "enabled=true\nport=42617\n";
    }
    CHECK(!zc::load_zclaw_client_config(config_path, config, error));
    CHECK(!error.empty());
    CHECK(!config.enabled);

    // Disabled-by-default behavior: missing file yields error and disabled.
    CHECK(!zc::load_zclaw_client_config(config_path + ".missing", config, error));
    CHECK(!config.enabled);
    std::error_code config_remove_error;
    std::filesystem::remove(config_path, config_remove_error);

    // Non-loopback hosts are rejected before any connection attempt.
    zc::ZclawClientConfig remote;
    remote.enabled = true;
    remote.host = "192.168.1.20";
    remote.secret = "x";
    std::string status;
    CHECK(!zc::send_zclaw_webhook_message(remote, "hello", 500, status, error));
    CHECK(error.find("loopback") != std::string::npos);

    // Disabled configs refuse to send.
    zc::ZclawClientConfig disabled;
    CHECK(!zc::send_zclaw_webhook_message(disabled, "hello", 500, status, error));

    // Oversized/empty content rejected.
    zc::ZclawClientConfig local;
    local.enabled = true;
    local.secret = "s";
    CHECK(!zc::send_zclaw_webhook_message(local, "", 500, status, error));
    CHECK(!zc::send_zclaw_webhook_message(local, std::string(1025, 'x'), 500, status, error));
    auto unsafe_secret = local;
    unsafe_secret.secret = "secret\r\nX-Injected: yes";
    CHECK(!zc::send_zclaw_webhook_message(unsafe_secret, "hello", 500, status, error));
    CHECK(error.find("secret or port") != std::string::npos);
    unsafe_secret.secret = std::string(4097, 's');
    CHECK(!zc::send_zclaw_webhook_message(unsafe_secret, "hello", 500, status, error));

    // Loopback roundtrip against a mock ZeroClaw gateway.
    if (!probe_loopback_available()) return;
    namespace ipc = spectre::core::ipc;
    std::vector<std::string> received_lines;
    std::mutex lines_mutex;
    ipc::TcpLineServer gateway;
    CHECK(gateway.start("127.0.0.1", 0, [&](const std::string& line) {
        std::lock_guard<std::mutex> lock(lines_mutex);
        received_lines.push_back(line);
        return "HTTP/1.1 200 OK";
    }, error));
    if (!error.empty()) std::cerr << error << '\n';
    CHECK(gateway.running());

    zc::ZclawClientConfig live;
    live.enabled = true;
    live.port = gateway.port();
    live.secret = "roundtrip-secret";
    CHECK(zc::send_zclaw_webhook_message(live, "SPECTRE test notification", 1500, status, error));
    if (!error.empty()) std::cerr << error << '\n';
    CHECK(status.find("HTTP/1.1 200") == 0);

    for (int attempt = 0; attempt < 100; ++attempt) {
        {
            std::lock_guard<std::mutex> lock(lines_mutex);
            if (!received_lines.empty() && received_lines.back().find("\"type\":\"message\"") != std::string::npos) break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    gateway.stop();

    std::string all_lines;
    {
        std::lock_guard<std::mutex> lock(lines_mutex);
        for (const auto& line : received_lines) {
            all_lines += line;
            all_lines += '\n';
        }
    }
    CHECK(all_lines.find("POST /webhook HTTP/1.1") != std::string::npos);
    CHECK(all_lines.find("X-Webhook-Secret: roundtrip-secret") != std::string::npos);
    CHECK(all_lines.find("Content-Type: application/json") != std::string::npos);
    CHECK(all_lines.find("\"type\":\"message\"") != std::string::npos);
    CHECK(all_lines.find("SPECTRE test notification") != std::string::npos);

    ipc::TcpLineServer slow_gateway;
    CHECK(slow_gateway.start("127.0.0.1", 0, [](const std::string&) {
        std::this_thread::sleep_for(std::chrono::milliseconds(150));
        return std::string("HTTP/1.1 200 OK");
    }, error));
    live.port = slow_gateway.port();
    const auto zclaw_timeout_start = std::chrono::steady_clock::now();
    CHECK(!zc::send_zclaw_webhook_message(live, "SPECTRE timeout test", 30, status, error));
    CHECK(error.find("status line") != std::string::npos);
    CHECK(std::chrono::steady_clock::now() - zclaw_timeout_start < std::chrono::milliseconds(300));
    slow_gateway.stop();

    ipc::TcpLineServer rejecting_gateway;
    CHECK(rejecting_gateway.start("127.0.0.1", 0, [](const std::string&) {
        return "HTTP/1.1 503 Service Unavailable";
    }, error));
    live.port = rejecting_gateway.port();
    const auto response_started = std::chrono::steady_clock::now();
    CHECK(!zc::send_zclaw_webhook_message(live, "SPECTRE test notification", 500, status, error));
    CHECK(error.find("HTTP 503") != std::string::npos);
    CHECK(std::chrono::steady_clock::now() - response_started < std::chrono::seconds(1));
    rejecting_gateway.stop();

    std::error_code remove_error;
    std::filesystem::remove(config_path, remove_error);
}


void test_live_capture_pcap_writer() {
    namespace lc = spectre::core;

    // The capability summary must exist and never claim support on desktop Windows.
    const auto capability = lc::live_capture_capability_summary();
    CHECK(!capability.empty());
#ifdef _WIN32
    CHECK(capability.find("unsupported") != std::string::npos);
#endif
    CHECK(lc::valid_capture_interface_name("wlan0"));
    CHECK(!lc::valid_capture_interface_name(""));
    CHECK(!lc::valid_capture_interface_name("../wlan0"));
    CHECK(!lc::valid_capture_interface_name("wlan0\neth0"));
    lc::CaptureConfirmation confirmation;
    const auto start = std::chrono::steady_clock::now();
    CHECK(!confirmation.confirm("wlan0", start));
    CHECK(!confirmation.confirm("eth0", start + std::chrono::seconds(1)));
    CHECK(confirmation.confirm("eth0", start + std::chrono::seconds(2)));
    CHECK(!confirmation.confirm("eth0", start + std::chrono::seconds(3)));
    CHECK(!confirmation.confirm("eth0", start + std::chrono::seconds(34)));
    confirmation.reset();
    CHECK(!confirmation.confirm("eth0", start + std::chrono::seconds(35)));
    lc::LiveCaptureOptions invalid;
    CHECK(!lc::capture_live_packets(invalid).error.empty());
    lc::CancellationToken cancellation;
    cancellation.cancel();
    invalid.interface_name = "wlan0";
    invalid.cancellation = &cancellation;
    CHECK(lc::capture_live_packets(invalid).error.find("cancel") != std::string::npos);

    // Roundtrip: writer output must parse with the existing analyzer.
    std::vector<lc::CapturedPacket> packets(2);
    for (std::size_t index = 0; index < packets.size(); ++index) {
        // Minimal Ethernet + IPv4 + UDP frame bytes (content is not important
        // for the container roundtrip, only lengths and timestamps are).
        packets[index].bytes = {
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x08, 0x00,
            0x45, 0x00, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00,
            192, 168, 1, 10, 192, 168, 1, 20,
            0x30, 0x39, 0x00, 0x35, 0x00, 0x08, 0x00, 0x00,
        };
        packets[index].timestamp_ms = 1700000000000ULL + index * 250;
    }
    packets[0].original_length = 200;
    const auto bytes = lc::build_pcap_file_bytes(packets);
    CHECK(bytes[32] == packets[0].bytes.size());
    CHECK(bytes[36] == 200);
    CHECK(bytes.size() == 24 + 2 * 16 + packets[0].bytes.size() + packets[1].bytes.size());
    CHECK(bytes[0] == 0xd4 && bytes[1] == 0xc3 && bytes[2] == 0xb2 && bytes[3] == 0xa1);

    spectre::core::PcapAnalysis analysis;
    std::string error;
    CHECK(spectre::core::analyze_pcap_bytes(bytes, analysis, error));
    if (!error.empty()) std::cerr << error << '\n';
    CHECK(analysis.packets.size() == 2);
    if (analysis.packets.size() == 2) {
        CHECK(analysis.packets[0].captured_length == packets[0].bytes.size());
        CHECK(analysis.packets[1].captured_length == packets[1].bytes.size());
    }

    // Empty input yields a valid global header; the analyzer honestly
    // reports the no-complete-packets condition rather than crashing.
    const auto empty_bytes = lc::build_pcap_file_bytes({});
    CHECK(empty_bytes.size() == 24);
    lc::CapturedPacket oversized_packet;
    oversized_packet.bytes.resize(65536);
    CHECK(lc::build_pcap_file_bytes({oversized_packet}).empty());
    lc::CapturedPacket unrepresentable_timestamp;
    unrepresentable_timestamp.timestamp_ms = (static_cast<std::uint64_t>(UINT32_MAX) + 1U) * 1000U;
    CHECK(lc::build_pcap_file_bytes({unrepresentable_timestamp}).empty());
    spectre::core::PcapAnalysis empty_analysis;
    CHECK(!spectre::core::analyze_pcap_bytes(empty_bytes, empty_analysis, error));
    CHECK(error.find("no complete packets") != std::string::npos);

    const auto root = std::filesystem::temp_directory_path() / spectre::core::make_event_id("packet-test");
    std::filesystem::create_directories(root);
    const auto input_path = root / "import.pcap";
    { std::ofstream out(input_path, std::ios::binary); out.write(reinterpret_cast<const char*>(bytes.data()), bytes.size()); }
    spectre::core::PcapAnalysis streamed_analysis;
    CHECK(spectre::core::analyze_pcap_file(input_path.string(), streamed_analysis, error));
    CHECK(streamed_analysis.packet_count == analysis.packet_count);
    std::vector<std::uint8_t> loaded;
    CHECK(lc::read_packet_file(input_path.string(), loaded, error));
    CHECK(loaded == bytes);
    lc::EvidenceItemRecord streamed_item;
    CHECK(lc::write_packet_evidence_file_from_path(root.string(), input_path.string(),
                                                    "local-pcap", streamed_item, error));
    CHECK(streamed_item.size_bytes == static_cast<std::int64_t>(bytes.size()));
    CHECK(streamed_item.sha256 == lc::sha256_hex(bytes.data(), bytes.size()));
    const auto capture_root = root / "captures";
    const auto count_capture_directories = [&]() {
        std::size_t count = 0;
        std::error_code ec;
        if (!std::filesystem::exists(capture_root, ec) || ec) return count;
        for (std::filesystem::directory_iterator it(capture_root, ec), end; !ec && it != end; it.increment(ec)) ++count;
        CHECK(!ec);
        return count;
    };
    const auto captures_before_cancel = count_capture_directories();
    spectre::core::CancellationToken cancelled_copy;
    cancelled_copy.cancel();
    lc::EvidenceItemRecord cancelled_item;
    CHECK(!lc::write_packet_evidence_file_from_path(root.string(), input_path.string(),
            "local-pcap", cancelled_item, error, &cancelled_copy));
    CHECK(error.find("cancelled") != std::string::npos);
    CHECK(count_capture_directories() == captures_before_cancel);
    std::error_code link_error;
    const auto linked_input = root / "linked.pcap";
    std::filesystem::create_hard_link(input_path, linked_input, link_error);
    if (!link_error) {
        std::vector<std::uint8_t> rejected;
        CHECK(!lc::read_packet_file(linked_input.string(), rejected, error));
        CHECK(!spectre::core::analyze_pcap_file(linked_input.string(), streamed_analysis, error));
    }
    lc::InvestigationDatabase db;
    CHECK(db.open(":memory:", error));
    CHECK(db.migrate(error));
    lc::EvidenceItemRecord item;
    CHECK(lc::retain_packet_evidence(db, root.string(), loaded, "local-pcap:test", item, error));
    CHECK(item.size_bytes == static_cast<std::int64_t>(bytes.size()));
    CHECK(item.sha256 == lc::sha256_hex(bytes.data(), bytes.size()));
    CHECK(db.count_evidence_items() == 1);
    std::vector<std::uint8_t> retained;
    CHECK(lc::read_packet_file(item.path, retained, error));
    CHECK(retained == bytes);
    CHECK(!lc::retain_packet_evidence(db, input_path.string(), loaded, "local-pcap:test", item, error));
    CHECK(db.count_evidence_items() == 1);

    const auto rejection_db_path = (root / "evidence-rejection.sqlite3").string();
    lc::InvestigationDatabase rejection_db;
    CHECK(rejection_db.open(rejection_db_path, error));
    CHECK(rejection_db.migrate(error));
    sqlite3* raw = nullptr;
    CHECK(sqlite3_open(rejection_db_path.c_str(), &raw) == SQLITE_OK);
    if (raw) {
        CHECK(sqlite3_exec(raw,
            "CREATE TRIGGER reject_evidence BEFORE INSERT ON evidence_items "
            "BEGIN SELECT RAISE(ABORT,'test evidence rejection'); END;",
            nullptr, nullptr, nullptr) == SQLITE_OK);
        sqlite3_close(raw);
    }
    const auto captures_before_rejection = count_capture_directories();
    lc::EvidenceItemRecord rejected_item;
    CHECK(!lc::retain_packet_evidence(rejection_db, root.string(), loaded,
                                      "local-pcap:test", rejected_item, error));
    CHECK(error.find("test evidence rejection") != std::string::npos);
    CHECK(rejected_item.path.empty());
    CHECK(rejection_db.count_evidence_items() == 0);
    CHECK(count_capture_directories() == captures_before_rejection);
    rejection_db.close();

    const auto selection = root / "interface.txt";
    { std::ofstream out(selection); out << "wlan0\n"; }
    std::string name;
    CHECK(lc::load_capture_interface_file(selection.string(), name, error));
    CHECK(name == "wlan0");
    { std::ofstream out(selection); out << "wlan0\neth0\n"; }
    CHECK(!lc::load_capture_interface_file(selection.string(), name, error));
    db.close();
    std::error_code remove_error;
    std::filesystem::remove_all(root, remove_error);
}


void test_restricted_module_containment() {
    // Hand-construct a manifest that bypasses manifest validation to prove
    // the runtime independently rejects traversal outside the module root.
    namespace core = spectre::core;
    const auto root = std::filesystem::temp_directory_path() / "spectre-containment-test";
    std::error_code filesystem_error;
    std::filesystem::remove_all(root, filesystem_error);
    const auto module_dir = root / "module";
    std::filesystem::create_directories(module_dir, filesystem_error);
    CHECK(!filesystem_error);
    {
        std::ofstream outside(root / "outside.py", std::ios::binary | std::ios::trunc);
        outside << "print('{}')\n";
    }
    {
        std::ofstream inside(module_dir / "probe.py", std::ios::binary | std::ios::trunc);
        inside << "print('{}')\n";
    }

    core::ModuleManifest manifest;
    manifest.id = "containment-test";
    manifest.version = "0.1.0";
    manifest.display_name = "Containment Test";
    manifest.permissions.push_back("network.read_local");
    manifest.permissions.push_back("process.execute_restricted");
    core::ModuleActionManifest action;
    action.id = "run";
    action.title = "Run";
    action.kind = "command";
    action.runtime = "python";
    action.timeout_ms = 500;
    manifest.actions.push_back(action);

    core::InvestigationDatabase db;
    std::string error;
    CHECK(db.open(":memory:", error));
    CHECK(db.migrate(error));
    core::ModuleExecutionContext context;
    context.database = &db;
    context.module_directory = module_dir;
    context.executable_approved = true;

    // Traversal outside the module directory must be refused.
    manifest.actions.front().entry = "../outside.py";
    auto result = core::execute_declarative_module_action(manifest, "run", context);
    CHECK(!result.success);
    CHECK(result.error.find("escapes") != std::string::npos ||
          result.error.find("missing") != std::string::npos);

    // A missing in-directory entry is also refused before any execution.
    manifest.actions.front().entry = "does-not-exist.py";
    result = core::execute_declarative_module_action(manifest, "run", context);
    CHECK(!result.success);
    CHECK(result.error.find("missing") != std::string::npos);

    // Unapproved execution is refused even with a valid in-directory entry.
    manifest.actions.front().entry = "probe.py";
    context.executable_approved = false;
    result = core::execute_declarative_module_action(manifest, "run", context);
    CHECK(!result.success);
    CHECK(result.error.find("approval") != std::string::npos);

    // Approval without a content binding is refused before any execution.
    context.executable_approved = true;
    result = core::execute_declarative_module_action(manifest, "run", context);
    CHECK(!result.success);
    CHECK(result.error.find("content-bound approval") != std::string::npos);

    // A mismatched content binding is refused: the script bytes must be
    // exactly what the approval was granted for.
    context.approved_script_sha256 = core::sha256_hex("not the script");
    result = core::execute_declarative_module_action(manifest, "run", context);
    CHECK(!result.success);
    CHECK(result.error.find("changed since approval") != std::string::npos);

    // With the correct content binding the action reaches the sandbox
    // boundary: on Linux it executes inside the namespace jail, elsewhere
    // execution is refused by the platform guard. Either way the digest
    // gate itself passes.
    std::string script_digest;
    std::uint64_t script_size = 0;
    std::string script_hash_error;
    CHECK(core::sha256_file_hex_bounded((module_dir / "probe.py").string(), 256 * 1024, script_digest, script_size, script_hash_error));
    context.approved_script_sha256 = script_digest;
    result = core::execute_declarative_module_action(manifest, "run", context);
#if defined(_WIN32)
    CHECK(!result.success);
    CHECK(result.error.find("unsupported on this platform") != std::string::npos);
#else
    CHECK(result.error.find("content-bound approval") == std::string::npos);
    CHECK(result.error.find("changed since approval") == std::string::npos);
#endif

    db.close();
    std::filesystem::remove_all(root, filesystem_error);
}


void test_control_token_authentication() {
    namespace ipc = spectre::core::ipc;

    // Generation: 40 lowercase hex characters, unique across calls.
    const auto first = ipc::generate_control_token();
    const auto second = ipc::generate_control_token();
    CHECK(ipc::control_token_valid_format(first));
    CHECK(ipc::control_token_valid_format(second));
    CHECK(first != second);
    CHECK(first.size() == 40);

    // Format validation rejects wrong lengths, uppercase, and non-hex.
    CHECK(!ipc::control_token_valid_format(""));
    CHECK(!ipc::control_token_valid_format(first.substr(0, 39)));
    CHECK(!ipc::control_token_valid_format(first + "0"));
    std::string upper = first;
    for (auto& ch : upper) ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
    if (upper != first) CHECK(!ipc::control_token_valid_format(upper));
    CHECK(!ipc::control_token_valid_format(std::string(40, 'g')));

    // Constant-time equality semantics.
    CHECK(ipc::control_token_equal(first, first));
    CHECK(!ipc::control_token_equal(first, second));
    CHECK(!ipc::control_token_equal(first, first.substr(0, 39)));
    std::string flipped = first;
    flipped[20] = flipped[20] == '0' ? '1' : '0';
    CHECK(!ipc::control_token_equal(first, flipped));

    // File roundtrip including CRLF tolerance and malformed rejection.
    const auto token_dir = std::filesystem::temp_directory_path() / spectre::core::make_event_id("spectre-token-test");
    std::filesystem::create_directories(token_dir);
    const auto token_path = (token_dir / "control-token").string();
    std::string error;
    CHECK(ipc::write_control_token_file(token_path, first, error));
    std::string loaded;
    CHECK(ipc::read_control_token_file(token_path, loaded, error));
    CHECK(loaded == first);
    CHECK(ipc::control_token_equal(first, loaded));
    CHECK(!ipc::write_control_token_file(token_path, second, error));
    CHECK(ipc::read_control_token_file(token_path, loaded, error));
    CHECK(loaded == first);
#ifndef _WIN32
    struct stat token_stat {};
    CHECK(::stat(token_path.c_str(), &token_stat) == 0);
    CHECK((token_stat.st_mode & 0777) == 0600);
    CHECK(::chmod(token_path.c_str(), 0644) == 0);
    CHECK(!ipc::read_control_token_file(token_path, loaded, error));
    CHECK(::chmod(token_path.c_str(), 0600) == 0);
#else
    PSECURITY_DESCRIPTOR permissive = nullptr;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("D:P(A;;FA;;;WD)", SDDL_REVISION_1, &permissive, nullptr));
    if (permissive) {
        const auto unsafe_path = (token_dir / "unsafe-token").string();
        SECURITY_ATTRIBUTES attributes{sizeof(attributes), permissive, FALSE};
        HANDLE unsafe_file = CreateFileA(unsafe_path.c_str(), GENERIC_WRITE, 0, &attributes, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        CHECK(unsafe_file != INVALID_HANDLE_VALUE);
        if (unsafe_file != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            CHECK(WriteFile(unsafe_file, first.data(), static_cast<DWORD>(first.size()), &written, nullptr));
            CHECK(written == first.size());
            CloseHandle(unsafe_file);
            CHECK(!ipc::read_control_token_file(unsafe_path, loaded, error));
        }
        LocalFree(permissive);
    }
#endif

    std::error_code hardlink_error;
    const auto hardlink_path = token_dir / "hardlink";
    std::filesystem::create_hard_link(token_path, hardlink_path, hardlink_error);
    if (!hardlink_error) {
        CHECK(!ipc::read_control_token_file(token_path, loaded, error));
        std::filesystem::remove(hardlink_path);
        CHECK(ipc::read_control_token_file(token_path, loaded, error));
    }
    std::error_code symlink_error;
    const auto symlink_path = token_dir / "symlink";
    std::filesystem::create_symlink(token_path, symlink_path, symlink_error);
    if (!symlink_error) {
        CHECK(!ipc::read_control_token_file(symlink_path.string(), loaded, error));
        CHECK(!ipc::write_control_token_file(symlink_path.string(), second, error));
        std::filesystem::remove(symlink_path);
        CHECK(ipc::read_control_token_file(token_path, loaded, error));
        CHECK(loaded == first);
    }

    // Tampered file content is rejected.
    {
        std::ofstream out(token_path, std::ios::binary | std::ios::trunc);
        out << "not-a-valid-token\n";
    }
    CHECK(!ipc::read_control_token_file(token_path, loaded, error));
    CHECK(!error.empty());
    CHECK(!ipc::read_control_token_file(token_path + ".missing", loaded, error));

    // Writing a malformed token is refused.
    CHECK(!ipc::write_control_token_file(token_path, "short", error));

    std::error_code remove_error;
    std::filesystem::remove_all(token_dir, remove_error);
}

#ifndef _WIN32
void test_unix_control_socket_path_safety() {
    namespace ipc = spectre::core::ipc;
    const auto root = std::filesystem::temp_directory_path() / spectre::core::make_event_id("unix-socket-safety");
    std::filesystem::create_directories(root);
    std::string error;

    const auto regular_path = root / "not-a-socket";
    {
        std::ofstream file(regular_path, std::ios::binary);
        file << "keep this file";
    }
    ipc::UnixLineServer rejects_file;
    CHECK(!rejects_file.start(regular_path.string(), [](const std::string&) { return "OK"; }, error));
    CHECK(std::filesystem::is_regular_file(regular_path));
    {
        std::ifstream file(regular_path, std::ios::binary);
        std::string contents((std::istreambuf_iterator<char>(file)), {});
        CHECK(contents == "keep this file");
    }

    const auto target_path = root / "symlink-target";
    {
        std::ofstream file(target_path, std::ios::binary);
        file << "keep symlink target";
    }
    const auto symlink_path = root / "socket-link";
    std::error_code symlink_error;
    std::filesystem::create_symlink(target_path, symlink_path, symlink_error);
    if (!symlink_error) {
        ipc::UnixLineServer rejects_link;
        CHECK(!rejects_link.start(symlink_path.string(), [](const std::string&) { return "OK"; }, error));
        CHECK(std::filesystem::is_symlink(symlink_path));
        CHECK(std::filesystem::is_regular_file(target_path));
    }

    const auto active_path = (root / "active.sock").string();
    ipc::UnixLineServer first;
    CHECK(first.start(active_path, [](const std::string&) { return "OK"; }, error));
    ipc::UnixLineServer duplicate;
    CHECK(!duplicate.start(active_path, [](const std::string&) { return "OK"; }, error));
    CHECK(first.running());
    struct stat active_status {};
    CHECK(::lstat(active_path.c_str(), &active_status) == 0);
    CHECK(S_ISSOCK(active_status.st_mode));
    CHECK((active_status.st_mode & 0777) == 0600);
    first.stop();
    CHECK(!std::filesystem::exists(active_path));
}
#endif



void test_security_review_regressions() {
    // JSON depth cap: deeply nested input must fail cleanly, not crash.
    {
        std::string nested(200, '[');
        nested.append(200, ']');
        spectre::core::ModuleManifest manifest;
        const auto validation = spectre::core::validate_module_manifest_text(nested, manifest);
        CHECK(!validation.valid);
        CHECK(!validation.errors.empty());
    }
    // Duplicate object keys are rejected rather than silently shadowed.
    {
        spectre::core::ModuleManifest manifest;
        const auto validation = spectre::core::validate_module_manifest_text(
            "{\"id\":\"a\",\"id\":\"b\"}", manifest);
        CHECK(!validation.valid);
    }
    // Escaped NUL/control bytes must not reach C-string UI or SQLite sinks
    // through otherwise valid declarative-module labels.
    {
        spectre::core::ModuleManifest manifest;
        CHECK(!spectre::core::validate_module_manifest_text(
            R"JSON({"id":"m","version":"1.0.0","display_name":"bad\u0000label","permissions":["state.read_local"],"actions":[{"id":"inspect","title":"Inspect","kind":"inspect"}]})JSON",
            manifest).valid);
        CHECK(!spectre::core::validate_module_manifest_text(
            R"JSON({"id":"m","version":"1.0.0","display_name":"Good","permissions":["state.read_local"],"actions":[{"id":"inspect","title":"bad\u001blabel","kind":"inspect"}]})JSON",
            manifest).valid);
    }
    // Invalid hex in unicode escapes is rejected.
    {
        spectre::core::JsonValue value;
        std::string error;
        CHECK(!spectre::core::parse_json("\"\\u12zz\"", value, error));
        CHECK(spectre::core::parse_json("\"\\u002e\\ud83d\\ude00\"", value, error));
        CHECK(value.string() == std::string(".\xf0\x9f\x98\x80"));
        CHECK(!spectre::core::parse_json("\"\\ud83d\"", value, error));
        CHECK(!spectre::core::parse_json("\"\\ude00\"", value, error));
        CHECK(!spectre::core::parse_json("01", value, error));
        CHECK(!spectre::core::parse_json("1.", value, error));
        CHECK(!spectre::core::parse_json("1e", value, error));
        CHECK(spectre::core::parse_json("true", value, error));
        CHECK(value.is_bool() && value.boolean());
        CHECK(spectre::core::parse_json("false", value, error));
        CHECK(value.is_bool() && !value.boolean());
    }
    // PCAP endpoint/conversation tables are capped: distinct endpoints beyond
    // the cap are counted as truncated instead of growing memory unboundedly.
    {
        std::vector<std::uint8_t> bytes;
        auto append_u32le = [&bytes](std::uint32_t v) {
            for (int shift = 0; shift < 32; shift += 8) bytes.push_back(static_cast<std::uint8_t>((v >> shift) & 0xff));
        };
        auto append_u16le = [&bytes](std::uint16_t v) {
            bytes.push_back(static_cast<std::uint8_t>(v & 0xff));
            bytes.push_back(static_cast<std::uint8_t>((v >> 8) & 0xff));
        };
        append_u32le(static_cast<std::uint32_t>(0xa1b2c3d4u));
        append_u16le(2); append_u16le(4);
        append_u32le(0); append_u32le(0); append_u32le(65535); append_u32le(1);
        for (std::uint32_t index = 0; index < 2100; ++index) {
            std::uint8_t frame[54] = {0};
            frame[12] = 0x08; frame[13] = 0x00; // IPv4 ethertype
            frame[14] = 0x45; // v4, 20-byte header
            frame[23] = 17;   // UDP
            frame[26] = 10; frame[27] = 0;
            frame[28] = static_cast<std::uint8_t>((index >> 8) & 0xff);
            frame[29] = static_cast<std::uint8_t>(index & 0xff);
            frame[30] = 8; frame[31] = 8; frame[32] = 8; frame[33] = 8;
            frame[34] = 0; frame[35] = 0; frame[36] = 0; frame[37] = 53;
            append_u32le(1); append_u32le(0);
            append_u32le(sizeof(frame)); append_u32le(sizeof(frame));
            bytes.insert(bytes.end(), frame, frame + sizeof(frame));
        }
        spectre::core::PcapAnalysis analysis;
        std::string error;
        CHECK(spectre::core::analyze_pcap_bytes(bytes, analysis, error));
        CHECK(analysis.endpoints.size() <= 2048);
        CHECK(analysis.endpoints_truncated > 0);
    }
    // zclaw config rejects embedded control characters.
    {
        const auto root = std::filesystem::temp_directory_path() /
            ("spectre-zclawctl-" + spectre::core::make_event_id("run"));
        std::filesystem::create_directories(root);
        const auto config_path = root / "zclaw.conf";
        {
            std::ofstream output(config_path, std::ios::binary);
            output << "enabled=true\nsecret=abc" << '\x01' << "def\n";
        }
        spectre::core::ZclawClientConfig config;
        std::string error;
        CHECK(!spectre::core::load_zclaw_client_config(config_path.string(), config, error));
    }
    // Manifest path traversal is rejected during bundle verification.
    {
        const auto root = std::filesystem::temp_directory_path() /
            ("spectre-verify-trav-" + spectre::core::make_event_id("run"));
        std::filesystem::create_directories(root);
        {
            std::ofstream output(root / "manifest.json", std::ios::binary);
            output << "{\"schema_version\":1,\"chain_hash\":\"" << std::string(64, '0')
                   << "\",\"files\":[{\"path\":\"../escape\",\"size_bytes\":1,\"sha256\":\"" << std::string(64, '0') << "\"}]}";
        }
        spectre::core::ForensicVerificationResult verification;
        std::string error;
        CHECK(!spectre::core::verify_forensic_bundle(root.string(), verification, error));
        CHECK(error.find("outside") != std::string::npos);
    }
}

int main() {
    test_event_model();
    test_event_bus();
    test_worker_cancellation();
    test_worker_exception_recovery();
    test_private_file_permissions();
    test_database_files_are_private();
    test_database();
    test_radar_fixture();
    test_radar_import_service();
    test_trust_fixture();
    test_trust_import_service();
    test_firmware_analysis();
    test_firmware_acquisition();
    test_file_hash_anchor_verification();
    test_intel_import_service();
    test_intel_event_notifications_are_paged();
    test_pcap_analyzer();
    test_sha256();
    test_lab_playbook();
    test_ipc_and_deception_listener();
    test_module_manifest_validation();
    test_zclaw_client();
    test_live_capture_pcap_writer();
    test_restricted_module_containment();
    test_control_token_authentication();
#ifndef _WIN32
    test_unix_control_socket_path_safety();
    test_confined_reader_rejects_symlinked_root_ancestor();
#endif
    test_probe_metadata_classification();
    test_declarative_module_runtime_and_registry();
    test_usb_inventory_probe();
    test_network_inventory_probe();
    test_system_evidence_collection();
    test_forensic_export();
        test_concurrent_forensic_export_snapshot();
    test_forensic_manifest_validation();
    test_security_review_regressions();

    if (failures != 0) {
        std::cerr << failures << " core test failure(s)\n";
        return EXIT_FAILURE;
    }
    std::cout << "core tests passed\n";
    return EXIT_SUCCESS;
}
