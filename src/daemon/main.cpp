// SPDX-License-Identifier: MIT
#include "deception_listener.h"
#include "investigation_database.h"
#include "ipc_transport.h"
#include "private_file.h"
#include "security_event.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <filesystem>
#include <chrono>
#include <charconv>
#include <cstdlib>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>

#if defined(__linux__) || defined(__unix__)
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace {

std::string argument_value(int argc, char** argv, const std::string& name, const std::string& fallback) {
    for (int index = 1; index + 1 < argc; ++index) {
        if (argv[index] == name) return argv[index + 1];
    }
    return fallback;
}

bool has_argument(int argc, char** argv, const std::string& name) {
    for (int index = 1; index < argc; ++index) if (argv[index] == name) return true;
    return false;
}

bool parse_port_argument(const std::string& value, bool allow_zero, std::uint16_t& port) {
    if (value.empty() || value.size() > 5) return false;
    unsigned parsed = 0;
    const auto result = std::from_chars(value.data(), value.data() + value.size(), parsed);
    if (result.ec != std::errc{} || result.ptr != value.data() + value.size() || parsed > 65535 ||
        (!allow_zero && (parsed == 0 || parsed < 1024)) || (allow_zero && parsed != 0 && parsed < 1024)) return false;
    port = static_cast<std::uint16_t>(parsed);
    return true;
}


std::filesystem::path default_data_root() {
#if defined(_WIN32)
    if (const char* appdata = std::getenv("APPDATA")) {
        const std::filesystem::path root(appdata);
        if (!root.empty() && root.is_absolute()) return root / "spectre-os";
    }
#else
    if (const char* xdg_data_home = std::getenv("XDG_DATA_HOME")) {
        const std::filesystem::path root(xdg_data_home);
        if (!root.empty() && root.is_absolute()) return root / "spectre-os";
    }
#endif
    if (const char* home = std::getenv("HOME")) {
        const std::filesystem::path root(home);
        if (!root.empty() && root.is_absolute()) {
#if defined(_WIN32)
            return root / "AppData" / "Roaming" / "spectre-os";
#else
            return root / ".local" / "share" / "spectre-os";
#endif
        }
    }
    return std::filesystem::current_path() / "spectre-os-data";
}

} // namespace

int main(int argc, char** argv) {
    if (has_argument(argc, argv, "--help")) {
        std::cout << "spectre-daemon [--control-port 44170] [--db PATH] [--deception-port PORT] [--deception-host ADDR]\n"
                     "Commands require an AUTH <token> prefix using the control-token file: PING, STATUS, START_DECEPTION <port>, STOP_DECEPTION, SHUTDOWN\n";
        return 0;
    }

    const std::string control_host = "127.0.0.1";
    // Decoy listeners exist to be probed by the network, so they default to
    // the wildcard address rather than loopback; the operator can narrow the
    // exposure with --deception-host when that is inappropriate.
    const std::string deception_host = argument_value(argc, argv, "--deception-host", "0.0.0.0");
    std::uint16_t control_port = 0;
    if (!parse_port_argument(argument_value(argc, argv, "--control-port", "44170"), false, control_port)) {
        std::cerr << "spectre-daemon: --control-port must be an integer in 1024..65535\n"; return 2;
    }
    const std::string db_path = argument_value(argc, argv, "--db", (default_data_root() / "investigation.db").string());
    const std::string control_socket = argument_value(argc, argv, "--control-socket", spectre::core::ipc::default_daemon_control_socket_path());
    std::uint16_t initial_deception_port = 0;
    if (!parse_port_argument(argument_value(argc, argv, "--deception-port", "0"), true, initial_deception_port)) {
        std::cerr << "spectre-daemon: --deception-port must be 0 or an integer in 1024..65535\n"; return 2;
    }

    std::error_code data_directory_error;
    std::string error;
    const auto db_parent = std::filesystem::path(db_path).parent_path();
    if (db_parent.empty() || db_parent.filename().empty() || db_parent.filename() == "." ||
        db_parent.filename() == "..") {
        std::cerr << "spectre-daemon: --db must be inside a dedicated private data directory\n";
        return 2;
    }
    const bool data_directory_exists = std::filesystem::exists(db_parent, data_directory_error);
    if (!data_directory_error && data_directory_exists) {
        if (!spectre::core::secure_private_directory(db_parent, error))
            data_directory_error = std::make_error_code(std::errc::permission_denied);
    }
    else if (!data_directory_error) {
        std::filesystem::create_directories(db_parent.parent_path(), data_directory_error);
        if (!data_directory_error && !spectre::core::create_private_directory(db_parent, error))
            data_directory_error = std::make_error_code(std::errc::permission_denied);
    }
    spectre::core::InvestigationDatabase database;
    if (data_directory_error && error.empty()) error = data_directory_error.message();
    if (!error.empty() || !database.open(db_path, error) || !database.migrate(error)) {
        std::cerr << "spectre-daemon: database unavailable: " << error << '\n';
        return 2;
    }

    // Control-plane authentication token: reused across restarts when a
    // valid file exists so the foreground app and daemon stay in sync.
    const auto token_path = (std::filesystem::path(db_path).parent_path() / "control-token").string();
    std::string control_token;
    std::string token_error;
    if (!spectre::core::ipc::read_control_token_file(token_path, control_token, token_error)) {
        control_token = spectre::core::ipc::generate_control_token();
        if (!spectre::core::ipc::write_control_token_file(token_path, control_token, token_error)) {
            std::cerr << "spectre-daemon: unable to create a secure control token (an unsafe or malformed existing file must be corrected): " << token_error << '\n';
            return 2;
        }
    }

    std::mutex database_mutex;
    std::mutex telemetry_status_mutex;
    std::uint64_t failed_telemetry_writes = 0;
    std::string last_telemetry_error;
    std::string last_listener_error;
    spectre::core::DeceptionListener deception;
    std::atomic<bool> shutdown_requested{false};

    auto persist_deception_peer = [&database, &database_mutex, &telemetry_status_mutex,
                                   &failed_telemetry_writes, &last_telemetry_error](const std::string& peer, const std::string& probe_metadata) {
        spectre::core::SecurityEvent event;
        event.event_id = spectre::core::make_event_id("deception");
        event.module = spectre::core::Module::Deception;
        event.severity = spectre::core::Severity::Medium;
        event.event_type = "deception.listener.connection";
        event.timestamp_ms = spectre::core::unix_time_ms();
        event.summary = probe_metadata.empty() ? "Decoy listener connection from " + peer
                                               : "Decoy probe from " + peer + ": " + probe_metadata;
        event.details_json = std::string{"{\"peer\":\""} + spectre::core::json_escape(peer) +
                             "\",\"probe_metadata\":\"" + spectre::core::json_escape(probe_metadata) + "\"}";
        event.source = "spectre-daemon";
        event.correlation_id = peer;
        std::lock_guard<std::mutex> lock(database_mutex);
        std::string insert_error;
        if (!database.insert_event(event, insert_error)) {
            std::lock_guard<std::mutex> status_lock(telemetry_status_mutex);
            ++failed_telemetry_writes;
            last_telemetry_error = insert_error;
        }
    };

    auto start_deception = [&deception, &persist_deception_peer, &deception_host,
                            &telemetry_status_mutex, &last_listener_error](std::uint16_t port, std::string& start_error) {
        const bool started = deception.start(deception_host, port, persist_deception_peer, start_error);
        std::lock_guard<std::mutex> lock(telemetry_status_mutex);
        last_listener_error = started ? std::string{} : start_error;
        return started;
    };

    if (initial_deception_port != 0 && !start_deception(initial_deception_port, error)) {
        std::cerr << "spectre-daemon: initial deception listener failed: " << error << '\n';
    }

#if defined(__linux__) || defined(__unix__)
    spectre::core::ipc::UnixLineServer server;
#else
    spectre::core::ipc::TcpLineServer server;
#endif
    auto dispatch = [&](const std::string& line) {
        if (line == "PING") return std::string("OK pong");
        if (line == "STATUS") {
            std::ostringstream status;
            std::lock_guard<std::mutex> lock(telemetry_status_mutex);
            status << R"({"daemon":"running","deception":)" << (deception.running() ? "true" : "false")
                   << R"(,"deception_port":)" << deception.port()
                   << R"(,"telemetry_write_failures":)" << failed_telemetry_writes
                   << R"(,"last_telemetry_error":")" << spectre::core::json_escape(last_telemetry_error)
                   << R"(","last_listener_error":")" << spectre::core::json_escape(last_listener_error) << R"("})";
            return status.str();
        }
        if (line == "START_DECEPTION" || line.rfind("START_DECEPTION ", 0) == 0) {
            std::uint16_t port = 47080;
            if (line.size() > 15) {
                const auto port_text = line.substr(16);
                if (port_text.empty() || port_text.size() > 5 ||
                    !std::all_of(port_text.begin(), port_text.end(), [](unsigned char ch) { return std::isdigit(ch) != 0; })) {
                    return std::string("ERROR invalid deception port");
                }
                unsigned numeric_port = 0;
                const auto parsed = std::from_chars(port_text.data(), port_text.data() + port_text.size(), numeric_port);
                if (parsed.ec != std::errc{} || parsed.ptr != port_text.data() + port_text.size() ||
                    numeric_port < 1024 || numeric_port > 65535) {
                    return std::string("ERROR deception port must be 1024-65535");
                }
                port = static_cast<std::uint16_t>(numeric_port);
            }
            std::string start_error;
            if (!start_deception(port, start_error)) return std::string("ERROR ") + start_error;
            return std::string("OK deception_port=") + std::to_string(deception.port());
        }
        if (line == "STOP_DECEPTION") {
            deception.stop();
            return std::string("OK deception stopped");
        }
        if (line == "SHUTDOWN") {
            shutdown_requested = true;
            return std::string("OK shutting down");
        }
        return std::string("ERROR unknown command");
    };

    auto handler = [&](const std::string& line) {
        constexpr const char* auth_prefix = "AUTH ";
        constexpr std::size_t token_start = 5;
        constexpr std::size_t token_size = 40;
        constexpr std::size_t separator = token_start + token_size;
        if (line.rfind(auth_prefix, 0) != 0 || line.size() <= separator + 1 || line[separator] != ' ') {
            return std::string("ERROR authentication required");
        }
        const auto presented = line.substr(token_start, token_size);
        if (!spectre::core::ipc::control_token_equal(control_token, presented)) {
            return std::string("ERROR authentication failed");
        }
        const auto command = line.substr(separator + 1);
        return dispatch(command);
    };

#if defined(__linux__) || defined(__unix__)
    const auto control_parent = std::filesystem::path(control_socket).parent_path();
    std::error_code directory_error;
    const bool directory_created = std::filesystem::create_directories(control_parent, directory_error);
    struct stat control_directory_status {};
    if (!directory_error && ::lstat(control_parent.string().c_str(), &control_directory_status) != 0) {
        directory_error = std::error_code(errno, std::generic_category());
    }
    if (!directory_error && (!S_ISDIR(control_directory_status.st_mode) ||
                             control_directory_status.st_uid != ::geteuid())) {
        directory_error = std::make_error_code(std::errc::permission_denied);
    }
    if (!directory_error && directory_created && ::chmod(control_parent.string().c_str(), 0700) != 0) {
        directory_error = std::error_code(errno, std::generic_category());
    }
    if (!directory_error && ::lstat(control_parent.string().c_str(), &control_directory_status) != 0) {
        directory_error = std::error_code(errno, std::generic_category());
    }
    if (!directory_error && (!S_ISDIR(control_directory_status.st_mode) ||
                             control_directory_status.st_uid != ::geteuid() ||
                             (control_directory_status.st_mode & 0077) != 0)) {
        directory_error = std::make_error_code(std::errc::permission_denied);
    }
    if (directory_error) {
        std::cerr << "spectre-daemon: control socket directory must be an owner-only directory owned by this user: "
                  << control_parent.string() << " (" << directory_error.message() << ')' << std::endl;
        return 2;
    }
    if (!server.start(control_socket, handler, error)) {
        std::cerr << "spectre-daemon: unix control endpoint failed: "
                  << (directory_error ? directory_error.message() : error) << std::endl;
        return 2;
    }
    std::cout << "spectre-daemon listening on unix:" << server.path() << std::endl;
#else
    if (!server.start(control_host, control_port, handler, error)) {
        std::cerr << "spectre-daemon: control endpoint failed: " << error << std::endl;
        return 2;
    }
    std::cout << "spectre-daemon listening on " << control_host << ':' << server.port() << std::endl;
#endif

    while (!shutdown_requested.load()) std::this_thread::sleep_for(std::chrono::milliseconds(100));
    deception.stop();
    server.stop();
    database.close();
    return 0;
}
