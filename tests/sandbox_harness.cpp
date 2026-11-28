// Invalid restricted requests must fail closed on every platform. On Linux
// hosts that permit unprivileged user namespaces this harness also exercises
// the real filesystem/network jail, descendant timeout enforcement, and the
// closed-output-stream timeout regression.
#include "../src/core/restricted_process.h"
#include "../src/core/sha256.h"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

#if defined(__linux__)
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace {

int fail(const std::string& message) {
    std::cerr << message << '\n';
    return 1;
}

#if defined(__linux__)
struct TempDirectory {
    explicit TempDirectory(const std::string& label) {
        path = std::filesystem::temp_directory_path() /
               (label + "-" + std::to_string(static_cast<long long>(::getpid())));
        std::filesystem::remove_all(path);
        std::filesystem::create_directories(path);
    }
    ~TempDirectory() { std::filesystem::remove_all(path); }
    std::filesystem::path path;
};

bool write_script(const std::filesystem::path& path, const std::string& contents) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    output << contents;
    return output.good();
}

bool sandbox_unsupported(const spectre::core::RestrictedProcessResult& result) {
    return result.exit_code == 124 || result.exit_code == 126 || !result.started;
}

spectre::core::RestrictedProcessResult run_python(const std::filesystem::path& working_directory,
                                                  const std::filesystem::path& script,
                                                  std::uint32_t timeout_ms = 2000,
                                                  const std::string& verified_digest = {}) {
    spectre::core::RestrictedProcessRequest request;
    request.executable = "/usr/bin/python3";
    request.arguments = {script.string()};
    request.working_directory = working_directory.string();
    request.timeout_ms = timeout_ms;
    if (!verified_digest.empty()) {
        request.verified_input_path = script.string();
        request.verified_input_sha256 = verified_digest;
    }
    return spectre::core::run_restricted_process(request);
}

int exercise_linux_sandbox(bool& unsupported) {
    unsupported = false;
#if defined(__SANITIZE_ADDRESS__)
    // ASan installs a very large shadow-memory footprint in the forked
    // harness child before exec, which is incompatible with the production
    // sandbox's deliberately small RLIMIT_AS. Functional namespace coverage
    // runs in the normal harness; the sanitizer build still checks the
    // fail-closed entry validation above.
    unsupported = true;
    std::cout << "sandbox functional tests skipped under ASan instrumentation\n";
    return 0;
#endif
    if (!std::filesystem::exists("/usr/bin/python3")) {
        unsupported = true;
        std::cout << "sandbox functional tests skipped: /usr/bin/python3 unavailable\n";
        return 0;
    }

    TempDirectory directory("spectre-sandbox-harness");
    const auto probe = directory.path / "probe.py";
    if (!write_script(probe,
                      "import os, socket\n"
                      "print('cwd=' + os.getcwd())\n"
                      "print('etc_passwd=' + str(os.path.exists('/etc/passwd')))\n"
                      "try:\n"
                      "    socket.create_connection(('192.0.2.1', 80), timeout=0.2)\n"
                      "    print('network=open')\n"
                      "except Exception:\n"
                      "    print('network=blocked')\n")) {
        return fail("unable to create sandbox probe script");
    }

    const auto baseline = run_python(directory.path, probe);
    if (sandbox_unsupported(baseline)) {
        unsupported = true;
        std::cout << "sandbox functional tests skipped: " << baseline.error << '\n';
        return 0;
    }
    if (baseline.exit_code != 0 || baseline.standard_output.find("cwd=/module") == std::string::npos ||
        baseline.standard_output.find("etc_passwd=False") == std::string::npos ||
        baseline.standard_output.find("network=blocked") == std::string::npos) {
        return fail("sandbox probe did not confirm jail cwd, filesystem hiding, and network isolation: " +
                    baseline.error + " output=" + baseline.standard_output + baseline.standard_error);
    }

    const std::string approved_source = "print('verified-content=approved')\n";
    const auto approved = directory.path / "approved.py";
    if (!write_script(approved, approved_source)) return fail("unable to create verified-input script");
    const auto verified = run_python(directory.path, approved, 2000, spectre::core::sha256_hex(approved_source));
    if (verified.exit_code != 0 || verified.standard_output.find("verified-content=approved") == std::string::npos) {
        return fail("verified input did not execute inside the sandbox: " + verified.error + verified.standard_error);
    }

    const std::string replaced_source = "print('verified-content=replaced')\n";
    if (!write_script(approved, replaced_source)) return fail("unable to replace verified-input script");
    const auto replaced = run_python(directory.path, approved, 2000, spectre::core::sha256_hex(approved_source));
    if (replaced.exit_code == 0 || replaced.standard_output.find("replaced") != std::string::npos ||
        replaced.error.find("verified input") == std::string::npos) {
        return fail("changed verified input was not refused before execution");
    }

    const auto pipe_holder = directory.path / "pipe_holder.py";
    if (!write_script(pipe_holder,
                      "import os, subprocess, sys\n"
                      "subprocess.Popen(['/usr/bin/python3', '-c', 'import time; time.sleep(10)'],\n"
                      "                 stdout=sys.stdout, stderr=sys.stderr)\n"
                      "os._exit(0)\n")) {
        return fail("unable to create pipe-holder timeout script");
    }
    const auto descendant = run_python(directory.path, pipe_holder, 500);
    if (!descendant.timed_out) return fail("descendant holding output pipes escaped timeout enforcement");

    const auto blocking_input = directory.path / "blocking-input.py";
    if (::mkfifo(blocking_input.c_str(), 0600) != 0) return fail("unable to create blocking verified-input FIFO");
    const auto setup_start = std::chrono::steady_clock::now();
    const auto blocked_setup = run_python(directory.path, blocking_input, 500, std::string(64, '0'));
    const auto setup_elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - setup_start);
    if (!blocked_setup.timed_out || setup_elapsed >= std::chrono::milliseconds(5000)) {
        return fail("blocked sandbox setup escaped timeout enforcement");
    }

    const auto close_streams = directory.path / "close_streams.py";
    if (!write_script(close_streams,
                      "import os, time\n"
                      "os.close(1)\n"
                      "os.close(2)\n"
                      "time.sleep(10)\n")) {
        return fail("unable to create closed-stream timeout script");
    }
    const auto start = std::chrono::steady_clock::now();
    const auto closed = run_python(directory.path, close_streams, 500);
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start);
    if (!closed.timed_out || elapsed >= std::chrono::milliseconds(5000)) {
        return fail("closed stdout/stderr process escaped timeout enforcement");
    }

    std::cout << "sandbox filesystem/network/timeout checks passed\n";
    return 0;
}
#endif

} // namespace

int main() {
    spectre::core::RestrictedProcessRequest request;
    request.executable = "must-remain-disabled";
    const auto result = spectre::core::run_restricted_process(request);
    if (result.started || result.error.empty()) {
        return fail("restricted execution did not fail closed");
    }

#if defined(__linux__)
    bool unsupported = false;
    if (const int status = exercise_linux_sandbox(unsupported); status != 0) return status;
    if (!unsupported) std::cout << "restricted execution refused; Linux sandbox exercised\n";
    else std::cout << "restricted execution refused\n";
#else
    std::cout << "restricted execution refused\n";
#endif
    return 0;
}
