// SPDX-License-Identifier: MIT
#include "restricted_process.h"

#include "sha256.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <vector>

#if defined(__linux__)
#include <cerrno>
#include <cstdio>
#include <csignal>
#include <fcntl.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <poll.h>
#include <unistd.h>
#endif

namespace spectre::core {

#if defined(__linux__)
namespace {

// Reads the exit-code contract documented in run_restricted_process:
// 123 verified input unavailable/mismatched, 124 filesystem isolation setup
// failed, 125 generic sandbox setup failure, 126 user namespace setup
// failure, 127 exec path failure.
constexpr const char* kVerifiedInputJailPath = "/.spectre-verified-input";

bool write_control_byte(int fd) {
    const char value = '1';
    ssize_t count = 0;
    do {
        count = ::write(fd, &value, 1);
    } while (count < 0 && errno == EINTR);
    return count == 1;
}

bool read_control_byte(int fd) {
    char value = 0;
    ssize_t count = 0;
    do {
        count = ::read(fd, &value, 1);
    } while (count < 0 && errno == EINTR);
    return count == 1;
}

bool read_control_byte_until(int fd, std::chrono::steady_clock::time_point deadline) {
    for (;;) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return false;
        auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        if (remaining < 1) remaining = 1;
        pollfd descriptor{fd, POLLIN, 0};
        const int wait_ms = remaining > 100 ? 100 : static_cast<int>(remaining);
        const int ready = ::poll(&descriptor, 1, wait_ms);
        if (ready > 0) return read_control_byte(fd);
        if (ready == 0) return false;
        if (errno != EINTR) return false;
    }
}

bool write_text_file(const std::string& path, const std::string& text) {
    const int fd = ::open(path.c_str(), O_WRONLY | O_CLOEXEC);
    if (fd < 0) return false;
    const ssize_t written = ::write(fd, text.data(), text.size());
    const int close_result = ::close(fd);
    return written == static_cast<ssize_t>(text.size()) && close_result == 0;
}

// Maps namespace root to the caller's real uid/gid: inside the sandbox the
// module is uid 0 with full namespace capabilities, outside it remains
// exactly as privileged as the user who launched it. The parent performs
// these writes after the child unshares CLONE_NEWUSER. Writing them from
// inside the new namespace is not portable because the unprivileged child
// has no CAP_SETUID/CAP_SETGID in the parent namespace. Returns false on
// any failure; callers must fail closed.
bool map_child_namespace_ids(pid_t child) {
    const std::string proc_root = "/proc/" + std::to_string(child);
    if (!write_text_file(proc_root + "/setgroups", "deny\n")) return false;
    if (!write_text_file(proc_root + "/uid_map",
                         "0 " + std::to_string(static_cast<unsigned long>(getuid())) + " 1\n")) return false;
    if (!write_text_file(proc_root + "/gid_map",
                         "0 " + std::to_string(static_cast<unsigned long>(getgid())) + " 1\n")) return false;
    return true;
}

bool make_directory(const std::string& path) {
    return ::mkdir(path.c_str(), 0755) == 0 || errno == EEXIST;
}

// Reads the approved input exactly once through a no-follow descriptor. The
// digest is calculated over the bytes copied into the jail, not over a later
// re-opened path, so host-side replacement after verification cannot select
// different executable content.
bool read_verified_input(const std::string& path, std::size_t max_bytes,
                         std::vector<std::uint8_t>& contents) {
    contents.clear();
    const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat status {};
    if (::fstat(fd, &status) != 0 || !S_ISREG(status.st_mode) || status.st_size < 0 ||
        static_cast<std::uintmax_t>(status.st_size) > max_bytes) {
        ::close(fd);
        return false;
    }
    contents.resize(static_cast<std::size_t>(status.st_size));
    std::size_t offset = 0;
    while (offset < contents.size()) {
        const ssize_t count = ::read(fd, contents.data() + offset, contents.size() - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) {
            ::close(fd);
            return false;
        }
        offset += static_cast<std::size_t>(count);
    }
    if (::close(fd) != 0) return false;
    return true;
}

bool write_jail_verified_input(const std::vector<std::uint8_t>& contents) {
    const int fd = ::open(kVerifiedInputJailPath, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0400);
    if (fd < 0) return false;
    std::size_t offset = 0;
    while (offset < contents.size()) {
        const ssize_t count = ::write(fd, contents.data() + offset, contents.size() - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) {
            ::close(fd);
            return false;
        }
        offset += static_cast<std::size_t>(count);
    }
    return ::close(fd) == 0;
}

// Bind-mounts host_path over target and remounts the result read-only.
// Both steps are required: MS_BIND ignores MS_RDONLY on the initial mount.
bool bind_read_only(const char* host_path, const std::string& target) {
    if (::mount(host_path, target.c_str(), nullptr, MS_BIND | MS_REC, nullptr) != 0) return false;
    if (::mount(nullptr, target.c_str(), nullptr,
                MS_BIND | MS_REMOUNT | MS_RDONLY | MS_REC, nullptr) != 0) return false;
    return true;
}

// Assembles a minimal jail inside the caller's mount namespace and chroots
// into it. The visible filesystem is a small tmpfs carrying read-only binds
// of the interpreter runtime trees plus the module directory at /module.
// Nothing writable outside the tiny tmpfs exists in the jail, and the binds
// are read-only, so the module cannot modify host files, the module tree,
// or the interpreter installation. Returns false on any failure.
bool assemble_filesystem_jail(const std::string& jail_root, const std::string& working_directory) {
    // Mount propagation must be private first, or the jail's mounts would
    // propagate back into the host namespace.
    if (::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0) return false;
    if (::mount("tmpfs", jail_root.c_str(), "tmpfs", MS_NOSUID | MS_NODEV, "mode=755,size=8m") != 0) return false;
    if (!make_directory(jail_root + "/usr")) return false;
    if (!make_directory(jail_root + "/module")) return false;
    if (!make_directory(jail_root + "/tmp")) return false;

    struct stat present {};
    if (::stat("/usr", &present) == 0 && !bind_read_only("/usr", jail_root + "/usr")) return false;
    // /lib and /lib64 only need binding where they are real directories;
    // on usr-merged layouts they are symlinks into the /usr bind already.
    for (const char* auxiliary : {"/lib", "/lib64"}) {
        if (::stat(auxiliary, &present) != 0) continue;
        if (!make_directory(jail_root + auxiliary)) return false;
        if (!bind_read_only(auxiliary, jail_root + auxiliary)) return false;
    }
    if (!bind_read_only(working_directory.c_str(), jail_root + "/module")) return false;
    if (::chroot(jail_root.c_str()) != 0) return false;
    if (::chdir("/module") != 0) return false;
    return true;
}

// Rewrites host paths inside the working directory to their jail location.
// Arguments outside the module tree keep their host spelling and will simply
// not resolve inside the jail, which is the intended confinement.
std::string jail_argument(const std::string& argument, const std::string& working_directory) {
    const std::string prefix = working_directory + '/';
    if (argument == working_directory) return "/module";
    if (argument.rfind(prefix, 0) == 0) return "/module/" + argument.substr(prefix.size());
    return argument;
}

} // namespace
#endif

RestrictedProcessResult run_restricted_process(const RestrictedProcessRequest& request) {
    RestrictedProcessResult result;
#if defined(__linux__)
    if (request.executable.empty() || request.executable.find('/') == std::string::npos) {
        result.error = "restricted executable must be an explicit absolute or relative path";
        return result;
    }
    if (request.working_directory.empty() || request.timeout_ms == 0 || request.max_output_bytes == 0) {
        result.error = "invalid restricted process limits";
        return result;
    }
    if (request.working_directory.front() != '/') {
        result.error = "restricted working directory must be absolute";
        return result;
    }
    const bool verify_input = !request.verified_input_path.empty() || !request.verified_input_sha256.empty();
    if (verify_input && (request.verified_input_path.empty() || request.verified_input_path.front() != '/' ||
                         request.verified_input_sha256.size() != 64 || request.verified_input_max_bytes == 0)) {
        result.error = "invalid verified restricted input";
        return result;
    }

    // The jail root is an empty host directory created before the fork; the
    // child mounts a private tmpfs over it inside its own mount namespace,
    // so the host copy stays empty and only needs rmdir cleanup afterwards.
    char jail_template[] = "/tmp/spectre-jail-XXXXXX";
    if (::mkdtemp(jail_template) == nullptr) {
        result.error = "unable to create restricted jail root";
        return result;
    }
    const std::string jail_root = jail_template;
    struct JailCleanup {
        std::string path;
        ~JailCleanup() { ::rmdir(path.c_str()); }
    } jail_cleanup{jail_root};

    int stdout_pipe[2] = {-1, -1};
    int stderr_pipe[2] = {-1, -1};
    int namespace_ready_pipe[2] = {-1, -1};
    int namespace_continue_pipe[2] = {-1, -1};
    if (pipe(stdout_pipe) != 0 || pipe(stderr_pipe) != 0 ||
        pipe(namespace_ready_pipe) != 0 || pipe(namespace_continue_pipe) != 0) {
        result.error = "unable to create restricted process pipes";
        for (const int descriptor : {stdout_pipe[0], stdout_pipe[1], stderr_pipe[0], stderr_pipe[1],
                                     namespace_ready_pipe[0], namespace_ready_pipe[1],
                                     namespace_continue_pipe[0], namespace_continue_pipe[1]}) {
            if (descriptor >= 0) close(descriptor);
        }
        return result;
    }

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(request.timeout_ms);
    const pid_t child = fork();
    if (child < 0) {
        result.error = "fork failed: " + std::string(std::strerror(errno));
        for (const int descriptor : {stdout_pipe[0], stdout_pipe[1], stderr_pipe[0], stderr_pipe[1],
                                     namespace_ready_pipe[0], namespace_ready_pipe[1],
                                     namespace_continue_pipe[0], namespace_continue_pipe[1]}) {
            close(descriptor);
        }
        return result;
    }

    if (child == 0) {
        close(stdout_pipe[0]);
        close(stderr_pipe[0]);
        close(namespace_ready_pipe[0]);
        close(namespace_continue_pipe[1]);
        // Own session/process group: the parent kills the whole group on
        // timeout, so children the module spawns cannot escape enforcement.
        if (setsid() < 0) _exit(125);
        // Filesystem isolation is mandatory, so the sandbox always enters a
        // user namespace (for unprivileged mount control) plus a mount
        // namespace. Network isolation adds CLONE_NEWNET when requested.
        // There is no weaker fallback: if the namespaces cannot be created
        // the module is never executed.
        const int namespace_flags = CLONE_NEWUSER | CLONE_NEWNS | (request.disable_network ? CLONE_NEWNET : 0);
        if (unshare(namespace_flags) != 0) _exit(126);
        // The parent writes the namespace uid/gid maps from the parent
        // namespace, then releases this child to build the jail. The
        // handshake keeps the process fail-closed without requiring
        // capabilities inside the new user namespace.
        if (!write_control_byte(namespace_ready_pipe[1])) _exit(126);
        close(namespace_ready_pipe[1]);
        if (!read_control_byte(namespace_continue_pipe[0])) _exit(126);
        close(namespace_continue_pipe[0]);

        std::vector<std::uint8_t> verified_input;
        if (verify_input) {
            if (!read_verified_input(request.verified_input_path, request.verified_input_max_bytes, verified_input)) _exit(123);
            if (sha256_hex(verified_input.data(), verified_input.size()) != request.verified_input_sha256) _exit(123);
        }
        if (!assemble_filesystem_jail(jail_root, request.working_directory)) _exit(124);
        // The verified bytes now live in the child-private tmpfs. Even if a
        // host-side attacker replaces the original file after this point,
        // the interpreter can only open the exact reviewed bytes.
        if (verify_input && !write_jail_verified_input(verified_input)) _exit(123);

        rlimit cpu{};
        cpu.rlim_cur = cpu.rlim_max = static_cast<rlim_t>((request.timeout_ms + 1500) / 1000);
        // Resource limits must fail closed: a module without limits is
        // strictly worse than a module that never ran.
        if (setrlimit(RLIMIT_CPU, &cpu) != 0) _exit(125);
        rlimit memory{};
        memory.rlim_cur = memory.rlim_max = static_cast<rlim_t>(request.memory_limit_bytes);
        if (setrlimit(RLIMIT_AS, &memory) != 0) _exit(125);
        rlimit files{};
        files.rlim_cur = files.rlim_max = 32 * 1024 * 1024;
        if (setrlimit(RLIMIT_FSIZE, &files) != 0) _exit(125);
        if (dup2(stdout_pipe[1], STDOUT_FILENO) < 0 || dup2(stderr_pipe[1], STDERR_FILENO) < 0) _exit(127);
        close(stdout_pipe[1]);
        close(stderr_pipe[1]);
        // Close every other inherited descriptor so database handles,
        // sockets, and capture state never leak into the module process.
        for (int descriptor = 3; descriptor < 1024; ++descriptor) close(descriptor);

        std::vector<std::string> arguments;
        arguments.push_back(request.executable);
        for (const auto& argument : request.arguments) {
            if (verify_input && argument == request.verified_input_path) {
                arguments.push_back(kVerifiedInputJailPath);
            } else {
                arguments.push_back(jail_argument(argument, request.working_directory));
            }
        }
        std::vector<char*> argv;
        argv.reserve(arguments.size() + 1);
        for (auto& argument : arguments) argv.push_back(argument.data());
        argv.push_back(nullptr);

        // Scrub the environment: module processes receive a minimal,
        // deterministic environment rather than copies of any secrets or
        // tokens that may exist in the parent process.
        std::vector<std::string> environment = {
            "PATH=/usr/local/bin:/usr/bin:/bin",
            "LANG=C.UTF-8",
            "TZ=UTC",
            "HOME=/tmp",
        };
        std::vector<char*> envp;
        envp.reserve(environment.size() + 1);
        for (auto& variable : environment) envp.push_back(variable.data());
        envp.push_back(nullptr);
        execve(argv[0], argv.data(), envp.data());
        _exit(127);
    }

    close(namespace_ready_pipe[1]);
    close(namespace_continue_pipe[0]);
    if (!read_control_byte_until(namespace_ready_pipe[0], deadline)) {
        const bool setup_timed_out = std::chrono::steady_clock::now() >= deadline;
        close(namespace_ready_pipe[0]);
        close(namespace_continue_pipe[1]);
        close(stdout_pipe[0]); close(stdout_pipe[1]);
        close(stderr_pipe[0]); close(stderr_pipe[1]);
        kill(-child, SIGKILL);
        kill(child, SIGKILL);
        waitpid(child, nullptr, 0);
        result.timed_out = setup_timed_out;
        result.error = setup_timed_out
            ? "restricted module timed out during sandbox setup"
            : "sandbox namespace synchronization failed; module was not executed";
        return result;
    }
    close(namespace_ready_pipe[0]);
    if (!map_child_namespace_ids(child) || !write_control_byte(namespace_continue_pipe[1])) {
        close(namespace_continue_pipe[1]);
        kill(child, SIGKILL);
        waitpid(child, nullptr, 0);
        close(stdout_pipe[0]); close(stdout_pipe[1]);
        close(stderr_pipe[0]); close(stderr_pipe[1]);
        result.error = "sandbox user namespace mapping failed; module was not executed";
        return result;
    }
    close(namespace_continue_pipe[1]);

    close(stdout_pipe[1]);
    close(stderr_pipe[1]);
    result.started = true;
    fcntl(stdout_pipe[0], F_SETFL, fcntl(stdout_pipe[0], F_GETFL, 0) | O_NONBLOCK);
    fcntl(stderr_pipe[0], F_SETFL, fcntl(stderr_pipe[0], F_GETFL, 0) | O_NONBLOCK);

    bool stdout_open = true;
    bool stderr_open = true;
    bool child_reaped = false;
    int status = 0;
    while (!child_reaped || stdout_open || stderr_open) {
        if (!child_reaped) {
            const pid_t reaped = waitpid(child, &status, WNOHANG);
            if (reaped == child) child_reaped = true;
        }

        if (stdout_open || stderr_open) {
            pollfd descriptors[2] = {{stdout_pipe[0], POLLIN, 0}, {stderr_pipe[0], POLLIN, 0}};
            const int ready = poll(descriptors, 2, 25);
            if (ready > 0) {
                for (int index = 0; index < 2; ++index) {
                    if ((index == 0 && !stdout_open) || (index == 1 && !stderr_open)) continue;
                    if (!(descriptors[index].revents & (POLLIN | POLLHUP | POLLERR))) continue;
                    char buffer[1024];
                    const ssize_t count = read(descriptors[index].fd, buffer, sizeof(buffer));
                    if (count > 0) {
                        auto& output = index == 0 ? result.standard_output : result.standard_error;
                        const auto remaining = output.size() < request.max_output_bytes ? request.max_output_bytes - output.size() : 0;
                        output.append(buffer, buffer + std::min<std::size_t>(remaining, static_cast<std::size_t>(count)));
                    }
                    else if (count == 0 || (count < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
                        if (index == 0) {
                            stdout_open = false;
                            close(stdout_pipe[0]);
                            stdout_pipe[0] = -1;
                        } else {
                            stderr_open = false;
                            close(stderr_pipe[0]);
                            stderr_pipe[0] = -1;
                        }
                    }
                }
            }
        } else {
            // A module may close both output streams and keep running. Keep
            // the timeout loop alive in that case instead of falling through
            // to a blocking waitpid that ignores the caller's deadline.
            poll(nullptr, 0, 25);
        }

        // The deadline bounds the entire execution, not just output draining:
        // a module whose grandchild holds the output pipes open, or whose
        // direct child closes both pipes and sleeps, must not keep this loop
        // alive forever. Kill the whole process group so descendants cannot
        // survive enforcement either.
        if (std::chrono::steady_clock::now() >= deadline) {
            kill(-child, SIGKILL);
            if (!child_reaped) {
                kill(child, SIGKILL);
                waitpid(child, &status, 0);
                child_reaped = true;
            }
            result.timed_out = true;
            break;
        }
    }
    if (stdout_pipe[0] >= 0) close(stdout_pipe[0]);
    if (stderr_pipe[0] >= 0) close(stderr_pipe[0]);
    if (!child_reaped) {
        waitpid(child, &status, 0);
        child_reaped = true;
    }
    result.network_isolated = request.disable_network;
    result.filesystem_isolated = true;
    if (result.timed_out) {
        result.error = "restricted module timed out";
        return result;
    }
    if (WIFEXITED(status)) result.exit_code = WEXITSTATUS(status);
    else if (WIFSIGNALED(status)) result.exit_code = 128 + WTERMSIG(status);
    if (result.exit_code == 123) {
        result.error = "verified input unavailable or changed; module was not executed";
        return result;
    }
    if (result.exit_code == 124) {
        result.filesystem_isolated = false;
        result.error = "filesystem isolation unavailable; module was not executed";
        return result;
    }
    if (result.exit_code == 125) {
        result.error = "sandbox setup failed closed; module was not executed";
        return result;
    }
    if (result.exit_code == 126) {
        result.network_isolated = false;
        result.filesystem_isolated = false;
        result.error = "sandbox namespaces unavailable; module was not executed";
        return result;
    }
    if (result.exit_code != 0 && result.error.empty()) {
        result.error = "restricted module exited with code " + std::to_string(result.exit_code);
    }
    return result;
#else
    (void)request;
    result.error = "restricted executable modules are unsupported on this platform; execution refused";
    return result;
#endif
}

} // namespace spectre::core
