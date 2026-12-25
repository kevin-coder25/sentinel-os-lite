#include "syscall_demo.hpp"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sstream>
#include <sys/stat.h>
#include <sys/sysinfo.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

namespace sentinel {

namespace {

int64_t elapsed_ns(const struct timespec& start, const struct timespec& end) {
    return (static_cast<int64_t>(end.tv_sec - start.tv_sec) * 1000000000LL) +
           static_cast<int64_t>(end.tv_nsec - start.tv_nsec);
}

} // namespace

std::vector<SyscallRecord> run_syscall_demonstration() {
    std::vector<SyscallRecord> records;
    struct timespec t0{}, t1{};

    // 1. getpid + getppid
    ::clock_gettime(CLOCK_MONOTONIC, &t0);
    pid_t pid = ::getpid();
    pid_t ppid = ::getppid();
    ::clock_gettime(CLOCK_MONOTONIC, &t1);
    {
        SyscallRecord rec;
        rec.syscall_name = "getpid / getppid";
        rec.description = "Query current process ID and parent process ID from kernel";
        rec.result_summary = "pid=" + std::to_string(pid) + ", ppid=" + std::to_string(ppid);
        rec.duration_ns = elapsed_ns(t0, t1);
        rec.success = (pid > 0);
        records.push_back(std::move(rec));
    }

    // 2. getuid
    ::clock_gettime(CLOCK_MONOTONIC, &t0);
    uid_t uid = ::getuid();
    gid_t gid = ::getgid();
    ::clock_gettime(CLOCK_MONOTONIC, &t1);
    {
        SyscallRecord rec;
        rec.syscall_name = "getuid / getgid";
        rec.description = "Query real user ID and group ID of calling process";
        rec.result_summary = "uid=" + std::to_string(uid) + ", gid=" + std::to_string(gid);
        rec.duration_ns = elapsed_ns(t0, t1);
        rec.success = true;
        records.push_back(std::move(rec));
    }

    // 3. uname
    struct utsname uts{};
    ::clock_gettime(CLOCK_MONOTONIC, &t0);
    int u_rc = ::uname(&uts);
    ::clock_gettime(CLOCK_MONOTONIC, &t1);
    {
        SyscallRecord rec;
        rec.syscall_name = "uname";
        rec.description = "Retrieve Linux kernel name, release, version, and machine architecture";
        if (u_rc == 0) {
            rec.result_summary = std::string(uts.sysname) + " " + uts.release + " (" + uts.machine + ")";
            rec.success = true;
        } else {
            rec.result_summary = std::strerror(errno);
            rec.success = false;
        }
        rec.duration_ns = elapsed_ns(t0, t1);
        records.push_back(std::move(rec));
    }

    // 4. sysinfo
    struct sysinfo si{};
    ::clock_gettime(CLOCK_MONOTONIC, &t0);
    int s_rc = ::sysinfo(&si);
    ::clock_gettime(CLOCK_MONOTONIC, &t1);
    {
        SyscallRecord rec;
        rec.syscall_name = "sysinfo";
        rec.description = "Read kernel uptime, total RAM, and active process count";
        if (s_rc == 0) {
            uint64_t total_mb = (static_cast<uint64_t>(si.totalram) * si.mem_unit) / (1024ULL * 1024ULL);
            rec.result_summary = "uptime=" + std::to_string(si.uptime) + "s, procs=" +
                                 std::to_string(si.procs) + ", total_ram=" + std::to_string(total_mb) + "MB";
            rec.success = true;
        } else {
            rec.result_summary = std::strerror(errno);
            rec.success = false;
        }
        rec.duration_ns = elapsed_ns(t0, t1);
        records.push_back(std::move(rec));
    }

    // 5. stat on /proc/self/stat
    struct stat st{};
    ::clock_gettime(CLOCK_MONOTONIC, &t0);
    int st_rc = ::stat("/proc/self/stat", &st);
    ::clock_gettime(CLOCK_MONOTONIC, &t1);
    {
        SyscallRecord rec;
        rec.syscall_name = "stat";
        rec.description = "Inspect VFS inode metadata for /proc/self/stat";
        if (st_rc == 0) {
            rec.result_summary = "inode=" + std::to_string(st.st_ino) + ", uid=" + std::to_string(st.st_uid);
            rec.success = true;
        } else {
            rec.result_summary = std::strerror(errno);
            rec.success = false;
        }
        rec.duration_ns = elapsed_ns(t0, t1);
        records.push_back(std::move(rec));
    }

    // 6. openat + read + close on /proc/self/comm
    ::clock_gettime(CLOCK_MONOTONIC, &t0);
    int fd = ::openat(AT_FDCWD, "/proc/self/comm", O_RDONLY | O_CLOEXEC);
    char buf[128]{};
    ssize_t n = 0;
    if (fd >= 0) {
        n = ::read(fd, buf, sizeof(buf) - 1);
        ::close(fd);
    }
    ::clock_gettime(CLOCK_MONOTONIC, &t1);
    {
        SyscallRecord rec;
        rec.syscall_name = "openat / read / close";
        rec.description = "Open and read kernel /proc/self/comm descriptor";
        if (fd >= 0 && n > 0) {
            std::string comm(buf, static_cast<size_t>(n));
            while (!comm.empty() && (comm.back() == '\n' || comm.back() == '\r')) {
                comm.pop_back();
            }
            rec.result_summary = "bytes=" + std::to_string(n) + ", comm=" + comm;
            rec.success = true;
        } else {
            rec.result_summary = std::strerror(errno);
            rec.success = false;
        }
        rec.duration_ns = elapsed_ns(t0, t1);
        records.push_back(std::move(rec));
    }

    return records;
}

} // namespace sentinel
