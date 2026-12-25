#include "proc_monitor.hpp"
#include "hardware_info.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <mutex>
#include <sched.h>
#include <sstream>
#include <string>
#include <unistd.h>

namespace sentinel {

namespace {

std::string read_small_file(const std::string& path, size_t max_bytes = 8192) {
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return {};
    }
    std::string content;
    content.reserve(1024);
    char buf[2048];
    while (content.size() < max_bytes) {
        ssize_t n = ::read(fd, buf, std::min(sizeof(buf), max_bytes - content.size()));
        if (n <= 0) {
            break;
        }
        content.append(buf, static_cast<size_t>(n));
    }
    ::close(fd);
    return content;
}

bool is_numeric(const char* s) {
    if (!s || !*s) {
        return false;
    }
    for (const char* p = s; *p; ++p) {
        if (!std::isdigit(static_cast<unsigned char>(*p))) {
            return false;
        }
    }
    return true;
}

std::string sched_policy_name(int policy) {
    switch (policy & ~SCHED_RESET_ON_FORK) {
        case SCHED_OTHER: return "SCHED_OTHER";
        case SCHED_FIFO: return "SCHED_FIFO";
        case SCHED_RR: return "SCHED_RR";
        case SCHED_BATCH: return "SCHED_BATCH";
        case SCHED_IDLE: return "SCHED_IDLE";
#ifdef SCHED_DEADLINE
        case SCHED_DEADLINE: return "SCHED_DEADLINE";
#endif
        default: return "UNKNOWN";
    }
}

} // namespace

ProcessMonitor::ProcessMonitor() {
    CpuTimes init_cpu{};
    if (read_system_cpu(init_cpu)) {
        prev_cpu_ = init_cpu;
        prev_total_jiffies_ = init_cpu.total_jiffies;
        has_prev_cpu_ = true;
    }
}

bool ProcessMonitor::read_system_cpu(CpuTimes& out) const {
    std::ifstream file("/proc/stat");
    if (!file.is_open()) {
        return false;
    }
    std::string line;
    if (!std::getline(file, line)) {
        return false;
    }
    std::istringstream iss(line);
    std::string label;
    iss >> label;
    if (label != "cpu") {
        return false;
    }
    uint64_t user = 0, nice = 0, system = 0, idle = 0, iowait = 0, irq = 0, softirq = 0, steal = 0;
    iss >> user >> nice >> system >> idle >> iowait >> irq >> softirq >> steal;
    out.idle_jiffies = idle + iowait;
    out.total_jiffies = user + nice + system + idle + iowait + irq + softirq + steal;
    return out.total_jiffies > 0;
}

void ProcessMonitor::read_meminfo(uint64_t& total_kb, uint64_t& avail_kb) const {
    total_kb = 0;
    avail_kb = 0;
    std::ifstream file("/proc/meminfo");
    if (!file.is_open()) {
        return;
    }
    std::string key;
    uint64_t val = 0;
    std::string unit;
    while (file >> key >> val) {
        std::getline(file, unit);
        if (key == "MemTotal:") {
            total_kb = val;
        } else if (key == "MemAvailable:") {
            avail_kb = val;
        }
        if (total_kb > 0 && avail_kb > 0) {
            break;
        }
    }
}

uint64_t ProcessMonitor::read_boot_time() const {
    std::ifstream file("/proc/stat");
    if (!file.is_open()) {
        return 0;
    }
    std::string line;
    while (std::getline(file, line)) {
        if (line.rfind("btime ", 0) == 0) {
            try {
                return std::stoull(line.substr(6));
            } catch (...) {
                return 0;
            }
        }
    }
    return 0;
}

bool ProcessMonitor::read_disk_sectors(uint64_t& read_sectors, uint64_t& write_sectors) const {
    read_sectors = 0;
    write_sectors = 0;
    std::ifstream file("/proc/diskstats");
    if (!file.is_open()) {
        return false;
    }
    std::string line;
    while (std::getline(file, line)) {
        std::istringstream iss(line);
        uint32_t maj = 0, min = 0;
        std::string dev;
        uint64_t r_comp = 0, r_merge = 0, r_sec = 0, r_ms = 0;
        uint64_t w_comp = 0, w_merge = 0, w_sec = 0;
        if (!(iss >> maj >> min >> dev >> r_comp >> r_merge >> r_sec >> r_ms >> w_comp >> w_merge >> w_sec)) {
            continue;
        }
        if (dev.rfind("loop", 0) == 0 || dev.rfind("ram", 0) == 0 || dev.rfind("zram", 0) == 0) {
            continue;
        }
        // Only count whole block devices (sd[a-z], vd[a-z], xvd[a-z], nvmeXnY without pZ)
        bool is_whole_nvme = (dev.rfind("nvme", 0) == 0 && dev.find('p', 4) == std::string::npos);
        bool is_whole_sd = ((dev.rfind("sd", 0) == 0 || dev.rfind("vd", 0) == 0 || dev.rfind("xvd", 0) == 0) &&
                            !dev.empty() && std::isalpha(static_cast<unsigned char>(dev.back())));
        if (is_whole_nvme || is_whole_sd) {
            read_sectors += r_sec;
            write_sectors += w_sec;
        }
    }
    return true;
}

bool ProcessMonitor::read_process(int32_t pid, uint64_t boot_time_sec, long clk_tck,
                                  ProcessInfo& out, ProcJiffySample& sample) const {
    std::string base = "/proc/" + std::to_string(pid);
    std::string stat_raw = read_small_file(base + "/stat", 4096);
    if (stat_raw.empty()) {
        return false;
    }

    size_t lparen = stat_raw.find('(');
    size_t rparen = stat_raw.rfind(')');
    if (lparen == std::string::npos || rparen == std::string::npos || rparen <= lparen) {
        return false;
    }

    out.pid = pid;
    out.name = stat_raw.substr(lparen + 1, rparen - lparen - 1);

    std::string after = stat_raw.substr(rparen + 2);
    std::istringstream iss(after);

    std::string state_str;
    iss >> state_str;
    out.state = state_str.empty() ? '?' : state_str[0];

    int32_t ppid = 0;
    int64_t pgrp = 0, session = 0, tty_nr = 0, tpgid = 0;
    uint64_t flags = 0, minflt = 0, cminflt = 0, majflt = 0, cmajflt = 0;
    uint64_t utime = 0, stime = 0;
    int64_t cutime = 0, cstime = 0, priority = 0, nice_val = 0, num_threads = 1, itrealvalue = 0;
    uint64_t starttime = 0, vsize = 0;
    int64_t rss_pages = 0;

    if (!(iss >> ppid >> pgrp >> session >> tty_nr >> tpgid
              >> flags >> minflt >> cminflt >> majflt >> cmajflt
              >> utime >> stime >> cutime >> cstime
              >> priority >> nice_val >> num_threads >> itrealvalue
              >> starttime >> vsize >> rss_pages)) {
        return false;
    }

    out.ppid = ppid;
    out.priority = static_cast<int32_t>(priority);
    out.nice_val = static_cast<int32_t>(nice_val);
    out.threads = static_cast<int32_t>(std::max<int64_t>(1, num_threads));
    out.vsz_kb = vsize / 1024;
    long page_size = ::sysconf(_SC_PAGESIZE);
    if (page_size <= 0) {
        page_size = 4096;
    }
    out.rss_kb = rss_pages > 0 ? (static_cast<uint64_t>(rss_pages) * static_cast<uint64_t>(page_size)) / 1024 : 0;

    if (clk_tck > 0 && boot_time_sec > 0) {
        out.start_time_epoch = static_cast<int64_t>(boot_time_sec + (starttime / static_cast<uint64_t>(clk_tck)));
    }

    sample.proc_jiffies = utime + stime;
    sample.start_ticks = starttime;

    int policy = ::sched_getscheduler(pid);
    out.sched_policy = (policy >= 0) ? sched_policy_name(policy) : "N/A";

    std::string status_raw = read_small_file(base + "/status", 4096);
    if (!status_raw.empty()) {
        std::istringstream sstream(status_raw);
        std::string line;
        while (std::getline(sstream, line)) {
            if (line.rfind("Uid:", 0) == 0) {
                std::istringstream uiss(line.substr(4));
                uint32_t real_uid = 0;
                if (uiss >> real_uid) {
                    out.uid = real_uid;
                }
            } else if (line.rfind("VmRSS:", 0) == 0) {
                std::istringstream riss(line.substr(6));
                uint64_t kb = 0;
                if (riss >> kb) {
                    out.rss_kb = kb;
                }
            } else if (line.rfind("VmSize:", 0) == 0) {
                std::istringstream viss(line.substr(7));
                uint64_t kb = 0;
                if (viss >> kb) {
                    out.vsz_kb = kb;
                }
            }
        }
    }

    std::string cmd_raw = read_small_file(base + "/cmdline", 512);
    if (!cmd_raw.empty()) {
        for (char& ch : cmd_raw) {
            if (ch == '\0') {
                ch = ' ';
            }
        }
        while (!cmd_raw.empty() && cmd_raw.back() == ' ') {
            cmd_raw.pop_back();
        }
        out.cmdline = std::move(cmd_raw);
    } else {
        out.cmdline = "[" + out.name + "]";
    }

    char exe_buf[512];
    ssize_t exe_len = ::readlink((base + "/exe").c_str(), exe_buf, sizeof(exe_buf) - 1);
    if (exe_len > 0) {
        exe_buf[exe_len] = '\0';
        out.exe_path = exe_buf;
    }

    return true;
}

SystemSnapshot ProcessMonitor::collect_snapshot() {
    SystemSnapshot snap;
    snap.timestamp_epoch_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();

    CpuTimes cur_cpu{};
    read_system_cpu(cur_cpu);
    read_meminfo(snap.mem_total_kb, snap.mem_available_kb);
    if (snap.mem_total_kb >= snap.mem_available_kb) {
        snap.mem_used_kb = snap.mem_total_kb - snap.mem_available_kb;
    }
    if (snap.mem_total_kb > 0) {
        snap.mem_used_percent = (static_cast<double>(snap.mem_used_kb) * 100.0) /
                                static_cast<double>(snap.mem_total_kb);
    }

    collect_disk_usage(
        snap.disk_total_gb,
        snap.disk_used_gb,
        snap.disk_avail_gb,
        snap.disk_used_percent,
        snap.disk_primary_mount,
        nullptr);

    uint64_t cur_r_sec = 0, cur_w_sec = 0;
    bool has_disk_sec = read_disk_sectors(cur_r_sec, cur_w_sec);

    uint64_t boot_time_sec = read_boot_time();
    long clk_tck = ::sysconf(_SC_CLK_TCK);
    if (clk_tck <= 0) {
        clk_tck = 100;
    }

    DIR* proc_dir = ::opendir("/proc");
    if (!proc_dir) {
        return snap;
    }

    std::vector<std::pair<ProcessInfo, ProcJiffySample>> collected;
    collected.reserve(256);

    struct dirent* entry = nullptr;
    while ((entry = ::readdir(proc_dir)) != nullptr) {
        if (!is_numeric(entry->d_name)) {
            continue;
        }
        int32_t pid = 0;
        try {
            pid = std::stoi(entry->d_name);
        } catch (...) {
            continue;
        }
        ProcessInfo pinfo;
        ProcJiffySample sample;
        if (read_process(pid, boot_time_sec, clk_tck, pinfo, sample)) {
            collected.emplace_back(std::move(pinfo), sample);
        }
    }
    ::closedir(proc_dir);

    std::unordered_map<int32_t, ProcJiffySample> next_map;
    next_map.reserve(collected.size());

    {
        std::unique_lock<std::shared_mutex> lock(mu_);
        uint64_t delta_total = 0;
        if (has_prev_cpu_ && cur_cpu.total_jiffies > prev_cpu_.total_jiffies) {
            delta_total = cur_cpu.total_jiffies - prev_cpu_.total_jiffies;
            uint64_t delta_idle = (cur_cpu.idle_jiffies >= prev_cpu_.idle_jiffies)
                                      ? (cur_cpu.idle_jiffies - prev_cpu_.idle_jiffies)
                                      : 0;
            if (delta_total > 0) {
                snap.total_cpu_percent =
                    (static_cast<double>(delta_total - std::min(delta_total, delta_idle)) * 100.0) /
                    static_cast<double>(delta_total);
            }
        }

        long ncpu = ::sysconf(_SC_NPROCESSORS_ONLN);
        if (ncpu <= 0) {
            ncpu = 1;
        }

        for (auto& [pinfo, sample] : collected) {
            if (delta_total > 0) {
                auto it = prev_proc_jiffies_.find(pinfo.pid);
                if (it != prev_proc_jiffies_.end() &&
                    it->second.start_ticks == sample.start_ticks &&
                    sample.proc_jiffies >= it->second.proc_jiffies) {
                    uint64_t dproc = sample.proc_jiffies - it->second.proc_jiffies;
                    pinfo.cpu_percent = (static_cast<double>(dproc) * 100.0 * static_cast<double>(ncpu)) /
                                        static_cast<double>(delta_total);
                    if (pinfo.cpu_percent > 100.0 * static_cast<double>(ncpu)) {
                        pinfo.cpu_percent = 100.0 * static_cast<double>(ncpu);
                    }
                }
            }
            if (pinfo.state == 'Z') {
                snap.zombie_count++;
            }
            next_map.emplace(pinfo.pid, sample);
            snap.processes.push_back(std::move(pinfo));
        }

        prev_cpu_ = cur_cpu;
        prev_total_jiffies_ = cur_cpu.total_jiffies;
        has_prev_cpu_ = (cur_cpu.total_jiffies > 0);
        prev_proc_jiffies_ = std::move(next_map);

        if (has_disk_sec) {
            if (has_prev_disk_ && snap.timestamp_epoch_ms > prev_disk_epoch_ms_ &&
                cur_r_sec >= prev_disk_read_sectors_ && cur_w_sec >= prev_disk_write_sectors_) {
                double dt_sec = static_cast<double>(snap.timestamp_epoch_ms - prev_disk_epoch_ms_) / 1000.0;
                if (dt_sec > 0.0) {
                    snap.disk_read_kbps = (static_cast<double>(cur_r_sec - prev_disk_read_sectors_) * 0.5) / dt_sec;
                    snap.disk_write_kbps = (static_cast<double>(cur_w_sec - prev_disk_write_sectors_) * 0.5) / dt_sec;
                }
            }
            prev_disk_read_sectors_ = cur_r_sec;
            prev_disk_write_sectors_ = cur_w_sec;
            prev_disk_epoch_ms_ = snap.timestamp_epoch_ms;
            has_prev_disk_ = true;
        }
    }

    snap.process_count = static_cast<uint32_t>(snap.processes.size());
    std::sort(snap.processes.begin(), snap.processes.end(), [](const ProcessInfo& a, const ProcessInfo& b) {
        if (a.cpu_percent != b.cpu_percent) {
            return a.cpu_percent > b.cpu_percent;
        }
        return a.rss_kb > b.rss_kb;
    });

    return snap;
}

} // namespace sentinel
