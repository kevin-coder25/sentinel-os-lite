#pragma once

#include "sentinel_types.hpp"
#include <cstdint>
#include <shared_mutex>
#include <unordered_map>

namespace sentinel {

class ProcessMonitor {
public:
    ProcessMonitor();
    SystemSnapshot collect_snapshot();

private:
    struct CpuTimes {
        uint64_t total_jiffies = 0;
        uint64_t idle_jiffies = 0;
    };

    struct ProcJiffySample {
        uint64_t proc_jiffies = 0;
        uint64_t start_ticks = 0;
    };

    bool read_system_cpu(CpuTimes& out) const;
    void read_meminfo(uint64_t& total_kb, uint64_t& avail_kb) const;
    bool read_disk_sectors(uint64_t& read_sectors, uint64_t& write_sectors) const;
    uint64_t read_boot_time() const;
    bool read_process(int32_t pid, uint64_t boot_time_sec, long clk_tck, ProcessInfo& out, ProcJiffySample& sample) const;

    mutable std::shared_mutex mu_;
    CpuTimes prev_cpu_{};
    bool has_prev_cpu_ = false;
    uint64_t prev_total_jiffies_ = 0;
    std::unordered_map<int32_t, ProcJiffySample> prev_proc_jiffies_;
    uint64_t prev_disk_read_sectors_ = 0;
    uint64_t prev_disk_write_sectors_ = 0;
    int64_t prev_disk_epoch_ms_ = 0;
    bool has_prev_disk_ = false;
};

} // namespace sentinel
