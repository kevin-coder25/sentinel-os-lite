#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace sentinel {

struct ProcessInfo {
    int32_t pid = 0;
    int32_t ppid = 0;
    uint32_t uid = 0;
    std::string name;
    char state = '?';
    double cpu_percent = 0.0;
    uint64_t rss_kb = 0;
    uint64_t vsz_kb = 0;
    int32_t threads = 1;
    int32_t nice_val = 0;
    int32_t priority = 0;
    std::string sched_policy;
    int64_t start_time_epoch = 0;
    std::string exe_path;
    std::string cmdline;
};

struct SystemSnapshot {
    int64_t timestamp_epoch_ms = 0;
    double total_cpu_percent = 0.0;
    uint64_t mem_total_kb = 0;
    uint64_t mem_available_kb = 0;
    uint64_t mem_used_kb = 0;
    double mem_used_percent = 0.0;
    double disk_total_gb = 0.0;
    double disk_used_gb = 0.0;
    double disk_avail_gb = 0.0;
    double disk_used_percent = 0.0;
    double disk_read_kbps = 0.0;
    double disk_write_kbps = 0.0;
    std::string disk_primary_mount;
    uint32_t process_count = 0;
    uint32_t zombie_count = 0;
    std::vector<ProcessInfo> processes;
};

struct DiskMountInfo {
    std::string device;
    std::string mount_point;
    std::string fs_type;
    double total_gb = 0.0;
    double used_gb = 0.0;
    double avail_gb = 0.0;
    double used_percent = 0.0;
};

struct DeviceSpecsInfo {
    std::string hostname;
    std::string os_pretty_name;
    std::string kernel_release;
    std::string architecture;
    int64_t uptime_seconds = 0;
    std::string cpu_model;
    int32_t cpu_physical_cores = 0;
    int32_t cpu_logical_threads = 0;
    double mem_total_gb = 0.0;

    std::string sys_vendor;
    std::string product_name;
    std::string board_vendor;
    std::string board_name;
    std::string bios_vendor;
    std::string bios_version;
    std::string bios_date;

    double disk_total_gb = 0.0;
    double disk_used_gb = 0.0;
    double disk_avail_gb = 0.0;
    double disk_used_percent = 0.0;
    std::string disk_primary_mount;
    std::vector<DiskMountInfo> mounts;

    bool efi_boot = false;
    std::string secure_boot_status;
    std::string secure_boot_detail;

    bool tpm_present = false;
    std::string tpm_version;
    std::string tpm_status;
    std::string tpm_device_hid;
    std::string tpm_driver;
    bool tpm_pcr_sha256 = false;
    bool tpm_resource_manager = false;
    std::string tpm_detail;
};

struct ZombieInfo {
    int32_t pid = 0;
    int32_t ppid = 0;
    uint32_t uid = 0;
    std::string name;
    std::string parent_name;
    std::string cmdline;
    int64_t start_time_epoch = 0;
    int64_t detected_epoch_ms = 0;
};

struct FimFileMetadata {
    std::string path;
    bool exists = false;
    std::string sha256;
    uint64_t size_bytes = 0;
    int64_t mtime_epoch = 0;
    std::string mode_octal;
    uint32_t uid = 0;
    uint32_t gid = 0;
    std::string error;
};

struct FimEvent {
    int64_t timestamp_epoch_ms = 0;
    std::string path;
    std::string event_type; // "MODIFY", "DELETE", "ATTRIB", "CREATE", "MOVE"
    uint32_t raw_mask = 0;
};

struct SyscallRecord {
    std::string syscall_name;
    std::string description;
    std::string result_summary;
    int64_t duration_ns = 0;
    bool success = false;
};

} // namespace sentinel
