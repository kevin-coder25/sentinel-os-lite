#include "sentinel_c_api.h"
#include "fim_engine.hpp"
#include "hardware_info.hpp"
#include "json_util.hpp"
#include "proc_monitor.hpp"
#include "syscall_demo.hpp"
#include "zombie_detector.hpp"

#include <cstdlib>
#include <cstring>
#include <memory>
#include <sstream>
#include <string>

struct sentinel_handle {
    sentinel::ProcessMonitor proc_monitor;
    sentinel::FimEngine fim_engine;
};

namespace {

char* alloc_c_string(const std::string& s) {
    char* ptr = static_cast<char*>(std::malloc(s.size() + 1));
    if (!ptr) {
        return nullptr;
    }
    std::memcpy(ptr, s.data(), s.size());
    ptr[s.size()] = '\0';
    return ptr;
}

std::string snapshot_to_json(const sentinel::SystemSnapshot& snap) {
    std::ostringstream oss;
    oss << "{";
    oss << "\"timestamp_epoch_ms\":" << snap.timestamp_epoch_ms << ",";
    oss << "\"total_cpu_percent\":" << sentinel::json::fmt_double(snap.total_cpu_percent) << ",";
    oss << "\"mem_total_kb\":" << snap.mem_total_kb << ",";
    oss << "\"mem_available_kb\":" << snap.mem_available_kb << ",";
    oss << "\"mem_used_kb\":" << snap.mem_used_kb << ",";
    oss << "\"mem_used_percent\":" << sentinel::json::fmt_double(snap.mem_used_percent) << ",";
    oss << "\"disk_total_gb\":" << sentinel::json::fmt_double(snap.disk_total_gb) << ",";
    oss << "\"disk_used_gb\":" << sentinel::json::fmt_double(snap.disk_used_gb) << ",";
    oss << "\"disk_avail_gb\":" << sentinel::json::fmt_double(snap.disk_avail_gb) << ",";
    oss << "\"disk_used_percent\":" << sentinel::json::fmt_double(snap.disk_used_percent) << ",";
    oss << "\"disk_read_kbps\":" << sentinel::json::fmt_double(snap.disk_read_kbps) << ",";
    oss << "\"disk_write_kbps\":" << sentinel::json::fmt_double(snap.disk_write_kbps) << ",";
    oss << "\"disk_primary_mount\":" << sentinel::json::quote(snap.disk_primary_mount) << ",";
    oss << "\"process_count\":" << snap.process_count << ",";
    oss << "\"zombie_count\":" << snap.zombie_count << ",";
    oss << "\"processes\":[";
    for (size_t i = 0; i < snap.processes.size(); ++i) {
        const auto& p = snap.processes[i];
        if (i > 0) oss << ",";
        oss << "{";
        oss << "\"pid\":" << p.pid << ",";
        oss << "\"ppid\":" << p.ppid << ",";
        oss << "\"uid\":" << p.uid << ",";
        oss << "\"name\":" << sentinel::json::quote(p.name) << ",";
        std::string st_str(1, p.state);
        oss << "\"state\":" << sentinel::json::quote(st_str) << ",";
        oss << "\"cpu_percent\":" << sentinel::json::fmt_double(p.cpu_percent) << ",";
        oss << "\"rss_kb\":" << p.rss_kb << ",";
        oss << "\"vsz_kb\":" << p.vsz_kb << ",";
        oss << "\"threads\":" << p.threads << ",";
        oss << "\"nice\":" << p.nice_val << ",";
        oss << "\"priority\":" << p.priority << ",";
        oss << "\"sched_policy\":" << sentinel::json::quote(p.sched_policy) << ",";
        oss << "\"start_time_epoch\":" << p.start_time_epoch << ",";
        oss << "\"exe_path\":" << sentinel::json::quote(p.exe_path) << ",";
        oss << "\"cmdline\":" << sentinel::json::quote(p.cmdline);
        oss << "}";
    }
    oss << "]}";
    return oss.str();
}

} // namespace

extern "C" {

sentinel_handle_t* sentinel_create(void) {
    try {
        return new sentinel_handle();
    } catch (...) {
        return nullptr;
    }
}

void sentinel_destroy(sentinel_handle_t* handle) {
    delete handle;
}

char* sentinel_collect_snapshot_json(sentinel_handle_t* handle) {
    if (!handle) {
        return alloc_c_string("{\"error\":\"invalid handle\"}");
    }
    try {
        auto snap = handle->proc_monitor.collect_snapshot();
        return alloc_c_string(snapshot_to_json(snap));
    } catch (...) {
        return alloc_c_string("{\"error\":\"snapshot collection failed\"}");
    }
}

char* sentinel_detect_zombies_json(sentinel_handle_t* handle) {
    if (!handle) {
        return alloc_c_string("{\"error\":\"invalid handle\"}");
    }
    try {
        auto snap = handle->proc_monitor.collect_snapshot();
        auto zombies = sentinel::ZombieDetector::detect(snap);
        std::ostringstream oss;
        oss << "{\"timestamp_epoch_ms\":" << snap.timestamp_epoch_ms << ",\"zombies\":[";
        for (size_t i = 0; i < zombies.size(); ++i) {
            const auto& z = zombies[i];
            if (i > 0) oss << ",";
            oss << "{";
            oss << "\"pid\":" << z.pid << ",";
            oss << "\"ppid\":" << z.ppid << ",";
            oss << "\"uid\":" << z.uid << ",";
            oss << "\"name\":" << sentinel::json::quote(z.name) << ",";
            oss << "\"parent_name\":" << sentinel::json::quote(z.parent_name) << ",";
            oss << "\"cmdline\":" << sentinel::json::quote(z.cmdline) << ",";
            oss << "\"start_time_epoch\":" << z.start_time_epoch << ",";
            oss << "\"detected_epoch_ms\":" << z.detected_epoch_ms;
            oss << "}";
        }
        oss << "]}";
        return alloc_c_string(oss.str());
    } catch (...) {
        return alloc_c_string("{\"error\":\"zombie detection failed\"}");
    }
}

int sentinel_fim_add_watch(sentinel_handle_t* handle, const char* path) {
    if (!handle || !path) {
        return 0;
    }
    try {
        return handle->fim_engine.add_watch(path) ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

int sentinel_fim_remove_watch(sentinel_handle_t* handle, const char* path) {
    if (!handle || !path) {
        return 0;
    }
    try {
        return handle->fim_engine.remove_watch(path) ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

char* sentinel_fim_poll_events_json(sentinel_handle_t* handle) {
    if (!handle) {
        return alloc_c_string("{\"error\":\"invalid handle\"}");
    }
    try {
        auto events = handle->fim_engine.poll_events();
        std::ostringstream oss;
        oss << "{\"events\":[";
        for (size_t i = 0; i < events.size(); ++i) {
            const auto& ev = events[i];
            if (i > 0) oss << ",";
            oss << "{";
            oss << "\"timestamp_epoch_ms\":" << ev.timestamp_epoch_ms << ",";
            oss << "\"path\":" << sentinel::json::quote(ev.path) << ",";
            oss << "\"event_type\":" << sentinel::json::quote(ev.event_type) << ",";
            oss << "\"raw_mask\":" << ev.raw_mask;
            oss << "}";
        }
        oss << "]}";
        return alloc_c_string(oss.str());
    } catch (...) {
        return alloc_c_string("{\"error\":\"fim poll failed\"}");
    }
}

char* sentinel_fim_stat_hash_json(const char* path) {
    if (!path) {
        return alloc_c_string("{\"exists\":false,\"error\":\"null path\"}");
    }
    try {
        auto meta = sentinel::FimEngine::compute_file_metadata(path);
        std::ostringstream oss;
        oss << "{";
        oss << "\"path\":" << sentinel::json::quote(meta.path) << ",";
        oss << "\"exists\":" << (meta.exists ? "true" : "false") << ",";
        oss << "\"sha256\":" << sentinel::json::quote(meta.sha256) << ",";
        oss << "\"size_bytes\":" << meta.size_bytes << ",";
        oss << "\"mtime_epoch\":" << meta.mtime_epoch << ",";
        oss << "\"mode_octal\":" << sentinel::json::quote(meta.mode_octal) << ",";
        oss << "\"uid\":" << meta.uid << ",";
        oss << "\"gid\":" << meta.gid << ",";
        oss << "\"error\":" << sentinel::json::quote(meta.error);
        oss << "}";
        return alloc_c_string(oss.str());
    } catch (...) {
        return alloc_c_string("{\"exists\":false,\"error\":\"stat hash failed\"}");
    }
}

char* sentinel_run_syscall_demo_json(void) {
    try {
        auto recs = sentinel::run_syscall_demonstration();
        std::ostringstream oss;
        oss << "{\"syscalls\":[";
        for (size_t i = 0; i < recs.size(); ++i) {
            const auto& r = recs[i];
            if (i > 0) oss << ",";
            oss << "{";
            oss << "\"syscall_name\":" << sentinel::json::quote(r.syscall_name) << ",";
            oss << "\"description\":" << sentinel::json::quote(r.description) << ",";
            oss << "\"result_summary\":" << sentinel::json::quote(r.result_summary) << ",";
            oss << "\"duration_ns\":" << r.duration_ns << ",";
            oss << "\"success\":" << (r.success ? "true" : "false");
            oss << "}";
        }
        oss << "]}";
        return alloc_c_string(oss.str());
    } catch (...) {
        return alloc_c_string("{\"error\":\"syscall demo failed\"}");
    }
}

char* sentinel_get_device_specs_json(void) {
    try {
        auto d = sentinel::collect_device_specs();
        std::ostringstream oss;
        oss << "{";
        oss << "\"hostname\":" << sentinel::json::quote(d.hostname) << ",";
        oss << "\"os_pretty_name\":" << sentinel::json::quote(d.os_pretty_name) << ",";
        oss << "\"kernel_release\":" << sentinel::json::quote(d.kernel_release) << ",";
        oss << "\"architecture\":" << sentinel::json::quote(d.architecture) << ",";
        oss << "\"uptime_seconds\":" << d.uptime_seconds << ",";
        oss << "\"cpu_model\":" << sentinel::json::quote(d.cpu_model) << ",";
        oss << "\"cpu_physical_cores\":" << d.cpu_physical_cores << ",";
        oss << "\"cpu_logical_threads\":" << d.cpu_logical_threads << ",";
        oss << "\"mem_total_gb\":" << sentinel::json::fmt_double(d.mem_total_gb) << ",";
        oss << "\"sys_vendor\":" << sentinel::json::quote(d.sys_vendor) << ",";
        oss << "\"product_name\":" << sentinel::json::quote(d.product_name) << ",";
        oss << "\"board_vendor\":" << sentinel::json::quote(d.board_vendor) << ",";
        oss << "\"board_name\":" << sentinel::json::quote(d.board_name) << ",";
        oss << "\"bios_vendor\":" << sentinel::json::quote(d.bios_vendor) << ",";
        oss << "\"bios_version\":" << sentinel::json::quote(d.bios_version) << ",";
        oss << "\"bios_date\":" << sentinel::json::quote(d.bios_date) << ",";
        oss << "\"disk_total_gb\":" << sentinel::json::fmt_double(d.disk_total_gb) << ",";
        oss << "\"disk_used_gb\":" << sentinel::json::fmt_double(d.disk_used_gb) << ",";
        oss << "\"disk_avail_gb\":" << sentinel::json::fmt_double(d.disk_avail_gb) << ",";
        oss << "\"disk_used_percent\":" << sentinel::json::fmt_double(d.disk_used_percent) << ",";
        oss << "\"disk_primary_mount\":" << sentinel::json::quote(d.disk_primary_mount) << ",";
        oss << "\"mounts\":[";
        for (size_t i = 0; i < d.mounts.size(); ++i) {
            const auto& m = d.mounts[i];
            if (i > 0) oss << ",";
            oss << "{"
                << "\"device\":" << sentinel::json::quote(m.device) << ","
                << "\"mount_point\":" << sentinel::json::quote(m.mount_point) << ","
                << "\"fs_type\":" << sentinel::json::quote(m.fs_type) << ","
                << "\"total_gb\":" << sentinel::json::fmt_double(m.total_gb) << ","
                << "\"used_gb\":" << sentinel::json::fmt_double(m.used_gb) << ","
                << "\"avail_gb\":" << sentinel::json::fmt_double(m.avail_gb) << ","
                << "\"used_percent\":" << sentinel::json::fmt_double(m.used_percent)
                << "}";
        }
        oss << "],";
        oss << "\"efi_boot\":" << (d.efi_boot ? "true" : "false") << ",";
        oss << "\"secure_boot_status\":" << sentinel::json::quote(d.secure_boot_status) << ",";
        oss << "\"secure_boot_detail\":" << sentinel::json::quote(d.secure_boot_detail) << ",";
        oss << "\"tpm_present\":" << (d.tpm_present ? "true" : "false") << ",";
        oss << "\"tpm_version\":" << sentinel::json::quote(d.tpm_version) << ",";
        oss << "\"tpm_status\":" << sentinel::json::quote(d.tpm_status) << ",";
        oss << "\"tpm_device_hid\":" << sentinel::json::quote(d.tpm_device_hid) << ",";
        oss << "\"tpm_driver\":" << sentinel::json::quote(d.tpm_driver) << ",";
        oss << "\"tpm_pcr_sha256\":" << (d.tpm_pcr_sha256 ? "true" : "false") << ",";
        oss << "\"tpm_resource_manager\":" << (d.tpm_resource_manager ? "true" : "false") << ",";
        oss << "\"tpm_detail\":" << sentinel::json::quote(d.tpm_detail);
        oss << "}";
        return alloc_c_string(oss.str());
    } catch (...) {
        return alloc_c_string("{\"error\":\"device specs collection failed\"}");
    }
}

void sentinel_free_string(char* ptr) {
    std::free(ptr);
}

} // extern "C"
