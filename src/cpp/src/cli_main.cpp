#include "fim_engine.hpp"
#include "hardware_info.hpp"
#include "proc_monitor.hpp"
#include "sentinel_c_api.h"
#include "syscall_demo.hpp"
#include "zombie_detector.hpp"

#include <chrono>
#include <iomanip>
#include <iostream>
#include <string>
#include <thread>

namespace {

void print_usage() {
    std::cout << "SentinelOS Lite C++ Native Core CLI\n"
              << "Usage:\n"
              << "  sentinel-core-cli ps [--limit N] [--json]\n"
              << "  sentinel-core-cli zombies [--json]\n"
              << "  sentinel-core-cli hash <file_path>\n"
              << "  sentinel-core-cli syscall-demo [--json]\n"
              << "  sentinel-core-cli hardware [--json]\n";
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        print_usage();
        return 1;
    }

    std::string cmd = argv[1];
    bool json_out = false;
    int limit = 25;

    for (int i = 2; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--json") {
            json_out = true;
        } else if (arg == "--limit" && i + 1 < argc) {
            try {
                limit = std::stoi(argv[++i]);
            } catch (...) {
                limit = 25;
            }
        }
    }

    if (cmd == "ps") {
        sentinel_handle_t* h = sentinel_create();
        // Take two samples 150ms apart so CPU % reflects real activity.
        char* first = sentinel_collect_snapshot_json(h);
        sentinel_free_string(first);
        std::this_thread::sleep_for(std::chrono::milliseconds(150));

        if (json_out) {
            char* res = sentinel_collect_snapshot_json(h);
            std::cout << res << "\n";
            sentinel_free_string(res);
            sentinel_destroy(h);
            return 0;
        }
        sentinel_destroy(h);

        sentinel::ProcessMonitor pm;
        pm.collect_snapshot();
        std::this_thread::sleep_for(std::chrono::milliseconds(150));
        auto snap = pm.collect_snapshot();

        std::cout << "Processes: " << snap.process_count
                  << " | Zombies: " << snap.zombie_count
                  << " | CPU: " << std::fixed << std::setprecision(1) << snap.total_cpu_percent << "%"
                  << " | RAM: " << (snap.mem_used_kb / 1024) << "/" << (snap.mem_total_kb / 1024) << " MB\n\n";
        std::cout << std::left
                  << std::setw(8) << "PID"
                  << std::setw(8) << "PPID"
                  << std::setw(6) << "STATE"
                  << std::setw(8) << "CPU%"
                  << std::setw(10) << "RSS(MB)"
                  << std::setw(14) << "SCHED"
                  << "NAME\n";
        int shown = 0;
        for (const auto& p : snap.processes) {
            if (limit > 0 && shown >= limit) {
                break;
            }
            std::cout << std::left
                      << std::setw(8) << p.pid
                      << std::setw(8) << p.ppid
                      << std::setw(6) << p.state
                      << std::setw(8) << std::fixed << std::setprecision(1) << p.cpu_percent
                      << std::setw(10) << std::fixed << std::setprecision(1) << (p.rss_kb / 1024.0)
                      << std::setw(14) << p.sched_policy
                      << p.name << "\n";
            shown++;
        }
        return 0;
    }

    if (cmd == "zombies") {
        if (json_out) {
            sentinel_handle_t* h = sentinel_create();
            char* res = sentinel_detect_zombies_json(h);
            std::cout << res << "\n";
            sentinel_free_string(res);
            sentinel_destroy(h);
            return 0;
        }
        sentinel::ProcessMonitor pm;
        auto snap = pm.collect_snapshot();
        auto zombies = sentinel::ZombieDetector::detect(snap);
        std::cout << "Zombie processes detected: " << zombies.size() << "\n";
        for (const auto& z : zombies) {
            std::cout << "  PID=" << z.pid << " PPID=" << z.ppid
                      << " (" << z.parent_name << ") NAME=" << z.name << "\n";
        }
        return 0;
    }

    if (cmd == "hash" && argc >= 3) {
        char* res = sentinel_fim_stat_hash_json(argv[2]);
        std::cout << res << "\n";
        sentinel_free_string(res);
        return 0;
    }

    if (cmd == "syscall-demo") {
        if (json_out) {
            char* res = sentinel_run_syscall_demo_json();
            std::cout << res << "\n";
            sentinel_free_string(res);
            return 0;
        }
        auto recs = sentinel::run_syscall_demonstration();
        for (const auto& r : recs) {
            std::cout << "[" << (r.success ? "OK" : "ERR") << "] "
                      << r.syscall_name << " (" << r.duration_ns << " ns) -> "
                      << r.result_summary << "\n";
        }
        return 0;
    }

    if (cmd == "hardware") {
        if (json_out) {
            char* res = sentinel_get_device_specs_json();
            std::cout << res << "\n";
            sentinel_free_string(res);
            return 0;
        }
        auto d = sentinel::collect_device_specs();
        std::cout << "Host: " << d.hostname << " | OS: " << d.os_pretty_name
                  << " | Kernel: " << d.kernel_release << " (" << d.architecture << ")\n"
                  << "Device: " << d.sys_vendor << " " << d.product_name
                  << " | BIOS: " << d.bios_vendor << " " << d.bios_version << "\n"
                  << "CPU: " << d.cpu_model << " (" << d.cpu_physical_cores << "C/" << d.cpu_logical_threads << "T)\n"
                  << "RAM: " << std::fixed << std::setprecision(1) << d.mem_total_gb << " GB"
                  << " | Disk: " << d.disk_used_gb << "/" << d.disk_total_gb << " GB (" << d.disk_used_percent << "%)\n"
                  << "Secure Boot: " << d.secure_boot_status << " (" << d.secure_boot_detail << ")\n"
                  << "TPM: " << d.tpm_version << " [" << d.tpm_status << "] (" << d.tpm_detail << ")\n";
        return 0;
    }

    print_usage();
    return 1;
}
