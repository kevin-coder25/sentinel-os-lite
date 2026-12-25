#include "fim_engine.hpp"
#include "proc_monitor.hpp"
#include "sentinel_c_api.h"
#include "syscall_demo.hpp"
#include "zombie_detector.hpp"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

namespace fs = std::filesystem;

#define CHECK(cond)                                                                      \
    do {                                                                                 \
        if (!(cond)) {                                                                   \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " (" #cond ")\n";   \
            std::abort();                                                                \
        }                                                                                \
    } while (0)

namespace {

void test_process_monitor_and_self_pid() {
    sentinel::ProcessMonitor pm;
    pm.collect_snapshot();
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    auto snap = pm.collect_snapshot();

    CHECK(snap.process_count > 0);
    CHECK(snap.mem_total_kb > 0);

    pid_t self_pid = ::getpid();
    pid_t self_ppid = ::getppid();
    bool found = false;
    for (const auto& p : snap.processes) {
        if (p.pid == self_pid) {
            CHECK(p.ppid == self_ppid);
            CHECK(p.rss_kb > 0);
            found = true;
            break;
        }
    }
    CHECK(found);
    std::cout << "[PASS] test_process_monitor_and_self_pid (procs=" << snap.process_count << ")\n";
}

void test_sha256_vector_and_inotify_fim() {
    fs::path tmp_dir = fs::temp_directory_path() / ("sentinel_cpp_test_" + std::to_string(::getpid()));
    fs::create_directories(tmp_dir);
    fs::path target = tmp_dir / "integrity_target.txt";

    {
        std::ofstream ofs(target, std::ios::binary);
        ofs << "abc";
    }

    auto meta = sentinel::FimEngine::compute_file_metadata(target.string());
    CHECK(meta.exists);
    CHECK(meta.size_bytes == 3);
    CHECK(meta.sha256 == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    sentinel::FimEngine fim;
    CHECK(fim.add_watch(target.string()));
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    {
        std::ofstream ofs(target, std::ios::binary | std::ios::app);
        ofs << "_modified";
    }

    bool saw_modify = false;
    for (int i = 0; i < 20; ++i) {
        auto events = fim.poll_events();
        for (const auto& ev : events) {
            if (ev.event_type == "MODIFY") {
                saw_modify = true;
            }
        }
        if (saw_modify) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    CHECK(saw_modify);

    fs::remove(target);
    bool saw_delete = false;
    for (int i = 0; i < 20; ++i) {
        auto events = fim.poll_events();
        for (const auto& ev : events) {
            if (ev.event_type == "DELETE") {
                saw_delete = true;
            }
        }
        if (saw_delete) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    CHECK(saw_delete);

    auto deleted_meta = sentinel::FimEngine::compute_file_metadata(target.string());
    CHECK(!deleted_meta.exists);

    fim.remove_watch(target.string());
    fs::remove_all(tmp_dir);
    std::cout << "[PASS] test_sha256_vector_and_inotify_fim\n";
}

void test_controlled_zombie_detection() {
    pid_t child = ::fork();
    CHECK(child >= 0);
    if (child == 0) {
        ::_exit(0);
    }

    bool detected = false;
    sentinel::ProcessMonitor pm;
    for (int i = 0; i < 30; ++i) {
        auto snap = pm.collect_snapshot();
        auto zombies = sentinel::ZombieDetector::detect(snap);
        for (const auto& z : zombies) {
            if (z.pid == child) {
                CHECK(z.ppid == ::getpid());
                detected = true;
                break;
            }
        }
        if (detected) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }

    int status = 0;
    ::waitpid(child, &status, 0);
    CHECK(detected);
    std::cout << "[PASS] test_controlled_zombie_detection (child=" << child << " reaped cleanly)\n";
}

void test_syscall_demo_and_c_api() {
    auto recs = sentinel::run_syscall_demonstration();
    CHECK(recs.size() >= 6);
    for (const auto& r : recs) {
        CHECK(r.success);
    }

    sentinel_handle_t* h = sentinel_create();
    CHECK(h != nullptr);
    char* snap_json = sentinel_collect_snapshot_json(h);
    CHECK(snap_json != nullptr);
    std::string snap_str(snap_json);
    CHECK(snap_str.find("\"processes\"") != std::string::npos);
    sentinel_free_string(snap_json);

    char* sys_json = sentinel_run_syscall_demo_json();
    CHECK(sys_json != nullptr);
    CHECK(std::string(sys_json).find("\"uname\"") != std::string::npos);
    sentinel_free_string(sys_json);

    sentinel_destroy(h);
    std::cout << "[PASS] test_syscall_demo_and_c_api\n";
}

void test_disk_and_hardware_specs() {
    sentinel_handle_t* h = sentinel_create();
    CHECK(h != nullptr);
    char* snap_json = sentinel_collect_snapshot_json(h);
    CHECK(snap_json != nullptr);
    std::string snap_str(snap_json);
    CHECK(snap_str.find("\"disk_total_gb\"") != std::string::npos);
    CHECK(snap_str.find("\"disk_used_percent\"") != std::string::npos);
    sentinel_free_string(snap_json);
    sentinel_destroy(h);

    char* hw_json = sentinel_get_device_specs_json();
    CHECK(hw_json != nullptr);
    std::string hw_str(hw_json);
    CHECK(hw_str.find("\"cpu_model\"") != std::string::npos);
    CHECK(hw_str.find("\"secure_boot_status\"") != std::string::npos);
    CHECK(hw_str.find("\"tpm_version\"") != std::string::npos);
    CHECK(hw_str.find("\"tpm_status\"") != std::string::npos);
    sentinel_free_string(hw_json);
    std::cout << "[PASS] test_disk_and_hardware_specs\n";
}

} // namespace

int main() {
    test_process_monitor_and_self_pid();
    test_sha256_vector_and_inotify_fim();
    test_controlled_zombie_detection();
    test_syscall_demo_and_c_api();
    test_disk_and_hardware_specs();
    std::cout << "All C++ core tests passed.\n";
    return 0;
}
