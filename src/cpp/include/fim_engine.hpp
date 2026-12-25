#pragma once

#include "sentinel_types.hpp"
#include <atomic>
#include <cstddef>
#include <deque>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace sentinel {

class FimEngine {
public:
    static constexpr size_t kMaxWatchedTargets = 256;
    static constexpr size_t kMaxEventQueue = 2048;

    FimEngine();
    ~FimEngine();

    FimEngine(const FimEngine&) = delete;
    FimEngine& operator=(const FimEngine&) = delete;

    bool add_watch(const std::string& path);
    bool remove_watch(const std::string& path);
    std::vector<FimEvent> poll_events();

    static FimFileMetadata compute_file_metadata(const std::string& path);
    static bool compute_sha256(const std::string& path, std::string& out_hex, std::string& out_error);

private:
    struct WatchTarget {
        std::string canonical_path;
        std::string parent_dir;
        std::string filename;
        int dir_wd = -1;
    };

    void watcher_loop();
    void enqueue_event(FimEvent ev);

    int inotify_fd_ = -1;
    std::atomic<bool> stop_requested_{false};
    std::thread watcher_thread_;

    std::mutex mu_;
    std::unordered_map<std::string, WatchTarget> targets_;
    std::unordered_map<int, std::vector<std::string>> wd_to_paths_;
    std::deque<FimEvent> events_;
};

} // namespace sentinel
