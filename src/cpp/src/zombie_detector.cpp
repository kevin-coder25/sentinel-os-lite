#include "zombie_detector.hpp"

#include <fstream>
#include <unordered_map>

namespace sentinel {

std::vector<ZombieInfo> ZombieDetector::detect(const SystemSnapshot& snapshot) {
    std::unordered_map<int32_t, std::string> pid_names;
    pid_names.reserve(snapshot.processes.size());
    for (const auto& p : snapshot.processes) {
        pid_names.emplace(p.pid, p.name);
    }

    std::vector<ZombieInfo> zombies;
    for (const auto& p : snapshot.processes) {
        if (p.state != 'Z') {
            continue;
        }
        ZombieInfo z;
        z.pid = p.pid;
        z.ppid = p.ppid;
        z.uid = p.uid;
        z.name = p.name;
        z.cmdline = p.cmdline;
        z.start_time_epoch = p.start_time_epoch;
        z.detected_epoch_ms = snapshot.timestamp_epoch_ms;

        auto it = pid_names.find(p.ppid);
        if (it != pid_names.end()) {
            z.parent_name = it->second;
        } else {
            std::ifstream comm("/proc/" + std::to_string(p.ppid) + "/comm");
            if (comm.is_open()) {
                std::getline(comm, z.parent_name);
            }
            if (z.parent_name.empty()) {
                z.parent_name = "unknown";
            }
        }
        zombies.push_back(std::move(z));
    }
    return zombies;
}

} // namespace sentinel
