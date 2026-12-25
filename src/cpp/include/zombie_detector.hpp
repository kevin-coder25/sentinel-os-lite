#pragma once

#include "sentinel_types.hpp"
#include <vector>

namespace sentinel {

class ZombieDetector {
public:
    static std::vector<ZombieInfo> detect(const SystemSnapshot& snapshot);
};

} // namespace sentinel
