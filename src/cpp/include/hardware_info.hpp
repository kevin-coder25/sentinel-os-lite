#pragma once

#include "sentinel_types.hpp"
#include <string>
#include <vector>

namespace sentinel {

void collect_disk_usage(
    double& total_gb,
    double& used_gb,
    double& avail_gb,
    double& used_percent,
    std::string& primary_mount,
    std::vector<DiskMountInfo>* out_mounts = nullptr);

DeviceSpecsInfo collect_device_specs();

} // namespace sentinel
