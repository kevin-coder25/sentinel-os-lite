#include "hardware_info.hpp"

#include <algorithm>
#include <cctype>
#include <dirent.h>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <sys/statvfs.h>
#include <sys/sysinfo.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <unordered_set>

namespace fs = std::filesystem;

namespace sentinel {

namespace {

std::string trim_copy(std::string s) {
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ' || s.back() == '\t')) {
        s.pop_back();
    }
    size_t start = 0;
    while (start < s.size() && (s[start] == ' ' || s[start] == '\t')) {
        ++start;
    }
    return s.substr(start);
}

std::string read_trimmed_line(const std::string& path) {
    std::ifstream ifs(path);
    if (!ifs.is_open()) {
        return {};
    }
    std::string line;
    std::getline(ifs, line);
    return trim_copy(std::move(line));
}

bool read_bytes(const std::string& path, std::vector<unsigned char>& out, size_t max_bytes = 64) {
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    out.resize(max_bytes);
    ssize_t n = ::read(fd, out.data(), max_bytes);
    ::close(fd);
    if (n <= 0) {
        out.clear();
        return false;
    }
    out.resize(static_cast<size_t>(n));
    return true;
}

std::string unescape_mount_field(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    for (size_t i = 0; i < in.size(); ++i) {
        if (in[i] == '\\' && i + 3 < in.size() &&
            std::isdigit(static_cast<unsigned char>(in[i + 1])) &&
            std::isdigit(static_cast<unsigned char>(in[i + 2])) &&
            std::isdigit(static_cast<unsigned char>(in[i + 3]))) {
            int val = (in[i + 1] - '0') * 64 + (in[i + 2] - '0') * 8 + (in[i + 3] - '0');
            out.push_back(static_cast<char>(val));
            i += 3;
        } else {
            out.push_back(in[i]);
        }
    }
    return out;
}

std::string read_os_pretty_name() {
    std::ifstream ifs("/etc/os-release");
    if (!ifs.is_open()) {
        return "Linux";
    }
    std::string line;
    while (std::getline(ifs, line)) {
        if (line.rfind("PRETTY_NAME=", 0) == 0) {
            std::string val = trim_copy(line.substr(12));
            if (val.size() >= 2 && val.front() == '"' && val.back() == '"') {
                val = val.substr(1, val.size() - 2);
            }
            return val;
        }
    }
    return "Linux";
}

void read_cpu_specs(std::string& model, int32_t& phys_cores, int32_t& logical_threads) {
    model = "Unknown CPU";
    phys_cores = 0;
    logical_threads = 0;

    std::ifstream ifs("/proc/cpuinfo");
    if (ifs.is_open()) {
        std::string line;
        while (std::getline(ifs, line)) {
            if (line.rfind("processor", 0) == 0) {
                logical_threads++;
            } else if (model == "Unknown CPU" && line.rfind("model name", 0) == 0) {
                auto colon = line.find(':');
                if (colon != std::string::npos) {
                    model = trim_copy(line.substr(colon + 1));
                }
            } else if (phys_cores == 0 && line.rfind("cpu cores", 0) == 0) {
                auto colon = line.find(':');
                if (colon != std::string::npos) {
                    try {
                        phys_cores = std::stoi(trim_copy(line.substr(colon + 1)));
                    } catch (...) {
                    }
                }
            }
        }
    }

    if (logical_threads <= 0) {
        long onln = ::sysconf(_SC_NPROCESSORS_ONLN);
        logical_threads = onln > 0 ? static_cast<int32_t>(onln) : 1;
    }
    if (phys_cores <= 0) {
        phys_cores = logical_threads;
    }
}

void detect_secure_boot(DeviceSpecsInfo& info) {
    std::error_code ec;
    info.efi_boot = fs::exists("/sys/firmware/efi", ec);
    const std::string efivars_dir = "/sys/firmware/efi/efivars";
    if (!fs::exists(efivars_dir, ec)) {
        info.secure_boot_status = "UNAVAILABLE";
        info.secure_boot_detail = info.efi_boot
            ? "EFI boot detected, but efivars filesystem is not mounted"
            : "EFI variables not supported (Legacy BIOS or container environment)";
        return;
    }

    std::string sb_file;
    std::string setup_file;
    DIR* dir = ::opendir(efivars_dir.c_str());
    if (dir) {
        struct dirent* ent = nullptr;
        while ((ent = ::readdir(dir)) != nullptr) {
            std::string name(ent->d_name);
            if (name.rfind("SecureBoot-", 0) == 0) {
                sb_file = efivars_dir + "/" + name;
            } else if (name.rfind("SetupMode-", 0) == 0) {
                setup_file = efivars_dir + "/" + name;
            }
        }
        ::closedir(dir);
    }

    if (sb_file.empty()) {
        info.secure_boot_status = "UNAVAILABLE";
        info.secure_boot_detail = "SecureBoot EFI variable not present";
        return;
    }

    std::vector<unsigned char> sb_bytes;
    if (!read_bytes(sb_file, sb_bytes) || sb_bytes.size() < 5) {
        info.secure_boot_status = "UNAVAILABLE";
        info.secure_boot_detail = "Unable to read SecureBoot EFI variable";
        return;
    }

    unsigned char sb_val = sb_bytes[4];
    bool setup_mode = false;
    if (!setup_file.empty()) {
        std::vector<unsigned char> sm_bytes;
        if (read_bytes(setup_file, sm_bytes) && sm_bytes.size() >= 5) {
            setup_mode = (sm_bytes[4] == 1);
        }
    }

    if (sb_val == 1) {
        info.secure_boot_status = "ENABLED";
        info.secure_boot_detail = setup_mode
            ? "UEFI Secure Boot active (SetupMode=1)"
            : "UEFI Secure Boot enforced (UserMode)";
    } else {
        info.secure_boot_status = "DISABLED";
        info.secure_boot_detail = setup_mode
            ? "UEFI Secure Boot disabled (SetupMode=1)"
            : "UEFI Secure Boot disabled by firmware configuration";
    }
}

void detect_tpm(DeviceSpecsInfo& info) {
    const std::string tpm_dir = "/sys/class/tpm/tpm0";
    std::error_code ec;
    if (!fs::exists(tpm_dir, ec)) {
        info.tpm_present = false;
        info.tpm_version = "Not Detected";
        info.tpm_status = "NOT DETECTED";
        info.tpm_detail = "No /sys/class/tpm/tpm0 device exposed by kernel";
        return;
    }

    info.tpm_present = true;
    std::string major = read_trimmed_line(tpm_dir + "/tpm_version_major");
    if (major == "2") {
        info.tpm_version = "TPM 2.0";
    } else if (major == "1") {
        info.tpm_version = "TPM 1.2";
    } else if (!major.empty()) {
        info.tpm_version = "TPM " + major;
    } else {
        info.tpm_version = "TPM (Unknown Version)";
    }

    info.tpm_device_hid = read_trimmed_line(tpm_dir + "/device/firmware_node/hid");
    if (info.tpm_device_hid.empty()) {
        info.tpm_device_hid = read_trimmed_line(tpm_dir + "/device/modalias");
    }

    char drv_buf[512];
    ssize_t drv_len = ::readlink((tpm_dir + "/device/driver").c_str(), drv_buf, sizeof(drv_buf) - 1);
    if (drv_len > 0) {
        drv_buf[drv_len] = '\0';
        info.tpm_driver = fs::path(drv_buf).filename().string();
    }

    info.tpm_pcr_sha256 = fs::exists(tpm_dir + "/pcr-sha256", ec);
    info.tpm_resource_manager = fs::exists(tpm_dir + "/device/tpmrm", ec);

    std::string tpm1_enabled = read_trimmed_line(tpm_dir + "/device/enabled");
    std::string tpm1_active = read_trimmed_line(tpm_dir + "/device/active");
    std::string tpm1_owned = read_trimmed_line(tpm_dir + "/device/owned");

    if (major == "1" && (!tpm1_enabled.empty() || !tpm1_active.empty())) {
        bool en = (tpm1_enabled == "1");
        bool ac = (tpm1_active == "1");
        info.tpm_status = (en && ac) ? "ACTIVE / ENABLED" : (en ? "ENABLED (INACTIVE)" : "DISABLED");
        info.tpm_detail = "TPM 1.2 enabled=" + tpm1_enabled + ", active=" + tpm1_active +
                          (tpm1_owned.empty() ? "" : ", owned=" + tpm1_owned);
    } else {
        info.tpm_status = "ACTIVE / ENABLED";
        std::ostringstream d;
        d << info.tpm_version;
        if (!info.tpm_driver.empty()) d << " · driver=" << info.tpm_driver;
        if (!info.tpm_device_hid.empty()) d << " · HID=" << info.tpm_device_hid;
        if (info.tpm_pcr_sha256) d << " · SHA-256 PCR bank";
        if (info.tpm_resource_manager) d << " · tpmrm";
        info.tpm_detail = d.str();
    }
}

} // namespace

void collect_disk_usage(
    double& total_gb,
    double& used_gb,
    double& avail_gb,
    double& used_percent,
    std::string& primary_mount,
    std::vector<DiskMountInfo>* out_mounts) {
    total_gb = 0.0;
    used_gb = 0.0;
    avail_gb = 0.0;
    used_percent = 0.0;
    primary_mount = "/";

    std::vector<DiskMountInfo> found;
    std::unordered_set<std::string> seen_devices;

    std::ifstream mounts_file("/proc/mounts");
    if (mounts_file.is_open()) {
        std::string line;
        while (std::getline(mounts_file, line)) {
            std::istringstream iss(line);
            std::string dev, mp, fstype;
            if (!(iss >> dev >> mp >> fstype)) {
                continue;
            }
            mp = unescape_mount_field(mp);
            if (dev.rfind("/dev/", 0) != 0) {
                continue;
            }
            if (dev.rfind("/dev/loop", 0) == 0 || fstype == "squashfs" || fstype == "tmpfs" || fstype == "devtmpfs") {
                continue;
            }
            if (!seen_devices.insert(dev).second) {
                continue;
            }

            struct statvfs stv{};
            if (::statvfs(mp.c_str(), &stv) != 0 || stv.f_blocks == 0) {
                continue;
            }

            uint64_t frsize = stv.f_frsize > 0 ? stv.f_frsize : stv.f_bsize;
            double tot_bytes = static_cast<double>(stv.f_blocks) * static_cast<double>(frsize);
            double free_bytes = static_cast<double>(stv.f_bfree) * static_cast<double>(frsize);
            double avail_bytes = static_cast<double>(stv.f_bavail) * static_cast<double>(frsize);
            double used_bytes = std::max(0.0, tot_bytes - free_bytes);

            constexpr double kGiB = 1024.0 * 1024.0 * 1024.0;
            DiskMountInfo dm;
            dm.device = dev;
            dm.mount_point = mp;
            dm.fs_type = fstype;
            dm.total_gb = tot_bytes / kGiB;
            dm.used_gb = used_bytes / kGiB;
            dm.avail_gb = avail_bytes / kGiB;
            dm.used_percent = tot_bytes > 0.0 ? (used_bytes * 100.0) / tot_bytes : 0.0;
            found.push_back(std::move(dm));
        }
    }

    if (found.empty()) {
        struct statvfs stv{};
        if (::statvfs("/", &stv) == 0 && stv.f_blocks > 0) {
            uint64_t frsize = stv.f_frsize > 0 ? stv.f_frsize : stv.f_bsize;
            double tot_bytes = static_cast<double>(stv.f_blocks) * static_cast<double>(frsize);
            double free_bytes = static_cast<double>(stv.f_bfree) * static_cast<double>(frsize);
            double avail_bytes = static_cast<double>(stv.f_bavail) * static_cast<double>(frsize);
            double used_bytes = std::max(0.0, tot_bytes - free_bytes);
            constexpr double kGiB = 1024.0 * 1024.0 * 1024.0;

            DiskMountInfo dm;
            dm.device = "rootfs";
            dm.mount_point = "/";
            dm.fs_type = "rootfs";
            dm.total_gb = tot_bytes / kGiB;
            dm.used_gb = used_bytes / kGiB;
            dm.avail_gb = avail_bytes / kGiB;
            dm.used_percent = tot_bytes > 0.0 ? (used_bytes * 100.0) / tot_bytes : 0.0;
            found.push_back(std::move(dm));
        }
    }

    if (!found.empty()) {
        const DiskMountInfo* primary = &found[0];
        for (const auto& dm : found) {
            total_gb += dm.total_gb;
            used_gb += dm.used_gb;
            avail_gb += dm.avail_gb;
            if (dm.mount_point == "/") {
                primary = &dm;
            }
        }
        primary_mount = primary->mount_point;
        used_percent = total_gb > 0.0 ? (used_gb * 100.0) / total_gb : 0.0;
    }

    if (out_mounts) {
        *out_mounts = std::move(found);
    }
}

DeviceSpecsInfo collect_device_specs() {
    DeviceSpecsInfo info;

    char host_buf[256]{};
    if (::gethostname(host_buf, sizeof(host_buf) - 1) == 0) {
        info.hostname = host_buf;
    }

    info.os_pretty_name = read_os_pretty_name();

    struct utsname uts{};
    if (::uname(&uts) == 0) {
        info.kernel_release = uts.release;
        info.architecture = uts.machine;
    }

    struct sysinfo si{};
    if (::sysinfo(&si) == 0) {
        info.uptime_seconds = static_cast<int64_t>(si.uptime);
        double ram_bytes = static_cast<double>(si.totalram) * static_cast<double>(si.mem_unit);
        info.mem_total_gb = ram_bytes / (1024.0 * 1024.0 * 1024.0);
    }

    read_cpu_specs(info.cpu_model, info.cpu_physical_cores, info.cpu_logical_threads);

    const std::string dmi = "/sys/devices/virtual/dmi/id";
    info.sys_vendor = read_trimmed_line(dmi + "/sys_vendor");
    info.product_name = read_trimmed_line(dmi + "/product_name");
    info.board_vendor = read_trimmed_line(dmi + "/board_vendor");
    info.board_name = read_trimmed_line(dmi + "/board_name");
    info.bios_vendor = read_trimmed_line(dmi + "/bios_vendor");
    info.bios_version = read_trimmed_line(dmi + "/bios_version");
    info.bios_date = read_trimmed_line(dmi + "/bios_date");

    collect_disk_usage(
        info.disk_total_gb,
        info.disk_used_gb,
        info.disk_avail_gb,
        info.disk_used_percent,
        info.disk_primary_mount,
        &info.mounts);

    detect_secure_boot(info);
    detect_tpm(info);
    return info;
}

} // namespace sentinel
