"""Real-time Linux hardware inventory, live GPU/Network telemetry & OWASP-hardened process termination."""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from .priv_hw_probe import _resolve_trusted_bin, parse_dmidecode_memory

ALLOWED_SIGNALS: dict[str, tuple[int, str]] = {
    "SIGTERM": (signal.SIGTERM, "TERM"),
    "SIGKILL": (signal.SIGKILL, "KILL"),
    "SIGCHLD": (signal.SIGCHLD, "CHLD"),
}

_EXCLUDED_BLOCK_PREFIXES = ("loop", "ram", "zram", "dm-", "sr", "fd", "md")
_WHOLE_DISK_RE = re.compile(r"^(?:nvme\d+n\d+|[shvx]d[a-z]+|mmcblk\d+)$")
_LSPCI_SLOT_RE = re.compile(r"^([0-9a-fA-F]{4}:)?([0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-9a-fA-F])$")


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def _read_int(path: Path) -> int | None:
    raw = _read_text(path)
    if not raw:
        return None
    try:
        return int(raw)
    except ValueError:
        return None


def _run_cmd(args: list[str], timeout: float = 3.0) -> tuple[int, str, str]:
    try:
        res = subprocess.run(args, shell=False, capture_output=True, text=True, timeout=timeout)
        return res.returncode, res.stdout, res.stderr
    except Exception as exc:
        return 1, "", str(exc)


def parse_udev_memory(props: dict[str, str]) -> list[dict[str, Any]]:
    """Parse systemd/udev DMI MEMORY_DEVICE_* properties without root privileges."""
    try:
        num = int(props.get("MEMORY_DEVICE_NUM_DEVICES", "0") or "0")
    except ValueError:
        num = 0
    if num <= 0:
        return []

    slots: list[dict[str, Any]] = []
    for i in range(num):
        prefix = f"MEMORY_DEVICE_{i}_"
        present_raw = props.get(f"{prefix}PRESENT", "").strip()
        size_raw = props.get(f"{prefix}SIZE", "").strip()
        size_gb = 0.0
        if size_raw.isdigit():
            size_bytes = int(size_raw)
            if size_bytes > 0:
                size_gb = round(size_bytes / (1024.0**3), 2)
        populated = (present_raw == "1") or (size_gb > 0)
        slot_name = (
            props.get(f"{prefix}LOCATOR", "").strip()
            or props.get(f"{prefix}BANK_LOCATOR", "").strip()
            or f"DIMM {i + 1}"
        )
        speed = props.get(f"{prefix}SPEED_MTS", "").strip()
        cfg_speed = props.get(f"{prefix}CONFIGURED_SPEED_MTS", "").strip()
        slots.append(
            {
                "slot": slot_name,
                "bank_locator": props.get(f"{prefix}BANK_LOCATOR", "").strip(),
                "populated": populated,
                "size_gb": size_gb,
                "size_label": f"{size_gb:g} GB" if populated and size_gb > 0 else "Empty",
                "type": props.get(f"{prefix}TYPE", "").strip() or ("DDR" if populated else "—"),
                "type_detail": props.get(f"{prefix}TYPE_DETAIL", "").strip(),
                "speed_mts": f"{speed} MT/s" if speed.isdigit() else speed,
                "configured_speed_mts": f"{cfg_speed} MT/s" if cfg_speed.isdigit() else cfg_speed,
                "form_factor": props.get(f"{prefix}FORM_FACTOR", "").strip(),
                "manufacturer": props.get(f"{prefix}MANUFACTURER", "").strip(),
                "part_number": props.get(f"{prefix}PART_NUMBER", "").strip(),
                "serial_number": props.get(f"{prefix}SERIAL_NUMBER", "").strip(),
            }
        )
    return slots


def _parse_udisksctl_smart(text: str) -> dict[str, dict[str, Any]]:
    """Extract NVMe/ATA drive & SMART fields from `udisksctl dump` output (non-root D-Bus)."""
    blocks = text.split("\n/org/freedesktop/UDisks2/drives/")
    smart_by_model_serial: dict[str, dict[str, Any]] = {}
    for blk in blocks[1:]:
        model = ""
        serial = ""
        info: dict[str, Any] = {"source": "udisks2"}
        for line in blk.splitlines():
            s = line.strip()
            if s.startswith("Model:"):
                model = s.split(":", 1)[1].strip()
            elif s.startswith("Serial:"):
                serial = s.split(":", 1)[1].strip()
            elif s.startswith("SmartTemperature:") or s.startswith("Temperature:"):
                raw = s.split(":", 1)[1].strip().split()[0]
                try:
                    val = float(raw)
                    info["temperature_c"] = round(val - 273.15, 1) if val > 150 else round(val, 1)
                except ValueError:
                    pass
            elif s.startswith("SmartPowerOnSeconds:") or s.startswith("PowerOnHours:"):
                raw = s.split(":", 1)[1].strip().split()[0]
                try:
                    v = int(float(raw))
                    info["power_on_hours"] = v // 3600 if "Seconds" in s else v
                except ValueError:
                    pass
            elif s.startswith("SmartFailing:"):
                failing = s.split(":", 1)[1].strip().lower() == "true"
                info["smart_passed"] = not failing
            elif s.startswith("SmartSelftestStatus:"):
                st = s.split(":", 1)[1].strip()
                if st:
                    info["selftest_status"] = st
        key = f"{model}|{serial}".lower()
        if serial or model:
            smart_by_model_serial[key] = info
    return smart_by_model_serial


def _parse_lspci_devices() -> dict[str, dict[str, str]]:
    lspci_bin = shutil.which("lspci")
    if not lspci_bin:
        return {}
    rc, out, _ = _run_cmd([lspci_bin, "-Dnnk"], timeout=3.0)
    if rc != 0 or not out:
        return {}

    devices: dict[str, dict[str, str]] = {}
    cur_slot = ""
    for line in out.splitlines():
        if not line.startswith("\t") and " " in line:
            parts = line.split(" ", 1)
            cur_slot = parts[0].strip().lower()
            desc = parts[1].strip()
            # Format: "VGA compatible controller [0300]: Intel Corporation ... [8086:9a60] (rev 01)"
            cls_name = desc.split(":", 1)[0].strip() if ":" in desc else ""
            dev_desc = desc.split(":", 1)[1].strip() if ":" in desc else desc
            pci_id = ""
            m_ids = re.findall(r"\[([0-9a-fA-F]{4}:[0-9a-fA-F]{4})\]", dev_desc)
            if m_ids:
                pci_id = m_ids[-1].lower()
            clean_name = re.sub(r"\s*\[[0-9a-fA-F]{4}:[0-9a-fA-F]{4}\]\s*(?:\(rev [^)]+\))?\s*$", "", dev_desc).strip()
            devices[cur_slot] = {
                "slot": cur_slot,
                "class_desc": cls_name,
                "name": clean_name or dev_desc,
                "pci_id": pci_id,
                "driver": "",
                "subsystem": "",
            }
        elif cur_slot and line.startswith("\t"):
            s = line.strip()
            if s.startswith("Kernel driver in use:"):
                devices[cur_slot]["driver"] = s.split(":", 1)[1].strip()
            elif s.startswith("Subsystem:"):
                devices[cur_slot]["subsystem"] = s.split(":", 1)[1].strip()
    return devices


SYSTEM_HW_CACHE_PATH = Path("/var/lib/sentinel-os-lite/hardware_cache.json")


class HardwareProbe:
    """Thread-safe Linux hardware inventory & live GPU/Network sampler."""

    def __init__(self, data_dir: Path, system_cache_path: Path | None = None) -> None:
        self.data_dir = Path(data_dir)
        self.deep_cache_path = self.data_dir / "hardware_deep_cache.json"
        self.system_cache_path = Path(system_cache_path) if system_cache_path is not None else SYSTEM_HW_CACHE_PATH
        self._lock = threading.Lock()
        self._prev_rc6: dict[str, tuple[float, int]] = {}
        self._prev_net: dict[str, tuple[float, int, int]] = {}
        self._last_nvidia_ts: float = 0.0
        self._last_nvidia_rows: list[dict[str, Any]] = []
        self._lspci_cache: dict[str, dict[str, str]] | None = None
        self._cpu_model_cache: str | None = None

    def _get_lspci(self) -> dict[str, dict[str, str]]:
        if self._lspci_cache is None:
            self._lspci_cache = _parse_lspci_devices()
        return self._lspci_cache

    @staticmethod
    def _read_json_dict(path: Path) -> dict[str, Any]:
        if not path.is_file():
            return {}
        try:
            raw = path.read_text(encoding="utf-8")
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, dict) else {}
        except Exception:
            return {}

    def _load_deep_cache(self) -> dict[str, Any]:
        sys_data = self._read_json_dict(self.system_cache_path)
        user_data = self._read_json_dict(self.deep_cache_path)
        if not sys_data:
            return user_data
        if not user_data:
            return {**sys_data, "_source": "system-cache"}

        merged = dict(sys_data)
        if user_data.get("memory_slots"):
            merged["memory_slots"] = user_data["memory_slots"]
        merged_smart = dict(sys_data.get("disk_smart") or {})
        merged_smart.update(user_data.get("disk_smart") or {})
        merged["disk_smart"] = merged_smart
        merged["_source"] = "deep-scan-cache"
        return merged

    def _save_deep_cache(self, payload: dict[str, Any]) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.deep_cache_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        try:
            os.chmod(self.deep_cache_path, 0o600)
        except OSError:
            pass

    @staticmethod
    def _mounted_fstypes_and_usage() -> tuple[dict[str, list[dict[str, Any]]], dict[str, tuple[str, str]]]:
        mounts_by_dev: dict[str, list[dict[str, Any]]] = {}
        mount_fstype_by_mp: dict[str, tuple[str, str]] = {}
        try:
            with open("/proc/mounts", "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) < 3:
                        continue
                    dev, mp, fstype = parts[0], parts[1].replace("\\040", " "), parts[2]
                    if not dev.startswith("/dev/"):
                        continue
                    opts = parts[3] if len(parts) > 3 else ""
                    mount_fstype_by_mp[mp] = (dev, fstype)
                    usage = None
                    try:
                        st = os.statvfs(mp)
                        total = st.f_blocks * st.f_frsize
                        avail = st.f_bavail * st.f_frsize
                        used = max(0, total - st.f_bfree * st.f_frsize)
                        if total > 0:
                            usage = {
                                "mountpoint": mp,
                                "fstype": fstype,
                                "opts": opts,
                                "total_gb": round(total / (1024.0**3), 2),
                                "used_gb": round(used / (1024.0**3), 2),
                                "avail_gb": round(avail / (1024.0**3), 2),
                                "use_percent": round((used / float(used + avail)) * 100.0, 1) if (used + avail) > 0 else 0.0,
                            }
                    except OSError:
                        pass
                    mounts_by_dev.setdefault(dev, []).append(
                        usage or {"mountpoint": mp, "fstype": fstype, "opts": opts}
                    )
        except OSError:
            pass
        return mounts_by_dev, mount_fstype_by_mp

    def collect_disks(self) -> list[dict[str, Any]]:
        """Enumerate physical disks (NVMe/SATA/USB/virtio), serial numbers, health & partition/format details."""
        lsblk_bin = shutil.which("lsblk")
        lsblk_disks: dict[str, dict[str, Any]] = {}
        if lsblk_bin:
            rc, out, _ = _run_cmd(
                [
                    lsblk_bin,
                    "-J",
                    "-b",
                    "-o",
                    "NAME,KNAME,PATH,TYPE,SIZE,MODEL,SERIAL,TRAN,FSTYPE,FSVER,LABEL,MOUNTPOINT,UUID,PARTTYPENAME,PARTLABEL,PTTYPE,ROTA,STATE,FSSIZE,FSUSED,FSAVAIL,FSUSE%",
                ],
                timeout=3.5,
            )
            if rc == 0 and out.strip():
                try:
                    parsed = json.loads(out)
                    for item in parsed.get("blockdevices", []):
                        kname = str(item.get("kname") or item.get("name") or "")
                        if item.get("type") == "disk" and kname:
                            lsblk_disks[kname] = item
                except Exception:
                    pass

        udisks_smart: dict[str, dict[str, Any]] = {}
        udisks_bin = shutil.which("udisksctl")
        if udisks_bin:
            rc, out, _ = _run_cmd([udisks_bin, "dump"], timeout=2.5)
            if rc == 0 and out:
                udisks_smart = _parse_udisksctl_smart(out)

        deep_cache = self._load_deep_cache()
        deep_smart_map: dict[str, dict[str, Any]] = deep_cache.get("disk_smart") or {}
        mounts_by_dev, _ = self._mounted_fstypes_and_usage()

        # Enumerate physical /sys/block devices (ensures visibility even if lsblk omits metadata)
        sys_block = Path("/sys/block")
        block_names: list[str] = []
        if sys_block.is_dir():
            for p in sorted(sys_block.iterdir()):
                name = p.name
                if name.startswith(_EXCLUDED_BLOCK_PREFIXES):
                    continue
                if not (p / "device").exists() and name not in lsblk_disks:
                    continue
                block_names.append(name)
        for name in sorted(lsblk_disks):
            if name not in block_names and not name.startswith(_EXCLUDED_BLOCK_PREFIXES):
                block_names.append(name)

        disks: list[dict[str, Any]] = []
        for dev_name in block_names:
            bpath = sys_block / dev_name
            dev_node = f"/dev/{dev_name}"
            lb = lsblk_disks.get(dev_name, {})

            size_bytes = lb.get("size")
            if not isinstance(size_bytes, int):
                sectors = _read_int(bpath / "size") or 0
                size_bytes = sectors * 512
            size_gb_dec = round(size_bytes / 1_000_000_000.0, 1) if size_bytes > 0 else 0.0
            size_gib = round(size_bytes / (1024.0**3), 1) if size_bytes > 0 else 0.0

            model = str(lb.get("model") or _read_text(bpath / "device" / "model") or dev_name).strip()
            serial = str(lb.get("serial") or _read_text(bpath / "device" / "serial") or "Unavailable").strip()
            fw_rev = _read_text(bpath / "device" / "firmware_rev") or "—"
            state = str(lb.get("state") or _read_text(bpath / "device" / "state") or "online").strip()
            tran = str(lb.get("tran") or ("nvme" if dev_name.startswith("nvme") else "sata")).upper()
            pttype = str(lb.get("pttype") or "").upper() or "GPT"

            # Controller name (nvme0n1 -> nvme0)
            ctrl_name = re.sub(r"n\d+$", "", dev_name) if dev_name.startswith("nvme") else dev_name

            # Live temperature from nvme hwmon sysfs
            temp_c: float | None = None
            hwmon_root = bpath / "device"
            if hwmon_root.is_dir():
                for tfile in sorted(hwmon_root.glob("hwmon*/temp*_input")):
                    mc = _read_int(tfile)
                    if mc is not None and mc > 0:
                        temp_c = round(mc / 1000.0, 1)
                        break

            # Merge SMART telemetry (Deep cache -> UDisks2 -> sysfs live temp)
            smart: dict[str, Any] = {}
            ud_key = f"{model}|{serial}".lower()
            if ud_key in udisks_smart:
                smart.update(udisks_smart[ud_key])
            else:
                # Match by serial substring
                for k, v in udisks_smart.items():
                    if serial and serial != "Unavailable" and serial.lower() in k:
                        smart.update(v)
                        break
            if ctrl_name in deep_smart_map:
                smart.update(deep_smart_map[ctrl_name])
            elif dev_name in deep_smart_map:
                smart.update(deep_smart_map[dev_name])

            if temp_c is None and isinstance(smart.get("temperature_c"), (int, float)):
                temp_c = round(float(smart["temperature_c"]), 1)

            crit_warn = int(smart.get("critical_warning", 0) or 0)
            media_errs = int(smart.get("media_errors", 0) or 0)
            health_pct = smart.get("health_percent")
            smart_passed = smart.get("smart_passed")

            if crit_warn > 0 or media_errs > 0 or smart_passed is False:
                health_status = "CRITICAL"
            elif isinstance(health_pct, (int, float)) and health_pct < 50:
                health_status = "WARNING"
            elif smart_passed is True or state.lower() == "live" or temp_c is not None:
                health_status = "HEALTHY"
            else:
                health_status = "ONLINE"

            summary_bits = []
            if isinstance(health_pct, (int, float)):
                summary_bits.append(f"Wear Health {int(health_pct)}%")
            elif smart_passed is True:
                summary_bits.append("SMART Passed")
            else:
                summary_bits.append(f"Link {state.upper()}")
            if temp_c is not None:
                summary_bits.append(f"{temp_c:.1f}°C")
            if smart.get("power_on_hours") is not None:
                summary_bits.append(f"{smart['power_on_hours']}h power-on")
            if smart.get("data_written_tb") is not None:
                summary_bits.append(f"{smart['data_written_tb']} TB written")
            if smart.get("available_spare_pct") is not None:
                summary_bits.append(f"Spare {smart['available_spare_pct']}%")

            # Collect partitions (lsblk children first, fallback to /sys/block/<dev>/<part>)
            partitions: list[dict[str, Any]] = []
            children = lb.get("children") or []
            if children:
                for ch in children:
                    p_name = str(ch.get("kname") or ch.get("name") or "")
                    p_path = str(ch.get("path") or f"/dev/{p_name}")
                    p_size_b = ch.get("size") if isinstance(ch.get("size"), int) else 0
                    p_size_gb = round(p_size_b / (1024.0**3), 2) if p_size_b > 0 else 0.0

                    # Overlay /proc/mounts for formats & usage hidden from non-root lsblk (e.g. btrfs subvols, ext4)
                    mp_list = mounts_by_dev.get(p_path, [])
                    primary_mp = str(ch.get("mountpoint") or "")
                    fstype = str(ch.get("fstype") or "")
                    fsver = str(ch.get("fsver") or "")
                    used_gb = round(int(ch["fsused"]) / (1024.0**3), 2) if isinstance(ch.get("fsused"), int) else None
                    avail_gb = round(int(ch["fsavail"]) / (1024.0**3), 2) if isinstance(ch.get("fsavail"), int) else None
                    use_pct_raw = str(ch.get("fsuse%") or "").rstrip("%").strip()
                    use_pct = float(use_pct_raw) if use_pct_raw.replace(".", "", 1).isdigit() else None

                    if mp_list:
                        # Prefer shortest real mountpoint (e.g. '/' or '/home' or '/boot') over nested bind mounts
                        ranked = sorted(mp_list, key=lambda m: (len(str(m.get("mountpoint", ""))), str(m.get("mountpoint", ""))))
                        best_m = ranked[0]
                        if not primary_mp:
                            if len(mp_list) > 2:
                                unique_sub = sorted({str(m.get("mountpoint")) for m in mp_list[:3]})
                                primary_mp = ", ".join(unique_sub) + (f" (+{len(mp_list) - 3} mounts)" if len(mp_list) > 3 else "")
                            else:
                                primary_mp = ", ".join(str(m.get("mountpoint")) for m in ranked)
                        if not fstype:
                            fstype = str(best_m.get("fstype") or "")
                        if used_gb is None and "used_gb" in best_m:
                            used_gb = best_m["used_gb"]
                            avail_gb = best_m["avail_gb"]
                            use_pct = best_m["use_percent"]

                    if not fstype:
                        pt = str(ch.get("parttypename") or "").lower()
                        if "efi" in pt:
                            fstype = "vfat / FAT32 (EFI)"
                        elif "microsoft reserved" in pt:
                            fstype = "MSR (Unformatted)"
                        elif p_size_b <= 32 * 1024 * 1024:
                            fstype = "Reserved / Raw"
                        else:
                            fstype = "Unmounted (Inspect w/ Sudo)" if p_size_b > 0 else "Unknown"

                    partitions.append(
                        {
                            "name": p_name,
                            "path": p_path,
                            "size_bytes": p_size_b,
                            "size_gb": p_size_gb,
                            "fstype": fstype,
                            "fsver": fsver,
                            "part_type": str(ch.get("parttypename") or ch.get("partlabel") or "Partition"),
                            "label": str(ch.get("label") or ch.get("partlabel") or "—"),
                            "mountpoint": primary_mp or "Not Mounted",
                            "uuid": str(ch.get("uuid") or "—"),
                            "used_gb": used_gb,
                            "avail_gb": avail_gb,
                            "use_percent": use_pct,
                        }
                    )
            else:
                for pdir in sorted(bpath.glob(f"{dev_name}*")):
                    if not pdir.is_dir() or pdir.name == dev_name:
                        continue
                    p_name = pdir.name
                    p_path = f"/dev/{p_name}"
                    p_secs = _read_int(pdir / "size") or 0
                    p_size_b = p_secs * 512
                    p_size_gb = round(p_size_b / (1024.0**3), 2)
                    mp_list = mounts_by_dev.get(p_path, [])
                    ranked = sorted(mp_list, key=lambda m: len(str(m.get("mountpoint", "")))) if mp_list else []
                    best_m = ranked[0] if ranked else {}
                    fstype = str(best_m.get("fstype") or ("Reserved" if p_size_b <= 32 * 1024 * 1024 else "Unmounted / Non-root"))
                    mp_str = "Not Mounted"
                    if ranked:
                        if len(ranked) > 3:
                            mp_str = f"{ranked[0].get('mountpoint')} (+{len(ranked) - 1} mounts)"
                        else:
                            mp_str = ", ".join(str(m.get("mountpoint")) for m in ranked)
                    partitions.append(
                        {
                            "name": p_name,
                            "path": p_path,
                            "size_bytes": p_size_b,
                            "size_gb": p_size_gb,
                            "fstype": fstype,
                            "fsver": "",
                            "part_type": "Partition",
                            "label": "—",
                            "mountpoint": mp_str,
                            "uuid": "—",
                            "used_gb": best_m.get("used_gb"),
                            "avail_gb": best_m.get("avail_gb"),
                            "use_percent": best_m.get("use_percent"),
                        }
                    )

            disks.append(
                {
                    "name": dev_name,
                    "controller": ctrl_name,
                    "path": dev_node,
                    "model": model,
                    "serial": serial,
                    "firmware": fw_rev,
                    "transport": tran,
                    "partition_table": pttype,
                    "state": state,
                    "size_bytes": size_bytes,
                    "size_gb_decimal": size_gb_dec,
                    "size_gib": size_gib,
                    "capacity_label": f"{size_gib:.1f} GiB ({size_gb_dec:.0f} GB)",
                    "temp_c": temp_c,
                    "health_status": health_status,
                    "health_percent": health_pct,
                    "health_summary": " · ".join(summary_bits),
                    "smart": smart,
                    "partitions": partitions,
                }
            )
        return disks

    def collect_memory_slots(self) -> dict[str, Any]:
        """Collect RAM totals and per-DIMM slot inventory (udev non-root -> dmidecode -> deep cache)."""
        mem_total_kb = 0
        mem_avail_kb = 0
        swap_total_kb = 0
        swap_free_kb = 0
        try:
            with open("/proc/meminfo", "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("MemTotal:"):
                        mem_total_kb = int(line.split()[1])
                    elif line.startswith("MemAvailable:"):
                        mem_avail_kb = int(line.split()[1])
                    elif line.startswith("SwapTotal:"):
                        swap_total_kb = int(line.split()[1])
                    elif line.startswith("SwapFree:"):
                        swap_free_kb = int(line.split()[1])
        except OSError:
            pass

        total_gb = round(mem_total_kb / (1024.0**2), 2)
        used_gb = round(max(0, mem_total_kb - mem_avail_kb) / (1024.0**2), 2)
        avail_gb = round(mem_avail_kb / (1024.0**2), 2)

        slots: list[dict[str, Any]] = []
        source = "unavailable"

        # Tier 1: non-root udev DMI properties
        udev_bin = shutil.which("udevadm")
        if udev_bin:
            rc, out, _ = _run_cmd([udev_bin, "info", "-q", "property", "-p", "/sys/devices/virtual/dmi/id"], timeout=2.0)
            if rc == 0 and out:
                props: dict[str, str] = {}
                for line in out.splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1)
                        props[k.strip()] = v.strip()
                slots = parse_udev_memory(props)
                if slots:
                    source = "udev-dmi"

        # Tier 2: direct dmidecode (succeeds when running as root / privileged container)
        if not slots:
            dmi_bin = shutil.which("dmidecode")
            if dmi_bin and os.access("/dev/mem", os.R_OK):
                rc, out, _ = _run_cmd([dmi_bin, "-t", "memory"], timeout=2.5)
                if rc == 0 and out:
                    slots = parse_dmidecode_memory(out)
                    if slots:
                        source = "dmidecode"

        # Tier 3: system hardware cache (systemd) or user Deep Hardware Scan (pkexec)
        if not slots:
            deep = self._load_deep_cache()
            cached_slots = deep.get("memory_slots") or []
            if cached_slots:
                slots = cached_slots
                source = str(deep.get("_source") or "deep-scan-cache")

        populated = [s for s in slots if s.get("populated")]
        return {
            "total_gb": total_gb,
            "used_gb": used_gb,
            "avail_gb": avail_gb,
            "swap_total_gb": round(swap_total_kb / (1024.0**2), 2),
            "swap_used_gb": round(max(0, swap_total_kb - swap_free_kb) / (1024.0**2), 2),
            "slot_count": len(slots),
            "populated_slots": len(populated),
            "slots": slots,
            "source": source,
            "deep_scan_recommended": len(slots) == 0,
        }

    def _query_nvidia_gpus(self) -> list[dict[str, Any]]:
        now = time.monotonic()
        with self._lock:
            if (now - self._last_nvidia_ts) < 1.5 and self._last_nvidia_rows:
                return list(self._last_nvidia_rows)

        nv_bin = shutil.which("nvidia-smi")
        if not nv_bin:
            return []
        rc, out, _ = _run_cmd(
            [
                nv_bin,
                "--query-gpu=index,name,driver_version,pci.bus_id,memory.total,memory.used,memory.free,utilization.gpu,utilization.memory,temperature.gpu,power.draw,power.limit,clocks.gr,clocks.mem,pstate",
                "--format=csv,noheader,nounits",
            ],
            timeout=2.5,
        )
        if rc != 0 or not out.strip():
            return []

        rows: list[dict[str, Any]] = []
        for line in out.strip().splitlines():
            cols = [c.strip() for c in line.split(",")]
            if len(cols) < 14:
                continue

            def to_f(v: str) -> float | None:
                try:
                    if not v or "N/A" in v or "Not Supported" in v:
                        return None
                    return round(float(v), 1)
                except ValueError:
                    return None

            pci_bus = cols[3].lower()
            # Normalize 00000000:01:00.0 -> 0000:01:00.0
            if len(pci_bus) == 16 and pci_bus.startswith("00000000:"):
                pci_bus = pci_bus[4:]

            rows.append(
                {
                    "index": cols[0],
                    "name": cols[1],
                    "driver_version": cols[2],
                    "pci_slot": pci_bus,
                    "vram_total_mb": to_f(cols[4]),
                    "vram_used_mb": to_f(cols[5]),
                    "vram_free_mb": to_f(cols[6]),
                    "utilization_percent": to_f(cols[7]) or 0.0,
                    "mem_utilization_percent": to_f(cols[8]),
                    "temp_c": to_f(cols[9]),
                    "power_w": to_f(cols[10]),
                    "power_limit_w": to_f(cols[11]),
                    "clock_mhz": to_f(cols[12]),
                    "mem_clock_mhz": to_f(cols[13]),
                    "pstate": cols[14] if len(cols) > 14 else "",
                }
            )
        with self._lock:
            self._last_nvidia_ts = now
            self._last_nvidia_rows = list(rows)
        return rows

    def collect_gpus(self) -> list[dict[str, Any]]:
        """Collect all integrated and dedicated GPUs with live utilization, clocks, VRAM, temps, and displays."""
        drm_dir = Path("/sys/class/drm")
        lspci = self._get_lspci()
        nvidia_rows = self._query_nvidia_gpus()
        nv_by_slot = {r["pci_slot"]: r for r in nvidia_rows if r.get("pci_slot")}

        gpus: list[dict[str, Any]] = []
        seen_slots: set[str] = set()
        now_ms = time.monotonic() * 1000.0

        card_paths = sorted(drm_dir.glob("card[0-9]")) if drm_dir.is_dir() else []
        for card_path in card_paths:
            card_name = card_path.name
            dev_dir = card_path / "device"
            if not dev_dir.exists():
                continue

            uevent = _read_text(dev_dir / "uevent")
            props: dict[str, str] = {}
            for line in uevent.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    props[k.strip()] = v.strip()

            pci_slot = props.get("PCI_SLOT_NAME", "").lower()
            if not pci_slot:
                try:
                    pci_slot = os.path.basename(os.path.realpath(dev_dir)).lower()
                except OSError:
                    pci_slot = card_name
            seen_slots.add(pci_slot)

            vendor_hex = _read_text(dev_dir / "vendor").lower()
            driver = props.get("DRIVER", "") or (lspci.get(pci_slot, {}).get("driver", ""))
            pci_info = lspci.get(pci_slot, {})
            pci_id = pci_info.get("pci_id") or props.get("PCI_ID", "").lower()
            raw_name = pci_info.get("name") or f"GPU {card_name} ({pci_id})"

            vendor_name = "Unknown"
            if vendor_hex == "0x8086" or "intel" in raw_name.lower():
                vendor_name = "Intel"
            elif vendor_hex == "0x10de" or "nvidia" in raw_name.lower():
                vendor_name = "NVIDIA"
            elif vendor_hex == "0x1002" or "amd" in raw_name.lower() or "ati" in raw_name.lower():
                vendor_name = "AMD"

            # Classify Integrated vs Dedicated
            bus_num = pci_slot.split(":")[1] if pci_slot.count(":") >= 2 else "00"
            if vendor_name == "NVIDIA":
                kind = "Dedicated"
            elif vendor_name == "Intel" and bus_num == "00":
                kind = "Integrated"
            elif vendor_name == "AMD" and bus_num == "00":
                kind = "Integrated"
            elif "3d controller" in pci_info.get("class_desc", "").lower():
                kind = "Dedicated"
            else:
                kind = "Integrated" if bus_num == "00" else "Dedicated"

            # Connected displays via DRM connector status
            displays: list[str] = []
            for conn in sorted(drm_dir.glob(f"{card_name}-*")):
                if _read_text(conn / "status").lower() == "connected":
                    displays.append(conn.name.replace(f"{card_name}-", ""))

            util_pct = 0.0
            mem_util_pct: float | None = None
            vram_used_mb: float | None = None
            vram_total_mb: float | None = None
            temp_c: float | None = None
            power_w: float | None = None
            power_limit_w: float | None = None
            clock_mhz: float | None = None
            max_clock_mhz: float | None = None
            mem_clock_mhz: float | None = None
            driver_ver = ""
            pstate = ""

            if pci_slot in nv_by_slot or (vendor_name == "NVIDIA" and nvidia_rows):
                nv = nv_by_slot.get(pci_slot) or nvidia_rows[0]
                raw_name = nv["name"] or raw_name
                driver_ver = nv.get("driver_version", "")
                util_pct = float(nv.get("utilization_percent") or 0.0)
                mem_util_pct = nv.get("mem_utilization_percent")
                vram_used_mb = nv.get("vram_used_mb")
                vram_total_mb = nv.get("vram_total_mb")
                temp_c = nv.get("temp_c")
                power_w = nv.get("power_w")
                power_limit_w = nv.get("power_limit_w")
                clock_mhz = nv.get("clock_mhz")
                mem_clock_mhz = nv.get("mem_clock_mhz")
                pstate = nv.get("pstate", "")
            elif vendor_name == "Intel" or driver in {"i915", "xe"}:
                act = _read_int(card_path / "gt_act_freq_mhz")
                cur = _read_int(card_path / "gt_cur_freq_mhz")
                mx = _read_int(card_path / "gt_max_freq_mhz") or _read_int(card_path / "gt_RP0_freq_mhz")
                clock_mhz = float(act if (act is not None and act > 0) else (cur or 0))
                max_clock_mhz = float(mx) if mx is not None else None

                rc6_val = _read_int(card_path / "gt" / "gt0" / "rc6_residency_ms")
                if rc6_val is not None:
                    with self._lock:
                        prev = self._prev_rc6.get(card_name)
                        self._prev_rc6[card_name] = (now_ms, rc6_val)
                    if prev is not None:
                        dt_ms = now_ms - prev[0]
                        d_rc6 = max(0, rc6_val - prev[1])
                        if dt_ms > 50.0:
                            busy = 1.0 - (d_rc6 / dt_ms)
                            util_pct = round(max(0.0, min(100.0, busy * 100.0)), 1)
                elif clock_mhz and max_clock_mhz and act and act > 0:
                    util_pct = round(min(100.0, (act / max_clock_mhz) * 100.0), 1)
            elif vendor_name == "AMD" or driver == "amdgpu":
                busy_val = _read_int(dev_dir / "gpu_busy_percent")
                if busy_val is not None:
                    util_pct = float(max(0, min(100, busy_val)))
                vu = _read_int(dev_dir / "mem_info_vram_used")
                vt = _read_int(dev_dir / "mem_info_vram_total")
                if vu is not None and vt is not None and vt > 0:
                    vram_used_mb = round(vu / (1024.0**2), 1)
                    vram_total_mb = round(vt / (1024.0**2), 1)
                    mem_util_pct = round((vu / vt) * 100.0, 1)

            if temp_c is None:
                for tfile in sorted(dev_dir.glob("hwmon/hwmon*/temp1_input")):
                    mc = _read_int(tfile)
                    if mc is not None and mc > 0:
                        temp_c = round(mc / 1000.0, 1)
                        break

            gpus.append(
                {
                    "id": card_name,
                    "card": card_name,
                    "name": raw_name,
                    "vendor": vendor_name,
                    "kind": kind,
                    "pci_slot": pci_slot,
                    "pci_id": pci_id,
                    "driver": driver or "drm",
                    "driver_version": driver_ver,
                    "utilization_percent": round(util_pct, 1),
                    "mem_utilization_percent": mem_util_pct,
                    "vram_used_mb": vram_used_mb,
                    "vram_total_mb": vram_total_mb,
                    "temp_c": temp_c,
                    "power_w": power_w,
                    "power_limit_w": power_limit_w,
                    "clock_mhz": clock_mhz,
                    "max_clock_mhz": max_clock_mhz,
                    "mem_clock_mhz": mem_clock_mhz,
                    "pstate": pstate,
                    "displays": displays,
                }
            )

        # Include any GPU visible in lspci that didn't bind a DRM card node
        for slot, info in lspci.items():
            if slot in seen_slots:
                continue
            cls_desc = info.get("class_desc", "").lower()
            if not any(tag in cls_desc for tag in ("vga", "3d controller", "display controller")):
                continue
            bus_num = slot.split(":")[1] if slot.count(":") >= 2 else "00"
            gpus.append(
                {
                    "id": slot,
                    "card": slot,
                    "name": info.get("name", slot),
                    "vendor": "NVIDIA" if "nvidia" in info.get("name", "").lower() else ("Intel" if "intel" in info.get("name", "").lower() else "GPU"),
                    "kind": "Dedicated" if ("3d" in cls_desc or bus_num != "00") else "Integrated",
                    "pci_slot": slot,
                    "pci_id": info.get("pci_id", ""),
                    "driver": info.get("driver", "none"),
                    "driver_version": "",
                    "utilization_percent": 0.0,
                    "mem_utilization_percent": None,
                    "vram_used_mb": None,
                    "vram_total_mb": None,
                    "temp_c": None,
                    "power_w": None,
                    "power_limit_w": None,
                    "clock_mhz": None,
                    "max_clock_mhz": None,
                    "mem_clock_mhz": None,
                    "pstate": "",
                    "displays": [],
                }
            )

        # Sort Integrated first, then Dedicated (or vice-versa predictably by kind/slot)
        gpus.sort(key=lambda g: (0 if g["kind"] == "Integrated" else 1, g["pci_slot"]))
        return gpus

    def collect_network(self, include_details: bool = True) -> list[dict[str, Any]]:
        """Collect network adapters, hardware models, IPs, gateway, DNS, Wi-Fi link & live RX/TX KB/s."""
        net_dir = Path("/sys/class/net")
        if not net_dir.is_dir():
            return []

        lspci = self._get_lspci() if include_details else {}
        ip_bin = shutil.which("ip") if include_details else None
        iw_bin = shutil.which("iw") if include_details else None

        ip_addrs: dict[str, dict[str, list[str]]] = {}
        default_gw: dict[str, str] = {}
        dns_servers: list[str] = []

        if include_details and ip_bin:
            rc, out, _ = _run_cmd([ip_bin, "-j", "addr"], timeout=2.0)
            if rc == 0 and out.strip():
                try:
                    for item in json.loads(out):
                        ifname = str(item.get("ifname", ""))
                        v4: list[str] = []
                        v6: list[str] = []
                        for a in item.get("addr_info", []):
                            fam = a.get("family")
                            local = a.get("local")
                            plen = a.get("prefixlen")
                            if local and plen is not None:
                                cidr = f"{local}/{plen}"
                                if fam == "inet":
                                    v4.append(cidr)
                                elif fam == "inet6" and a.get("scope") != "link":
                                    v6.append(cidr)
                        ip_addrs[ifname] = {"ipv4": v4, "ipv6": v6}
                except Exception:
                    pass

            rc_r, out_r, _ = _run_cmd([ip_bin, "-j", "route", "show", "default"], timeout=2.0)
            if rc_r == 0 and out_r.strip():
                try:
                    for r in json.loads(out_r):
                        dev = str(r.get("dev", ""))
                        gw = str(r.get("gateway", ""))
                        if dev and gw:
                            default_gw[dev] = gw
                except Exception:
                    pass

        if include_details:
            try:
                with open("/etc/resolv.conf", "r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        s = line.strip()
                        if s.startswith("nameserver "):
                            dns_servers.append(s.split()[1])
            except OSError:
                pass

        now = time.monotonic()
        interfaces: list[dict[str, Any]] = []
        for iface_path in sorted(net_dir.iterdir()):
            ifname = iface_path.name
            if ifname == "lo":
                continue

            operstate = _read_text(iface_path / "operstate") or "unknown"
            mac = _read_text(iface_path / "address") or "—"
            mtu = _read_int(iface_path / "mtu") or 0
            carrier = (_read_int(iface_path / "carrier") or 0) == 1
            speed = _read_int(iface_path / "speed")
            duplex = _read_text(iface_path / "duplex")
            is_wireless = (iface_path / "wireless").is_dir()
            kind = "Wi-Fi" if is_wireless else ("Virtual" if not (iface_path / "device").exists() else "Ethernet")

            rx_bytes = _read_int(iface_path / "statistics" / "rx_bytes") or 0
            tx_bytes = _read_int(iface_path / "statistics" / "tx_bytes") or 0
            rx_kbps = 0.0
            tx_kbps = 0.0
            with self._lock:
                prev = self._prev_net.get(ifname)
                self._prev_net[ifname] = (now, rx_bytes, tx_bytes)
            if prev is not None:
                dt = now - prev[0]
                if dt > 0.05:
                    rx_kbps = round(max(0, rx_bytes - prev[1]) / 1024.0 / dt, 1)
                    tx_kbps = round(max(0, tx_bytes - prev[2]) / 1024.0 / dt, 1)

            hw_name = ifname
            driver = ""
            if include_details:
                drv_link = iface_path / "device" / "driver"
                if drv_link.is_symlink():
                    driver = os.path.basename(os.path.realpath(drv_link))
                dev_link = iface_path / "device"
                if dev_link.is_symlink():
                    pci_slot = os.path.basename(os.path.realpath(dev_link)).lower()
                    if pci_slot in lspci:
                        hw_name = lspci[pci_slot].get("name", hw_name)
                        driver = driver or lspci[pci_slot].get("driver", "")

            wifi_ssid = ""
            wifi_signal_dbm: int | None = None
            wifi_freq_mhz: int | None = None
            wifi_bitrate = ""
            if include_details and is_wireless and iw_bin and operstate == "up":
                rc_w, out_w, _ = _run_cmd([iw_bin, "dev", ifname, "link"], timeout=1.5)
                if rc_w == 0 and "Connected to" in out_w:
                    for wline in out_w.splitlines():
                        ws = wline.strip()
                        if ws.startswith("SSID:"):
                            wifi_ssid = ws.split(":", 1)[1].strip()
                        elif ws.startswith("signal:"):
                            m = re.search(r"(-?\d+)", ws)
                            if m:
                                wifi_signal_dbm = int(m.group(1))
                        elif ws.startswith("freq:"):
                            m = re.search(r"(\d+)", ws)
                            if m:
                                wifi_freq_mhz = int(m.group(1))
                        elif ws.startswith("tx bitrate:"):
                            wifi_bitrate = ws.split(":", 1)[1].strip()

            link_desc = "Disconnected"
            if is_wireless and operstate == "up":
                parts = []
                if wifi_ssid:
                    parts.append(f"SSID: {wifi_ssid}")
                if wifi_signal_dbm is not None:
                    parts.append(f"{wifi_signal_dbm} dBm")
                if wifi_freq_mhz is not None:
                    parts.append(f"{wifi_freq_mhz} MHz")
                if wifi_bitrate:
                    parts.append(wifi_bitrate.split()[0] + " MBit/s")
                link_desc = " · ".join(parts) if parts else "Wi-Fi Up"
            elif operstate == "up":
                spd_txt = f"{speed} Mbps" if (speed is not None and speed > 0) else "Link Up"
                dup_txt = f" {duplex}" if duplex and duplex != "unknown" else ""
                link_desc = f"{spd_txt}{dup_txt}".strip()
            elif not carrier:
                link_desc = "No Carrier"

            addrs = ip_addrs.get(ifname, {"ipv4": [], "ipv6": []})
            interfaces.append(
                {
                    "interface": ifname,
                    "hardware": hw_name,
                    "driver": driver or "—",
                    "kind": kind,
                    "operstate": operstate.upper(),
                    "carrier": carrier,
                    "mac": mac,
                    "mtu": mtu,
                    "speed_mbps": speed if (speed is not None and speed > 0) else None,
                    "duplex": duplex,
                    "ipv4": addrs["ipv4"],
                    "ipv6": addrs["ipv6"],
                    "gateway": default_gw.get(ifname, "—"),
                    "dns": dns_servers,
                    "wifi_ssid": wifi_ssid,
                    "wifi_signal_dbm": wifi_signal_dbm,
                    "wifi_freq_mhz": wifi_freq_mhz,
                    "link_summary": link_desc,
                    "rx_kbps": rx_kbps,
                    "tx_kbps": tx_kbps,
                    "rx_total_mb": round(rx_bytes / (1024.0**2), 2),
                    "tx_total_mb": round(tx_bytes / (1024.0**2), 2),
                }
            )
        return interfaces

    def sample_live_metrics(self) -> dict[str, Any]:
        """Lightweight 1 Hz GPU & Network live counters called inside ingest_telemetry."""
        gpus = self.collect_gpus()
        nets = self.collect_network(include_details=False)
        gpu_max = max((float(g.get("utilization_percent", 0.0)) for g in gpus), default=0.0)
        rx_total = round(sum(float(n.get("rx_kbps", 0.0)) for n in nets), 1)
        tx_total = round(sum(float(n.get("tx_kbps", 0.0)) for n in nets), 1)
        return {
            "gpu_max_percent": round(gpu_max, 1),
            "gpus": gpus,
            "net_rx_kbps": rx_total,
            "net_tx_kbps": tx_total,
            "net_interfaces": [
                {
                    "interface": n["interface"],
                    "operstate": n["operstate"],
                    "rx_kbps": n["rx_kbps"],
                    "tx_kbps": n["tx_kbps"],
                    "rx_total_mb": n["rx_total_mb"],
                    "tx_total_mb": n["tx_total_mb"],
                }
                for n in nets
            ],
        }

    def collect_thermal_sensors(
        self,
        disks: list[dict[str, Any]] | None = None,
        gpus: list[dict[str, Any]] | None = None,
    ) -> list[dict[str, Any]]:
        """Collect live hardware temperatures across CPU package, GPUs, and NVMe/SATA drives."""
        sensors: list[dict[str, Any]] = []

        # 1. CPU package temperature via hwmon or thermal_zone
        cpu_temp: float | None = None
        hwmon_root = Path("/sys/class/hwmon")
        if hwmon_root.is_dir():
            for hdir in sorted(hwmon_root.glob("hwmon*")):
                drv = _read_text(hdir / "name").lower()
                if drv not in {"coretemp", "k10temp", "zenpower", "cpu_thermal", "acpitz"}:
                    continue
                for tinp in sorted(hdir.glob("temp*_input")):
                    milli = _read_int(tinp)
                    if milli is None or milli <= 0:
                        continue
                    deg = round(milli / 1000.0, 1)
                    lbl_path = tinp.with_name(tinp.name.replace("_input", "_label"))
                    lbl = _read_text(lbl_path).lower()
                    if any(tag in lbl for tag in ("package", "tctl", "tdie")) or cpu_temp is None:
                        cpu_temp = deg
                        if any(tag in lbl for tag in ("package", "tctl", "tdie")):
                            break
                if cpu_temp is not None and drv in {"coretemp", "k10temp", "zenpower"}:
                    break

        if cpu_temp is None:
            tz_root = Path("/sys/class/thermal")
            if tz_root.is_dir():
                for zdir in sorted(tz_root.glob("thermal_zone*")):
                    ztype = _read_text(zdir / "type").lower()
                    if any(k in ztype for k in ("x86_pkg_temp", "cpu", "acpitz")):
                        milli = _read_int(zdir / "temp")
                        if milli and milli > 0:
                            cpu_temp = round(milli / 1000.0, 1)
                            if "pkg" in ztype or "cpu" in ztype:
                                break

        if self._cpu_model_cache is None:
            model_txt = "CPU Package"
            try:
                with open("/proc/cpuinfo", "r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        if line.startswith("model name"):
                            m_txt = line.split(":", 1)[1].strip().split("@")[0].strip()
                            model_txt = m_txt.replace("(R)", "").replace("(TM)", "").strip() + " Package"
                            break
            except OSError:
                pass
            self._cpu_model_cache = model_txt
        if cpu_temp is not None:
            sensors.append({"label": self._cpu_model_cache, "category": "cpu", "temp_c": cpu_temp, "max_c": 100.0})

        # 2. GPU temperatures (fixes temp_c vs temperature_c key & reuses live cache if passed)
        gpu_list = gpus if gpus is not None else self.collect_gpus()
        for g in gpu_list:
            t = g.get("temp_c")
            if t is None:
                t = g.get("temperature_c")
            if isinstance(t, (int, float)):
                sensors.append(
                    {
                        "label": str(g.get("name") or g.get("card") or "GPU"),
                        "category": "gpu",
                        "temp_c": round(float(t), 1),
                        "max_c": 95.0,
                    }
                )

        # 3. Physical Disk temperatures directly via sysfs hwmon (0 subprocesses -> sub-millisecond)
        if disks is not None:
            for d in disks:
                t = d.get("temp_c")
                if isinstance(t, (int, float)):
                    d_label = f"{str(d.get('name', '')).upper()} {str(d.get('model', '')).strip()}".strip()
                    sensors.append(
                        {
                            "label": d_label or str(d.get("path", "Disk")),
                            "category": "disk",
                            "temp_c": round(float(t), 1),
                            "max_c": 80.0,
                        }
                    )
        else:
            sys_block = Path("/sys/block")
            if sys_block.is_dir():
                for bpath in sorted(sys_block.iterdir()):
                    dev_name = bpath.name
                    if dev_name.startswith(_EXCLUDED_BLOCK_PREFIXES):
                        continue
                    hwmon_root = bpath / "device"
                    if not hwmon_root.is_dir():
                        continue
                    disk_temp: float | None = None
                    for tfile in sorted(hwmon_root.glob("hwmon*/temp*_input")):
                        mc = _read_int(tfile)
                        if mc is not None and mc > 0:
                            disk_temp = round(mc / 1000.0, 1)
                            break
                    if disk_temp is not None:
                        model_s = _read_text(hwmon_root / "model")
                        d_label = f"{dev_name.upper()} {model_s}".strip()
                        sensors.append(
                            {
                                "label": d_label,
                                "category": "disk",
                                "temp_c": disk_temp,
                                "max_c": 80.0,
                            }
                        )

        return sensors

    @staticmethod
    def read_host_disk_io_bytes() -> dict[str, int]:
        """Read cumulative bytes read and written across whole physical block devices from /proc/diskstats."""
        read_sectors = 0
        write_sectors = 0
        try:
            with open("/proc/diskstats", "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) < 10:
                        continue
                    dev = parts[2]
                    if not _WHOLE_DISK_RE.match(dev):
                        continue
                    read_sectors += int(parts[5])
                    write_sectors += int(parts[9])
        except (OSError, ValueError):
            pass
        r_bytes = read_sectors * 512
        w_bytes = write_sectors * 512
        return {"read_bytes": r_bytes, "write_bytes": w_bytes, "total_bytes": r_bytes + w_bytes}

    def collect_full_inventory(self) -> dict[str, Any]:
        """Return full hardware inventory for Dashboard sections."""
        return {
            "disks": self.collect_disks(),
            "memory": self.collect_memory_slots(),
            "gpus": self.collect_gpus(),
            "network": self.collect_network(include_details=True),
            "has_deep_cache": self.deep_cache_path.is_file() or self.system_cache_path.is_file(),
            "pkexec_available": _resolve_trusted_bin("pkexec") is not None,
            "collected_epoch_ms": int(time.time() * 1000),
        }

    def run_deep_hardware_scan(self) -> dict[str, Any]:
        """Invoke priv_hw_probe.py via pkexec (shell=False) to collect DIMM slots & NVMe SMART health."""
        pkexec_bin = _resolve_trusted_bin("pkexec")
        py_bin = _resolve_trusted_bin("python3") or "/usr/bin/python3"
        probe_script = str((Path(__file__).resolve().parent / "priv_hw_probe.py").resolve())
        if not pkexec_bin:
            raise ValueError("pkexec is not installed on this system; cannot request sudo privilege.")
        if not os.path.isfile(probe_script):
            raise FileNotFoundError(f"Privileged hardware probe missing: {probe_script}")

        res = subprocess.run(
            [pkexec_bin, py_bin, probe_script],
            shell=False,
            capture_output=True,
            text=True,
            timeout=45.0,
        )
        if res.returncode != 0:
            if res.returncode in {126, 127}:
                raise ValueError("Sudo authentication was cancelled or dismissed.")
            err_msg = (res.stderr or res.stdout or "Privileged hardware scan failed.").strip()
            raise ValueError(err_msg)

        parsed = json.loads(res.stdout)
        if not isinstance(parsed, dict):
            raise ValueError("Malformed output from privileged hardware probe.")
        self._save_deep_cache(parsed)
        return self.collect_full_inventory()

    @staticmethod
    def kill_process(
        pid: int,
        sig_name: str = "SIGTERM",
        use_sudo: bool = False,
        protected_pids: set[int] | None = None,
    ) -> dict[str, Any]:
        """Validate target PID & signal and terminate directly or via pkexec kill (shell=False)."""
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
            raise ValueError("Refusing invalid or system-critical PID (must be integer > 1).")
        if protected_pids and pid in protected_pids:
            raise ValueError(f"Refusing to terminate SentinelOS protected PID {pid}.")

        norm_sig = str(sig_name or "SIGTERM").strip().upper()
        if norm_sig not in ALLOWED_SIGNALS:
            raise ValueError("Unsupported signal. Allowed values: SIGTERM, SIGKILL, SIGCHLD.")

        sig_num, short_sig = ALLOWED_SIGNALS[norm_sig]

        if not use_sudo:
            try:
                os.kill(pid, sig_num)
                return {"killed": True, "pid": pid, "signal": norm_sig, "sudo_used": False}
            except ProcessLookupError:
                return {"killed": False, "pid": pid, "signal": norm_sig, "error": f"Process PID {pid} no longer exists."}
            except PermissionError:
                return {
                    "killed": False,
                    "pid": pid,
                    "signal": norm_sig,
                    "requires_sudo": True,
                    "error": f"Permission denied sending {norm_sig} to PID {pid}. Retry with Sudo Privilege.",
                }

        pkexec_bin = _resolve_trusted_bin("pkexec")
        kill_bin = _resolve_trusted_bin("kill") or "/usr/bin/kill"
        if not pkexec_bin:
            raise ValueError("pkexec is not installed on this system; cannot elevate with sudo privilege.")

        res = subprocess.run(
            [pkexec_bin, kill_bin, f"-{short_sig}", str(pid)],
            shell=False,
            capture_output=True,
            text=True,
            timeout=45.0,
        )
        if res.returncode == 0:
            return {"killed": True, "pid": pid, "signal": norm_sig, "sudo_used": True}
        if res.returncode in {126, 127}:
            return {
                "killed": False,
                "pid": pid,
                "signal": norm_sig,
                "sudo_used": True,
                "error": "Sudo authentication was cancelled.",
            }
        err_msg = (res.stderr or res.stdout or f"kill -{short_sig} {pid} failed (exit {res.returncode})").strip()
        return {"killed": False, "pid": pid, "signal": norm_sig, "sudo_used": True, "error": err_msg}
