"""Read-only privileged hardware probe executed via pkexec for RAM DIMM slots & disk SMART telemetry."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

DISK_NAME_RE = re.compile(r"^(?:nvme\d+|sd[a-z]+)$")
TRUSTED_BIN_DIRS = ("/usr/sbin", "/sbin", "/usr/bin", "/bin")
FORBIDDEN_OUTPUT_ROOTS = ("/etc", "/usr", "/bin", "/sbin", "/boot", "/proc", "/sys", "/dev", "/root")


def _resolve_trusted_bin(name: str) -> str | None:
    """Resolve binary strictly from trusted system directories (never untrusted $PATH)."""
    if not name or "/" in name or "\\" in name or ".." in name:
        return None
    for d in TRUSTED_BIN_DIRS:
        candidate = os.path.join(d, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def _validate_output_path(out_path: Path) -> Path:
    """Fail-closed validation preventing symlink or system-directory overwrites."""
    if out_path.is_symlink():
        raise ValueError(f"Refusing symlink output path: {out_path}")
    resolved_parent = out_path.parent.resolve()
    resolved_str = str(resolved_parent / out_path.name)
    for root in FORBIDDEN_OUTPUT_ROOTS:
        if resolved_str == root or resolved_str.startswith(root + "/"):
            raise ValueError(f"Refusing privileged output inside system directory: {resolved_str}")
    return resolved_parent / out_path.name


def parse_dmidecode_memory(text: str) -> list[dict[str, Any]]:
    """Parse `dmidecode -t memory` Memory Device blocks into structured DIMM slot records."""
    slots: list[dict[str, Any]] = []
    current: dict[str, str] | None = None

    def flush() -> None:
        if current is None:
            return
        locator = current.get("Locator", "").strip()
        bank = current.get("Bank Locator", "").strip()
        size_raw = current.get("Size", "").strip()
        size_lower = size_raw.lower()
        populated = bool(size_raw) and not size_lower.startswith("no module") and not size_lower.startswith("not installed")

        size_gb = 0.0
        if populated:
            m = re.match(r"^(\d+(?:\.\d+)?)\s*(GB|MB|KB|TB)", size_raw, re.IGNORECASE)
            if m:
                val = float(m.group(1))
                unit = m.group(2).upper()
                if unit == "TB":
                    size_gb = round(val * 1024.0, 2)
                elif unit == "GB":
                    size_gb = round(val, 2)
                elif unit == "MB":
                    size_gb = round(val / 1024.0, 2)
                elif unit == "KB":
                    size_gb = round(val / (1024.0 * 1024.0), 4)

        def clean_val(v: str) -> str:
            s = v.strip()
            if s in {"", "Unknown", "Not Specified", "None", "NO DIMM", "N/A", "[Empty]"}:
                return ""
            return s

        slots.append(
            {
                "slot": locator or bank or f"Slot {len(slots) + 1}",
                "bank_locator": bank,
                "populated": populated,
                "size_gb": size_gb,
                "size_label": f"{size_gb:g} GB" if populated and size_gb > 0 else (size_raw or "Empty"),
                "type": clean_val(current.get("Type", "")) or ("DDR" if populated else "—"),
                "type_detail": clean_val(current.get("Type Detail", "")),
                "speed_mts": clean_val(current.get("Speed", "")),
                "configured_speed_mts": clean_val(current.get("Configured Memory Speed", "")),
                "form_factor": clean_val(current.get("Form Factor", "")),
                "manufacturer": clean_val(current.get("Manufacturer", "")),
                "part_number": clean_val(current.get("Part Number", "")),
                "serial_number": clean_val(current.get("Serial Number", "")),
            }
        )

    for line in text.splitlines():
        if line.startswith("Memory Device") and ":" not in line:
            flush()
            current = {}
            continue
        if current is not None and line.startswith("Handle "):
            flush()
            current = None
            continue
        if current is not None and ":" in line:
            key, val = line.split(":", 1)
            current[key.strip()] = val.strip()
    flush()
    return slots


def _run_cmd(args: list[str], timeout: float = 6.0) -> tuple[int, str]:
    try:
        res = subprocess.run(args, shell=False, capture_output=True, text=True, timeout=timeout)
        return res.returncode, res.stdout
    except Exception:
        return 1, ""


def _collect_memory_slots() -> list[dict[str, Any]]:
    dmidecode_bin = _resolve_trusted_bin("dmidecode")
    if not dmidecode_bin:
        return []
    rc, out = _run_cmd([dmidecode_bin, "-t", "memory"])
    if rc != 0 or not out:
        return []
    return parse_dmidecode_memory(out)


def _list_block_controllers() -> list[str]:
    names: list[str] = []
    if os.path.isdir("/sys/class/nvme"):
        for entry in sorted(os.listdir("/sys/class/nvme")):
            if DISK_NAME_RE.match(entry):
                names.append(entry)
    if os.path.isdir("/sys/block"):
        for entry in sorted(os.listdir("/sys/block")):
            if re.match(r"^sd[a-z]+$", entry) and DISK_NAME_RE.match(entry):
                names.append(entry)
    return names


def _collect_disk_smart() -> dict[str, dict[str, Any]]:
    nvme_bin = _resolve_trusted_bin("nvme")
    smartctl_bin = _resolve_trusted_bin("smartctl")
    smart_map: dict[str, dict[str, Any]] = {}

    for dev in _list_block_controllers():
        if not DISK_NAME_RE.match(dev):
            continue
        dev_path = f"/dev/{dev}"
        info: dict[str, Any] = {}

        if dev.startswith("nvme") and nvme_bin:
            rc, out = _run_cmd([nvme_bin, "smart-log", "-o", "json", dev_path])
            if rc == 0 and out.strip():
                try:
                    data = json.loads(out)
                    temp_k = data.get("temperature")
                    temp_c = None
                    if isinstance(temp_k, (int, float)):
                        temp_c = round(temp_k - 273.15, 1) if temp_k > 150 else float(temp_k)
                    pct_used = data.get("percent_used", data.get("percentage_used"))
                    health_pct = max(0, min(100, 100 - int(pct_used))) if isinstance(pct_used, (int, float)) else 100
                    crit = int(data.get("critical_warning", 0) or 0)
                    media_err = int(data.get("media_errors", 0) or 0)
                    written_units = data.get("data_units_written", 0) or 0
                    read_units = data.get("data_units_read", 0) or 0
                    info = {
                        "device": dev,
                        "smart_passed": (crit == 0 and media_err == 0 and health_pct > 10),
                        "temperature_c": temp_c,
                        "percentage_used": int(pct_used) if isinstance(pct_used, (int, float)) else 0,
                        "health_percent": health_pct,
                        "available_spare_pct": int(data.get("avail_spare", 100) or 100),
                        "power_on_hours": int(data.get("power_on_hours", 0) or 0),
                        "power_cycles": int(data.get("power_cycles", 0) or 0),
                        "media_errors": media_err,
                        "critical_warning": crit,
                        "data_written_tb": round((float(written_units) * 512000.0) / (1000.0**4), 2),
                        "data_read_tb": round((float(read_units) * 512000.0) / (1000.0**4), 2),
                        "source": "nvme-cli",
                    }
                except Exception:
                    info = {}

        if not info and smartctl_bin:
            rc, out = _run_cmd([smartctl_bin, "-j", "-H", "-A", dev_path])
            if out.strip():
                try:
                    data = json.loads(out)
                    passed = bool((data.get("smart_status") or {}).get("passed", True))
                    nvme_log = data.get("nvme_smart_health_information_log") or {}
                    temp_c = (data.get("temperature") or {}).get("current") or nvme_log.get("temperature")
                    pct_used = nvme_log.get("percentage_used")
                    health_pct = (
                        max(0, min(100, 100 - int(pct_used)))
                        if isinstance(pct_used, (int, float))
                        else (100 if passed else 0)
                    )
                    poh = (data.get("power_on_time") or {}).get("hours") or nvme_log.get("power_on_hours")
                    info = {
                        "device": dev,
                        "smart_passed": passed,
                        "temperature_c": float(temp_c) if isinstance(temp_c, (int, float)) else None,
                        "percentage_used": int(pct_used) if isinstance(pct_used, (int, float)) else None,
                        "health_percent": health_pct,
                        "available_spare_pct": nvme_log.get("available_spare"),
                        "power_on_hours": int(poh) if isinstance(poh, (int, float)) else None,
                        "power_cycles": data.get("power_cycle_count") or nvme_log.get("power_cycles"),
                        "media_errors": int(nvme_log.get("media_errors", 0) or 0),
                        "critical_warning": int(nvme_log.get("critical_warning", 0) or 0),
                        "data_written_tb": None,
                        "data_read_tb": None,
                        "source": "smartctl",
                    }
                except Exception:
                    info = {}

        if info:
            smart_map[dev] = info

    return smart_map


def _write_atomic(out_path: Path, payload: dict[str, Any]) -> None:
    safe_path = _validate_output_path(out_path)
    safe_path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, indent=2)
    fd, tmp_name = tempfile.mkstemp(prefix=".hwcache.", dir=str(safe_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(raw)
        is_system_cache = str(safe_path.resolve()).startswith("/var/lib/sentinel-os-lite/")
        os.chmod(tmp_name, 0o644 if is_system_cache else 0o600)
        os.replace(tmp_name, safe_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Privileged read-only hardware & SMART probe")
    parser.add_argument("--output", default=None, help="Optional file path to write JSON cache atomically")
    args = parser.parse_args(argv)

    payload = {
        "collected_epoch_ms": int(time.time() * 1000),
        "memory_slots": _collect_memory_slots(),
        "disk_smart": _collect_disk_smart(),
    }
    if args.output:
        _write_atomic(Path(args.output), payload)
    else:
        sys.stdout.write(json.dumps(payload))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
