"""Unit tests for Linux hardware inventory, DIMM slot parsers, and safe process kill."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src" / "python"))

from sentinel_engine import priv_hw_probe  # noqa: E402
from sentinel_engine.database import SentinelDatabase  # noqa: E402
from sentinel_engine.hardware_probe import HardwareProbe, parse_udev_memory  # noqa: E402
from sentinel_engine.priv_hw_probe import parse_dmidecode_memory  # noqa: E402


SAMPLE_DMIDECODE = """
Handle 0x0041, DMI type 17, 92 bytes
Memory Device
\tArray Handle: 0x0040
\tTotal Width: 64 bits
\tData Width: 64 bits
\tSize: 16 GB
\tForm Factor: SODIMM
\tLocator: DIMM A
\tBank Locator: BANK 0
\tType: DDR4
\tType Detail: Synchronous
\tSpeed: 3200 MT/s
\tManufacturer: SK Hynix
\tSerial Number: 1A2B3C4D
\tPart Number: HMAA2GS6CJR8N-XN
\tConfigured Memory Speed: 3200 MT/s

Handle 0x0042, DMI type 17, 92 bytes
Memory Device
\tArray Handle: 0x0040
\tSize: 16 GB
\tForm Factor: SODIMM
\tLocator: DIMM B
\tBank Locator: BANK 1
\tType: DDR4
\tSpeed: 3200 MT/s
\tManufacturer: Crucial Technology
\tSerial Number: 5E6F7A8B
\tPart Number: CT16G4SFRA32A
\tConfigured Memory Speed: 3200 MT/s
"""


class HardwareProbeTests(unittest.TestCase):
    def test_dmidecode_and_udev_two_slot_ram_parsers(self) -> None:
        slots = parse_dmidecode_memory(SAMPLE_DMIDECODE)
        self.assertEqual(len(slots), 2)
        self.assertTrue(all(s["populated"] and s["size_gb"] == 16.0 for s in slots))
        self.assertEqual(slots[0]["slot"], "DIMM A")
        self.assertEqual(slots[1]["slot"], "DIMM B")
        self.assertEqual(slots[0]["type"], "DDR4")
        self.assertEqual(slots[0]["speed_mts"], "3200 MT/s")

        udev_slots = parse_udev_memory(
            {
                "MEMORY_DEVICE_NUM_DEVICES": "2",
                "MEMORY_DEVICE_0_PRESENT": "1",
                "MEMORY_DEVICE_0_SIZE": str(16 * 1024**3),
                "MEMORY_DEVICE_0_LOCATOR": "DIMM A",
                "MEMORY_DEVICE_0_TYPE": "DDR4",
                "MEMORY_DEVICE_0_SPEED_MTS": "3200",
                "MEMORY_DEVICE_1_PRESENT": "1",
                "MEMORY_DEVICE_1_SIZE": str(16 * 1024**3),
                "MEMORY_DEVICE_1_LOCATOR": "DIMM B",
                "MEMORY_DEVICE_1_TYPE": "DDR4",
                "MEMORY_DEVICE_1_SPEED_MTS": "3200",
            }
        )
        self.assertEqual(len(udev_slots), 2)
        self.assertEqual(udev_slots[0]["size_gb"], 16.0)
        self.assertEqual(udev_slots[1]["size_gb"], 16.0)

    def test_live_disks_gpus_and_network_collection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel_hw_test_") as tmp:
            probe = HardwareProbe(Path(tmp))
            disks = probe.collect_disks()
            self.assertGreaterEqual(len(disks), 1)
            for d in disks:
                self.assertTrue(d["name"])
                self.assertIn("serial", d)
                self.assertIn("health_status", d)
                self.assertIsInstance(d["partitions"], list)

            gpus = probe.collect_gpus()
            # Virtual machines, containers and CI runners may have no GPU at all.
            if any(Path("/sys/class/drm").glob("card[0-9]/device")):
                self.assertGreaterEqual(len(gpus), 1)
            for g in gpus:
                self.assertIn(g["kind"], {"Integrated", "Dedicated"})
                self.assertIn("utilization_percent", g)

            nets = probe.collect_network(include_details=True)
            self.assertGreaterEqual(len(nets), 1)
            for n in nets:
                self.assertTrue(n["interface"])
                self.assertIn("operstate", n)
                self.assertIn("mac", n)

            live = probe.sample_live_metrics()
            self.assertIn("gpu_max_percent", live)
            self.assertIn("net_rx_kbps", live)
            self.assertIn("net_tx_kbps", live)

    def test_safe_process_kill_validation_and_termination(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel_kill_test_") as tmp:
            probe = HardwareProbe(Path(tmp))
            for bad_pid in (0, 1, -5, True):
                with self.assertRaises(ValueError):
                    probe.kill_process(bad_pid, "SIGTERM", False)  # type: ignore[arg-type]

            with self.assertRaises(ValueError):
                probe.kill_process(999999, "KILL; id", False)

            with self.assertRaises(ValueError):
                probe.kill_process(12345, "SIGTERM", False, protected_pids={12345})

            child = subprocess.Popen(["sleep", "30"])
            try:
                res = probe.kill_process(child.pid, "SIGTERM", False)
                self.assertTrue(res["killed"])
                rc = child.wait(timeout=5)
                self.assertNotEqual(rc, 0)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=2)

    def test_system_cache_and_priv_probe_output(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel_syscache_") as tmp:
            sys_cache = Path(tmp) / "system_hw_cache.json"
            rc = priv_hw_probe.main(["--output", str(sys_cache)])
            self.assertEqual(rc, 0)
            self.assertTrue(sys_cache.is_file())

            # Inject deterministic 2x16 GB DIMM slots & NVMe SMART into system cache to verify zero-sudo pickup
            fake_payload = {
                "collected_epoch_ms": 1700000000000,
                "memory_slots": parse_dmidecode_memory(SAMPLE_DMIDECODE),
                "disk_smart": {
                    "nvme0": {
                        "device": "nvme0",
                        "smart_passed": True,
                        "health_percent": 99,
                        "power_on_hours": 123,
                    }
                },
            }
            sys_cache.write_text(json.dumps(fake_payload), encoding="utf-8")

            data_dir = Path(tmp) / "user_data"
            probe = HardwareProbe(data_dir, system_cache_path=sys_cache)
            inv = probe.collect_full_inventory()
            self.assertTrue(inv["has_deep_cache"])
            mem = inv["memory"]
            self.assertEqual(mem["slot_count"], 2)
            self.assertEqual(mem["populated_slots"], 2)
            if mem["source"] == "system-cache":
                self.assertFalse(mem["deep_scan_recommended"])

    def test_analytics_rollups_alert_breakdown_and_thermals(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel_ana_test_") as tmp:
            db = SentinelDatabase(Path(tmp) / "sentinel.db")
            try:
                for cpu, ram, gpu in ((12.5, 42.0, 4.0), (24.5, 44.0, 10.0), (18.0, 43.0, 6.0)):
                    db.insert_metric(
                        total_cpu_percent=cpu,
                        mem_used_percent=ram,
                        mem_used_kb=13_500_000,
                        mem_total_kb=32_000_000,
                        process_count=220,
                        zombie_count=0,
                        gpu_usage_percent=gpu,
                        disk_read_kbps=120.0,
                        disk_write_kbps=80.0,
                    )
                for wk in ("24h", "7d", "30d"):
                    summary = db.get_analytics_summary(wk)
                    self.assertEqual(summary["window"], wk)
                    self.assertAlmostEqual(summary["avg_cpu_percent"], 18.3, places=1)
                    self.assertGreaterEqual(summary["peak_cpu_percent"], 24.5)
                    self.assertGreater(len(summary["trend"]), 0)

                db.insert_alert("RULE-PROC-CPU-001", "MEDIUM", "RESOURCE", "pid:1", "high cpu", {})
                db.insert_alert("RULE-ZOMBIE-001", "HIGH", "PROCESS", "pid:2", "zombie", {})
                bd = db.get_alert_breakdown()
                self.assertEqual(bd["total_open"], 2)
                self.assertEqual(bd["severity_counts"]["HIGH"], 1)
                self.assertEqual(bd["severity_counts"]["MEDIUM"], 1)
                self.assertEqual(len(bd["rules"]), 2)
            finally:
                db.close()

            probe = HardwareProbe(Path(tmp))
            io_stats = probe.read_host_disk_io_bytes()
            self.assertIn("total_bytes", io_stats)
            self.assertGreaterEqual(io_stats["total_bytes"], 0)
            t0 = __import__("time").monotonic()
            thermals = probe.collect_thermal_sensors(
                gpus=[{"name": "Fake GPU", "temp_c": 41.0}],
            )
            elapsed_ms = (__import__("time").monotonic() - t0) * 1000.0
            self.assertIsInstance(thermals, list)
            self.assertTrue(any(s.get("category") == "gpu" and s.get("temp_c") == 41.0 for s in thermals))
            self.assertLess(elapsed_ms, 250.0, f"Expected sub-250ms thermal collection, took {elapsed_ms:.1f}ms")

    def test_process_catalog_classification_and_icons(self) -> None:
        import os

        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication
        from sentinel_engine.ui.app_icons import ProcessCatalog

        _app = QApplication.instance() or QApplication(["sentinel-proc-catalog-test"])
        cat = ProcessCatalog()
        uid = os.getuid()
        sample_procs = [
            {"pid": 2, "ppid": 0, "uid": 0, "name": "kthreadd", "cmdline": "", "exe_path": ""},
            {"pid": 900, "ppid": 1, "uid": uid, "name": "dbus-daemon", "cmdline": "/usr/bin/dbus-daemon", "exe_path": "/usr/bin/dbus-daemon"},
            {"pid": 956, "ppid": 900, "uid": uid, "name": "nautilus", "cmdline": "/usr/bin/nautilus", "exe_path": "/usr/bin/nautilus"},
            {"pid": 1023, "ppid": 900, "uid": uid, "name": "python3", "cmdline": "python3 -m sentinel_engine.desktop_app", "exe_path": "/usr/bin/python3"},
            {"pid": 1024, "ppid": 900, "uid": uid, "name": "SentinelOS.Server", "cmdline": "/opt/sentinel-os-lite/server/SentinelOS.Server", "exe_path": "/opt/sentinel-os-lite/server/SentinelOS.Server"},
        ]
        cats = {}
        for p in sample_procs:
            c, disp, ic = cat.classify_and_describe(p, uid)
            self.assertIn(c, {"applications", "system"})
            self.assertTrue(bool(disp))
            self.assertFalse(ic.isNull())
            cats[p["pid"]] = (c, disp)
        self.assertEqual(cats[2][0], "system")
        self.assertEqual(cats[900][0], "system")
        # Nautilus is only recognised as "Files" where its desktop entry is installed.
        if Path("/usr/share/applications/org.gnome.Nautilus.desktop").is_file():
            self.assertEqual(cats[956], ("applications", "Files"))
        self.assertEqual(cats[1023], ("applications", "SentinelOS Lite"))
        self.assertEqual(cats[1024][0], "system")

    def test_priv_hw_probe_path_and_binary_validation(self) -> None:
        from sentinel_engine import priv_hw_probe

        with self.assertRaises(ValueError):
            priv_hw_probe._validate_output_path(Path("/etc/passwd"))
        with self.assertRaises(ValueError):
            priv_hw_probe._validate_output_path(Path("/usr/local/bin/evil"))
        self.assertIsNone(priv_hw_probe._resolve_trusted_bin("../bin/sh"))
        self.assertIsNone(priv_hw_probe._resolve_trusted_bin("/bin/sh"))

    @unittest.skipUnless(priv_hw_probe._resolve_trusted_bin("pkexec"), "pkexec is not installed")
    def test_elevated_binaries_ignore_path(self) -> None:
        """Binaries run as root through pkexec must never be resolved from $PATH."""
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("pkexec", "kill"):
                fake = Path(tmp) / name
                fake.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                fake.chmod(0o755)
            done = subprocess.CompletedProcess([], 0, stdout="", stderr="")
            with mock.patch.dict(os.environ, {"PATH": tmp}), mock.patch(
                "sentinel_engine.hardware_probe.subprocess.run", return_value=done
            ) as run:
                HardwareProbe.kill_process(999999, "SIGTERM", use_sudo=True)
            for binary in run.call_args.args[0][:2]:
                self.assertIn(str(Path(binary).parent), priv_hw_probe.TRUSTED_BIN_DIRS)


if __name__ == "__main__":
    unittest.main()
