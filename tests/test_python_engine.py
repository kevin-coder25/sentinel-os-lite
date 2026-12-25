"""Unit and integration tests for SentinelOS Lite Python Detection & IPC Engine."""

from __future__ import annotations

import os
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src" / "python"))

from sentinel_engine.config import load_config, sanitize_log_text, validate_monitored_path
from sentinel_engine.database import SentinelDatabase
from sentinel_engine.detection_engine import DetectionEngine
from sentinel_engine.exporter import export_alerts_csv, sanitize_csv_cell
from sentinel_engine.ipc_server import SentinelIpcServer, read_frame, write_frame
from sentinel_engine.lab_scenarios import run_scenario
from sentinel_engine.native_bridge import NativeSentinelBridge


class TestPythonEngine(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="sentinel_py_test_")
        self.cfg = load_config(self._tmp.name)
        self.db = SentinelDatabase(self.cfg.db_path)
        self.bridge = NativeSentinelBridge()
        self.engine = DetectionEngine(self.db, self.cfg, self.bridge.stat_hash)

    def tearDown(self) -> None:
        self.bridge.close()
        self.db.close()
        self._tmp.cleanup()

    def test_path_validation_blocks_traversal_and_proc(self) -> None:
        with self.assertRaises(ValueError):
            validate_monitored_path("../etc/passwd")
        with self.assertRaises(ValueError):
            validate_monitored_path("/proc/1/mem")
        with self.assertRaises(ValueError):
            validate_monitored_path("/sys/kernel/debug")
        with self.assertRaises(ValueError):
            validate_monitored_path("/tmp/bad\x00path")

        ok_file = Path(self._tmp.name) / "sample.txt"
        ok_file.write_text("hello", encoding="utf-8")
        self.assertEqual(validate_monitored_path(str(ok_file)), str(ok_file.resolve()))

    def test_audit_hash_chain_detects_tampering(self) -> None:
        self.db.append_audit("tester", "ACTION_1", "res_1", "SUCCESS", {"k": 1})
        self.db.append_audit("tester", "ACTION_2", "res_2", "SUCCESS", {"k": 2})
        self.assertTrue(self.db.verify_audit_chain()["valid"])

        # Directly tamper row 1 in SQLite
        self.db._conn.execute("UPDATE audit_log SET outcome = 'FORGED' WHERE id = 1")
        res = self.db.verify_audit_chain()
        self.assertFalse(res["valid"])
        self.assertEqual(res["broken_at_id"], 1)

    def test_csv_formula_injection_and_log_sanitization(self) -> None:
        self.assertEqual(sanitize_csv_cell("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0")
        self.assertEqual(sanitize_csv_cell("+1+1"), "'+1+1")
        self.assertEqual(sanitize_csv_cell("-2+3"), "'-2+3")
        self.assertEqual(sanitize_csv_cell("@SUM(1,1)"), "'@SUM(1,1)")
        self.assertNotIn("\n", sanitize_log_text("bad\nforged\rlog"))

        self.db.insert_alert(
            rule_id="RULE-TEST-CSV",
            severity="LOW",
            category="TEST",
            resource="=HYPERLINK(\"http://evil\")",
            summary="Normal summary",
            evidence={"payload": "+1234"},
        )
        csv_out = export_alerts_csv(self.db)["content"]
        self.assertIn("'=HYPERLINK", csv_out)

    def test_suspicious_process_and_fim_perm_detection(self) -> None:
        target = Path(self._tmp.name) / "perm_watch.txt"
        target.write_text("perm-check", encoding="utf-8")
        os.chmod(target, 0o600)
        self.engine.add_fim_watch(str(target), actor="test")
        os.chmod(target, 0o644)
        alerts = self.engine.scan_all_fim(bypass_cooldown=True)
        self.assertTrue(any(a["rule_id"] == "RULE-FIM-PERM-001" for a in alerts))

        fake_snap = {
            "total_cpu_percent": 12.5,
            "mem_used_percent": 30.0,
            "mem_used_kb": 1024,
            "mem_total_kb": 4096,
            "process_count": 1,
            "zombie_count": 0,
            "processes": [
                {
                    "pid": 99999,
                    "ppid": 1,
                    "name": "evil_dropper",
                    "state": "S",
                    "cpu_percent": 92.0,
                    "rss_kb": 1024,
                    "exe_path": "/tmp/evil_dropper",
                    "cmdline": "/tmp/evil_dropper",
                }
            ],
        }
        ev = self.engine.evaluate_telemetry(fake_snap)
        rules = {e["rule_id"] for e in ev}
        self.assertIn("RULE-PROC-CPU-001", rules)
        self.assertIn("RULE-PROC-SUSP-001", rules)

    def test_all_six_lab_scenarios(self) -> None:
        res = run_scenario("all", self.cfg, self.db, self.engine, self.bridge, actor="unittest")
        self.assertTrue(res["passed"], f"Lab scenarios failed: {res}")
        self.assertEqual(res["passed_count"], 6)

    def test_native_bridge_concurrent_close_destroys_once(self) -> None:
        bridge = NativeSentinelBridge()
        real_lib = bridge._lib
        destroyed: list[int] = []

        class SlowLib:
            @staticmethod
            def sentinel_destroy(handle: int) -> None:
                destroyed.append(handle)
                time.sleep(0.1)

        handle = bridge._handle
        bridge._lib = SlowLib()
        threads = [threading.Thread(target=bridge.close) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        real_lib.sentinel_destroy(handle)
        self.assertEqual(destroyed, [handle])

    def test_unix_socket_ipc_server(self) -> None:
        ipc_tmp = tempfile.TemporaryDirectory(prefix="sentinel_ipc_test_")
        server = None
        try:
            ipc_cfg = load_config(ipc_tmp.name)
            server = SentinelIpcServer(ipc_cfg)
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()

            deadline = time.monotonic() + 5.0
            # _sock is set once the socket is bound, chmod-ed and listening
            while server._sock is None and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(ipc_cfg.ipc_socket_path.exists())
            mode = ipc_cfg.ipc_socket_path.stat().st_mode & 0o777
            self.assertEqual(mode, 0o600)

            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as cli:
                cli.connect(str(ipc_cfg.ipc_socket_path))
                write_frame(cli, {"id": 1, "method": "ping", "params": {}})
                resp = read_frame(cli)
                self.assertIsNotNone(resp)
                self.assertTrue(resp["ok"])
                self.assertEqual(resp["result"]["status"], "pong")

        finally:
            # Always stop the server, so a failed check cannot leave it running
            if server is not None:
                server.shutdown()
                t.join(timeout=2.0)
            ipc_tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
