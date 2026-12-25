"""Hardened 0600 Unix Domain Socket JSON-RPC server with SO_PEERCRED UID verification."""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import struct
import sys
import threading
import time
from typing import Any

from .config import SentinelConfig, load_config, sanitize_log_text
from .database import SentinelDatabase
from .detection_engine import DetectionEngine
from .exporter import export_alerts_csv, export_alerts_json
from .hardware_probe import HardwareProbe
from .lab_scenarios import run_scenario
from .native_bridge import NativeSentinelBridge

MAX_FRAME_BYTES = 1_048_576  # 1 MiB


def recv_exact(sock: socket.socket, n: int) -> bytes | None:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def read_frame(sock: socket.socket) -> dict[str, Any] | None:
    hdr = recv_exact(sock, 4)
    if hdr is None:
        return None
    (length,) = struct.unpack("!I", hdr)
    if length == 0 or length > MAX_FRAME_BYTES:
        raise ValueError(f"Frame length out of bounds: {length}")
    payload = recv_exact(sock, length)
    if payload is None:
        return None
    return json.loads(payload.decode("utf-8"))


def write_frame(sock: socket.socket, obj: dict[str, Any]) -> None:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    if len(raw) > MAX_FRAME_BYTES:
        raise ValueError("Response frame exceeds maximum allowed size")
    sock.sendall(struct.pack("!I", len(raw)) + raw)


class SentinelIpcServer:
    def __init__(self, config: SentinelConfig) -> None:
        self.config = config
        self.db = SentinelDatabase(config.db_path)
        self.bridge = NativeSentinelBridge()
        self.engine = DetectionEngine(self.db, config, self.bridge.stat_hash)
        self.hw_probe = HardwareProbe(config.data_dir)
        self._stop_event = threading.Event()
        self._sock: socket.socket | None = None
        self._expected_uid = os.getuid()
        self._tick_counter = 0
        self._consumer_lock = threading.Lock()
        self._proc_consumers: dict[str, dict[str, Any]] = {}
        self._last_procs: list[dict[str, Any]] = []
        self._last_live_hw: dict[str, Any] = {}
        self._mem_total_kb: int = 0

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any]:
        req_id = req.get("id")
        method = str(req.get("method", ""))
        params = req.get("params") or {}
        if not isinstance(params, dict):
            return {"id": req_id, "ok": False, "error": "params must be an object"}

        try:
            result = self._dispatch(method, params)
            return {"id": req_id, "ok": True, "result": result}
        except ValueError as exc:
            return {"id": req_id, "ok": False, "error": str(exc)}
        except FileNotFoundError as exc:
            return {"id": req_id, "ok": False, "error": str(exc)}
        except Exception as exc:
            sys.stderr.write(f"[IPC] Error handling {sanitize_log_text(method)}: {sanitize_log_text(str(exc))}\n")
            return {"id": req_id, "ok": False, "error": "Internal engine error"}

    def _dispatch(self, method: str, params: dict[str, Any]) -> Any:
        if method == "ping":
            return {"status": "pong", "pid": os.getpid(), "uid": self._expected_uid}

        if method == "ingest_telemetry":
            snapshot = params.get("snapshot") or {}
            fim_events = params.get("fim_events") or []
            self._tick_counter += 1
            persist_metric = bool(params.get("persist_metric", True))
            live_hw = self.hw_probe.sample_live_metrics()
            self._last_live_hw = live_hw
            gpu_pct = float(live_hw.get("gpu_max_percent", 0.0))
            disk_r = float(snapshot.get("disk_read_kbps", 0.0))
            disk_w = float(snapshot.get("disk_write_kbps", 0.0))
            self._record_process_consumers(snapshot)
            emitted = self.engine.evaluate_telemetry(
                snapshot,
                fim_events=fim_events,
                persist_metric=persist_metric,
                gpu_usage_percent=gpu_pct,
                disk_read_kbps=disk_r,
                disk_write_kbps=disk_w,
            )
            return {
                "emitted_alerts": emitted,
                "open_alerts": self.db.count_open_alerts(),
                "fim_watch_count": len(self.db.list_fim_baselines()),
                "live_hw": live_hw,
            }

        if method == "analytics_summary":
            window = str(params.get("window", "live")).strip().lower()
            if window not in {"live", "24h", "7d", "30d"}:
                raise ValueError("Invalid analytics window; expected 'live', '24h', '7d', or '30d'")
            return self._build_analytics_payload(window)

        if method == "fim_add":
            path = str(params.get("path", ""))
            actor = sanitize_log_text(str(params.get("actor", "api")))
            baseline = self.engine.add_fim_watch(path, actor=actor)
            return {"baseline": baseline}

        if method == "fim_remove":
            path = str(params.get("path", ""))
            actor = sanitize_log_text(str(params.get("actor", "api")))
            removed = self.engine.remove_fim_watch(path, actor=actor)
            return {"removed": removed}

        if method == "fim_rebaseline":
            path = str(params.get("path", ""))
            actor = sanitize_log_text(str(params.get("actor", "api")))
            baseline = self.engine.rebaseline_fim(path, actor=actor)
            return {"baseline": baseline}

        if method == "fim_list":
            return {"baselines": self.db.list_fim_baselines()}

        if method == "fim_scan":
            bypass = bool(params.get("bypass_cooldown", True))
            emitted = self.engine.scan_all_fim(bypass_cooldown=bypass)
            return {"emitted_alerts": emitted, "baselines": self.db.list_fim_baselines()}

        if method == "alerts_list":
            return {
                "alerts": self.db.list_alerts(
                    severity=params.get("severity"),
                    status=params.get("status"),
                    search=params.get("search"),
                    limit=int(params.get("limit", 200)),
                ),
                "open_count": self.db.count_open_alerts(),
            }

        if method == "alert_update_status":
            alert_id = int(params["id"])
            status = str(params["status"])
            actor = sanitize_log_text(str(params.get("actor", "api")))
            updated = self.db.update_alert_status(alert_id, status)
            self.db.append_audit(
                actor=actor,
                action="ALERT_UPDATE_STATUS",
                resource=f"alert:{alert_id}",
                outcome="SUCCESS" if updated else "NOT_FOUND",
                details={"status": status.upper()},
            )
            return {"updated": updated}

        if method == "audit_append":
            row_id = self.db.append_audit(
                actor=sanitize_log_text(str(params.get("actor", "system"))),
                action=sanitize_log_text(str(params.get("action", "EVENT"))),
                resource=sanitize_log_text(str(params.get("resource", "system"))),
                outcome=sanitize_log_text(str(params.get("outcome", "INFO"))),
                details=params.get("details") if isinstance(params.get("details"), dict) else {},
            )
            return {"id": row_id}

        if method == "audit_list":
            return {"entries": self.db.list_audit(limit=int(params.get("limit", 100)))}

        if method == "audit_verify":
            return self.db.verify_audit_chain()

        if method == "export_report":
            fmt = str(params.get("format", "json")).lower()
            limit = int(params.get("limit", 1000))
            actor = sanitize_log_text(str(params.get("actor", "api")))
            if fmt == "csv":
                res = export_alerts_csv(self.db, limit=limit)
            elif fmt == "json":
                res = export_alerts_json(self.db, limit=limit)
            else:
                raise ValueError("Unsupported export format; expected 'csv' or 'json'")
            self.db.append_audit(
                actor=actor,
                action="EXPORT_REPORT",
                resource=f"format:{fmt}",
                outcome="SUCCESS",
                details={"record_count": res["record_count"], "sha256": res["sha256"]},
            )
            return res

        if method == "lab_run":
            scenario = str(params.get("scenario", "all"))
            actor = sanitize_log_text(str(params.get("actor", "api")))
            return run_scenario(scenario, self.config, self.db, self.engine, self.bridge, actor=actor)

        if method == "metrics_summary":
            limit = int(params.get("limit", 60))
            return {
                "metrics": self.db.get_recent_metrics(limit=limit),
                "open_alerts": self.db.count_open_alerts(),
                "fim_watch_count": len(self.db.list_fim_baselines()),
            }

        if method == "hardware_inventory":
            return self.hw_probe.collect_full_inventory()

        if method == "deep_hardware_scan":
            actor = sanitize_log_text(str(params.get("actor", "api")))
            inv = self.hw_probe.run_deep_hardware_scan()
            self.db.append_audit(
                actor=actor,
                action="DEEP_HARDWARE_SCAN",
                resource="hardware",
                outcome="SUCCESS",
                details={
                    "disks": len(inv.get("disks", [])),
                    "ram_slots": (inv.get("memory") or {}).get("populated_slots", 0),
                },
            )
            return inv

        if method == "process_kill":
            actor = sanitize_log_text(str(params.get("actor", "api")))
            pid_raw = params.get("pid")
            if not isinstance(pid_raw, int) or isinstance(pid_raw, bool):
                raise ValueError("pid must be an integer > 1")
            sig_name = str(params.get("signal", "SIGTERM"))
            use_sudo = bool(params.get("use_sudo", False))
            protected = {os.getpid(), os.getppid()}
            extra = params.get("protected_pids") or []
            if isinstance(extra, list):
                for item in extra:
                    if isinstance(item, int) and not isinstance(item, bool):
                        protected.add(item)
            res = self.hw_probe.kill_process(
                pid=pid_raw,
                sig_name=sig_name,
                use_sudo=use_sudo,
                protected_pids=protected,
            )
            self.db.append_audit(
                actor=actor,
                action="PROCESS_KILL",
                resource=f"pid:{pid_raw}",
                outcome="SUCCESS" if res.get("killed") else "FAILURE",
                details={"signal": sig_name.upper(), "sudo": use_sudo},
            )
            return res

        raise ValueError(f"Unknown method: {method}")

    def _record_process_consumers(self, snapshot: dict[str, Any]) -> None:
        procs = snapshot.get("processes") or []
        if not procs:
            return
        now = time.monotonic()
        mem_tot = int(snapshot.get("mem_total_kb", 0) or 0)
        with self._consumer_lock:
            self._last_procs = procs
            if mem_tot > 0:
                self._mem_total_kb = mem_tot
            for p in procs:
                name = str(p.get("name") or "").strip()
                if not name:
                    continue
                cpu = float(p.get("cpu_percent", 0.0))
                rss_mb = round(float(p.get("rss_kb", 0)) / 1024.0, 1)
                threads = int(p.get("threads", 1))
                rec = self._proc_consumers.get(name)
                if rec is None:
                    self._proc_consumers[name] = {
                        "name": name,
                        "cpu_sum": cpu,
                        "samples": 1,
                        "peak_rss_mb": rss_mb,
                        "threads": threads,
                        "last_seen": now,
                    }
                else:
                    rec["cpu_sum"] += cpu
                    rec["samples"] += 1
                    rec["peak_rss_mb"] = max(rec["peak_rss_mb"], rss_mb)
                    rec["threads"] = threads
                    rec["last_seen"] = now
            if len(self._proc_consumers) > 500:
                oldest = sorted(self._proc_consumers.items(), key=lambda kv: kv[1]["last_seen"])[:100]
                for k, _ in oldest:
                    self._proc_consumers.pop(k, None)

    def _get_top_consumers(self, limit: int = 8) -> list[dict[str, Any]]:
        with self._consumer_lock:
            rows = [
                {
                    "name": rec["name"],
                    "avg_cpu": round(rec["cpu_sum"] / max(1, rec["samples"]), 1),
                    "peak_rss_mb": round(float(rec["peak_rss_mb"]), 1),
                    "threads": int(rec["threads"]),
                }
                for rec in self._proc_consumers.values()
                if rec["peak_rss_mb"] >= 1.0 or rec["cpu_sum"] > 0.0
            ]
        rows.sort(key=lambda r: (r["avg_cpu"], r["peak_rss_mb"]), reverse=True)
        return rows[:limit]

    def _build_analytics_payload(self, window: str) -> dict[str, Any]:
        metrics = self.db.get_analytics_summary(window)
        alerts = self.db.get_alert_breakdown()
        disk_io = self.hw_probe.read_host_disk_io_bytes()
        cached_gpus = self._last_live_hw.get("gpus") if self._last_live_hw else None
        thermals = self.hw_probe.collect_thermal_sensors(gpus=cached_gpus)
        if window == "live":
            with self._consumer_lock:
                live_procs = list(self._last_procs)
            if live_procs:
                consumers = [
                    {
                        "name": str(p.get("name", "")),
                        "avg_cpu": round(float(p.get("cpu_percent", 0.0)), 1),
                        "peak_rss_mb": round(float(p.get("rss_kb", 0)) / 1024.0, 1),
                        "threads": int(p.get("threads", 1)),
                    }
                    for p in live_procs
                ]
                consumers.sort(key=lambda r: (r["avg_cpu"], r["peak_rss_mb"]), reverse=True)
                consumers = consumers[:8]
            else:
                consumers = self._get_top_consumers(limit=8)
        else:
            consumers = self._get_top_consumers(limit=8)

        total_mem_gb = float(metrics.get("total_mem_gb", 0.0))
        if total_mem_gb <= 0.0 and self._mem_total_kb > 0:
            total_mem_gb = round(self._mem_total_kb / (1024.0 * 1024.0), 2)

        return {
            "window": window,
            "hostname": socket.gethostname(),
            "avg_cpu_percent": metrics["avg_cpu_percent"],
            "peak_cpu_percent": metrics["peak_cpu_percent"],
            "peak_mem_gb": metrics["peak_mem_gb"],
            "peak_mem_percent": metrics["peak_mem_percent"],
            "total_mem_gb": total_mem_gb,
            "disk_read_bytes": disk_io["read_bytes"],
            "disk_write_bytes": disk_io["write_bytes"],
            "disk_total_bytes": disk_io["total_bytes"],
            "period_disk_read_bytes": metrics["period_disk_read_bytes"],
            "period_disk_write_bytes": metrics["period_disk_write_bytes"],
            "open_alerts_total": alerts["total_open"],
            "severity_counts": alerts["severity_counts"],
            "alert_breakdown": alerts["rules"],
            "trend": metrics["trend"],
            "top_consumers": consumers,
            "thermals": thermals,
        }

    def _serve_client(self, conn: socket.socket) -> None:
        try:
            cred_raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            _, peer_uid, _ = struct.unpack("3i", cred_raw)
            if peer_uid != self._expected_uid:
                sys.stderr.write(f"[IPC] Rejected unauthorized peer UID={peer_uid}\n")
                return

            conn.settimeout(60.0)
            while not self._stop_event.is_set():
                req = read_frame(conn)
                if req is None:
                    break
                resp = self.handle_request(req)
                write_frame(conn, resp)
        except (OSError, ValueError, json.JSONDecodeError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def serve_forever(self) -> None:
        sock_path = self.config.ipc_socket_path
        if sock_path.exists():
            sock_path.unlink()

        old_umask = os.umask(0o077)
        try:
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            os.chmod(sock_path, 0o600)
            srv.listen(32)
            srv.settimeout(0.5)
            self._sock = srv
        finally:
            os.umask(old_umask)

        self.db.append_audit(
            actor="ipc_server",
            action="IPC_START",
            resource=str(sock_path),
            outcome="SUCCESS",
            details={"pid": os.getpid(), "uid": self._expected_uid},
        )
        sys.stderr.write(f"[IPC] Listening on {sock_path} (mode 0600, uid={self._expected_uid})\n")

        try:
            while not self._stop_event.is_set():
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                t = threading.Thread(target=self._serve_client, args=(conn,), daemon=True)
                t.start()
        finally:
            self.shutdown()

    def shutdown(self) -> None:
        self._stop_event.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self.config.ipc_socket_path.exists():
            try:
                self.config.ipc_socket_path.unlink()
            except OSError:
                pass
        self.bridge.close()
        self.db.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SentinelOS Lite Python IPC Server")
    parser.add_argument("--data-dir", default=None, help="Override SentinelOS data directory")
    args = parser.parse_args(argv)

    cfg = load_config(args.data_dir)
    server = SentinelIpcServer(cfg)

    def _sig_handler(_signum: int, _frame: Any) -> None:
        server.shutdown()

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)

    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
