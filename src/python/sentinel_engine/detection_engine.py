"""Security detection rules engine with cooldown deduplication and FIM evaluation."""

from __future__ import annotations

import os
import threading
import time
from typing import Any, Callable

from .config import SentinelConfig, validate_monitored_path
from .database import SentinelDatabase

SUSPICIOUS_PATH_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")


class DetectionEngine:
    def __init__(
        self,
        db: SentinelDatabase,
        config: SentinelConfig,
        stat_hash_fn: Callable[[str], dict[str, Any]],
    ) -> None:
        self.db = db
        self.config = config
        self.stat_hash_fn = stat_hash_fn
        self._cooldown_lock = threading.Lock()
        self._last_fired: dict[tuple[str, str], float] = {}

    def _should_emit(self, rule_id: str, resource: str, bypass_cooldown: bool = False) -> bool:
        if bypass_cooldown:
            return True
        now = time.monotonic()
        key = (rule_id, resource)
        with self._cooldown_lock:
            prev = self._last_fired.get(key)
            if prev is not None and (now - prev) < self.config.alert_cooldown_seconds:
                return False
            self._last_fired[key] = now
            return True

    def add_fim_watch(self, raw_path: str, actor: str = "system") -> dict[str, Any]:
        canon = validate_monitored_path(raw_path)
        meta = self.stat_hash_fn(canon)
        if not meta.get("exists"):
            raise FileNotFoundError(f"Target does not exist: {canon}")
        if not meta.get("sha256"):
            raise ValueError(meta.get("error") or f"Cannot compute SHA-256 for {canon}")

        self.db.upsert_fim_baseline(
            path=canon,
            sha256=meta["sha256"],
            size_bytes=int(meta["size_bytes"]),
            mtime_epoch=int(meta["mtime_epoch"]),
            mode_octal=str(meta["mode_octal"]),
            uid=int(meta["uid"]),
            gid=int(meta["gid"]),
            status="OK",
        )
        self.db.append_audit(
            actor=actor,
            action="FIM_ADD_BASELINE",
            resource=canon,
            outcome="SUCCESS",
            details={"sha256": meta["sha256"], "mode": meta["mode_octal"]},
        )
        return self.db.get_fim_baseline(canon) or {"path": canon, "sha256": meta["sha256"]}

    def remove_fim_watch(self, raw_path: str, actor: str = "system") -> bool:
        canon = validate_monitored_path(raw_path)
        removed = self.db.remove_fim_baseline(canon)
        self.db.append_audit(
            actor=actor,
            action="FIM_REMOVE_BASELINE",
            resource=canon,
            outcome="SUCCESS" if removed else "NOT_FOUND",
        )
        return removed

    def rebaseline_fim(self, raw_path: str, actor: str = "system") -> dict[str, Any]:
        return self.add_fim_watch(raw_path, actor=actor)

    def scan_fim_path(self, baseline: dict[str, Any], bypass_cooldown: bool = False) -> list[dict[str, Any]]:
        path = baseline["path"]
        emitted: list[dict[str, Any]] = []
        current = self.stat_hash_fn(path)

        if not current.get("exists"):
            if baseline.get("status") != "DELETED":
                self.db.update_fim_status(path, "DELETED")
            if self._should_emit("RULE-FIM-DEL-001", path, bypass_cooldown=bypass_cooldown):
                evidence = {
                    "path": path,
                    "expected_sha256": baseline["sha256"],
                    "expected_size": baseline["size_bytes"],
                    "error": current.get("error", "File missing"),
                }
                aid = self.db.insert_alert(
                    rule_id="RULE-FIM-DEL-001",
                    severity="CRITICAL",
                    category="FILE_INTEGRITY",
                    resource=path,
                    summary=f"Monitored file deleted: {os.path.basename(path)}",
                    evidence=evidence,
                )
                emitted.append({"id": aid, "rule_id": "RULE-FIM-DEL-001", "resource": path})
            return emitted

        new_sha = current.get("sha256", "")
        if new_sha and new_sha != baseline["sha256"]:
            if baseline.get("status") != "MODIFIED":
                self.db.update_fim_status(path, "MODIFIED")
            if self._should_emit("RULE-FIM-MOD-001", path, bypass_cooldown=bypass_cooldown):
                evidence = {
                    "path": path,
                    "baseline_sha256": baseline["sha256"],
                    "current_sha256": new_sha,
                    "baseline_size": baseline["size_bytes"],
                    "current_size": current.get("size_bytes"),
                    "current_mtime_epoch": current.get("mtime_epoch"),
                }
                aid = self.db.insert_alert(
                    rule_id="RULE-FIM-MOD-001",
                    severity="CRITICAL",
                    category="FILE_INTEGRITY",
                    resource=path,
                    summary=f"SHA-256 mismatch detected for {os.path.basename(path)}",
                    evidence=evidence,
                )
                emitted.append({"id": aid, "rule_id": "RULE-FIM-MOD-001", "resource": path})

        elif (
            str(current.get("mode_octal", "")) != str(baseline["mode_octal"])
            or int(current.get("uid", -1)) != int(baseline["uid"])
            or int(current.get("gid", -1)) != int(baseline["gid"])
        ):
            if baseline.get("status") != "PERM_CHANGED":
                self.db.update_fim_status(path, "PERM_CHANGED")
            if self._should_emit("RULE-FIM-PERM-001", path, bypass_cooldown=bypass_cooldown):
                evidence = {
                    "path": path,
                    "baseline_mode": baseline["mode_octal"],
                    "current_mode": current.get("mode_octal"),
                    "baseline_uid": baseline["uid"],
                    "current_uid": current.get("uid"),
                    "baseline_gid": baseline["gid"],
                    "current_gid": current.get("gid"),
                }
                aid = self.db.insert_alert(
                    rule_id="RULE-FIM-PERM-001",
                    severity="HIGH",
                    category="FILE_INTEGRITY",
                    resource=path,
                    summary=f"File permission or ownership altered on {os.path.basename(path)}",
                    evidence=evidence,
                )
                emitted.append({"id": aid, "rule_id": "RULE-FIM-PERM-001", "resource": path})
        else:
            if baseline.get("status") != "OK":
                self.db.update_fim_status(path, "OK")

        return emitted

    def scan_all_fim(self, bypass_cooldown: bool = False) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        for baseline in self.db.list_fim_baselines():
            alerts.extend(self.scan_fim_path(baseline, bypass_cooldown=bypass_cooldown))
        return alerts

    def evaluate_telemetry(
        self,
        snapshot: dict[str, Any],
        fim_events: list[dict[str, Any]] | None = None,
        persist_metric: bool = True,
        gpu_usage_percent: float = 0.0,
        disk_read_kbps: float = 0.0,
        disk_write_kbps: float = 0.0,
    ) -> list[dict[str, Any]]:
        emitted: list[dict[str, Any]] = []
        processes = snapshot.get("processes") or []
        pid_to_name = {int(p["pid"]): str(p.get("name", "unknown")) for p in processes if "pid" in p}

        for proc in processes:
            pid = int(proc.get("pid", 0))
            ppid = int(proc.get("ppid", 0))
            name = str(proc.get("name", ""))
            state = str(proc.get("state", ""))
            cpu = float(proc.get("cpu_percent", 0.0))
            rss_kb = int(proc.get("rss_kb", 0))
            rss_mb = rss_kb / 1024.0
            exe_path = str(proc.get("exe_path", ""))
            cmdline = str(proc.get("cmdline", ""))

            # 1. Zombie process detection
            if state == "Z":
                res = f"pid:{pid}"
                if self._should_emit("RULE-ZOMBIE-001", res):
                    parent_name = pid_to_name.get(ppid, "unknown")
                    aid = self.db.insert_alert(
                        rule_id="RULE-ZOMBIE-001",
                        severity="HIGH",
                        category="PROCESS",
                        resource=res,
                        summary=f"Zombie process detected: {name} (PID {pid}, PPID {ppid})",
                        evidence={
                            "pid": pid,
                            "ppid": ppid,
                            "name": name,
                            "parent_name": parent_name,
                            "state": state,
                            "cmdline": cmdline,
                        },
                    )
                    emitted.append({"id": aid, "rule_id": "RULE-ZOMBIE-001", "resource": res})

            # 2. High CPU usage
            if cpu >= self.config.cpu_threshold_percent:
                res = f"pid:{pid}:{name}"
                if self._should_emit("RULE-PROC-CPU-001", res):
                    aid = self.db.insert_alert(
                        rule_id="RULE-PROC-CPU-001",
                        severity="MEDIUM",
                        category="RESOURCE",
                        resource=res,
                        summary=f"High CPU usage ({cpu:.1f}%) by {name} (PID {pid})",
                        evidence={
                            "pid": pid,
                            "name": name,
                            "cpu_percent": round(cpu, 2),
                            "threshold_percent": self.config.cpu_threshold_percent,
                            "cmdline": cmdline,
                        },
                    )
                    emitted.append({"id": aid, "rule_id": "RULE-PROC-CPU-001", "resource": res})

            # 3. High Memory usage
            if rss_mb >= self.config.mem_threshold_mb:
                res = f"pid:{pid}:{name}"
                if self._should_emit("RULE-PROC-MEM-001", res):
                    aid = self.db.insert_alert(
                        rule_id="RULE-PROC-MEM-001",
                        severity="MEDIUM",
                        category="RESOURCE",
                        resource=res,
                        summary=f"High memory usage ({rss_mb:.1f} MB) by {name} (PID {pid})",
                        evidence={
                            "pid": pid,
                            "name": name,
                            "rss_mb": round(rss_mb, 2),
                            "threshold_mb": self.config.mem_threshold_mb,
                            "cmdline": cmdline,
                        },
                    )
                    emitted.append({"id": aid, "rule_id": "RULE-PROC-MEM-001", "resource": res})

            # 4. Suspicious executable path (/tmp, /var/tmp, /dev/shm or deleted binary)
            if exe_path and (
                exe_path.startswith(SUSPICIOUS_PATH_PREFIXES) or exe_path.endswith(" (deleted)")
            ):
                res = f"pid:{pid}:{exe_path}"
                if self._should_emit("RULE-PROC-SUSP-001", res):
                    aid = self.db.insert_alert(
                        rule_id="RULE-PROC-SUSP-001",
                        severity="HIGH",
                        category="PROCESS_SECURITY",
                        resource=res,
                        summary=f"Process executing from suspicious/unlinked path: {exe_path}",
                        evidence={
                            "pid": pid,
                            "ppid": ppid,
                            "name": name,
                            "exe_path": exe_path,
                            "cmdline": cmdline,
                        },
                    )
                    emitted.append({"id": aid, "rule_id": "RULE-PROC-SUSP-001", "resource": res})

        # Evaluate real-time inotify FIM events immediately
        if fim_events:
            seen_paths: set[str] = set()
            for ev in fim_events:
                p = ev.get("path")
                if p and p not in seen_paths:
                    seen_paths.add(p)
                    baseline = self.db.get_fim_baseline(p)
                    if baseline:
                        emitted.extend(self.scan_fim_path(baseline, bypass_cooldown=True))

        if persist_metric:
            self.db.insert_metric(
                total_cpu_percent=float(snapshot.get("total_cpu_percent", 0.0)),
                mem_used_percent=float(snapshot.get("mem_used_percent", 0.0)),
                mem_used_kb=int(snapshot.get("mem_used_kb", 0)),
                mem_total_kb=int(snapshot.get("mem_total_kb", 0)),
                process_count=int(snapshot.get("process_count", len(processes))),
                zombie_count=int(snapshot.get("zombie_count", 0)),
                gpu_usage_percent=float(gpu_usage_percent),
                disk_read_kbps=float(disk_read_kbps),
                disk_write_kbps=float(disk_write_kbps),
            )

        return emitted
