"""SQLite WAL forensic store with parameterized SQL and SHA-256 hash-chained audit log."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class SentinelDatabase:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        try:
            os.chmod(db_path, 0o600)
        except FileNotFoundError:
            pass
        self._init_schema()
        if db_path.exists():
            os.chmod(db_path, 0o600)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.execute("PRAGMA busy_timeout=5000;")

            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS fim_baselines (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    path TEXT NOT NULL UNIQUE,
                    sha256 TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    mtime_epoch INTEGER NOT NULL,
                    mode_octal TEXT NOT NULL,
                    uid INTEGER NOT NULL,
                    gid INTEGER NOT NULL,
                    status TEXT NOT NULL DEFAULT 'OK',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    category TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'OPEN'
                );

                CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
                CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);

                CREATE TABLE IF NOT EXISTS system_metrics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    total_cpu_percent REAL NOT NULL,
                    mem_used_percent REAL NOT NULL,
                    mem_used_kb INTEGER NOT NULL,
                    mem_total_kb INTEGER NOT NULL,
                    process_count INTEGER NOT NULL,
                    zombie_count INTEGER NOT NULL,
                    gpu_usage_percent REAL NOT NULL DEFAULT 0.0,
                    disk_read_kbps REAL NOT NULL DEFAULT 0.0,
                    disk_write_kbps REAL NOT NULL DEFAULT 0.0
                );

                CREATE INDEX IF NOT EXISTS idx_metrics_ts ON system_metrics(id DESC);

                CREATE TABLE IF NOT EXISTS metrics_rollups (
                    bucket_epoch INTEGER PRIMARY KEY,
                    samples INTEGER NOT NULL,
                    cpu_sum REAL NOT NULL,
                    cpu_max REAL NOT NULL,
                    ram_pct_sum REAL NOT NULL,
                    ram_used_kb_max INTEGER NOT NULL,
                    mem_total_kb INTEGER NOT NULL,
                    gpu_sum REAL NOT NULL,
                    gpu_max REAL NOT NULL,
                    disk_read_kb_sum REAL NOT NULL,
                    disk_write_kb_sum REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );
                """
            )
            existing_cols = {
                row["name"] for row in cur.execute("PRAGMA table_info(system_metrics)").fetchall()
            }
            for col_name, col_def in (
                ("gpu_usage_percent", "REAL NOT NULL DEFAULT 0.0"),
                ("disk_read_kbps", "REAL NOT NULL DEFAULT 0.0"),
                ("disk_write_kbps", "REAL NOT NULL DEFAULT 0.0"),
            ):
                if col_name not in existing_cols:
                    cur.execute(f"ALTER TABLE system_metrics ADD COLUMN {col_name} {col_def}")

    @staticmethod
    def compute_audit_hash(
        prev_hash: str,
        timestamp: str,
        actor: str,
        action: str,
        resource: str,
        outcome: str,
        details_json: str,
    ) -> str:
        payload = "|".join([prev_hash, timestamp, actor, action, resource, outcome, details_json])
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def append_audit(
        self,
        actor: str,
        action: str,
        resource: str,
        outcome: str,
        details: dict[str, Any] | None = None,
    ) -> int:
        ts = utc_now_iso()
        details_json = json.dumps(details or {}, sort_keys=True, separators=(",", ":"))
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                row = cur.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
                prev_hash = row["entry_hash"] if row else GENESIS_HASH
                entry_hash = self.compute_audit_hash(prev_hash, ts, actor, action, resource, outcome, details_json)
                cur.execute(
                    """
                    INSERT INTO audit_log
                        (timestamp, actor, action, resource, outcome, details_json, prev_hash, entry_hash)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (ts, actor, action, resource, outcome, details_json, prev_hash, entry_hash),
                )
                row_id = int(cur.lastrowid)
                cur.execute("COMMIT")
                return row_id
            except Exception:
                cur.execute("ROLLBACK")
                raise

    def verify_audit_chain(self) -> dict[str, Any]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, timestamp, actor, action, resource, outcome, details_json, prev_hash, entry_hash
                FROM audit_log ORDER BY id ASC
                """
            ).fetchall()

        expected_prev = GENESIS_HASH
        checked = 0
        for row in rows:
            checked += 1
            if row["prev_hash"] != expected_prev:
                return {
                    "valid": False,
                    "checked_rows": checked,
                    "broken_at_id": int(row["id"]),
                    "reason": "prev_hash chain mismatch",
                }
            recomputed = self.compute_audit_hash(
                row["prev_hash"],
                row["timestamp"],
                row["actor"],
                row["action"],
                row["resource"],
                row["outcome"],
                row["details_json"],
            )
            if recomputed != row["entry_hash"]:
                return {
                    "valid": False,
                    "checked_rows": checked,
                    "broken_at_id": int(row["id"]),
                    "reason": "entry_hash digest mismatch",
                }
            expected_prev = row["entry_hash"]

        return {
            "valid": True,
            "checked_rows": checked,
            "broken_at_id": None,
            "head_hash": expected_prev,
        }

    def list_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 500))
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, timestamp, actor, action, resource, outcome, details_json, prev_hash, entry_hash
                FROM audit_log ORDER BY id DESC LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def upsert_fim_baseline(
        self,
        path: str,
        sha256: str,
        size_bytes: int,
        mtime_epoch: int,
        mode_octal: str,
        uid: int,
        gid: int,
        status: str = "OK",
    ) -> None:
        now = utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO fim_baselines
                    (path, sha256, size_bytes, mtime_epoch, mode_octal, uid, gid, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(path) DO UPDATE SET
                    sha256 = excluded.sha256,
                    size_bytes = excluded.size_bytes,
                    mtime_epoch = excluded.mtime_epoch,
                    mode_octal = excluded.mode_octal,
                    uid = excluded.uid,
                    gid = excluded.gid,
                    status = excluded.status,
                    updated_at = excluded.updated_at
                """,
                (path, sha256, int(size_bytes), int(mtime_epoch), mode_octal, int(uid), int(gid), status, now, now),
            )

    def update_fim_status(self, path: str, status: str) -> None:
        now = utc_now_iso()
        with self._lock:
            self._conn.execute(
                "UPDATE fim_baselines SET status = ?, updated_at = ? WHERE path = ?",
                (status, now, path),
            )

    def remove_fim_baseline(self, path: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM fim_baselines WHERE path = ?", (path,))
            return cur.rowcount > 0

    def list_fim_baselines(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM fim_baselines ORDER BY path ASC").fetchall()
        return [dict(r) for r in rows]

    def get_fim_baseline(self, path: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM fim_baselines WHERE path = ?", (path,)).fetchone()
        return dict(row) if row else None

    def insert_alert(
        self,
        rule_id: str,
        severity: str,
        category: str,
        resource: str,
        summary: str,
        evidence: dict[str, Any],
        timestamp: str | None = None,
    ) -> int:
        ts = timestamp or utc_now_iso()
        ev_json = json.dumps(evidence, sort_keys=True)
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO alerts (timestamp, rule_id, severity, category, resource, summary, evidence_json, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'OPEN')
                """,
                (ts, rule_id, severity, category, resource, summary, ev_json),
            )
            return int(cur.lastrowid)

    def list_alerts(
        self,
        severity: str | None = None,
        status: str | None = None,
        search: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if severity and severity.upper() in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            clauses.append("severity = ?")
            params.append(severity.upper())
        if status and status.upper() in {"OPEN", "ACKNOWLEDGED", "RESOLVED"}:
            clauses.append("status = ?")
            params.append(status.upper())
        if search:
            clauses.append("(resource LIKE ? ESCAPE '\\' OR rule_id LIKE ? ESCAPE '\\' OR summary LIKE ? ESCAPE '\\')")
            escaped = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            like = f"%{escaped}%"
            params.extend([like, like, like])

        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        safe_limit = max(1, min(int(limit), 1000))
        params.append(safe_limit)

        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM alerts {where} ORDER BY id DESC LIMIT ?",
                tuple(params),
            ).fetchall()
        return [dict(r) for r in rows]

    def update_alert_status(self, alert_id: int, new_status: str) -> bool:
        allowed = {"OPEN", "ACKNOWLEDGED", "RESOLVED"}
        st = new_status.upper()
        if st not in allowed:
            raise ValueError(f"Unsupported alert status: {new_status}")
        with self._lock:
            cur = self._conn.execute("UPDATE alerts SET status = ? WHERE id = ?", (st, int(alert_id)))
            return cur.rowcount > 0

    def count_open_alerts(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS cnt FROM alerts WHERE status = 'OPEN'").fetchone()
        return int(row["cnt"]) if row else 0

    def insert_metric(
        self,
        total_cpu_percent: float,
        mem_used_percent: float,
        mem_used_kb: int,
        mem_total_kb: int,
        process_count: int,
        zombie_count: int,
        gpu_usage_percent: float = 0.0,
        disk_read_kbps: float = 0.0,
        disk_write_kbps: float = 0.0,
    ) -> None:
        ts = utc_now_iso()
        cpu_v = float(total_cpu_percent)
        ram_pct = float(mem_used_percent)
        ram_kb = int(mem_used_kb)
        tot_kb = int(mem_total_kb)
        gpu_v = float(gpu_usage_percent)
        dr_v = max(0.0, float(disk_read_kbps))
        dw_v = max(0.0, float(disk_write_kbps))
        bucket_epoch = (int(time.time()) // 300) * 300

        with self._lock:
            self._conn.execute(
                """
                INSERT INTO system_metrics
                    (timestamp, total_cpu_percent, mem_used_percent, mem_used_kb, mem_total_kb,
                     process_count, zombie_count, gpu_usage_percent, disk_read_kbps, disk_write_kbps)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (ts, cpu_v, ram_pct, ram_kb, tot_kb, int(process_count), int(zombie_count), gpu_v, dr_v, dw_v),
            )
            self._conn.execute(
                """
                INSERT INTO metrics_rollups
                    (bucket_epoch, samples, cpu_sum, cpu_max, ram_pct_sum, ram_used_kb_max,
                     mem_total_kb, gpu_sum, gpu_max, disk_read_kb_sum, disk_write_kb_sum)
                VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(bucket_epoch) DO UPDATE SET
                    samples = samples + 1,
                    cpu_sum = cpu_sum + excluded.cpu_sum,
                    cpu_max = MAX(cpu_max, excluded.cpu_max),
                    ram_pct_sum = ram_pct_sum + excluded.ram_pct_sum,
                    ram_used_kb_max = MAX(ram_used_kb_max, excluded.ram_used_kb_max),
                    mem_total_kb = excluded.mem_total_kb,
                    gpu_sum = gpu_sum + excluded.gpu_sum,
                    gpu_max = MAX(gpu_max, excluded.gpu_max),
                    disk_read_kb_sum = disk_read_kb_sum + excluded.disk_read_kb_sum,
                    disk_write_kb_sum = disk_write_kb_sum + excluded.disk_write_kb_sum
                """,
                (bucket_epoch, cpu_v, cpu_v, ram_pct, ram_kb, tot_kb, gpu_v, gpu_v, dr_v, dw_v),
            )
            # Keep metrics bounded (last 7200 1 Hz samples; 8640 5-min rollups = 30 days).
            self._conn.execute(
                "DELETE FROM system_metrics WHERE id <= (SELECT MAX(id) - 7200 FROM system_metrics)"
            )
            min_keep_bucket = bucket_epoch - (30 * 24 * 3600)
            self._conn.execute("DELETE FROM metrics_rollups WHERE bucket_epoch < ?", (min_keep_bucket,))

    def get_recent_metrics(self, limit: int = 60) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 600))
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM system_metrics ORDER BY id DESC LIMIT ?",
                (safe_limit,),
            ).fetchall()
        return [dict(r) for r in reversed(rows)]

    def get_analytics_summary(self, window: str = "live") -> dict[str, Any]:
        window_seconds = {"live": 86400, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}.get(window, 86400)
        cutoff = int(time.time()) - window_seconds
        with self._lock:
            rollups = self._conn.execute(
                "SELECT * FROM metrics_rollups WHERE bucket_epoch >= ? ORDER BY bucket_epoch ASC",
                (cutoff,),
            ).fetchall()
            recent = self._conn.execute(
                "SELECT * FROM system_metrics ORDER BY id DESC LIMIT 90"
            ).fetchall()

        recent_list = [dict(r) for r in reversed(recent)]
        avg_cpu = 0.0
        peak_cpu = 0.0
        peak_mem_kb = 0
        mem_total_kb = 0
        period_read_kb = 0.0
        period_write_kb = 0.0
        trend: list[dict[str, Any]] = []

        if rollups:
            total_samples = sum(int(r["samples"]) for r in rollups)
            if total_samples > 0:
                avg_cpu = sum(float(r["cpu_sum"]) for r in rollups) / total_samples
            peak_cpu = max(float(r["cpu_max"]) for r in rollups)
            peak_mem_kb = max(int(r["ram_used_kb_max"]) for r in rollups)
            mem_total_kb = max((int(r["mem_total_kb"]) for r in rollups), default=0)
            period_read_kb = sum(float(r["disk_read_kb_sum"]) for r in rollups)
            period_write_kb = sum(float(r["disk_write_kb_sum"]) for r in rollups)

            if window != "live" and len(rollups) >= 10:
                step = max(1, len(rollups) // 18)
                sampled = [rollups[i] for i in range(0, len(rollups), step)]
                if sampled[-1] != rollups[-1]:
                    sampled.append(rollups[-1])
                fmt = "%H:%M" if window == "24h" else "%m/%d"
                for r in sampled[-20:]:
                    s = max(1, int(r["samples"]))
                    lbl = datetime.fromtimestamp(int(r["bucket_epoch"])).strftime(fmt)
                    trend.append(
                        {
                            "label": lbl,
                            "cpu": round(float(r["cpu_sum"]) / s, 1),
                            "ram": round(float(r["ram_pct_sum"]) / s, 1),
                            "gpu": round(float(r["gpu_sum"]) / s, 1),
                        }
                    )
                if recent_list:
                    latest = recent_list[-1]
                    trend.append(
                        {
                            "label": "Now",
                            "cpu": round(float(latest.get("total_cpu_percent", 0.0)), 1),
                            "ram": round(float(latest.get("mem_used_percent", 0.0)), 1),
                            "gpu": round(float(latest.get("gpu_usage_percent", 0.0)), 1),
                        }
                    )

        if not trend and recent_list:
            if not rollups:
                avg_cpu = sum(float(m.get("total_cpu_percent", 0.0)) for m in recent_list) / len(recent_list)
                peak_cpu = max(float(m.get("total_cpu_percent", 0.0)) for m in recent_list)
                peak_mem_kb = max(int(m.get("mem_used_kb", 0)) for m in recent_list)
                mem_total_kb = max((int(m.get("mem_total_kb", 0)) for m in recent_list), default=0)
            slice_rows = recent_list[-60:] if window == "live" else recent_list
            if window != "live" and len(slice_rows) > 24:
                step = max(1, len(slice_rows) // 20)
                sampled_r = [slice_rows[i] for i in range(0, len(slice_rows), step)]
                if sampled_r[-1] != slice_rows[-1]:
                    sampled_r.append(slice_rows[-1])
            else:
                sampled_r = slice_rows
            for m in sampled_r:
                ts_raw = str(m.get("timestamp", ""))
                if window == "live" and len(ts_raw) >= 19:
                    lbl = ts_raw[11:19]
                elif len(ts_raw) >= 16:
                    lbl = ts_raw[11:16]
                else:
                    lbl = ts_raw
                trend.append(
                    {
                        "label": lbl,
                        "cpu": round(float(m.get("total_cpu_percent", 0.0)), 1),
                        "ram": round(float(m.get("mem_used_percent", 0.0)), 1),
                        "gpu": round(float(m.get("gpu_usage_percent", 0.0)), 1),
                    }
                )

        peak_mem_gb = round(peak_mem_kb / (1024.0 * 1024.0), 2)
        total_mem_gb = round(mem_total_kb / (1024.0 * 1024.0), 2)
        peak_mem_pct = round((peak_mem_kb / mem_total_kb) * 100.0, 1) if mem_total_kb > 0 else 0.0

        return {
            "window": window,
            "avg_cpu_percent": round(avg_cpu, 1),
            "peak_cpu_percent": round(peak_cpu, 1),
            "peak_mem_gb": peak_mem_gb,
            "peak_mem_percent": peak_mem_pct,
            "total_mem_gb": total_mem_gb,
            "period_disk_read_bytes": int(period_read_kb * 1024),
            "period_disk_write_bytes": int(period_write_kb * 1024),
            "trend": trend,
        }

    def get_alert_breakdown(self) -> dict[str, Any]:
        with self._lock:
            open_rows = self._conn.execute(
                "SELECT rule_id, severity, COUNT(*) AS cnt FROM alerts WHERE status = 'OPEN' "
                "GROUP BY rule_id, severity ORDER BY cnt DESC, rule_id ASC"
            ).fetchall()
            sev_rows = self._conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM alerts WHERE status = 'OPEN' GROUP BY severity"
            ).fetchall()

        sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for sr in sev_rows:
            s = str(sr["severity"]).upper()
            if s in sev_counts:
                sev_counts[s] = int(sr["cnt"])

        total_open = sum(int(r["cnt"]) for r in open_rows)
        rules: list[dict[str, Any]] = []
        for r in open_rows:
            cnt = int(r["cnt"])
            pct = round((cnt / total_open) * 100.0) if total_open > 0 else 0
            rules.append(
                {
                    "rule_id": str(r["rule_id"]),
                    "severity": str(r["severity"]),
                    "count": cnt,
                    "percent": pct,
                }
            )
        return {
            "total_open": total_open,
            "severity_counts": sev_counts,
            "rules": rules,
        }
