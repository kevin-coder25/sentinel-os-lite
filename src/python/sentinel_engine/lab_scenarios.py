"""Controlled, sandboxed OS Lab test scenarios aligned with SentinelOS Lite Section 7."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from .config import SentinelConfig, validate_sandbox_path
from .database import SentinelDatabase
from .detection_engine import DetectionEngine
from .exporter import export_alerts_csv, export_alerts_json
from .native_bridge import NativeSentinelBridge

SCENARIO_NAMES = (
    "harmless_process",
    "parent_child",
    "fim_modify",
    "fim_delete",
    "controlled_zombie",
    "export_reports",
)


def run_scenario(
    name: str,
    config: SentinelConfig,
    db: SentinelDatabase,
    engine: DetectionEngine,
    bridge: NativeSentinelBridge,
    actor: str = "lab_runner",
) -> dict[str, Any]:
    if name == "all":
        results = [
            run_scenario(s, config, db, engine, bridge, actor=actor) for s in SCENARIO_NAMES
        ]
        passed = sum(1 for r in results if r["passed"])
        return {
            "scenario": "all",
            "passed": passed == len(results),
            "passed_count": passed,
            "total_count": len(results),
            "results": results,
        }

    if name not in SCENARIO_NAMES:
        raise ValueError(f"Unknown scenario '{name}'. Valid: {', '.join(SCENARIO_NAMES)}, all")

    t0 = time.monotonic()
    result: dict[str, Any]
    if name == "harmless_process":
        result = _scenario_harmless_process(bridge)
    elif name == "parent_child":
        result = _scenario_parent_child(bridge)
    elif name == "fim_modify":
        result = _scenario_fim_modify(config, db, engine, actor)
    elif name == "fim_delete":
        result = _scenario_fim_delete(config, db, engine, actor)
    elif name == "controlled_zombie":
        result = _scenario_controlled_zombie(db, engine, bridge)
    elif name == "export_reports":
        result = _scenario_export_reports(db)
    else:
        raise ValueError(name)

    result["duration_ms"] = round((time.monotonic() - t0) * 1000.0, 2)
    db.append_audit(
        actor=actor,
        action="LAB_SCENARIO_RUN",
        resource=f"lab:{name}",
        outcome="PASS" if result["passed"] else "FAIL",
        details={"duration_ms": result["duration_ms"], "summary": result.get("summary", "")},
    )
    return result


def _scenario_harmless_process(bridge: NativeSentinelBridge) -> dict[str, Any]:
    proc = subprocess.Popen(
        ["sleep", "3"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        shell=False,
    )
    try:
        time.sleep(0.1)
        snap = bridge.collect_snapshot()
        match = next((p for p in snap.get("processes", []) if int(p["pid"]) == proc.pid), None)
        passed = match is not None and match.get("name") == "sleep"
        return {
            "scenario": "harmless_process",
            "passed": passed,
            "summary": f"Observed harmless child sleep PID={proc.pid}" if passed else "Child process not observed",
            "evidence": match or {"expected_pid": proc.pid},
        }
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2)


def _scenario_parent_child(bridge: NativeSentinelBridge) -> dict[str, Any]:
    my_pid = os.getpid()
    proc = subprocess.Popen(
        ["sleep", "3"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        shell=False,
    )
    try:
        time.sleep(0.1)
        snap = bridge.collect_snapshot()
        match = next((p for p in snap.get("processes", []) if int(p["pid"]) == proc.pid), None)
        passed = match is not None and int(match.get("ppid", -1)) == my_pid
        return {
            "scenario": "parent_child",
            "passed": passed,
            "summary": f"Verified PPID={my_pid} for child PID={proc.pid}" if passed else "PPID mismatch",
            "evidence": {
                "expected_ppid": my_pid,
                "observed_proc": match,
            },
        }
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2)


def _scenario_fim_modify(
    config: SentinelConfig,
    db: SentinelDatabase,
    engine: DetectionEngine,
    actor: str,
) -> dict[str, Any]:
    target = Path(validate_sandbox_path("lab_fim_modify.txt", config.lab_sandbox_dir))
    target.write_text("sentinel-baseline-content-v1\n", encoding="utf-8")
    try:
        baseline = engine.add_fim_watch(str(target), actor=actor)
        target.write_text("sentinel-tampered-content-v2\n", encoding="utf-8")
        alerts = engine.scan_fim_path(baseline, bypass_cooldown=True)
        mod_alerts = [a for a in alerts if a["rule_id"] == "RULE-FIM-MOD-001"]
        passed = len(mod_alerts) == 1
        return {
            "scenario": "fim_modify",
            "passed": passed,
            "summary": f"Detected SHA-256 modification on {target.name}" if passed else "Modification alert missing",
            "evidence": {
                "path": str(target),
                "baseline_sha256": baseline["sha256"],
                "alerts": mod_alerts,
            },
        }
    finally:
        engine.remove_fim_watch(str(target), actor=actor)
        if target.exists():
            target.unlink()


def _scenario_fim_delete(
    config: SentinelConfig,
    db: SentinelDatabase,
    engine: DetectionEngine,
    actor: str,
) -> dict[str, Any]:
    target = Path(validate_sandbox_path("lab_fim_delete.txt", config.lab_sandbox_dir))
    target.write_text("sentinel-delete-check\n", encoding="utf-8")
    try:
        baseline = engine.add_fim_watch(str(target), actor=actor)
        target.unlink()
        alerts = engine.scan_fim_path(baseline, bypass_cooldown=True)
        del_alerts = [a for a in alerts if a["rule_id"] == "RULE-FIM-DEL-001"]
        passed = len(del_alerts) == 1
        return {
            "scenario": "fim_delete",
            "passed": passed,
            "summary": f"Detected deletion of monitored file {target.name}" if passed else "Deletion alert missing",
            "evidence": {
                "path": str(target),
                "baseline_sha256": baseline["sha256"],
                "alerts": del_alerts,
            },
        }
    finally:
        engine.remove_fim_watch(str(target), actor=actor)
        if target.exists():
            target.unlink()


def _scenario_controlled_zombie(
    db: SentinelDatabase,
    engine: DetectionEngine,
    bridge: NativeSentinelBridge,
) -> dict[str, Any]:
    # Spawn a fresh single-threaded Python subprocess so os.fork() is 100% deadlock-free
    # and warning-free even when the host process holds C++ inotify threads.
    helper_code = (
        "import os, sys, time; "
        "pid = os.fork(); "
        "os._exit(0) if pid == 0 else None; "
        "print(pid, flush=True); "
        "time.sleep(1.5); "
        "os.waitpid(pid, 0)"
    )
    helper = subprocess.Popen(
        [sys.executable, "-c", helper_code],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        shell=False,
    )

    zombie_pid = -1
    detected_entry: dict[str, Any] | None = None
    try:
        if helper.stdout is not None:
            line = helper.stdout.readline().strip()
            if line.isdigit():
                zombie_pid = int(line)

        for _ in range(30):
            zres = bridge.detect_zombies()
            for z in zres.get("zombies", []):
                if (zombie_pid > 0 and int(z["pid"]) == zombie_pid) or int(z["ppid"]) == helper.pid:
                    detected_entry = z
                    break
            if detected_entry is not None:
                break
            time.sleep(0.03)

        emitted: list[dict[str, Any]] = []
        if detected_entry is not None:
            aid = db.insert_alert(
                rule_id="RULE-ZOMBIE-001",
                severity="HIGH",
                category="PROCESS",
                resource=f"pid:{detected_entry['pid']}",
                summary=f"Controlled lab zombie detected: PID {detected_entry['pid']}, PPID {helper.pid}",
                evidence=detected_entry,
            )
            emitted.append({"id": aid, "rule_id": "RULE-ZOMBIE-001"})

        passed = detected_entry is not None and int(detected_entry.get("ppid", -1)) == helper.pid
        return {
            "scenario": "controlled_zombie",
            "passed": passed,
            "summary": (
                f"Detected and reaped controlled zombie PID={detected_entry['pid']} (PPID={helper.pid})"
                if passed and detected_entry
                else f"Zombie PID={zombie_pid} exited/reaped before observation"
            ),
            "evidence": {
                "zombie": detected_entry,
                "alerts": emitted,
            },
        }
    finally:
        if helper.stdout is not None:
            helper.stdout.close()
        try:
            helper.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            helper.kill()
            helper.wait(timeout=2.0)


def _scenario_export_reports(db: SentinelDatabase) -> dict[str, Any]:
    csv_res = export_alerts_csv(db, limit=100)
    json_res = export_alerts_json(db, limit=100)
    parsed = json.loads(json_res["content"])
    csv_lines = csv_res["content"].splitlines()
    has_header = len(csv_lines) >= 1 and "rule_id" in csv_lines[0] and "evidence_json" in csv_lines[0]
    passed = (
        has_header
        and len(csv_res["sha256"]) == 64
        and len(json_res["sha256"]) == 64
        and "alerts" in parsed
    )
    return {
        "scenario": "export_reports",
        "passed": passed,
        "summary": f"Exported {csv_res['record_count']} alerts to CSV & JSON with SHA-256 digests",
        "evidence": {
            "record_count": csv_res["record_count"],
            "csv_sha256": csv_res["sha256"],
            "json_sha256": json_res["sha256"],
        },
    }
