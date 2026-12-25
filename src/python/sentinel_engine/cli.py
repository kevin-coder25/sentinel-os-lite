"""Unified Python CLI for SentinelOS Lite monitoring, FIM, alerts, audit, and lab scenarios."""

from __future__ import annotations

import argparse
import json
import sys
import time

from .config import load_config
from .database import SentinelDatabase
from .detection_engine import DetectionEngine
from .exporter import export_alerts_csv, export_alerts_json
from .lab_scenarios import SCENARIO_NAMES, run_scenario
from .native_bridge import NativeSentinelBridge


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sentinel-cli", description="SentinelOS Lite CLI")
    parser.add_argument("--data-dir", default=None, help="Override data directory")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("status", help="Show system snapshot, FIM count, open alerts, and audit verification")
    p_ps = sub.add_parser("ps", help="List processes")
    p_ps.add_argument("--limit", type=int, default=20)
    p_ps.add_argument("--json", action="store_true")

    sub.add_parser("zombies", help="Detect zombie processes")

    p_fim = sub.add_parser("fim", help="File integrity management")
    fim_sub = p_fim.add_subparsers(dest="fim_cmd", required=True)
    p_fa = fim_sub.add_parser("add", help="Baseline a file")
    p_fa.add_argument("path")
    p_fr = fim_sub.add_parser("remove", help="Remove a file baseline")
    p_fr.add_argument("path")
    fim_sub.add_parser("list", help="List baselined files")
    fim_sub.add_parser("scan", help="Scan all baselined files now")

    p_alerts = sub.add_parser("alerts", help="List security alerts")
    p_alerts.add_argument("--severity", default=None)
    p_alerts.add_argument("--status", default=None)
    p_alerts.add_argument("--limit", type=int, default=50)

    p_export = sub.add_parser("export", help="Export alerts")
    p_export.add_argument("--format", choices=["csv", "json"], default="json")

    sub.add_parser("audit-verify", help="Verify tamper-evident audit hash chain")
    sub.add_parser("syscall-demo", help="Run native Linux syscall demonstration")

    p_lab = sub.add_parser("lab", help="Run controlled OS lab scenarios")
    p_lab.add_argument("scenario", choices=[*SCENARIO_NAMES, "all"])

    args = parser.parse_args(argv)
    cfg = load_config(args.data_dir)
    db = SentinelDatabase(cfg.db_path)
    bridge = NativeSentinelBridge()
    engine = DetectionEngine(db, cfg, bridge.stat_hash)

    try:
        if args.command == "status":
            bridge.collect_snapshot()
            time.sleep(0.1)
            snap = bridge.collect_snapshot()
            audit = db.verify_audit_chain()
            out = {
                "data_dir": str(cfg.data_dir),
                "process_count": snap.get("process_count"),
                "zombie_count": snap.get("zombie_count"),
                "total_cpu_percent": snap.get("total_cpu_percent"),
                "mem_used_percent": snap.get("mem_used_percent"),
                "fim_watch_count": len(db.list_fim_baselines()),
                "open_alerts": db.count_open_alerts(),
                "audit_chain_valid": audit["valid"],
            }
            print(json.dumps(out, indent=2))
            return 0

        if args.command == "ps":
            bridge.collect_snapshot()
            time.sleep(0.15)
            snap = bridge.collect_snapshot()
            if args.json:
                snap["processes"] = snap["processes"][: args.limit]
                print(json.dumps(snap, indent=2))
            else:
                print(f"Processes={snap['process_count']} Zombies={snap['zombie_count']} CPU={snap['total_cpu_percent']}%")
                for p in snap["processes"][: args.limit]:
                    print(f"{p['pid']:>6} {p['ppid']:>6} {p['state']} {p['cpu_percent']:>5.1f}% {p['rss_kb']/1024:>7.1f}MB {p['name']}")
            return 0

        if args.command == "zombies":
            print(json.dumps(bridge.detect_zombies(), indent=2))
            return 0

        if args.command == "fim":
            if args.fim_cmd == "add":
                print(json.dumps(engine.add_fim_watch(args.path, actor="cli"), indent=2))
            elif args.fim_cmd == "remove":
                print(json.dumps({"removed": engine.remove_fim_watch(args.path, actor="cli")}, indent=2))
            elif args.fim_cmd == "list":
                print(json.dumps(db.list_fim_baselines(), indent=2))
            elif args.fim_cmd == "scan":
                print(json.dumps(engine.scan_all_fim(bypass_cooldown=True), indent=2))
            return 0

        if args.command == "alerts":
            print(json.dumps(db.list_alerts(severity=args.severity, status=args.status, limit=args.limit), indent=2))
            return 0

        if args.command == "export":
            res = export_alerts_csv(db) if args.format == "csv" else export_alerts_json(db)
            print(res["content"])
            return 0

        if args.command == "audit-verify":
            res = db.verify_audit_chain()
            print(json.dumps(res, indent=2))
            return 0 if res["valid"] else 2

        if args.command == "syscall-demo":
            print(json.dumps(bridge.run_syscall_demo(), indent=2))
            return 0

        if args.command == "lab":
            res = run_scenario(args.scenario, cfg, db, engine, bridge, actor="cli")
            print(json.dumps(res, indent=2))
            return 0 if res.get("passed") else 1

        return 1
    finally:
        bridge.close()
        db.close()


if __name__ == "__main__":
    raise SystemExit(main())
