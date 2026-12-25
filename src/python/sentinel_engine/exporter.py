"""OWASP-safe forensic report exporter (CSV formula-injection safe + JSON w/ SHA-256 digest)."""

from __future__ import annotations

import csv
import hashlib
import io
import json
from typing import Any

from .database import SentinelDatabase, utc_now_iso

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection per OWASP CSV Injection guidelines."""
    text = "" if value is None else str(value)
    if text.startswith(FORMULA_PREFIXES):
        return "'" + text
    return text


def export_alerts_csv(db: SentinelDatabase, limit: int = 1000) -> dict[str, Any]:
    alerts = db.list_alerts(limit=limit)
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["id", "timestamp", "rule_id", "severity", "category", "resource", "status", "summary", "evidence_json"])

    for a in alerts:
        writer.writerow(
            [
                sanitize_csv_cell(a["id"]),
                sanitize_csv_cell(a["timestamp"]),
                sanitize_csv_cell(a["rule_id"]),
                sanitize_csv_cell(a["severity"]),
                sanitize_csv_cell(a["category"]),
                sanitize_csv_cell(a["resource"]),
                sanitize_csv_cell(a["status"]),
                sanitize_csv_cell(a["summary"]),
                sanitize_csv_cell(a["evidence_json"]),
            ]
        )

    content = buf.getvalue()
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
    return {
        "format": "csv",
        "filename": f"sentinel_alerts_{utc_now_iso().replace(':', '-')}.csv",
        "record_count": len(alerts),
        "sha256": digest,
        "content": content,
    }


def export_alerts_json(db: SentinelDatabase, limit: int = 1000) -> dict[str, Any]:
    alerts = db.list_alerts(limit=limit)
    payload = {
        "generated_at": utc_now_iso(),
        "record_count": len(alerts),
        "alerts": alerts,
    }
    content = json.dumps(payload, indent=2)
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
    return {
        "format": "json",
        "filename": f"sentinel_alerts_{utc_now_iso().replace(':', '-')}.json",
        "record_count": len(alerts),
        "sha256": digest,
        "content": content,
    }
