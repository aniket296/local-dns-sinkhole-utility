"""Forensic Query Log CSV and DNS Audit JSON exporters."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path

from src.models.dns_models import LocalRecord, QueryLogEntry, ServerStats


def export_query_log_csv(entries: list[QueryLogEntry], csv_path: str | Path) -> Path:
    """Export DNS query log entries to a UTF-8-SIG CSV file (Excel-safe on Windows)."""
    target = Path(csv_path)
    target.parent.mkdir(parents=True, exist_ok=True)

    headers = [
        "ID",
        "Timestamp",
        "Client_IP",
        "Domain",
        "Type",
        "Action",
        "Reason",
        "Answer",
        "Latency_ms",
    ]
    with target.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(headers)
        for entry in entries:
            writer.writerow(
                [
                    entry.entry_id,
                    entry.timestamp,
                    entry.client_ip,
                    entry.domain,
                    entry.qtype_name,
                    entry.action.value if hasattr(entry.action, "value") else str(entry.action),
                    entry.reason,
                    entry.answer_summary,
                    f"{entry.latency_ms:.3f}",
                ]
            )
    return target


def export_dns_audit_json(
    stats: ServerStats,
    entries: list[QueryLogEntry],
    local_records: list[LocalRecord],
    json_path: str | Path,
) -> Path:
    """Export complete structured DNS forensic audit report to JSON."""
    target = Path(json_path)
    target.parent.mkdir(parents=True, exist_ok=True)

    payload = {
        "schema_version": "1.0",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "summary_stats": stats.to_dict(),
        "local_records": [rec.to_dict() for rec in local_records],
        "query_log_count": len(entries),
        "query_log": [entry.to_dict() for entry in entries],
    }

    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return target
