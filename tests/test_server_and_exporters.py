"""Integration tests for loopback UDP LocalDnsSinkholeServer, simulator, and CSV/JSON exporters."""

from __future__ import annotations

import csv
import json
import socket
from pathlib import Path

from src.core.blocklist_engine import BlocklistEngine
from src.core.dns_server import LocalDnsSinkholeServer
from src.core.log_exporter import export_dns_audit_json, export_query_log_csv
from src.core.traffic_simulator import run_demo_traffic_burst, send_udp_dns_query
from src.core.ttl_cache import DnsTtlCache
from src.models.dns_models import QueryAction, QueryLogEntry


def test_loopback_udp_pipeline_local_blocked_allowlisted_cached(
    running_dns_server: tuple[LocalDnsSinkholeServer, int, list[QueryLogEntry]],
) -> None:
    server, port, logs = running_dns_server

    # 1. Local static override
    res_local = send_udp_dns_query("127.0.0.1", port, "dev.local", qtype=1)
    assert res_local["success"] is True
    assert res_local["answer_summary"] == "127.0.0.1"

    # 2. Blocked ad domain -> 0.0.0.0
    res_blocked = send_udp_dns_query("127.0.0.1", port, "sub.doubleclick.net", qtype=1)
    assert res_blocked["success"] is True
    assert res_blocked["answer_summary"] == "0.0.0.0"

    # 3. Allowlist overrides blocklist
    server.blocklist.add_allow_rule("sub.doubleclick.net")
    res_allowed = send_udp_dns_query("127.0.0.1", port, "sub.doubleclick.net", qtype=1)
    assert res_allowed["success"] is True
    assert res_allowed["answer_summary"] != "0.0.0.0"

    # 4. Repeat lookup hits TTL cache
    res_cached = send_udp_dns_query("127.0.0.1", port, "sub.doubleclick.net", qtype=1)
    assert res_cached["success"] is True
    assert res_cached["answer_summary"] == res_allowed["answer_summary"]

    actions = [entry.action for entry in logs]
    assert QueryAction.LOCAL in actions
    assert QueryAction.BLOCKED in actions
    assert QueryAction.ALLOWED in actions
    assert QueryAction.CACHED in actions


def test_port_fallback_on_permission_error(monkeypatch) -> None:
    original_bind = socket.socket.bind
    attempted_ports: list[int] = []

    def fake_bind(self: socket.socket, address):  # type: ignore[no-untyped-def]
        host, port = address
        attempted_ports.append(port)
        if port == 53:
            raise PermissionError("Port 53 requires Administrator privileges")
        return original_bind(self, (host, 0))

    monkeypatch.setattr(socket.socket, "bind", fake_bind)

    srv = LocalDnsSinkholeServer(
        blocklist=BlocklistEngine(),
        cache=DnsTtlCache(),
        offline_mode=True,
    )
    ok, bound_port, notice = srv.start(host="127.0.0.1", preferred_port=53, fallback_port=5353)
    try:
        assert ok is True
        assert bound_port > 0
        assert srv.used_fallback_port is True
        assert 53 in attempted_ports
        assert "fallback" in notice.lower()
    finally:
        srv.stop()


def test_demo_traffic_burst_and_forensic_exporters(
    running_dns_server: tuple[LocalDnsSinkholeServer, int, list[QueryLogEntry]],
    tmp_path: Path,
) -> None:
    server, port, logs = running_dns_server

    results = run_demo_traffic_burst("127.0.0.1", port, count=16)
    assert len(results) == 16
    assert all(r["success"] for r in results)

    stats = server.get_stats()
    assert stats.total_queries >= 16
    assert stats.blocked_queries > 0
    assert stats.cached_queries > 0
    assert stats.local_queries > 0

    csv_file = tmp_path / "queries.csv"
    export_query_log_csv(logs, csv_file)
    assert csv_file.exists()
    with csv_file.open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.reader(fh))
    assert rows[0] == [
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
    assert len(rows) == len(logs) + 1

    json_file = tmp_path / "audit.json"
    export_dns_audit_json(stats, logs, server.list_local_records(), json_file)
    assert json_file.exists()
    data = json.loads(json_file.read_text(encoding="utf-8"))
    assert data["summary_stats"]["total_queries"] == stats.total_queries
    assert data["query_log_count"] == len(logs)
    assert len(data["local_records"]) == len(server.list_local_records())
