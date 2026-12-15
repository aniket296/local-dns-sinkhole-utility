"""Full-stack End-to-End (E2E) GUI-to-UDP-Server workflow and persistence tests."""

from __future__ import annotations

import csv
import json
import time
import tkinter as tk
from pathlib import Path
from typing import Generator

import pytest

import src.gui.app as app_module
import src.utils.config as config_module
from src.gui.app import LocalDnsSinkholeApp
from src.models.dns_models import QueryAction, RuleCategory
from src.utils.config import AppConfig


def _pump_until(root: tk.Tk, condition, timeout_sec: float = 4.0) -> bool:
    """Pump Tkinter event loop cleanly until `condition()` returns True or timeout expires."""
    deadline = time.perf_counter() + timeout_sec
    while time.perf_counter() < deadline:
        root.update()
        if condition():
            return True
        time.sleep(0.02)
    root.update()
    return bool(condition())


@pytest.fixture()
def isolated_app(
    session_tk_root: tk.Tk,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[tuple[LocalDnsSinkholeApp, tk.Toplevel, Path], None, None]:
    """Boot LocalDnsSinkholeApp with isolated temp rules/log dir and ephemeral UDP port."""
    data_dir = tmp_path / ".local_dns_sinkhole"
    data_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(config_module, "get_app_data_dir", lambda: data_dir)

    cfg = AppConfig(
        dns_bind_host="127.0.0.1",
        dns_preferred_port=0,
        dns_fallback_port=0,
        upstream_dns_host="127.0.0.1",
        upstream_timeout_sec=0.5,
        cache_max_entries=512,
        max_query_log_buffer=500,
    )

    win = tk.Toplevel(session_tk_root)
    win.withdraw()
    app = LocalDnsSinkholeApp(win, config=cfg)
    app.toolbar.upstream_var.set("Offline Lab Mode")
    app.toolbar.port_var.set("0")
    app._apply_toolbar_settings()

    try:
        yield app, win, data_dir
    finally:
        if not app._closing:
            app.shutdown()


def test_e2e_app_boot_start_and_clean_shutdown(
    isolated_app: tuple[LocalDnsSinkholeApp, tk.Tk, Path],
) -> None:
    app, root, _data_dir = isolated_app

    assert app.toolbar is not None
    assert app.kpi_strip is not None
    assert app.charts is not None
    assert app.tabs is not None

    # Start resolver via toolbar toggle on ephemeral port 0
    ok, port, _ = app.server.start("127.0.0.1", 0, 0)
    assert ok and port > 0
    app.toolbar.set_running_state(True, bound_port=port, is_admin=False)
    root.update_idletasks()
    assert app.server.is_running is True

    # Invoke WM_DELETE_WINDOW shutdown handler
    app.shutdown()
    assert app._closing is True
    assert app.server.is_running is False


def test_e2e_one_click_traffic_burst_to_live_telemetry(
    isolated_app: tuple[LocalDnsSinkholeApp, tk.Tk, Path],
) -> None:
    app, root, _data_dir = isolated_app

    # Start on ephemeral port 0, then click Simulate Traffic Burst
    ok, port, _ = app.server.start("127.0.0.1", 0, 0)
    assert ok and port > 0
    app.toolbar.set_running_state(True, bound_port=port, is_admin=False)

    app._on_simulate_burst()

    completed = _pump_until(
        root,
        lambda: len(app.tabs.get_all_query_entries()) >= 24,
        timeout_sec=5.0,
    )
    assert completed, f"Expected >=24 logged entries, got {len(app.tabs.get_all_query_entries())}"

    # Force a chart tick to verify rolling timeline + top blocked bar chart update
    app._schedule_chart_tick()
    root.update_idletasks()

    assert int(app.kpi_strip.card_total.value_var.get().replace(",", "")) >= 24
    assert int(app.kpi_strip.card_blocked.value_var.get().replace(",", "")) > 0
    assert len(app.charts._top_blocked) > 0
    assert sum(app.charts._blocked_series) > 0

    actions = {e.action for e in app.tabs.get_all_query_entries()}
    assert QueryAction.BLOCKED in actions
    assert QueryAction.LOCAL in actions
    assert QueryAction.CACHED in actions


def test_e2e_allowlist_override_and_rules_json_persistence(
    isolated_app: tuple[LocalDnsSinkholeApp, tk.Tk, Path],
) -> None:
    app, root, data_dir = isolated_app

    ok, port, _ = app.server.start("127.0.0.1", 0, 0)
    assert ok and port > 0

    # 1. Query doubleclick.net via built-in Query Tester -> must be sinkholed (0.0.0.0)
    app._on_run_query_test("doubleclick.net", "A")
    got_blocked = _pump_until(
        root,
        lambda: "0.0.0.0" in app.tabs.test_output.get("1.0", tk.END),
        timeout_sec=3.0,
    )
    assert got_blocked, app.tabs.test_output.get("1.0", tk.END)

    # 2. Trigger one-click Allowlist override
    app._on_allow_domain("doubleclick.net")
    root.update_idletasks()

    # 3. Verify persistence in rules.json
    rules_file = data_dir / "rules.json"
    assert rules_file.exists()
    persisted = json.loads(rules_file.read_text(encoding="utf-8"))
    assert "doubleclick.net" in persisted["allow_domains"]

    # 4. Verify BlocklistEngine now evaluates doubleclick.net as Allowlisted
    is_blocked, cat, reason = app.blocklist.evaluate("doubleclick.net")
    assert is_blocked is False
    assert cat == RuleCategory.ALLOWLIST
    assert reason == "Allowlisted"


def test_e2e_custom_local_static_dns_override_and_invalid_ip_guard(
    isolated_app: tuple[LocalDnsSinkholeApp, tk.Tk, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app, root, _data_dir = isolated_app

    ok, port, _ = app.server.start("127.0.0.1", 0, 0)
    assert ok and port > 0

    # Verify invalid IP is rejected cleanly without crashing
    err_calls: list[tuple[str, str]] = []
    monkeypatch.setattr(
        app_module.messagebox,
        "showerror",
        lambda title, msg: err_calls.append((title, msg)),
    )
    app._on_add_local_record("bad.local", "not-an-ip", 300)
    assert len(err_calls) == 1

    # Add valid local static record and query via Tab 4 Query Tester
    app._on_add_local_record("studio.test.local", "127.0.0.42", 300)
    app._on_run_query_test("studio.test.local", "A")

    resolved = _pump_until(
        root,
        lambda: "127.0.0.42" in app.tabs.test_output.get("1.0", tk.END)
        and any(
            e.domain == "studio.test.local" and e.action == QueryAction.LOCAL
            for e in app.tabs.get_all_query_entries()
        ),
        timeout_sec=3.0,
    )
    assert resolved, app.tabs.test_output.get("1.0", tk.END)


def test_e2e_cache_flush_and_forensic_csv_json_export_roundtrip(
    isolated_app: tuple[LocalDnsSinkholeApp, tk.Tk, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app, root, _data_dir = isolated_app

    ok, port, _ = app.server.start("127.0.0.1", 0, 0)
    assert ok and port > 0

    # Populate cache and logs via burst
    app._on_simulate_burst()
    assert _pump_until(root, lambda: len(app.tabs.get_all_query_entries()) >= 24, timeout_sec=5.0)
    assert app.cache.stats()["size"] > 0

    # Flush cache -> size must reset to 0
    app._on_flush_cache()
    assert app.cache.stats()["size"] == 0

    # Export Query Log CSV
    csv_out = tmp_path / "e2e_queries.csv"
    monkeypatch.setattr(app_module.filedialog, "asksaveasfilename", lambda **_: str(csv_out))
    app._on_export_csv()
    assert csv_out.exists()
    with csv_out.open("r", encoding="utf-8-sig", newline="") as fh:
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
    assert len(rows) >= 25

    # Export Forensic Audit JSON
    json_out = tmp_path / "e2e_audit.json"
    monkeypatch.setattr(app_module.filedialog, "asksaveasfilename", lambda **_: str(json_out))
    app._on_export_json()
    assert json_out.exists()
    audit = json.loads(json_out.read_text(encoding="utf-8"))
    assert audit["summary_stats"]["total_queries"] >= 24
    assert audit["query_log_count"] >= 24
    assert len(audit["local_records"]) >= 2
