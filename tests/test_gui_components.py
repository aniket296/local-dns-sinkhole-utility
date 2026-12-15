"""Automated Tkinter/TTK component, dual-chart edge-case, and 4-tab workspace tests."""

from __future__ import annotations

import tkinter as tk
from typing import Generator

import pytest

from src.gui.components.dns_charts import DnsChartsPanel
from src.gui.components.dns_tabs import DnsTabsWorkspace
from src.gui.components.kpi_strip import KpiStrip
from src.gui.components.toolbar import StudioToolbar
from src.gui.styles import apply_studio_theme
from src.models.dns_models import (
    BlockRule,
    LocalRecord,
    QueryAction,
    QueryLogEntry,
    RuleCategory,
    ServerStats,
    SinkholeMode,
)


@pytest.fixture()
def tk_root(session_tk_root: tk.Tk) -> Generator[tk.Toplevel, None, None]:
    win = tk.Toplevel(session_tk_root)
    win.withdraw()
    apply_studio_theme(win)
    try:
        yield win
    finally:
        try:
            win.destroy()
        except tk.TclError:
            pass


# ---------------------------------------------------------------------------
# 2.1 Toolbar & Live DNS KPI Strip
# ---------------------------------------------------------------------------


def test_toolbar_controls_callbacks_and_port_badges(tk_root: tk.Tk) -> None:
    events: list[str] = []
    tb = StudioToolbar(
        tk_root,
        on_toggle_server=lambda: events.append("toggle"),
        on_simulate_burst=lambda: events.append("simulate"),
        on_flush_cache=lambda: events.append("flush"),
        on_export_csv=lambda: events.append("csv"),
        on_export_json=lambda: events.append("json"),
        on_settings_changed=lambda: events.append("settings"),
        default_port=53,
    )
    tb.pack(fill=tk.X)
    tk_root.update_idletasks()

    # Fire button callbacks programmatically
    tb.start_btn.invoke()
    tb.sim_btn.invoke()
    assert "toggle" in events
    assert "simulate" in events

    # Test dropdowns and port parsing
    tb.upstream_var.set("Offline Lab Mode")
    assert tb.get_upstream_config() == ("127.0.0.1", True)
    tb.sinkhole_var.set("NXDOMAIN")
    assert tb.get_sinkhole_mode() == SinkholeMode.NXDOMAIN
    tb.port_var.set("invalid")
    assert tb.get_port(fallback=5353) == 5353
    tb.port_var.set("53")
    assert tb.get_port() == 53

    # Verify Admin vs User port badge transitions
    tb.set_running_state(True, bound_port=53, is_admin=True)
    assert "PORT 53 (ADMIN)" in tb.badge_label.cget("text")
    tb.set_running_state(True, bound_port=5353, is_admin=False)
    assert "PORT 5353 (USER)" in tb.badge_label.cget("text")
    tb.set_running_state(False, is_admin=False)
    assert "USER MODE" in tb.badge_label.cget("text")
    tk_root.update_idletasks()


def test_kpi_strip_zero_and_high_volume_metrics(tk_root: tk.Tk) -> None:
    strip = KpiStrip(tk_root)
    strip.pack(fill=tk.X)
    tk_root.update_idletasks()

    # Zero state
    strip.update_metrics(ServerStats(), cache_size=0, status_text="Standby")
    assert strip.card_total.value_var.get() == "0"
    assert strip.card_blocked.value_var.get() == "0"
    assert strip.card_cache.value_var.get() == "0.0%"

    # High-volume state (62.5% blocked, 84.0% cache hit, 0.42 ms latency)
    stats = ServerStats(
        total_queries=1000,
        blocked_queries=625,
        cached_queries=840,
        local_queries=50,
        forwarded_queries=110,
        avg_latency_ms=0.42,
        active_block_rules=5022,
        active_allow_rules=14,
    )
    strip.update_metrics(stats, cache_size=312, status_text="Active :5353")
    tk_root.update_idletasks()

    assert strip.card_total.value_var.get() == "1,000"
    assert strip.card_blocked.value_var.get() == "625"
    assert "62.5%" in strip.card_blocked.sub_var.get()
    assert strip.card_cache.value_var.get() == "84.0%"
    assert "312" in strip.card_cache.sub_var.get()
    assert strip.card_latency.value_var.get() == "0.42 ms"
    assert strip.card_rules.value_var.get() == "5,022"
    assert "14" in strip.card_rules.sub_var.get()


# ---------------------------------------------------------------------------
# 2.2 Dual Pure-Tkinter Canvas Telemetry Charts
# ---------------------------------------------------------------------------


def test_dns_charts_empty_zero_spikes_top6_truncation_and_resize(tk_root: tk.Tk) -> None:
    panel = DnsChartsPanel(tk_root, window_seconds=60)
    panel.pack(fill=tk.BOTH, expand=True)
    tk_root.update_idletasks()

    # 1. Empty state
    panel.reset()
    tk_root.update_idletasks()
    assert len(panel.timeline_canvas.find_all()) > 0
    assert len(panel.bars_canvas.find_all()) > 0

    # 2. Flat 60s of zero traffic
    for _ in range(60):
        panel.push_tick(0, 0, {})
    assert len(panel.timeline_canvas.find_all()) > 0

    # 3. High-volume traffic spikes (500 qps) + 10 blocked domains (must truncate to top 6)
    ten_domains = {f"ad-{i}.tracker.invalid": (100 - i * 5) for i in range(10)}
    panel.push_tick(500, 320, ten_domains)
    assert len(panel._top_blocked) == 6
    assert panel._top_blocked[0][0] == "ad-0.tracker.invalid"
    assert len(panel.bars_canvas.find_all()) >= 6 * 3  # label + track + bar + count

    # 4. Extreme <Configure> canvas resizes (tiny 1px and wide 900x220)
    for w, h in [(1, 1), (120, 90), (900, 220)]:
        panel.timeline_canvas.configure(width=w, height=h)
        panel.bars_canvas.configure(width=w, height=h)
        panel.timeline_canvas.event_generate("<Configure>", width=w, height=h)
        panel.bars_canvas.event_generate("<Configure>", width=w, height=h)
        tk_root.update_idletasks()
        assert len(panel.timeline_canvas.find_all()) > 0
        assert len(panel.bars_canvas.find_all()) > 0


# ---------------------------------------------------------------------------
# 2.3 4-Tab DNS Operations Workspace
# ---------------------------------------------------------------------------


def test_dns_tabs_all_four_tabs_interactions_and_buffer_cap(tk_root: tk.Tk) -> None:
    cb_log: list[tuple] = []

    tabs = DnsTabsWorkspace(
        tk_root,
        on_allow_domain=lambda d: cb_log.append(("allow", d)),
        on_block_domain=lambda d, c: cb_log.append(("block", d, c)),
        on_remove_rule=lambda d, c: cb_log.append(("remove_rule", d, c)),
        on_import_blocklist=lambda c: cb_log.append(("import", c)),
        on_clear_log=lambda: (tabs.clear_query_log(), cb_log.append(("clear_log",))),
        on_add_local_record=lambda d, ip, ttl: cb_log.append(("add_local", d, ip, ttl)),
        on_remove_local_record=lambda d: cb_log.append(("remove_local", d)),
        on_run_query_test=lambda d, qt: cb_log.append(("query_test", d, qt)),
        on_copy_command=lambda lbl, cmd: cb_log.append(("copy", lbl, cmd)),
    )
    tabs.pack(fill=tk.BOTH, expand=True)
    tk_root.update_idletasks()

    # --- Tab 1: Live Query Log ---
    sample_entries = [
        QueryLogEntry(1, "12:00:01", "127.0.0.1", "doubleclick.net", "A", QueryAction.BLOCKED, "Blocked (Ads)", "0.0.0.0", 0.21),
        QueryLogEntry(2, "12:00:02", "127.0.0.1", "example.com", "A", QueryAction.ALLOWED, "Upstream 1.1.1.1", "93.184.216.34", 12.4),
        QueryLogEntry(3, "12:00:03", "127.0.0.1", "example.com", "A", QueryAction.CACHED, "Cache Hit", "93.184.216.34", 0.08),
        QueryLogEntry(4, "12:00:04", "127.0.0.1", "dev.local", "A", QueryAction.LOCAL, "Local Override -> 127.0.0.1", "127.0.0.1", 0.05),
        QueryLogEntry(5, "12:00:05", "127.0.0.1", "broken.test", "A", QueryAction.ERROR, "Upstream Timeout", "SERVFAIL", 2000.0),
    ]
    tabs.append_query_entries(sample_entries, max_buffer=50)
    assert len(tabs.log_tree.get_children()) == 5

    # Action filter
    tabs.log_action_var.set("BLOCKED")
    tabs.refresh_query_log_view()
    assert len(tabs.log_tree.get_children()) == 1

    # Select row & trigger Allow / Block callbacks
    first_item = tabs.log_tree.get_children()[0]
    tabs.log_tree.selection_set(first_item)
    tabs._handle_allow_selected_log()
    tabs._handle_block_selected_log()
    assert ("allow", "doubleclick.net") in cb_log
    assert ("block", "doubleclick.net", RuleCategory.CUSTOM) in cb_log

    # Search filter
    tabs.log_action_var.set("All")
    tabs.log_search_var.set("dev.local")
    assert len(tabs.log_tree.get_children()) == 1
    tabs.log_search_var.set("")

    # Rolling max_buffer cap enforcement
    bulk = [
        QueryLogEntry(100 + i, "12:01:00", "127.0.0.1", f"d{i}.test", "A", QueryAction.ALLOWED, "OK", "1.2.3.4", 0.1)
        for i in range(60)
    ]
    tabs.append_query_entries(bulk, max_buffer=25)
    assert len(tabs.get_all_query_entries()) == 25

    # Clear log
    tabs.clear_query_log()
    assert len(tabs.get_all_query_entries()) == 0
    assert len(tabs.log_tree.get_children()) == 0

    # --- Tab 2: Blocklist & Allowlist Manager ---
    tabs.set_rules_data(
        [
            BlockRule("doubleclick.net", RuleCategory.ADS, source="builtin"),
            BlockRule("telemetry.microsoft.com", RuleCategory.TELEMETRY, source="builtin"),
        ],
        ["safe.doubleclick.net"],
    )
    assert len(tabs.rules_tree.get_children()) == 3

    tabs.rule_search_var.set("telemetry")
    assert len(tabs.rules_tree.get_children()) == 1
    tabs.rule_search_var.set("")

    tabs.rule_domain_var.set("new-tracker.test")
    tabs.rule_cat_var.set(RuleCategory.MALWARE.value)
    tabs._handle_add_rule()
    assert ("block", "new-tracker.test", RuleCategory.MALWARE) in cb_log

    tabs.rule_domain_var.set("trusted.test")
    tabs.rule_cat_var.set(RuleCategory.ALLOWLIST.value)
    tabs._handle_add_rule()
    assert ("allow", "trusted.test") in cb_log

    tabs._handle_import_file()
    assert any(item[0] == "import" for item in cb_log)

    sel_rule = tabs.rules_tree.get_children()[0]
    tabs.rules_tree.selection_set(sel_rule)
    tabs._handle_remove_selected_rule()
    assert any(item[0] == "remove_rule" for item in cb_log)

    # --- Tab 3: Local Static DNS Records ---
    tabs.set_local_records_data(
        [
            LocalRecord("dev.local", "127.0.0.1", 300),
            LocalRecord("v6.local", "::1", 120),
        ]
    )
    assert len(tabs.local_tree.get_children()) == 2

    tabs.local_dom_var.set("api.local")
    tabs.local_ip_var.set("127.0.0.50")
    tabs.local_ttl_var.set("bad-ttl")  # Must fall back cleanly to 300
    tabs._handle_add_local()
    assert ("add_local", "api.local", "127.0.0.50", 300) in cb_log

    sel_loc = tabs.local_tree.get_children()[0]
    tabs.local_tree.selection_set(sel_loc)
    tabs._handle_remove_local()
    assert ("remove_local", "dev.local") in cb_log

    # --- Tab 4: Query Tester & Windows DNS Setup ---
    tabs.test_domain_var.set("telemetry.microsoft.com")
    tabs.test_qtype_var.set("AAAA")
    tabs._handle_send_query_test()
    assert ("query_test", "telemetry.microsoft.com", "AAAA") in cb_log

    tabs.set_query_test_result("Status: NOERROR | Answer: ::")
    assert "NOERROR" in tabs.test_output.get("1.0", tk.END)

    tabs.iface_var.set("Ethernet 2")
    tabs.update_windows_dns_commands(port=5353)
    assert 'name="Ethernet 2" static 127.0.0.1' in tabs._cmd_vars["set_local_dns"].get()
    assert 'name="Ethernet 2" dhcp' in tabs._cmd_vars["revert_dhcp"].get()
    assert "-port=5353" in tabs._cmd_vars["test_nslookup"].get()
