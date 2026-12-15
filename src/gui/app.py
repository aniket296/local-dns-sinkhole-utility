"""Main Tkinter application coordinator for Local DNS Sinkhole & Ad Blocker Utility."""

from __future__ import annotations

import ipaddress
import queue
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox
from typing import Callable

from src.core.blocklist_engine import BlocklistEngine
from src.core.dns_codec import QTYPE_BY_NAME
from src.core.dns_server import LocalDnsSinkholeServer
from src.core.log_exporter import export_dns_audit_json, export_query_log_csv
from src.core.traffic_simulator import run_demo_traffic_burst, send_udp_dns_query
from src.core.ttl_cache import DnsTtlCache
from src.gui.components.dns_charts import DnsChartsPanel
from src.gui.components.dns_tabs import DnsTabsWorkspace
from src.gui.components.kpi_strip import KpiStrip
from src.gui.components.toolbar import StudioToolbar
from src.gui.styles import (
    BG_CANVAS,
    BG_SURFACE,
    BORDER,
    FONT_SMALL,
    TEXT_MUTED,
    apply_studio_theme,
)
from src.models.dns_models import (
    LocalRecord,
    QueryAction,
    QueryLogEntry,
    RuleCategory,
    normalize_domain,
)
from src.utils.config import (
    AppConfig,
    load_rules_config,
    save_rules_config,
)
from src.utils.logger import setup_logger
from src.utils.windows_dns import is_windows_admin


def _resolve_icon_path() -> Path | None:
    """Locate assets/app_icon.ico both in source tree and PyInstaller frozen bundles."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        candidate = Path(sys._MEIPASS) / "assets" / "app_icon.ico"
        if candidate.exists():
            return candidate
    project_root = Path(__file__).resolve().parent.parent.parent
    candidate = project_root / "assets" / "app_icon.ico"
    return candidate if candidate.exists() else None


class LocalDnsSinkholeApp:
    """High-DPI native Windows DNS Sinkhole Studio coordinator."""

    def __init__(self, root: tk.Tk, config: AppConfig | None = None) -> None:
        self.root = root
        self.config = config if config is not None else AppConfig.load()
        self.is_admin = is_windows_admin()

        self._status_queue: queue.Queue[str] = queue.Queue()
        self._query_queue: queue.Queue[QueryLogEntry] = queue.Queue()
        self._ui_task_queue: queue.Queue[Callable[[], None]] = queue.Queue()
        self._logger = setup_logger(level=self.config.log_level, status_queue=self._status_queue)

        # Core engines
        self.blocklist = BlocklistEngine(load_builtin=True)
        self.cache = DnsTtlCache(max_entries=self.config.cache_max_entries)

        custom_rules, allow_domains, local_records = load_rules_config()
        for rule in custom_rules:
            self.blocklist.add_block_rule(
                rule.domain,
                category=rule.category,
                source=rule.source,
                enabled=rule.enabled,
            )
        for dom in allow_domains:
            self.blocklist.add_allow_rule(dom)

        self.server = LocalDnsSinkholeServer(
            blocklist=self.blocklist,
            cache=self.cache,
            local_records={r.domain: r for r in local_records},
            upstream_host=self.config.upstream_dns_host,
            upstream_port=self.config.upstream_dns_port,
            upstream_timeout=self.config.upstream_timeout_sec,
            sinkhole_mode=self.config.sinkhole_mode,
            offline_mode=False,
            on_query_logged=self._enqueue_query_entry,
        )

        # Rolling 1-second counters for live timeline chart
        self._tick_lock = threading.Lock()
        self._pending_allowed_tick = 0
        self._pending_blocked_tick = 0
        self._closing = False
        self._after_poll_id: str | None = None
        self._after_chart_id: str | None = None

        # Window setup
        self.root.title("Local DNS Sinkhole & Ad Blocker Utility")
        self.root.geometry("1280x840")
        self.root.minsize(1080, 700)

        icon_path = _resolve_icon_path()
        if icon_path is not None:
            try:
                self.root.iconbitmap(str(icon_path))
            except tk.TclError:
                pass

        self.style = apply_studio_theme(self.root)
        self._build_layout()
        self._refresh_rules_and_records_ui()
        self._refresh_kpi_strip()

        self.root.protocol("WM_DELETE_WINDOW", self.shutdown)
        self._schedule_ui_polling()
        self._schedule_chart_tick()

    def _build_layout(self) -> None:
        self.container = tk.Frame(self.root, bg=BG_CANVAS)
        self.container.pack(fill=tk.BOTH, expand=True, padx=12, pady=(10, 8))

        default_port = (
            self.config.dns_preferred_port
            if self.is_admin
            else self.config.dns_fallback_port
        )
        self.toolbar = StudioToolbar(
            self.container,
            on_toggle_server=self._on_toggle_server,
            on_simulate_burst=self._on_simulate_burst,
            on_flush_cache=self._on_flush_cache,
            on_export_csv=self._on_export_csv,
            on_export_json=self._on_export_json,
            on_settings_changed=self._on_settings_changed,
            default_port=default_port,
        )
        self.toolbar.pack(fill=tk.X, pady=(0, 8))
        self.toolbar.set_running_state(False, is_admin=self.is_admin)

        self.kpi_strip = KpiStrip(self.container)
        self.kpi_strip.pack(fill=tk.X, pady=(0, 8))

        self.charts = DnsChartsPanel(self.container, window_seconds=60)
        self.charts.pack(fill=tk.X, pady=(0, 8))

        self.tabs = DnsTabsWorkspace(
            self.container,
            on_allow_domain=self._on_allow_domain,
            on_block_domain=self._on_block_domain,
            on_remove_rule=self._on_remove_rule,
            on_import_blocklist=self._on_import_blocklist,
            on_clear_log=self._on_clear_log,
            on_add_local_record=self._on_add_local_record,
            on_remove_local_record=self._on_remove_local_record,
            on_run_query_test=self._on_run_query_test,
            on_copy_command=self._on_copy_command,
        )
        self.tabs.pack(fill=tk.BOTH, expand=True)
        self.tabs.update_windows_dns_commands(default_port)

        self.status_var = tk.StringVar(
            value="Ready — click ▶ Start Resolver or 🧪 Simulate Traffic Burst."
        )
        status_bar = tk.Frame(
            self.root,
            bg=BG_SURFACE,
            highlightbackground=BORDER,
            highlightthickness=1,
        )
        status_bar.pack(fill=tk.X, side=tk.BOTTOM)
        tk.Label(
            status_bar,
            textvariable=self.status_var,
            bg=BG_SURFACE,
            fg=TEXT_MUTED,
            font=FONT_SMALL,
            anchor="w",
            padx=12,
            pady=4,
        ).pack(fill=tk.X)

    # ------------------------------------------------------------------
    # Thread-Safe Event Bridge & Periodic UI Loops
    # ------------------------------------------------------------------
    def _enqueue_query_entry(self, entry: QueryLogEntry) -> None:
        self._query_queue.put_nowait(entry)
        with self._tick_lock:
            if entry.action == QueryAction.BLOCKED:
                self._pending_blocked_tick += 1
            else:
                self._pending_allowed_tick += 1

    def _schedule_ui_polling(self) -> None:
        if self._closing:
            return
        self._drain_queues()
        self._after_poll_id = self.root.after(200, self._schedule_ui_polling)

    def _drain_queues(self) -> None:
        batch: list[QueryLogEntry] = []
        for _ in range(150):
            try:
                batch.append(self._query_queue.get_nowait())
            except queue.Empty:
                break

        if batch:
            self.tabs.append_query_entries(
                batch,
                max_buffer=self.config.max_query_log_buffer,
            )
            self._refresh_kpi_strip()
            self.charts.update_top_blocked(self.server.get_stats().top_blocked)

        for _ in range(50):
            try:
                task = self._ui_task_queue.get_nowait()
            except queue.Empty:
                break
            try:
                task()
            except tk.TclError:
                pass

        latest_status: str | None = None
        for _ in range(20):
            try:
                latest_status = self._status_queue.get_nowait()
            except queue.Empty:
                break
        if latest_status:
            self.status_var.set(latest_status)

    def _schedule_chart_tick(self) -> None:
        if self._closing:
            return
        with self._tick_lock:
            allowed_delta = self._pending_allowed_tick
            blocked_delta = self._pending_blocked_tick
            self._pending_allowed_tick = 0
            self._pending_blocked_tick = 0

        stats = self.server.get_stats()
        self.charts.push_tick(allowed_delta, blocked_delta, stats.top_blocked)
        self._after_chart_id = self.root.after(1000, self._schedule_chart_tick)

    def _refresh_kpi_strip(self) -> None:
        stats = self.server.get_stats()
        cache_stats = self.cache.stats()
        if self.server.is_running:
            mode_tag = "Offline Lab" if self.server.offline_mode else self.server.upstream_host
            status_txt = f"Active :{self.server.bound_port} ({mode_tag})"
        else:
            status_txt = "Standby"
        self.kpi_strip.update_metrics(
            stats=stats,
            cache_size=int(cache_stats["size"]),
            status_text=status_txt,
        )

    def _refresh_rules_and_records_ui(self) -> None:
        self.tabs.set_rules_data(
            self.blocklist.list_block_rules(),
            self.blocklist.list_allow_rules(),
        )
        self.tabs.set_local_records_data(self.server.list_local_records())
        self._refresh_kpi_strip()

    def _persist_rules(self) -> None:
        try:
            save_rules_config(
                custom_block_rules=self.blocklist.list_custom_block_rules(),
                allow_domains=self.blocklist.list_allow_rules(),
                local_records=self.server.list_local_records(),
            )
        except Exception as exc:
            self._logger.error("Failed to save rules.json: %s", exc)

    # ------------------------------------------------------------------
    # Toolbar & Resolver Lifecycle Actions
    # ------------------------------------------------------------------
    def _apply_toolbar_settings(self) -> None:
        upstream_host, offline_mode = self.toolbar.get_upstream_config()
        self.server.upstream_host = upstream_host
        self.server.offline_mode = offline_mode
        self.server.sinkhole_mode = self.toolbar.get_sinkhole_mode()

    def _on_settings_changed(self) -> None:
        self._apply_toolbar_settings()
        self._refresh_kpi_strip()
        mode_desc = "Offline Lab Mode" if self.server.offline_mode else self.server.upstream_host
        self.status_var.set(
            f"Updated resolver settings — Upstream: {mode_desc} | Sinkhole: {self.server.sinkhole_mode.value}"
        )

    def _on_toggle_server(self) -> None:
        if self.server.is_running:
            self.server.stop()
            self.toolbar.set_running_state(False, is_admin=self.is_admin)
            self._refresh_kpi_strip()
            self.status_var.set("Resolver stopped.")
            return

        self._apply_toolbar_settings()
        preferred = self.toolbar.get_port(fallback=self.config.dns_preferred_port)
        fallback = self.config.dns_fallback_port
        ok, bound_port, notice = self.server.start(
            host=self.config.dns_bind_host,
            preferred_port=preferred,
            fallback_port=fallback,
        )
        if not ok:
            messagebox.showerror("Resolver Bind Error", notice)
            self.status_var.set(notice)
            return

        self.toolbar.port_var.set(str(bound_port))
        self.toolbar.set_running_state(True, bound_port=bound_port, is_admin=self.is_admin)
        self.tabs.update_windows_dns_commands(bound_port)
        self._refresh_kpi_strip()
        self.status_var.set(notice)

    def _on_simulate_burst(self) -> None:
        if not self.server.is_running:
            # Auto-start in Offline Lab Mode so one-click simulation always works offline
            self.toolbar.upstream_var.set("Offline Lab Mode")
            self._apply_toolbar_settings()
            preferred = self.toolbar.get_port(fallback=self.config.dns_fallback_port)
            ok, bound_port, notice = self.server.start(
                host=self.config.dns_bind_host,
                preferred_port=preferred,
                fallback_port=self.config.dns_fallback_port,
            )
            if not ok:
                # Last-resort ephemeral port if both 53 and 5353 are busy
                ok, bound_port, notice = self.server.start(
                    host=self.config.dns_bind_host,
                    preferred_port=0,
                    fallback_port=0,
                )
            if not ok:
                messagebox.showerror("Simulator Error", notice)
                return
            self.toolbar.port_var.set(str(bound_port))
            self.toolbar.set_running_state(True, bound_port=bound_port, is_admin=self.is_admin)
            self.tabs.update_windows_dns_commands(bound_port)
            self._refresh_kpi_strip()

        host = self.server.bound_host
        port = self.server.bound_port
        self.status_var.set(f"Sending 24 simulated UDP DNS queries to {host}:{port}...")

        def _worker() -> None:
            results = run_demo_traffic_burst(host=host, port=port, count=24, delay_sec=0.02)
            ok_count = sum(1 for r in results if r.get("success"))
            if not self._closing:
                msg = f"Traffic burst complete: {ok_count}/{len(results)} UDP queries resolved on {host}:{port}."
                self._ui_task_queue.put_nowait(lambda m=msg: self.status_var.set(m))

        threading.Thread(target=_worker, name="dns-sim-burst", daemon=True).start()

    def _on_flush_cache(self) -> None:
        removed = self.cache.flush()
        self._refresh_kpi_strip()
        self.status_var.set(f"Flushed TTL response cache ({removed} entries removed).")

    def _on_export_csv(self) -> None:
        entries = self.tabs.get_all_query_entries()
        if not entries:
            messagebox.showinfo("Export Query CSV", "No query log entries available to export yet.")
            return
        file_path = filedialog.asksaveasfilename(
            title="Export Query Log CSV",
            defaultextension=".csv",
            initialfile="dns_query_log.csv",
            filetypes=[("CSV Files", "*.csv"), ("All Files", "*.*")],
        )
        if not file_path:
            return
        try:
            export_query_log_csv(entries, file_path)
            self.status_var.set(f"Exported {len(entries)} queries to {file_path}")
        except Exception as exc:
            messagebox.showerror("CSV Export Failed", str(exc))

    def _on_export_json(self) -> None:
        entries = self.tabs.get_all_query_entries()
        file_path = filedialog.asksaveasfilename(
            title="Export DNS Forensic Audit JSON",
            defaultextension=".json",
            initialfile="dns_forensic_audit.json",
            filetypes=[("JSON Files", "*.json"), ("All Files", "*.*")],
        )
        if not file_path:
            return
        try:
            export_dns_audit_json(
                stats=self.server.get_stats(),
                entries=entries,
                local_records=self.server.list_local_records(),
                json_path=file_path,
            )
            self.status_var.set(f"Exported DNS forensic audit JSON to {file_path}")
        except Exception as exc:
            messagebox.showerror("JSON Export Failed", str(exc))

    # ------------------------------------------------------------------
    # Rule, Local Record, Query Tester & Clipboard Handlers
    # ------------------------------------------------------------------
    def _on_allow_domain(self, domain: str) -> None:
        norm = normalize_domain(domain)
        if not norm:
            return
        self.blocklist.add_allow_rule(norm)
        self.cache.flush()
        self._persist_rules()
        self._refresh_rules_and_records_ui()
        self.status_var.set(f"Allowlisted '{norm}' (overrides blocklist).")

    def _on_block_domain(self, domain: str, category: RuleCategory) -> None:
        norm = normalize_domain(domain)
        if not norm:
            return
        self.blocklist.add_block_rule(norm, category=category, source="custom")
        self.cache.flush()
        self._persist_rules()
        self._refresh_rules_and_records_ui()
        self.status_var.set(f"Blocked '{norm}' under category {category.value}.")

    def _on_remove_rule(self, domain: str, category_label: str) -> None:
        if category_label == RuleCategory.ALLOWLIST.value:
            self.blocklist.remove_allow_rule(domain)
        else:
            self.blocklist.remove_block_rule(domain)
        self.cache.flush()
        self._persist_rules()
        self._refresh_rules_and_records_ui()
        self.status_var.set(f"Removed rule for '{domain}'.")

    def _on_import_blocklist(self, category: RuleCategory) -> None:
        file_path = filedialog.askopenfilename(
            title="Import hosts or Adblock Domain List",
            filetypes=[("Text / Hosts / List Files", "*.txt *.hosts *.list *.*")],
        )
        if not file_path:
            return
        try:
            count = self.blocklist.import_hosts_or_domain_file(file_path, category=category)
            self.cache.flush()
            self._persist_rules()
            self._refresh_rules_and_records_ui()
            self.status_var.set(f"Imported {count} domains from {Path(file_path).name}.")
        except Exception as exc:
            messagebox.showerror("Import Failed", str(exc))

    def _on_clear_log(self) -> None:
        self.tabs.clear_query_log()
        self.status_var.set("Cleared live query log view.")

    def _on_add_local_record(self, domain: str, ip_address: str, ttl: int) -> None:
        try:
            ipaddress.ip_address(ip_address.strip())
        except ValueError:
            messagebox.showerror("Invalid IP Address", f"'{ip_address}' is not a valid IPv4 or IPv6 address.")
            return
        rec = LocalRecord(domain=domain, ip_address=ip_address, ttl=ttl, enabled=True)
        self.server.add_local_record(rec)
        self.cache.flush()
        self._persist_rules()
        self._refresh_rules_and_records_ui()
        self.status_var.set(f"Saved local DNS override: {rec.domain} -> {rec.ip_address} (TTL {rec.ttl}s)")

    def _on_remove_local_record(self, domain: str) -> None:
        if self.server.remove_local_record(domain):
            self.cache.flush()
            self._persist_rules()
            self._refresh_rules_and_records_ui()
            self.status_var.set(f"Removed local DNS override for '{domain}'.")

    def _on_run_query_test(self, domain: str, qtype_name: str) -> None:
        if not self.server.is_running:
            self.tabs.set_query_test_result(
                "Resolver is currently stopped. Click '▶ Start Resolver' in the toolbar first."
            )
            return

        host = self.server.bound_host
        port = self.server.bound_port
        qtype = QTYPE_BY_NAME.get(qtype_name.upper(), 1)
        self.tabs.set_query_test_result(f"Querying {host}:{port} for {domain} ({qtype_name})...")

        def _worker() -> None:
            res = send_udp_dns_query(host=host, port=port, domain=domain, qtype=qtype)
            formatted = (
                f"Target:  {host}:{port}\n"
                f"Query:   {res['domain']}  [{res['qtype']}]\n"
                f"Status:  {res['rcode']}   |   Latency: {res['latency_ms']:.2f} ms\n"
                f"Answer:  {res['answer_summary']}"
            )
            if not self._closing:
                self._ui_task_queue.put_nowait(
                    lambda txt=formatted: self.tabs.set_query_test_result(txt)
                )

        threading.Thread(target=_worker, name="dns-query-tester", daemon=True).start()

    def _on_copy_command(self, label: str, command_text: str) -> None:
        if not command_text:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(command_text)
        self.root.update_idletasks()
        self.status_var.set(f"Copied to clipboard: {label}")

    def shutdown(self) -> None:
        """Stop background server, cancel Tkinter timers, and close cleanly."""
        self._closing = True
        for after_id in (self._after_poll_id, self._after_chart_id):
            if after_id is not None:
                try:
                    self.root.after_cancel(after_id)
                except tk.TclError:
                    pass
        try:
            self.server.stop()
        except Exception:
            pass
        try:
            self.root.destroy()
        except tk.TclError:
            pass
