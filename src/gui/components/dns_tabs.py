"""4-tab DNS Operations Workspace: Live Query Log, Blocklist Manager, Local DNS, and Query Tester."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk
from typing import Callable

from src.gui.styles import (
    AMBER,
    BG_CANVAS,
    BG_INPUT,
    BG_SURFACE,
    BORDER,
    CYBER_CRIMSON,
    CYBER_ICE,
    EMERALD,
    FONT_MONO,
    FONT_MONO_SMALL,
    FONT_SECTION,
    FONT_SMALL,
    TEXT_MUTED,
    TEXT_PRIMARY,
)
from src.models.dns_models import (
    BlockRule,
    LocalRecord,
    QueryAction,
    QueryLogEntry,
    RuleCategory,
)
from src.utils.windows_dns import get_windows_netsh_commands


class DnsTabsWorkspace(ttk.Notebook):
    """4-tab operational workspace for live queries, filter rules, local overrides, and diagnostics."""

    def __init__(
        self,
        parent: tk.Widget,
        on_allow_domain: Callable[[str], None],
        on_block_domain: Callable[[str, RuleCategory], None],
        on_remove_rule: Callable[[str, str], None],
        on_import_blocklist: Callable[[RuleCategory], None],
        on_clear_log: Callable[[], None],
        on_add_local_record: Callable[[str, str, int], None],
        on_remove_local_record: Callable[[str], None],
        on_run_query_test: Callable[[str, str], None],
        on_copy_command: Callable[[str, str], None],
    ) -> None:
        super().__init__(parent)

        self._on_allow_domain = on_allow_domain
        self._on_block_domain = on_block_domain
        self._on_remove_rule = on_remove_rule
        self._on_import_blocklist = on_import_blocklist
        self._on_clear_log = on_clear_log
        self._on_add_local_record = on_add_local_record
        self._on_remove_local_record = on_remove_local_record
        self._on_run_query_test = on_run_query_test
        self._on_copy_command = on_copy_command

        self._all_entries: list[QueryLogEntry] = []
        self._all_block_rules: list[BlockRule] = []
        self._all_allow_rules: list[str] = []
        self._current_port: int = 53

        self._build_query_log_tab()
        self._build_rules_tab()
        self._build_local_records_tab()
        self._build_tester_and_setup_tab()

    # ------------------------------------------------------------------
    # Tab 1: Live Query Log
    # ------------------------------------------------------------------
    def _build_query_log_tab(self) -> None:
        tab = tk.Frame(self, bg=BG_SURFACE)
        self.add(tab, text="📜 Live Query Log")

        bar = tk.Frame(tab, bg=BG_SURFACE)
        bar.pack(fill=tk.X, padx=10, pady=8)

        tk.Label(bar, text="Search:", bg=BG_SURFACE, fg=TEXT_MUTED, font=FONT_SMALL).pack(
            side=tk.LEFT, padx=(0, 4)
        )
        self.log_search_var = tk.StringVar()
        self.log_search_var.trace_add("write", lambda *_: self.refresh_query_log_view())
        ttk.Entry(bar, textvariable=self.log_search_var, width=28).pack(side=tk.LEFT, padx=(0, 8))

        tk.Label(bar, text="Action:", bg=BG_SURFACE, fg=TEXT_MUTED, font=FONT_SMALL).pack(
            side=tk.LEFT, padx=(2, 4)
        )
        self.log_action_var = tk.StringVar(value="All")
        action_combo = ttk.Combobox(
            bar,
            textvariable=self.log_action_var,
            values=["All", "BLOCKED", "ALLOWED", "CACHED", "LOCAL", "ERROR"],
            state="readonly",
            width=11,
        )
        action_combo.pack(side=tk.LEFT, padx=(0, 10))
        action_combo.bind("<<ComboboxSelected>>", lambda _e: self.refresh_query_log_view())

        ttk.Button(
            bar,
            text="✅ Allow Selected Domain",
            style="Success.TButton",
            command=self._handle_allow_selected_log,
        ).pack(side=tk.LEFT, padx=(0, 6))

        ttk.Button(
            bar,
            text="🚫 Block Selected Domain",
            style="Danger.TButton",
            command=self._handle_block_selected_log,
        ).pack(side=tk.LEFT, padx=(0, 6))

        ttk.Button(bar, text="Clear Log", command=self._on_clear_log).pack(side=tk.RIGHT)

        tree_frame = tk.Frame(tab, bg=BG_SURFACE)
        tree_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))

        cols = ("id", "time", "client", "domain", "type", "action", "reason", "answer", "latency")
        self.log_tree = ttk.Treeview(tree_frame, columns=cols, show="headings", selectmode="browse")

        headings = {
            "id": ("#", 50, "center"),
            "time": ("Time", 95, "center"),
            "client": ("Client", 95, "center"),
            "domain": ("Domain", 230, "w"),
            "type": ("Type", 55, "center"),
            "action": ("Action", 82, "center"),
            "reason": ("Reason", 185, "w"),
            "answer": ("Answer", 160, "w"),
            "latency": ("Latency", 80, "e"),
        }
        for col, (label, width, anchor) in headings.items():
            self.log_tree.heading(col, text=label)
            self.log_tree.column(col, width=width, minwidth=45, anchor=anchor)

        self.log_tree.tag_configure(QueryAction.BLOCKED.value, foreground=CYBER_CRIMSON)
        self.log_tree.tag_configure(QueryAction.ALLOWED.value, foreground=CYBER_ICE)
        self.log_tree.tag_configure(QueryAction.CACHED.value, foreground=EMERALD)
        self.log_tree.tag_configure(QueryAction.LOCAL.value, foreground=AMBER)
        self.log_tree.tag_configure(QueryAction.ERROR.value, foreground="#FB7185")

        vsb = ttk.Scrollbar(tree_frame, orient=tk.VERTICAL, command=self.log_tree.yview)
        self.log_tree.configure(yscrollcommand=vsb.set)
        self.log_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        vsb.pack(side=tk.RIGHT, fill=tk.Y)

    def _entry_matches_filter(self, entry: QueryLogEntry) -> bool:
        act_filter = self.log_action_var.get()
        act_val = entry.action.value if isinstance(entry.action, QueryAction) else str(entry.action)
        if act_filter != "All" and act_val != act_filter:
            return False
        term = self.log_search_var.get().strip().lower()
        if term:
            haystack = f"{entry.domain} {entry.reason} {entry.answer_summary} {entry.client_ip}".lower()
            if term not in haystack:
                return False
        return True

    def _insert_log_row(self, entry: QueryLogEntry, at_top: bool = True) -> None:
        act_val = entry.action.value if isinstance(entry.action, QueryAction) else str(entry.action)
        values = (
            entry.entry_id,
            entry.timestamp,
            entry.client_ip,
            entry.domain,
            entry.qtype_name,
            act_val,
            entry.reason,
            entry.answer_summary,
            f"{entry.latency_ms:.2f} ms",
        )
        pos = 0 if at_top else tk.END
        self.log_tree.insert("", pos, values=values, tags=(act_val,))

    def append_query_entries(self, entries: list[QueryLogEntry], max_buffer: int = 2000) -> None:
        if not entries:
            return
        self._all_entries.extend(entries)
        if len(self._all_entries) > max_buffer:
            self._all_entries = self._all_entries[-max_buffer:]
        for entry in entries:
            if self._entry_matches_filter(entry):
                self._insert_log_row(entry, at_top=True)
        # Keep treeview snappy
        children = self.log_tree.get_children()
        if len(children) > 500:
            for item_id in children[500:]:
                self.log_tree.delete(item_id)

    def refresh_query_log_view(self) -> None:
        self.log_tree.delete(*self.log_tree.get_children())
        matched = [e for e in reversed(self._all_entries) if self._entry_matches_filter(e)][:500]
        for entry in matched:
            self._insert_log_row(entry, at_top=False)

    def clear_query_log(self) -> None:
        self._all_entries.clear()
        self.log_tree.delete(*self.log_tree.get_children())

    def get_all_query_entries(self) -> list[QueryLogEntry]:
        return list(self._all_entries)

    def _get_selected_log_domain(self) -> str | None:
        sel = self.log_tree.selection()
        if not sel:
            return None
        vals = self.log_tree.item(sel[0], "values")
        return str(vals[3]) if len(vals) >= 4 else None

    def _handle_allow_selected_log(self) -> None:
        dom = self._get_selected_log_domain()
        if dom:
            self._on_allow_domain(dom)

    def _handle_block_selected_log(self) -> None:
        dom = self._get_selected_log_domain()
        if dom:
            self._on_block_domain(dom, RuleCategory.CUSTOM)

    # ------------------------------------------------------------------
    # Tab 2: Blocklist & Allowlist Manager
    # ------------------------------------------------------------------
    def _build_rules_tab(self) -> None:
        tab = tk.Frame(self, bg=BG_SURFACE)
        self.add(tab, text="🛡️ Blocklist & Allowlist Manager")

        top = tk.Frame(tab, bg=BG_SURFACE)
        top.pack(fill=tk.X, padx=10, pady=8)

        tk.Label(top, text="Domain:", bg=BG_SURFACE, fg=TEXT_MUTED, font=FONT_SMALL).pack(
            side=tk.LEFT, padx=(0, 4)
        )
        self.rule_domain_var = tk.StringVar()
        ttk.Entry(top, textvariable=self.rule_domain_var, width=26).pack(side=tk.LEFT, padx=(0, 6))

        tk.Label(top, text="Category:", bg=BG_SURFACE, fg=TEXT_MUTED, font=FONT_SMALL).pack(
            side=tk.LEFT, padx=(2, 4)
        )
        self.rule_cat_var = tk.StringVar(value=RuleCategory.CUSTOM.value)
        ttk.Combobox(
            top,
            textvariable=self.rule_cat_var,
            values=[c.value for c in RuleCategory],
            state="readonly",
            width=12,
        ).pack(side=tk.LEFT, padx=(0, 6))

        ttk.Button(
            top,
            text="+ Add Rule",
            style="Primary.TButton",
            command=self._handle_add_rule,
        ).pack(side=tk.LEFT, padx=(0, 6))

        ttk.Button(
            top,
            text="📂 Import hosts/list File...",
            command=self._handle_import_file,
        ).pack(side=tk.LEFT, padx=(0, 6))

        ttk.Button(
            top,
            text="Remove Selected",
            style="Danger.TButton",
            command=self._handle_remove_selected_rule,
        ).pack(side=tk.LEFT, padx=(0, 8))

        tk.Label(top, text="Filter:", bg=BG_SURFACE, fg=TEXT_MUTED, font=FONT_SMALL).pack(
            side=tk.RIGHT, padx=(4, 4)
        )
        self.rule_search_var = tk.StringVar()
        self.rule_search_var.trace_add("write", lambda *_: self._refresh_rules_tree())
        ttk.Entry(top, textvariable=self.rule_search_var, width=18).pack(side=tk.RIGHT)

        tree_frame = tk.Frame(tab, bg=BG_SURFACE)
        tree_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))

        cols = ("domain", "category", "mode", "source")
        self.rules_tree = ttk.Treeview(tree_frame, columns=cols, show="headings", selectmode="browse")
        self.rules_tree.heading("domain", text="Domain / Suffix")
        self.rules_tree.heading("category", text="Category")
        self.rules_tree.heading("mode", text="Action")
        self.rules_tree.heading("source", text="Source")

        self.rules_tree.column("domain", width=360, anchor="w")
        self.rules_tree.column("category", width=130, anchor="center")
        self.rules_tree.column("mode", width=130, anchor="center")
        self.rules_tree.column("source", width=180, anchor="w")

        self.rules_tree.tag_configure("ALLOW", foreground=EMERALD)
        self.rules_tree.tag_configure("BLOCK", foreground=CYBER_CRIMSON)

        vsb = ttk.Scrollbar(tree_frame, orient=tk.VERTICAL, command=self.rules_tree.yview)
        self.rules_tree.configure(yscrollcommand=vsb.set)
        self.rules_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        vsb.pack(side=tk.RIGHT, fill=tk.Y)

    def set_rules_data(self, block_rules: list[BlockRule], allow_rules: list[str]) -> None:
        self._all_block_rules = list(block_rules)
        self._all_allow_rules = list(allow_rules)
        self._refresh_rules_tree()

    def _refresh_rules_tree(self) -> None:
        self.rules_tree.delete(*self.rules_tree.get_children())
        term = self.rule_search_var.get().strip().lower()

        for dom in self._all_allow_rules:
            if term and term not in dom and term not in "allowlist":
                continue
            self.rules_tree.insert(
                "",
                tk.END,
                values=(dom, RuleCategory.ALLOWLIST.value, "ALLOW OVERRIDE", "allowlist"),
                tags=("ALLOW",),
            )

        for rule in self._all_block_rules:
            if term and term not in rule.domain and term not in rule.category.value.lower() and term not in rule.source.lower():
                continue
            self.rules_tree.insert(
                "",
                tk.END,
                values=(rule.domain, rule.category.value, "SINKHOLE", rule.source),
                tags=("BLOCK",),
            )

    def _handle_add_rule(self) -> None:
        domain = self.rule_domain_var.get().strip()
        if not domain:
            return
        cat = RuleCategory(self.rule_cat_var.get())
        if cat == RuleCategory.ALLOWLIST:
            self._on_allow_domain(domain)
        else:
            self._on_block_domain(domain, cat)
        self.rule_domain_var.set("")

    def _handle_import_file(self) -> None:
        raw_cat = self.rule_cat_var.get()
        cat = RuleCategory.CUSTOM if raw_cat == RuleCategory.ALLOWLIST.value else RuleCategory(raw_cat)
        self._on_import_blocklist(cat)

    def _handle_remove_selected_rule(self) -> None:
        sel = self.rules_tree.selection()
        if not sel:
            return
        vals = self.rules_tree.item(sel[0], "values")
        if len(vals) >= 2:
            self._on_remove_rule(str(vals[0]), str(vals[1]))

    # ------------------------------------------------------------------
    # Tab 3: Local Static DNS Records
    # ------------------------------------------------------------------
    def _build_local_records_tab(self) -> None:
        tab = tk.Frame(self, bg=BG_SURFACE)
        self.add(tab, text="🏠 Local Static DNS Records")

        form = tk.Frame(tab, bg=BG_SURFACE)
        form.pack(fill=tk.X, padx=10, pady=8)

        tk.Label(form, text="Domain:", bg=BG_SURFACE, fg=TEXT_MUTED, font=FONT_SMALL).pack(
            side=tk.LEFT, padx=(0, 4)
        )
        self.local_dom_var = tk.StringVar()
        ttk.Entry(form, textvariable=self.local_dom_var, width=26).pack(side=tk.LEFT, padx=(0, 8))

        tk.Label(form, text="IPv4 / IPv6:", bg=BG_SURFACE, fg=TEXT_MUTED, font=FONT_SMALL).pack(
            side=tk.LEFT, padx=(0, 4)
        )
        self.local_ip_var = tk.StringVar(value="127.0.0.1")
        ttk.Entry(form, textvariable=self.local_ip_var, width=20).pack(side=tk.LEFT, padx=(0, 8))

        tk.Label(form, text="TTL (s):", bg=BG_SURFACE, fg=TEXT_MUTED, font=FONT_SMALL).pack(
            side=tk.LEFT, padx=(0, 4)
        )
        self.local_ttl_var = tk.StringVar(value="300")
        ttk.Entry(form, textvariable=self.local_ttl_var, width=7).pack(side=tk.LEFT, padx=(0, 8))

        ttk.Button(
            form,
            text="+ Save Local Record",
            style="Primary.TButton",
            command=self._handle_add_local,
        ).pack(side=tk.LEFT, padx=(0, 6))

        ttk.Button(
            form,
            text="Remove Selected",
            style="Danger.TButton",
            command=self._handle_remove_local,
        ).pack(side=tk.LEFT)

        tree_frame = tk.Frame(tab, bg=BG_SURFACE)
        tree_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))

        cols = ("domain", "ip", "ttl", "status")
        self.local_tree = ttk.Treeview(tree_frame, columns=cols, show="headings", selectmode="browse")
        self.local_tree.heading("domain", text="Local Domain")
        self.local_tree.heading("ip", text="Mapped IP Address")
        self.local_tree.heading("ttl", text="TTL (sec)")
        self.local_tree.heading("status", text="Status")

        self.local_tree.column("domain", width=320, anchor="w")
        self.local_tree.column("ip", width=220, anchor="w")
        self.local_tree.column("ttl", width=100, anchor="center")
        self.local_tree.column("status", width=120, anchor="center")
        self.local_tree.tag_configure("LOCAL", foreground=AMBER)

        vsb = ttk.Scrollbar(tree_frame, orient=tk.VERTICAL, command=self.local_tree.yview)
        self.local_tree.configure(yscrollcommand=vsb.set)
        self.local_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        vsb.pack(side=tk.RIGHT, fill=tk.Y)

    def set_local_records_data(self, records: list[LocalRecord]) -> None:
        self.local_tree.delete(*self.local_tree.get_children())
        for rec in records:
            self.local_tree.insert(
                "",
                tk.END,
                values=(rec.domain, rec.ip_address, rec.ttl, "ACTIVE" if rec.enabled else "DISABLED"),
                tags=("LOCAL",),
            )

    def _handle_add_local(self) -> None:
        domain = self.local_dom_var.get().strip()
        ip_addr = self.local_ip_var.get().strip()
        if not domain or not ip_addr:
            return
        try:
            ttl = max(1, int(self.local_ttl_var.get().strip()))
        except ValueError:
            ttl = 300
        self._on_add_local_record(domain, ip_addr, ttl)
        self.local_dom_var.set("")

    def _handle_remove_local(self) -> None:
        sel = self.local_tree.selection()
        if not sel:
            return
        vals = self.local_tree.item(sel[0], "values")
        if vals:
            self._on_remove_local_record(str(vals[0]))

    # ------------------------------------------------------------------
    # Tab 4: Query Tester & Windows DNS Setup
    # ------------------------------------------------------------------
    def _build_tester_and_setup_tab(self) -> None:
        tab = tk.Frame(self, bg=BG_SURFACE)
        self.add(tab, text="🔎 Query Tester & Windows DNS Setup")

        # Top Section: Live UDP Query Tester
        tester_box = tk.Frame(
            tab,
            bg=BG_CANVAS,
            highlightbackground=BORDER,
            highlightthickness=1,
        )
        tester_box.pack(fill=tk.X, padx=10, pady=(10, 8))

        tk.Label(
            tester_box,
            text="🔎 Built-In RFC 1035 UDP Query Tester",
            bg=BG_CANVAS,
            fg=CYBER_ICE,
            font=FONT_SECTION,
            anchor="w",
        ).pack(fill=tk.X, padx=10, pady=(8, 4))

        row = tk.Frame(tester_box, bg=BG_CANVAS)
        row.pack(fill=tk.X, padx=10, pady=(0, 6))

        tk.Label(row, text="Domain:", bg=BG_CANVAS, fg=TEXT_MUTED, font=FONT_SMALL).pack(
            side=tk.LEFT, padx=(0, 4)
        )
        self.test_domain_var = tk.StringVar(value="doubleclick.net")
        ttk.Entry(row, textvariable=self.test_domain_var, width=32).pack(side=tk.LEFT, padx=(0, 8))

        tk.Label(row, text="Type:", bg=BG_CANVAS, fg=TEXT_MUTED, font=FONT_SMALL).pack(
            side=tk.LEFT, padx=(0, 4)
        )
        self.test_qtype_var = tk.StringVar(value="A")
        ttk.Combobox(
            row,
            textvariable=self.test_qtype_var,
            values=["A", "AAAA"],
            state="readonly",
            width=8,
        ).pack(side=tk.LEFT, padx=(0, 8))

        ttk.Button(
            row,
            text="Send UDP Query",
            style="Primary.TButton",
            command=self._handle_send_query_test,
        ).pack(side=tk.LEFT)

        self.test_output = tk.Text(
            tester_box,
            height=4,
            bg=BG_INPUT,
            fg=TEXT_PRIMARY,
            font=FONT_MONO,
            relief="flat",
            highlightbackground=BORDER,
            highlightthickness=1,
            padx=8,
            pady=6,
            state=tk.DISABLED,
        )
        self.test_output.pack(fill=tk.X, padx=10, pady=(0, 10))
        self.set_query_test_result("Ready — start the resolver and click 'Send UDP Query' to test live UDP responses.")

        # Bottom Section: Safe Copyable Windows netsh Setup Guide
        guide_box = tk.Frame(
            tab,
            bg=BG_CANVAS,
            highlightbackground=BORDER,
            highlightthickness=1,
        )
        guide_box.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))

        hdr = tk.Frame(guide_box, bg=BG_CANVAS)
        hdr.pack(fill=tk.X, padx=10, pady=(8, 4))

        tk.Label(
            hdr,
            text="🪟 Safe Windows OS DNS Configuration (Copyable netsh Commands — Never Auto-Mutates Adapters)",
            bg=BG_CANVAS,
            fg=AMBER,
            font=FONT_SECTION,
            anchor="w",
        ).pack(side=tk.LEFT)

        iface_bar = tk.Frame(hdr, bg=BG_CANVAS)
        iface_bar.pack(side=tk.RIGHT)
        tk.Label(iface_bar, text="Interface:", bg=BG_CANVAS, fg=TEXT_MUTED, font=FONT_SMALL).pack(
            side=tk.LEFT, padx=(0, 4)
        )
        self.iface_var = tk.StringVar(value="Wi-Fi")
        self.iface_var.trace_add("write", lambda *_: self.update_windows_dns_commands(self._current_port))
        ttk.Entry(iface_bar, textvariable=self.iface_var, width=16).pack(side=tk.LEFT)

        self._cmd_vars: dict[str, tk.StringVar] = {}
        cmd_rows = [
            ("list_interfaces", "1. List Network Interfaces"),
            ("set_local_dns", "2. Point Windows DNS to 127.0.0.1 (Admin)"),
            ("revert_dhcp", "3. Revert Windows DNS to DHCP (Safe Reset)"),
            ("flush_cache", "4. Flush Windows OS DNS Cache"),
            ("test_nslookup", "5. Verify Resolver via nslookup"),
        ]

        rows_wrap = tk.Frame(guide_box, bg=BG_CANVAS)
        rows_wrap.pack(fill=tk.BOTH, expand=True, padx=10, pady=(2, 8))

        for key, label in cmd_rows:
            r = tk.Frame(rows_wrap, bg=BG_CANVAS)
            r.pack(fill=tk.X, pady=3)
            tk.Label(
                r,
                text=label,
                bg=BG_CANVAS,
                fg=TEXT_MUTED,
                font=FONT_SMALL,
                width=36,
                anchor="w",
            ).pack(side=tk.LEFT)

            var = tk.StringVar()
            self._cmd_vars[key] = var
            entry = tk.Entry(
                r,
                textvariable=var,
                bg=BG_INPUT,
                fg=TEXT_PRIMARY,
                font=FONT_MONO_SMALL,
                relief="flat",
                readonlybackground=BG_INPUT,
                state="readonly",
                highlightbackground=BORDER,
                highlightthickness=1,
            )
            entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(4, 6), ipady=3)

            ttk.Button(
                r,
                text="📋 Copy",
                command=lambda k=key, lbl=label: self._on_copy_command(lbl, self._cmd_vars[k].get()),
            ).pack(side=tk.RIGHT)

        self.update_windows_dns_commands(self._current_port)

    def _handle_send_query_test(self) -> None:
        domain = self.test_domain_var.get().strip()
        qtype = self.test_qtype_var.get().strip() or "A"
        if domain:
            self._on_run_query_test(domain, qtype)

    def set_query_test_result(self, text: str) -> None:
        self.test_output.configure(state=tk.NORMAL)
        self.test_output.delete("1.0", tk.END)
        self.test_output.insert("1.0", text)
        self.test_output.configure(state=tk.DISABLED)

    def update_windows_dns_commands(self, port: int = 53) -> None:
        self._current_port = int(port) if port else 53
        iface = self.iface_var.get().strip() or "Wi-Fi"
        cmds = get_windows_netsh_commands(interface_name=iface, port=self._current_port)
        for key, var in self._cmd_vars.items():
            var.set(cmds.get(key, ""))
