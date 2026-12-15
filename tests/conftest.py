"""Shared pytest fixtures for Local DNS Sinkhole & Ad Blocker Utility."""

from __future__ import annotations

import tkinter as tk
from typing import Generator

import pytest

from src.core.blocklist_engine import BlocklistEngine
from src.core.dns_server import LocalDnsSinkholeServer
from src.core.ttl_cache import DnsTtlCache
from src.models.dns_models import LocalRecord, QueryLogEntry


@pytest.fixture(scope="session")
def session_tk_root() -> Generator[tk.Tk, None, None]:
    """Single hidden Tcl/Tk interpreter for the test session; individual tests use Toplevels."""
    root = tk.Tk()
    root.withdraw()
    try:
        yield root
    finally:
        try:
            root.destroy()
        except tk.TclError:
            pass


@pytest.fixture()
def blocklist_engine() -> BlocklistEngine:
    """Fresh BlocklistEngine pre-loaded with the built-in offline starter rules."""
    return BlocklistEngine(load_builtin=True)


@pytest.fixture()
def ttl_cache() -> DnsTtlCache:
    """Fresh DnsTtlCache configured for deterministic unit testing."""
    return DnsTtlCache(max_entries=128, min_ttl=0, max_ttl=600)


@pytest.fixture()
def running_dns_server(
    blocklist_engine: BlocklistEngine,
    ttl_cache: DnsTtlCache,
) -> Generator[tuple[LocalDnsSinkholeServer, int, list[QueryLogEntry]], None, None]:
    """Start a real loopback UDP LocalDnsSinkholeServer on ephemeral port 0 in offline mode."""
    logged_entries: list[QueryLogEntry] = []
    local_records = {
        "dev.local": LocalRecord(domain="dev.local", ip_address="127.0.0.1", ttl=300),
        "sinkhole.local": LocalRecord(domain="sinkhole.local", ip_address="127.0.0.1", ttl=300),
        "ipv6.local": LocalRecord(domain="ipv6.local", ip_address="::1", ttl=300),
    }

    server = LocalDnsSinkholeServer(
        blocklist=blocklist_engine,
        cache=ttl_cache,
        local_records=local_records,
        offline_mode=True,
        on_query_logged=logged_entries.append,
    )
    ok, port, _notice = server.start(host="127.0.0.1", preferred_port=0, fallback_port=0)
    assert ok and port > 0
    try:
        yield server, port, logged_entries
    finally:
        server.stop()
