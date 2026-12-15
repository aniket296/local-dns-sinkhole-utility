"""Deep-coverage backend edge-case tests for RFC 1035 codec, blocklist, cache, and UDP server."""

from __future__ import annotations

import os
import socket
import struct
from pathlib import Path

import pytest

from src.core.blocklist_engine import BlocklistEngine
from src.core.dns_codec import (
    build_dns_query,
    build_local_record_response,
    build_servfail_response,
    build_sinkhole_response,
    extract_response_summary_and_ttl,
    parse_dns_query,
    rewrite_txid,
)
from src.core.dns_server import LocalDnsSinkholeServer
from src.core.traffic_simulator import send_udp_dns_query
from src.core.ttl_cache import DnsTtlCache
from src.models.dns_models import (
    LocalRecord,
    QueryAction,
    QueryLogEntry,
    RuleCategory,
    SinkholeMode,
)


# ---------------------------------------------------------------------------
# 1.1 RFC 1035 Wire Codec & Hostile Packet Edge Cases
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_packet",
    [
        b"",
        b"\x00" * 11,  # 11-byte truncated header
        struct.pack("!HHHHHH", 0x1234, 0x0100, 0, 0, 0, 0),  # qdcount == 0
        struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\x20abc",  # label length > packet
        struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\x03www\x00\x00\x01",  # missing qclass
        struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\x40badlabel\x00\x00\x01\x00\x01",  # reserved bits
        os.urandom(37),
    ],
)
def test_parse_dns_query_hostile_and_truncated_packets(bad_packet: bytes) -> None:
    # Must never raise struct.error or IndexError
    result = parse_dns_query(bad_packet)
    if bad_packet == b"" or len(bad_packet) < 12 or bad_packet[4:6] == b"\x00\x00":
        assert result is None


def test_parse_dns_query_cyclic_pointer_dos_protection() -> None:
    # Self-referencing pointer at offset 12 -> 0xC00C
    self_cycle = struct.pack("!HHHHHH", 0xAAAA, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack("!HH", 1, 1)
    assert parse_dns_query(self_cycle) is None

    # 2-node pointer cycle: offset 12 points to 14, offset 14 points to 12
    two_node_cycle = (
        struct.pack("!HHHHHH", 0xBBBB, 0x0100, 1, 0, 0, 0)
        + b"\xc0\x0e"  # offset 12 -> 14
        + b"\xc0\x0c"  # offset 14 -> 12
        + struct.pack("!HH", 1, 1)
    )
    assert parse_dns_query(two_node_cycle) is None

    # Out-of-bounds pointer target
    oob_pointer = struct.pack("!HHHHHH", 0xCCCC, 0x0100, 1, 0, 0, 0) + b"\xc0\xff" + struct.pack("!HH", 1, 1)
    assert parse_dns_query(oob_pointer) is None


def test_sinkhole_local_and_servfail_synthesis_all_modes() -> None:
    # ZERO_IP on A, AAAA, TXT, MX
    for qtype, expected_summary in [(1, "0.0.0.0"), (28, "::"), (16, "NODATA"), (15, "NODATA")]:
        pkt = build_dns_query("ads.tracker.example", qtype=qtype, txid=0x1000 + qtype)
        q = parse_dns_query(pkt)
        assert q is not None
        resp = build_sinkhole_response(pkt, q, mode=SinkholeMode.ZERO_IP)
        summary, ttl = extract_response_summary_and_ttl(resp)
        assert summary == expected_summary
        assert ttl == 60

    # NXDOMAIN -> RCODE == 3, ANCOUNT == 0
    pkt_nx = build_dns_query("ads.tracker.example", qtype=1, txid=0x2222)
    q_nx = parse_dns_query(pkt_nx)
    assert q_nx is not None
    resp_nx = build_sinkhole_response(pkt_nx, q_nx, mode=SinkholeMode.NXDOMAIN)
    _txid, flags, _qd, ancount, _ns, _ar = struct.unpack_from("!HHHHHH", resp_nx, 0)
    assert (flags & 0x000F) == 3
    assert ancount == 0
    assert extract_response_summary_and_ttl(resp_nx)[0] == "NXDOMAIN"

    # Local record IPv4 and IPv6
    pkt_v4 = build_dns_query("app.local", qtype=1, txid=0x3333)
    q_v4 = parse_dns_query(pkt_v4)
    assert q_v4 is not None
    resp_v4 = build_local_record_response(pkt_v4, q_v4, "127.0.0.1", ttl=180)
    assert extract_response_summary_and_ttl(resp_v4) == ("127.0.0.1", 180)

    pkt_v6 = build_dns_query("app.local", qtype=28, txid=0x4444)
    q_v6 = parse_dns_query(pkt_v6)
    assert q_v6 is not None
    resp_v6 = build_local_record_response(pkt_v6, q_v6, "::1", ttl=240)
    assert extract_response_summary_and_ttl(resp_v6) == ("::1", 240)

    # SERVFAIL -> RCODE == 2
    sf = build_servfail_response(pkt_v4, q_v4)
    _, sf_flags, _, sf_an, _, _ = struct.unpack_from("!HHHHHH", sf, 0)
    assert (sf_flags & 0x000F) == 2
    assert sf_an == 0
    assert extract_response_summary_and_ttl(sf)[0] == "SERVFAIL"


def test_txid_rewrite_and_truncated_response_summary() -> None:
    pkt = build_dns_query("cache.example", qtype=1, txid=0x0001)
    q = parse_dns_query(pkt)
    assert q is not None
    resp = build_local_record_response(pkt, q, "10.0.0.5", ttl=95)
    rewritten = rewrite_txid(resp, 0xFACE)
    assert rewritten[:2] == b"\xfa\xce"
    assert rewritten[2:] == resp[2:]
    assert extract_response_summary_and_ttl(rewritten) == ("10.0.0.5", 95)

    # Truncated answer section must not crash
    truncated_resp = resp[:-3]
    summary, ttl = extract_response_summary_and_ttl(truncated_resp)
    assert isinstance(summary, str)
    assert ttl >= 1
    assert extract_response_summary_and_ttl(b"\x00\x01")[0] == "Malformed"


# ---------------------------------------------------------------------------
# 1.2 Blocklist Engine, Allowlist Precedence & TTL Cache Edge Cases
# ---------------------------------------------------------------------------


def test_suffix_matching_normalization_and_no_partial_label_false_positive() -> None:
    engine = BlocklistEngine(load_builtin=False)
    engine.add_block_rule("doubleclick.net", RuleCategory.ADS)

    assert engine.evaluate("doubleclick.net")[0] is True
    assert engine.evaluate("AD.DoubleClick.NET.")[0] is True
    assert engine.evaluate("a.b.c.doubleclick.net")[0] is True
    # Must NOT match partial label suffix
    assert engine.evaluate("notdoubleclick.net")[0] is False
    assert engine.evaluate("doubleclick.net.evil.org")[0] is False


def test_allowlist_override_precedence_over_blocklist() -> None:
    engine = BlocklistEngine(load_builtin=False)
    engine.add_block_rule("example-ads.com", RuleCategory.ADS)
    engine.add_allow_rule("safe.example-ads.com")

    blocked1, cat1, reason1 = engine.evaluate("safe.example-ads.com")
    assert blocked1 is False
    assert cat1 == RuleCategory.ALLOWLIST
    assert reason1 == "Allowlisted"

    blocked2, cat2, reason2 = engine.evaluate("api.safe.example-ads.com")
    assert blocked2 is False
    assert cat2 == RuleCategory.ALLOWLIST
    assert reason2 == "Allowlisted"

    blocked3, cat3, _ = engine.evaluate("track.example-ads.com")
    assert blocked3 is True
    assert cat3 == RuleCategory.ADS


def test_hosts_and_adblock_importer_edge_cases(tmp_path: Path) -> None:
    engine = BlocklistEngine(load_builtin=False)
    rules_file = tmp_path / "mixed.hosts"
    rules_file.write_text(
        "\n".join(
            [
                "# full comment",
                "! adblock comment",
                "",
                "   ",
                "0.0.0.0 ad1.test",
                "127.0.0.1 ad2.test # inline comment",
                "||tracker.test^",
                "plain.test",
                "127.0.0.1 localhost",
                "::1 localhost",
            ]
        ),
        encoding="utf-8",
    )

    imported = engine.import_hosts_or_domain_file(rules_file, category=RuleCategory.CUSTOM)
    assert imported == 4
    assert engine.evaluate("ad1.test")[0] is True
    assert engine.evaluate("sub.ad2.test")[0] is True
    assert engine.evaluate("cdn.tracker.test")[0] is True
    assert engine.evaluate("plain.test")[0] is True
    assert engine.evaluate("localhost")[0] is False


def test_ttl_cache_clamping_monotonic_expiration_and_lru_eviction(monkeypatch) -> None:
    now = [1000.0]
    monkeypatch.setattr("src.core.ttl_cache.time.monotonic", lambda: now[0])

    cache = DnsTtlCache(max_entries=3, min_ttl=15, max_ttl=100)

    # TTL below min_ttl (5s) -> clamped to 15s
    cache.put("min.test", 1, b"\x00\x01A", "1.1.1.1", ttl=5)
    # TTL above max_ttl (9999s) -> clamped to 100s
    cache.put("max.test", 1, b"\x00\x02B", "2.2.2.2", ttl=9999)
    cache.put("mid.test", 1, b"\x00\x03C", "3.3.3.3", ttl=50)

    # Advance 10s: min.test should still be alive (clamped to 15s)
    now[0] = 1010.0
    assert cache.get("min.test", 1, 0x1111) is not None

    # Advance to 1016s: min.test expired, max.test still alive
    now[0] = 1016.0
    misses_before = cache.stats()["misses"]
    assert cache.get("min.test", 1, 0x1112) is None
    assert cache.stats()["misses"] == misses_before + 1
    assert cache.get("max.test", 1, 0x1113) is not None

    # Advance to 1101s: max.test (clamped to 100s) expired
    now[0] = 1101.0
    assert cache.get("max.test", 1, 0x1114) is None

    # LRU eviction test with max_entries=3
    cache.flush()
    now[0] = 2000.0
    cache.put("e1.test", 1, b"\x00\x01E1", "10.0.0.1", ttl=60)
    cache.put("e2.test", 1, b"\x00\x02E2", "10.0.0.2", ttl=60)
    cache.put("e3.test", 1, b"\x00\x03E3", "10.0.0.3", ttl=60)

    # Promote e1.test to MRU; e2.test is now LRU
    assert cache.get("e1.test", 1, 0x2001) is not None
    cache.put("e4.test", 1, b"\x00\x04E4", "10.0.0.4", ttl=60)

    assert cache.get("e2.test", 1, 0x2002) is None  # evicted
    assert cache.get("e1.test", 1, 0x2003) is not None  # survived
    assert cache.get("e3.test", 1, 0x2004) is not None
    assert cache.get("e4.test", 1, 0x2005) is not None


# ---------------------------------------------------------------------------
# 1.3 Loopback UDP Server, Privilege Fallback & Pipeline Precedence
# ---------------------------------------------------------------------------


def test_port_53_permission_error_falls_back_to_5353(monkeypatch) -> None:
    original_bind = socket.socket.bind
    bound_ports: list[int] = []

    def fake_bind(self: socket.socket, addr):  # type: ignore[no-untyped-def]
        host, port = addr
        if port == 53:
            raise PermissionError("Requires Administrator")
        if port == 5353:
            # Bind ephemeral port if 5353 is busy on host, or 5353 directly if free
            try:
                original_bind(self, (host, 5353))
                bound_ports.append(5353)
                return
            except OSError:
                original_bind(self, (host, 0))
                bound_ports.append(self.getsockname()[1])
                return
        original_bind(self, addr)

    monkeypatch.setattr(socket.socket, "bind", fake_bind)

    srv = LocalDnsSinkholeServer(
        blocklist=BlocklistEngine(),
        cache=DnsTtlCache(),
        offline_mode=True,
    )
    ok, port, notice = srv.start(host="127.0.0.1", preferred_port=53, fallback_port=5353)
    try:
        assert ok is True
        assert port == bound_ports[0]
        assert srv.used_fallback_port is True
        assert "fallback" in notice.lower()
    finally:
        srv.stop()
        assert srv.is_running is False


def test_strict_pipeline_precedence_on_loopback_server() -> None:
    logs: list[QueryLogEntry] = []
    bl = BlocklistEngine(load_builtin=False)
    bl.add_block_rule("override.test", RuleCategory.MALWARE)
    bl.add_block_rule("blocked-only.test", RuleCategory.ADS)
    bl.add_block_rule("allowed-override.test", RuleCategory.TELEMETRY)
    bl.add_allow_rule("allowed-override.test")

    local_recs = {
        "override.test": LocalRecord("override.test", "127.0.0.99", ttl=300),
    }
    srv = LocalDnsSinkholeServer(
        blocklist=bl,
        cache=DnsTtlCache(),
        local_records=local_recs,
        offline_mode=True,
        on_query_logged=logs.append,
    )
    ok, port, _ = srv.start("127.0.0.1", 0, 0)
    assert ok
    try:
        # 1. LocalRecord beats Blocklist
        r_loc = send_udp_dns_query("127.0.0.1", port, "override.test", qtype=1)
        assert r_loc["answer_summary"] == "127.0.0.99"

        # 2. Blocklist returns 0.0.0.0
        r_blk = send_udp_dns_query("127.0.0.1", port, "sub.blocked-only.test", qtype=1)
        assert r_blk["answer_summary"] == "0.0.0.0"

        # 3. Allowlist beats Blocklist -> ALLOWED then CACHED on repeat
        r_alw1 = send_udp_dns_query("127.0.0.1", port, "allowed-override.test", qtype=1)
        assert r_alw1["answer_summary"] != "0.0.0.0"
        r_alw2 = send_udp_dns_query("127.0.0.1", port, "allowed-override.test", qtype=1)
        assert r_alw2["answer_summary"] == r_alw1["answer_summary"]

        assert [e.action for e in logs] == [
            QueryAction.LOCAL,
            QueryAction.BLOCKED,
            QueryAction.ALLOWED,
            QueryAction.CACHED,
        ]
    finally:
        srv.stop()


def test_malformed_datagram_and_upstream_timeout_servfail() -> None:
    # Create a silent local UDP blackhole socket (never replies)
    blackhole = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    blackhole.bind(("127.0.0.1", 0))
    blackhole_port = blackhole.getsockname()[1]

    logs: list[QueryLogEntry] = []
    srv = LocalDnsSinkholeServer(
        blocklist=BlocklistEngine(load_builtin=True),
        cache=DnsTtlCache(),
        local_records={"ok.local": LocalRecord("ok.local", "127.0.0.1")},
        upstream_host="127.0.0.1",
        upstream_port=blackhole_port,
        upstream_timeout=0.15,
        offline_mode=False,
        on_query_logged=logs.append,
    )
    ok, port, _ = srv.start("127.0.0.1", 0, 0)
    assert ok
    try:
        # Fire 5 bytes of garbage directly at the UDP server
        raw_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            raw_sock.sendto(b"\xde\xad\xbe\xef\x00", ("127.0.0.1", port))
        finally:
            raw_sock.close()

        # Server must stay healthy and answer a valid local query immediately
        res_ok = send_udp_dns_query("127.0.0.1", port, "ok.local", qtype=1)
        assert res_ok["success"] is True
        assert res_ok["answer_summary"] == "127.0.0.1"

        # Unblocked external domain hits silent blackhole -> SERVFAIL + QueryAction.ERROR
        res_err = send_udp_dns_query("127.0.0.1", port, "timeout.example.org", qtype=1, timeout=1.5)
        assert res_err["success"] is True
        assert res_err["rcode"] == "SERVFAIL"
        assert any(e.action == QueryAction.ERROR for e in logs)
    finally:
        srv.stop()
        blackhole.close()
