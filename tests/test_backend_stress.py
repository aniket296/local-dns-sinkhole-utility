"""High-throughput concurrent UDP DNS stress benchmark (5,000 rules + 500 concurrent UDP queries)."""

from __future__ import annotations

import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor

from src.core.blocklist_engine import BlocklistEngine
from src.core.dns_codec import build_dns_query, extract_response_summary_and_ttl
from src.core.dns_server import LocalDnsSinkholeServer
from src.core.ttl_cache import DnsTtlCache
from src.models.dns_models import LocalRecord, RuleCategory


def _send_and_verify_txid(host: str, port: int, domain: str, txid: int) -> tuple[bool, int, str]:
    pkt = build_dns_query(domain=domain, qtype=1, txid=txid)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2.0)
    try:
        sock.sendto(pkt, (host, port))
        resp, _ = sock.recvfrom(4096)
        resp_txid = struct.unpack_from("!H", resp, 0)[0]
        summary, _ = extract_response_summary_and_ttl(resp)
        return (resp_txid == txid), resp_txid, summary
    finally:
        sock.close()


def test_5000_rules_and_500_concurrent_udp_queries_stress() -> None:
    bl = BlocklistEngine(load_builtin=True)
    # Load 5,000 blocklist rules
    for i in range(5000):
        bl.add_block_rule(f"ads-network-{i}.badtracker.invalid", RuleCategory.ADS, source="stress")

    cache = DnsTtlCache(max_entries=2048)
    local_recs = {
        "stress.local": LocalRecord("stress.local", "127.0.0.10", ttl=300),
    }

    srv = LocalDnsSinkholeServer(
        blocklist=bl,
        cache=cache,
        local_records=local_recs,
        offline_mode=True,
    )
    ok, port, _ = srv.start("127.0.0.1", 0, 0)
    assert ok and port > 0

    try:
        t0 = time.perf_counter()

        # 5,000 direct O(1) blocklist.evaluate() lookups
        for i in range(5000):
            dom = f"sub.ads-network-{i}.badtracker.invalid" if i % 2 == 0 else f"clean-{i}.example.org"
            blocked, _, _ = bl.evaluate(dom)
            assert blocked is (i % 2 == 0)

        # 500 concurrent real UDP RFC 1035 queries across 8 worker threads
        work_items: list[tuple[str, int]] = []
        for idx in range(500):
            txid = 1000 + idx
            mod = idx % 5
            if mod in (0, 1):
                dom = f"sub.ads-network-{(idx // 5) % 10}.badtracker.invalid"  # 10 distinct blocked domains
            elif mod == 2:
                dom = "stress.local"  # local override
            else:
                dom = f"cached-site-{idx % 5}.example.com"  # allowed -> cached
            work_items.append((dom, txid))

        with ThreadPoolExecutor(max_workers=8) as pool:
            futures = [
                pool.submit(_send_and_verify_txid, "127.0.0.1", port, dom, txid)
                for dom, txid in work_items
            ]
            results = [f.result() for f in futures]

        elapsed = time.perf_counter() - t0

        assert len(results) == 500
        assert all(matched for matched, _, _ in results)

        stats = srv.get_stats()
        assert stats.total_queries == 500
        assert stats.blocked_queries == 200
        assert stats.local_queries == 100
        assert stats.blocked_pct == 40.0
        assert len(stats.top_blocked) == 10
        assert sum(stats.top_blocked.values()) == 200
        assert stats.cached_queries > 0
        assert elapsed < 3.0, f"Stress benchmark took {elapsed:.3f}s (limit 3.0s)"
    finally:
        srv.stop()
