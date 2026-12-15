"""Unit tests for BlocklistEngine (suffix/wildcard + allowlist) and DnsTtlCache."""

from __future__ import annotations

import time
from pathlib import Path

from src.core.blocklist_engine import BlocklistEngine
from src.core.ttl_cache import DnsTtlCache
from src.models.dns_models import RuleCategory


def test_suffix_matching_and_allowlist_precedence(blocklist_engine: BlocklistEngine) -> None:
    # Exact and subdomain suffix match
    blocked, cat, reason = blocklist_engine.evaluate("doubleclick.net")
    assert blocked is True
    assert cat == RuleCategory.ADS
    assert "Ads" in reason

    blocked_sub, cat_sub, _ = blocklist_engine.evaluate("a.b.doubleclick.net.")
    assert blocked_sub is True
    assert cat_sub == RuleCategory.ADS

    # Allowlist always overrides blocklist
    blocklist_engine.add_allow_rule("safe.doubleclick.net")
    is_blocked, cat_allow, reason_allow = blocklist_engine.evaluate("api.safe.doubleclick.net")
    assert is_blocked is False
    assert cat_allow == RuleCategory.ALLOWLIST
    assert reason_allow == "Allowlisted"

    # Unrelated sibling subdomain remains blocked
    assert blocklist_engine.evaluate("tracker.doubleclick.net")[0] is True


def test_import_hosts_and_adblock_files(tmp_path: Path) -> None:
    engine = BlocklistEngine(load_builtin=False)
    sample = tmp_path / "mixed_blocklist.txt"
    sample.write_text(
        "\n".join(
            [
                "# Standard hosts entries",
                "0.0.0.0 ads.example.com",
                "127.0.0.1 localhost",
                "127.0.0.1 telemetry.sample.org # inline comment",
                "! Adblock Plus syntax",
                "||track.banner.net^",
                "||pixel.analytics.io^$third-party",
                "plain-malware.invalid",
            ]
        ),
        encoding="utf-8",
    )

    imported = engine.import_hosts_or_domain_file(sample, category=RuleCategory.CUSTOM)
    assert imported == 5
    assert engine.evaluate("sub.ads.example.com")[0] is True
    assert engine.evaluate("telemetry.sample.org")[0] is True
    assert engine.evaluate("cdn.track.banner.net")[0] is True
    assert engine.evaluate("pixel.analytics.io")[0] is True
    assert engine.evaluate("plain-malware.invalid")[0] is True
    assert engine.evaluate("localhost")[0] is False


def test_ttl_cache_hit_miss_txid_rewrite_and_lru_eviction() -> None:
    cache = DnsTtlCache(max_entries=2, min_ttl=0, max_ttl=120)

    assert cache.get("missing.example", 1, 0x0001) is None

    cache.put("first.example", 1, b"\x00\x01payload-a", "1.1.1.1", ttl=60)
    cache.put("second.example", 1, b"\x00\x02payload-b", "2.2.2.2", ttl=60)

    # Touch first.example so second.example becomes LRU
    hit = cache.get("first.example", 1, 0xABCD)
    assert hit is not None
    packet, summary = hit
    assert packet[:2] == b"\xab\xcd"
    assert packet[2:] == b"payload-a"
    assert summary == "1.1.1.1"

    # Inserting a third entry evicts second.example (LRU)
    cache.put("third.example", 1, b"\x00\x03payload-c", "3.3.3.3", ttl=60)
    assert cache.get("second.example", 1, 0x0005) is None
    assert cache.get("first.example", 1, 0x0006) is not None
    assert cache.get("third.example", 1, 0x0007) is not None

    stats = cache.stats()
    assert stats["size"] == 2
    assert stats["hits"] == 3
    assert stats["misses"] == 2
    assert stats["hit_rate_pct"] == 60.0

    removed = cache.flush()
    assert removed == 2
    assert cache.stats()["size"] == 0


def test_ttl_cache_expiration() -> None:
    cache = DnsTtlCache(max_entries=10, min_ttl=0, max_ttl=60)
    cache.put("short.example", 1, b"\x00\x01payload", "9.9.9.9", ttl=0)
    time.sleep(0.02)
    assert cache.get("short.example", 1, 0x1234) is None
