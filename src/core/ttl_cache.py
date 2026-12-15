"""Thread-safe LRU + TTL DNS response cache with transaction ID rewriting."""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Optional

from src.core.dns_codec import rewrite_txid
from src.models.dns_models import normalize_domain


@dataclass(slots=True)
class _CacheEntry:
    response_packet: bytes
    answer_summary: str
    expires_at: float


class DnsTtlCache:
    """Thread-safe LRU cache keyed by `(normalized_qname, qtype)` respecting TTLs."""

    def __init__(
        self,
        max_entries: int = 2048,
        min_ttl: int = 15,
        max_ttl: int = 3600,
    ) -> None:
        self._lock = threading.Lock()
        self.max_entries = max(1, int(max_entries))
        self.min_ttl = max(0, int(min_ttl))
        self.max_ttl = max(self.min_ttl, int(max_ttl))
        self._store: OrderedDict[tuple[str, int], _CacheEntry] = OrderedDict()
        self._hits: int = 0
        self._misses: int = 0

    def get(self, qname: str, qtype: int, txid: int) -> Optional[tuple[bytes, str]]:
        """Look up a cached DNS response; rewrites TXID on hit and lazily purges expired entries."""
        key = (normalize_domain(qname), int(qtype))
        now = time.monotonic()

        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                self._misses += 1
                return None

            if now >= entry.expires_at:
                del self._store[key]
                self._misses += 1
                return None

            self._store.move_to_end(key)
            self._hits += 1
            rewritten = rewrite_txid(entry.response_packet, txid)
            return rewritten, entry.answer_summary

    def put(
        self,
        qname: str,
        qtype: int,
        response_packet: bytes,
        answer_summary: str,
        ttl: int,
    ) -> None:
        """Insert or update a response in the cache with clamped TTL and LRU eviction."""
        key = (normalize_domain(qname), int(qtype))
        clamped_ttl = max(self.min_ttl, min(self.max_ttl, int(ttl)))
        expires_at = time.monotonic() + clamped_ttl

        with self._lock:
            if key in self._store:
                self._store.move_to_end(key)
            self._store[key] = _CacheEntry(
                response_packet=bytes(response_packet),
                answer_summary=answer_summary,
                expires_at=expires_at,
            )
            while len(self._store) > self.max_entries:
                self._store.popitem(last=False)

    def flush(self) -> int:
        """Clear all entries from the cache and return how many entries were removed."""
        with self._lock:
            removed = len(self._store)
            self._store.clear()
            return removed

    def stats(self) -> dict[str, int | float]:
        """Return cache metrics (`size`, `hits`, `misses`, `hit_rate_pct`)."""
        now = time.monotonic()
        with self._lock:
            # Purge any expired entries for accurate size reporting
            expired_keys = [k for k, v in self._store.items() if now >= v.expires_at]
            for k in expired_keys:
                del self._store[k]

            total = self._hits + self._misses
            hit_rate = round((self._hits / total) * 100.0, 2) if total > 0 else 0.0
            return {
                "size": len(self._store),
                "hits": self._hits,
                "misses": self._misses,
                "hit_rate_pct": hit_rate,
            }
