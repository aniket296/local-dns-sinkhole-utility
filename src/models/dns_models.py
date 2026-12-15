"""Strongly-typed domain models for the Local DNS Sinkhole & Ad Blocker Utility."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class QueryAction(str, Enum):
    """Outcome classification for a handled DNS query."""

    BLOCKED = "BLOCKED"
    ALLOWED = "ALLOWED"
    CACHED = "CACHED"
    LOCAL = "LOCAL"
    ERROR = "ERROR"


class SinkholeMode(str, Enum):
    """Response strategy for sinkholed domains."""

    ZERO_IP = "zero_ip"
    NXDOMAIN = "nxdomain"


class RuleCategory(str, Enum):
    """Logical category for blocklist and allowlist rules."""

    ADS = "Ads"
    TELEMETRY = "Telemetry"
    MALWARE = "Malware"
    CUSTOM = "Custom"
    ALLOWLIST = "Allowlist"


def normalize_domain(domain: str) -> str:
    """Normalize a domain name to lowercase without surrounding whitespace or trailing dot."""
    return domain.strip().lower().rstrip(".")


@dataclass(slots=True)
class DnsQuestion:
    """Parsed RFC 1035 DNS question section metadata."""

    txid: int
    qname: str
    qtype: int
    qtype_name: str
    qclass: int
    question_end_offset: int


@dataclass(slots=True)
class BlockRule:
    """Domain-level block or allow rule."""

    domain: str
    category: RuleCategory
    enabled: bool = True
    source: str = "builtin"

    def __post_init__(self) -> None:
        self.domain = normalize_domain(self.domain)
        if not isinstance(self.category, RuleCategory):
            self.category = RuleCategory(str(self.category))

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "category": self.category.value,
            "enabled": bool(self.enabled),
            "source": str(self.source),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> BlockRule:
        raw_cat = data.get("category", RuleCategory.CUSTOM.value)
        try:
            category = RuleCategory(raw_cat)
        except ValueError:
            category = RuleCategory.CUSTOM
        return cls(
            domain=normalize_domain(str(data.get("domain", ""))),
            category=category,
            enabled=bool(data.get("enabled", True)),
            source=str(data.get("source", "custom")),
        )


@dataclass(slots=True)
class LocalRecord:
    """Static local DNS override mapping a domain to an IPv4 or IPv6 address."""

    domain: str
    ip_address: str
    ttl: int = 300
    enabled: bool = True

    def __post_init__(self) -> None:
        self.domain = normalize_domain(self.domain)
        self.ip_address = self.ip_address.strip()
        self.ttl = max(1, int(self.ttl))

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "ip_address": self.ip_address,
            "ttl": int(self.ttl),
            "enabled": bool(self.enabled),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> LocalRecord:
        return cls(
            domain=normalize_domain(str(data.get("domain", ""))),
            ip_address=str(data.get("ip_address", "127.0.0.1")).strip(),
            ttl=max(1, int(data.get("ttl", 300))),
            enabled=bool(data.get("enabled", True)),
        )


@dataclass(slots=True)
class QueryLogEntry:
    """Single immutable audit entry for a processed DNS query."""

    entry_id: int
    timestamp: str
    client_ip: str
    domain: str
    qtype_name: str
    action: QueryAction
    reason: str
    answer_summary: str
    latency_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "entry_id": int(self.entry_id),
            "timestamp": self.timestamp,
            "client_ip": self.client_ip,
            "domain": self.domain,
            "qtype_name": self.qtype_name,
            "action": self.action.value if isinstance(self.action, QueryAction) else str(self.action),
            "reason": self.reason,
            "answer_summary": self.answer_summary,
            "latency_ms": round(float(self.latency_ms), 3),
        }


@dataclass(slots=True)
class ServerStats:
    """Aggregated resolver telemetry snapshot."""

    total_queries: int = 0
    blocked_queries: int = 0
    cached_queries: int = 0
    local_queries: int = 0
    forwarded_queries: int = 0
    error_queries: int = 0
    avg_latency_ms: float = 0.0
    active_block_rules: int = 0
    active_allow_rules: int = 0
    top_blocked: dict[str, int] = field(default_factory=dict)

    @property
    def blocked_pct(self) -> float:
        if self.total_queries <= 0:
            return 0.0
        return round((self.blocked_queries / self.total_queries) * 100.0, 2)

    @property
    def cache_hit_pct(self) -> float:
        if self.total_queries <= 0:
            return 0.0
        return round((self.cached_queries / self.total_queries) * 100.0, 2)

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_queries": int(self.total_queries),
            "blocked_queries": int(self.blocked_queries),
            "blocked_pct": self.blocked_pct,
            "cached_queries": int(self.cached_queries),
            "cache_hit_pct": self.cache_hit_pct,
            "local_queries": int(self.local_queries),
            "forwarded_queries": int(self.forwarded_queries),
            "error_queries": int(self.error_queries),
            "avg_latency_ms": round(float(self.avg_latency_ms), 3),
            "active_block_rules": int(self.active_block_rules),
            "active_allow_rules": int(self.active_allow_rules),
            "top_blocked": dict(self.top_blocked),
        }
