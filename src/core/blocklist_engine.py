"""Thread-safe O(1) suffix/wildcard DNS blocklist engine with allowlist precedence."""

from __future__ import annotations

import re
import threading
from pathlib import Path
from typing import Optional

from src.models.dns_models import BlockRule, RuleCategory, normalize_domain

BUILTIN_BLOCKLIST: tuple[tuple[str, RuleCategory], ...] = (
    # Ads
    ("doubleclick.net", RuleCategory.ADS),
    ("googlesyndication.com", RuleCategory.ADS),
    ("adservice.google.com", RuleCategory.ADS),
    ("ads.yahoo.com", RuleCategory.ADS),
    ("taboola.com", RuleCategory.ADS),
    ("outbrain.com", RuleCategory.ADS),
    ("criteo.com", RuleCategory.ADS),
    ("ads.pubmatic.com", RuleCategory.ADS),
    ("adnxs.com", RuleCategory.ADS),
    # Telemetry
    ("telemetry.microsoft.com", RuleCategory.TELEMETRY),
    ("vortex.data.microsoft.com", RuleCategory.TELEMETRY),
    ("watson.telemetry.microsoft.com", RuleCategory.TELEMETRY),
    ("events.data.microsoft.com", RuleCategory.TELEMETRY),
    ("metrics.icloud.com", RuleCategory.TELEMETRY),
    ("app-measurement.com", RuleCategory.TELEMETRY),
    ("analytics.tiktok.com", RuleCategory.TELEMETRY),
    ("telemetry.mozilla.org", RuleCategory.TELEMETRY),
    # Malware & Trackers
    ("coinhive.com", RuleCategory.MALWARE),
    ("malware-test.invalid", RuleCategory.MALWARE),
    ("phishing-demo.invalid", RuleCategory.MALWARE),
    ("pixel.facebook.com", RuleCategory.MALWARE),
    ("tr.snapchat.com", RuleCategory.MALWARE),
)

_IGNORED_HOSTS = {
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-allhosts",
    "0.0.0.0",
    "127.0.0.1",
    "::1",
}

_DOMAIN_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$"
)
_ADBLOCK_RE = re.compile(r"^\|\|([a-z0-9.-]+)\^?(?:\$.*)?$", re.IGNORECASE)


def _is_valid_domain(domain: str) -> bool:
    if not domain or len(domain) > 253 or domain in _IGNORED_HOSTS:
        return False
    return bool(_DOMAIN_RE.match(domain))


def _iter_domain_suffixes(domain: str) -> list[str]:
    """Return exact domain followed by each parent suffix (e.g. a.b.c -> ['a.b.c', 'b.c', 'c'])."""
    parts = domain.split(".")
    return [".".join(parts[i:]) for i in range(len(parts))]


class BlocklistEngine:
    """Thread-safe exact + subdomain-suffix blocklist with O(1) allowlist precedence."""

    def __init__(self, load_builtin: bool = True) -> None:
        self._lock = threading.RLock()
        self.blocked_domains: dict[str, BlockRule] = {}
        self.allowed_domains: set[str] = set()
        if load_builtin:
            self._load_builtin_rules()

    def _load_builtin_rules(self) -> None:
        with self._lock:
            for domain, category in BUILTIN_BLOCKLIST:
                norm = normalize_domain(domain)
                self.blocked_domains[norm] = BlockRule(
                    domain=norm,
                    category=category,
                    enabled=True,
                    source="builtin",
                )

    def evaluate(self, domain: str) -> tuple[bool, Optional[RuleCategory], str]:
        """Evaluate a domain against allowlist (first) and blocklist (second).

        Returns `(is_blocked, matched_category, reason)`.
        """
        norm = normalize_domain(domain)
        if not norm:
            return False, None, "Allowed"

        suffixes = _iter_domain_suffixes(norm)
        with self._lock:
            for candidate in suffixes:
                if candidate in self.allowed_domains:
                    return False, RuleCategory.ALLOWLIST, "Allowlisted"

            for candidate in suffixes:
                rule = self.blocked_domains.get(candidate)
                if rule is not None and rule.enabled:
                    return True, rule.category, f"Blocked ({rule.category.value})"

        return False, None, "Allowed"

    def add_block_rule(
        self,
        domain: str,
        category: RuleCategory = RuleCategory.CUSTOM,
        source: str = "custom",
        enabled: bool = True,
    ) -> Optional[BlockRule]:
        """Add or update a block rule (and remove from allowlist if present)."""
        norm = normalize_domain(domain)
        if not norm:
            return None
        if category == RuleCategory.ALLOWLIST:
            self.add_allow_rule(norm)
            return BlockRule(domain=norm, category=RuleCategory.ALLOWLIST, enabled=True, source=source)

        rule = BlockRule(domain=norm, category=category, enabled=enabled, source=source)
        with self._lock:
            self.allowed_domains.discard(norm)
            self.blocked_domains[norm] = rule
        return rule

    def remove_block_rule(self, domain: str) -> bool:
        """Remove a domain from the blocklist."""
        norm = normalize_domain(domain)
        with self._lock:
            return self.blocked_domains.pop(norm, None) is not None

    def add_allow_rule(self, domain: str) -> bool:
        """Add a domain to the allowlist (always overrides blocklist matches)."""
        norm = normalize_domain(domain)
        if not norm:
            return False
        with self._lock:
            self.allowed_domains.add(norm)
        return True

    def remove_allow_rule(self, domain: str) -> bool:
        """Remove a domain from the allowlist."""
        norm = normalize_domain(domain)
        with self._lock:
            if norm in self.allowed_domains:
                self.allowed_domains.remove(norm)
                return True
        return False

    def import_hosts_or_domain_file(
        self,
        file_path: str | Path,
        category: RuleCategory = RuleCategory.CUSTOM,
    ) -> int:
        """Parse hosts (`0.0.0.0 domain`), plain domain, or Adblock (`||domain^`) files."""
        path = Path(file_path)
        if not path.exists() or not path.is_file():
            raise FileNotFoundError(f"Blocklist file not found: {path}")

        imported = 0
        source_name = path.name
        with path.open("r", encoding="utf-8", errors="ignore") as fh:
            candidates: list[str] = []
            for raw_line in fh:
                line = raw_line.strip()
                if not line or line.startswith("#") or line.startswith("!"):
                    continue

                # Strip inline comments
                if "#" in line:
                    line = line.split("#", 1)[0].strip()
                if not line:
                    continue

                # Adblock format: ||ads.example.com^ or ||ads.example.com^$third-party
                ad_match = _ADBLOCK_RE.match(line)
                if ad_match:
                    dom = normalize_domain(ad_match.group(1))
                    if _is_valid_domain(dom):
                        candidates.append(dom)
                    continue

                # Hosts format: 0.0.0.0 domain [domain2 ...] or 127.0.0.1 domain
                tokens = line.split()
                if len(tokens) >= 2 and tokens[0] in ("0.0.0.0", "127.0.0.1", "::", "::1"):
                    for tok in tokens[1:]:
                        dom = normalize_domain(tok)
                        if _is_valid_domain(dom):
                            candidates.append(dom)
                    continue

                # Plain single domain per line
                if len(tokens) == 1:
                    dom = normalize_domain(tokens[0])
                    if _is_valid_domain(dom):
                        candidates.append(dom)

        with self._lock:
            for dom in candidates:
                if dom not in self.blocked_domains:
                    imported += 1
                self.blocked_domains[dom] = BlockRule(
                    domain=dom,
                    category=category,
                    enabled=True,
                    source=source_name,
                )
        return imported

    def list_block_rules(self) -> list[BlockRule]:
        """Return all block rules sorted by domain."""
        with self._lock:
            return sorted(self.blocked_domains.values(), key=lambda r: r.domain)

    def list_custom_block_rules(self) -> list[BlockRule]:
        """Return non-builtin block rules for persistence."""
        with self._lock:
            return sorted(
                (r for r in self.blocked_domains.values() if r.source != "builtin"),
                key=lambda r: r.domain,
            )

    def list_allow_rules(self) -> list[str]:
        """Return all allowlisted domains sorted alphabetically."""
        with self._lock:
            return sorted(self.allowed_domains)

    def counts(self) -> tuple[int, int]:
        """Return `(active_block_rules_count, active_allow_rules_count)`."""
        with self._lock:
            active_blocks = sum(1 for r in self.blocked_domains.values() if r.enabled)
            return active_blocks, len(self.allowed_domains)
