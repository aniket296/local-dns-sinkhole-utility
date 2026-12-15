"""Application configuration and atomic JSON rule persistence."""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

from src.models.dns_models import BlockRule, LocalRecord, SinkholeMode

APP_DATA_DIR_NAME = ".local_dns_sinkhole"


def get_app_data_dir() -> Path:
    """Return ~/.local_dns_sinkhole/ (falling back to temp dir if home is read-only)."""
    primary = Path.home() / APP_DATA_DIR_NAME
    try:
        primary.mkdir(parents=True, exist_ok=True)
        return primary
    except OSError:
        fallback = Path(tempfile.gettempdir()) / APP_DATA_DIR_NAME
        fallback.mkdir(parents=True, exist_ok=True)
        return fallback


def get_rules_file_path(data_dir: Path | None = None) -> Path:
    """Return the path to rules.json inside the app data directory."""
    base = data_dir if data_dir is not None else get_app_data_dir()
    base.mkdir(parents=True, exist_ok=True)
    return base / "rules.json"


def get_log_file_path(data_dir: Path | None = None) -> Path:
    """Return the path to app.log inside the app data directory."""
    base = data_dir if data_dir is not None else get_app_data_dir()
    base.mkdir(parents=True, exist_ok=True)
    return base / "app.log"


@dataclass(slots=True)
class AppConfig:
    """Runtime settings loaded from environment variables / .env with safe defaults."""

    log_level: str = "INFO"
    dns_bind_host: str = "127.0.0.1"
    dns_preferred_port: int = 53
    dns_fallback_port: int = 5353
    upstream_dns_host: str = "1.1.1.1"
    upstream_dns_port: int = 53
    upstream_timeout_sec: float = 2.0
    sinkhole_mode: SinkholeMode = SinkholeMode.ZERO_IP
    cache_max_entries: int = 2048
    max_query_log_buffer: int = 2000

    @classmethod
    def load(cls, env_path: Path | None = None) -> AppConfig:
        """Load configuration from .env (if present) and environment variables."""
        if env_path is not None and env_path.exists():
            load_dotenv(dotenv_path=env_path, override=False)
        else:
            load_dotenv(override=False)

        def _int_env(key: str, default: int) -> int:
            try:
                return int(os.getenv(key, str(default)))
            except ValueError:
                return default

        def _float_env(key: str, default: float) -> float:
            try:
                return float(os.getenv(key, str(default)))
            except ValueError:
                return default

        raw_mode = os.getenv("SINKHOLE_MODE", SinkholeMode.ZERO_IP.value).strip().lower()
        try:
            mode = SinkholeMode(raw_mode)
        except ValueError:
            mode = SinkholeMode.ZERO_IP

        return cls(
            log_level=os.getenv("APP_LOG_LEVEL", "INFO").strip().upper() or "INFO",
            dns_bind_host=os.getenv("DNS_BIND_HOST", "127.0.0.1").strip() or "127.0.0.1",
            dns_preferred_port=_int_env("DNS_PREFERRED_PORT", 53),
            dns_fallback_port=_int_env("DNS_FALLBACK_PORT", 5353),
            upstream_dns_host=os.getenv("UPSTREAM_DNS_HOST", "1.1.1.1").strip() or "1.1.1.1",
            upstream_dns_port=_int_env("UPSTREAM_DNS_PORT", 53),
            upstream_timeout_sec=max(0.2, _float_env("UPSTREAM_TIMEOUT_SEC", 2.0)),
            sinkhole_mode=mode,
            cache_max_entries=max(64, _int_env("CACHE_MAX_ENTRIES", 2048)),
            max_query_log_buffer=max(100, _int_env("MAX_QUERY_LOG_BUFFER", 2000)),
        )


def default_local_records() -> list[LocalRecord]:
    """Return pre-seeded local static DNS overrides for out-of-the-box testing."""
    return [
        LocalRecord(domain="sinkhole.local", ip_address="127.0.0.1", ttl=300, enabled=True),
        LocalRecord(domain="dev.local", ip_address="127.0.0.1", ttl=300, enabled=True),
    ]


def save_rules_config(
    custom_block_rules: list[BlockRule],
    allow_domains: list[str],
    local_records: list[LocalRecord],
    rules_path: Path | None = None,
) -> Path:
    """Atomically persist custom block/allow rules and local static records to rules.json."""
    target = rules_path if rules_path is not None else get_rules_file_path()
    target.parent.mkdir(parents=True, exist_ok=True)

    payload: dict[str, Any] = {
        "version": 1,
        "custom_block_rules": [r.to_dict() for r in custom_block_rules],
        "allow_domains": sorted({d.strip().lower().rstrip(".") for d in allow_domains if d.strip()}),
        "local_records": [r.to_dict() for r in local_records],
    }

    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=".rules_", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise
    return target


def load_rules_config(
    rules_path: Path | None = None,
) -> tuple[list[BlockRule], list[str], list[LocalRecord]]:
    """Load persisted custom rules, allowlist, and local static records with safe fallback."""
    target = rules_path if rules_path is not None else get_rules_file_path()
    if not target.exists():
        return [], [], default_local_records()

    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return [], [], default_local_records()

        block_rules: list[BlockRule] = []
        for item in raw.get("custom_block_rules", []):
            if isinstance(item, dict) and item.get("domain"):
                block_rules.append(BlockRule.from_dict(item))

        allow_domains = [
            str(d).strip().lower().rstrip(".")
            for d in raw.get("allow_domains", [])
            if isinstance(d, str) and d.strip()
        ]

        local_records: list[LocalRecord] = []
        for item in raw.get("local_records", []):
            if isinstance(item, dict) and item.get("domain") and item.get("ip_address"):
                local_records.append(LocalRecord.from_dict(item))

        if not local_records and "local_records" not in raw:
            local_records = default_local_records()

        return block_rules, allow_domains, local_records
    except Exception:
        return [], [], default_local_records()
