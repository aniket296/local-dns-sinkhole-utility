"""Threaded UDP Local DNS Sinkhole Server with Admin/User port fallback."""

from __future__ import annotations

import socket
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Callable, Optional

from src.core.blocklist_engine import BlocklistEngine
from src.core.dns_codec import (
    build_local_record_response,
    build_servfail_response,
    build_sinkhole_response,
    extract_response_summary_and_ttl,
    parse_dns_query,
)
from src.core.ttl_cache import DnsTtlCache
from src.models.dns_models import (
    LocalRecord,
    QueryAction,
    QueryLogEntry,
    RuleCategory,
    ServerStats,
    SinkholeMode,
    normalize_domain,
)
from src.utils.logger import get_logger

_OFFLINE_LAB_IPV4 = "198.51.100.42"
_OFFLINE_LAB_IPV6 = "2001:db8::42"


class LocalDnsSinkholeServer:
    """Multi-threaded UDP DNS sinkhole resolver with local overrides, caching, and upstream forwarding."""

    def __init__(
        self,
        blocklist: BlocklistEngine,
        cache: DnsTtlCache,
        local_records: Optional[dict[str, LocalRecord]] = None,
        upstream_host: str = "1.1.1.1",
        upstream_port: int = 53,
        upstream_timeout: float = 2.0,
        sinkhole_mode: SinkholeMode = SinkholeMode.ZERO_IP,
        offline_mode: bool = False,
        on_query_logged: Optional[Callable[[QueryLogEntry], None]] = None,
    ) -> None:
        self.blocklist = blocklist
        self.cache = cache
        self._records_lock = threading.RLock()
        self.local_records: dict[str, LocalRecord] = {}
        if local_records:
            for k, v in local_records.items():
                self.local_records[normalize_domain(k)] = v

        self.upstream_host = upstream_host
        self.upstream_port = int(upstream_port)
        self.upstream_timeout = max(0.2, float(upstream_timeout))
        self.sinkhole_mode = sinkhole_mode
        self.offline_mode = bool(offline_mode)
        self.on_query_logged = on_query_logged

        self._logger = get_logger()
        self._sock: Optional[socket.socket] = None
        self._stop_event = threading.Event()
        self._recv_thread: Optional[threading.Thread] = None
        self._executor: Optional[ThreadPoolExecutor] = None
        self._lifecycle_lock = threading.Lock()

        self.bound_host: str = "127.0.0.1"
        self.bound_port: int = 0
        self.used_fallback_port: bool = False

        # Telemetry state
        self._stats_lock = threading.Lock()
        self._entry_seq: int = 0
        self._total_queries: int = 0
        self._blocked_queries: int = 0
        self._cached_queries: int = 0
        self._local_queries: int = 0
        self._forwarded_queries: int = 0
        self._error_queries: int = 0
        self._total_latency_ms: float = 0.0
        self._blocked_counter: Counter[str] = Counter()

    @property
    def is_running(self) -> bool:
        return (
            self._sock is not None
            and not self._stop_event.is_set()
            and self._recv_thread is not None
            and self._recv_thread.is_alive()
        )

    def set_local_records(self, records: list[LocalRecord]) -> None:
        with self._records_lock:
            self.local_records = {normalize_domain(r.domain): r for r in records if r.domain}

    def add_local_record(self, record: LocalRecord) -> None:
        with self._records_lock:
            self.local_records[normalize_domain(record.domain)] = record

    def remove_local_record(self, domain: str) -> bool:
        with self._records_lock:
            return self.local_records.pop(normalize_domain(domain), None) is not None

    def list_local_records(self) -> list[LocalRecord]:
        with self._records_lock:
            return sorted(self.local_records.values(), key=lambda r: r.domain)

    def start(
        self,
        host: str = "127.0.0.1",
        preferred_port: int = 53,
        fallback_port: int = 5353,
    ) -> tuple[bool, int, str]:
        """Bind UDP socket (with graceful port fallback) and launch receiver loop."""
        with self._lifecycle_lock:
            if self.is_running:
                return True, self.bound_port, f"Already listening on {self.bound_host}:{self.bound_port}"

            self._stop_event.clear()
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            notice = ""
            used_fallback = False

            try:
                sock.bind((host, int(preferred_port)))
                actual_port = sock.getsockname()[1]
                notice = f"Listening on {host}:{actual_port}"
            except (PermissionError, OSError) as exc:
                if int(preferred_port) != int(fallback_port):
                    try:
                        sock.close()
                    except OSError:
                        pass
                    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    try:
                        sock.bind((host, int(fallback_port)))
                        actual_port = sock.getsockname()[1]
                        used_fallback = True
                        notice = (
                            f"Port {preferred_port} unavailable ({exc.__class__.__name__}); "
                            f"bound fallback {host}:{actual_port}"
                        )
                    except OSError as fb_exc:
                        try:
                            sock.close()
                        except OSError:
                            pass
                        return False, 0, f"Failed to bind ports {preferred_port} and {fallback_port}: {fb_exc}"
                else:
                    try:
                        sock.close()
                    except OSError:
                        pass
                    return False, 0, f"Failed to bind {host}:{preferred_port}: {exc}"

            sock.settimeout(0.3)
            self._sock = sock
            self.bound_host = host
            self.bound_port = actual_port
            self.used_fallback_port = used_fallback
            self._executor = ThreadPoolExecutor(max_workers=16, thread_name_prefix="dns-worker")
            self._recv_thread = threading.Thread(
                target=self._receive_loop,
                name="dns-udp-receiver",
                daemon=True,
            )
            self._recv_thread.start()
            self._logger.info("DNS server started: %s", notice)
            return True, actual_port, notice

    def stop(self) -> None:
        """Stop receiver loop, close UDP socket, and shut down worker pool cleanly."""
        with self._lifecycle_lock:
            self._stop_event.set()

            # Let receiver thread exit cleanly via its 0.3s timeout before closing socket
            thread = self._recv_thread
            self._recv_thread = None
            if thread is not None and thread.is_alive():
                thread.join(timeout=1.0)

            sock = self._sock
            self._sock = None
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

            executor = self._executor
            self._executor = None
            if executor is not None:
                executor.shutdown(wait=True, cancel_futures=True)

            self.bound_port = 0
            self._logger.info("DNS server stopped.")

    def _receive_loop(self) -> None:
        while not self._stop_event.is_set():
            sock = self._sock
            if sock is None:
                break
            try:
                raw_packet, client_addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break

            executor = self._executor
            if executor is not None and not self._stop_event.is_set():
                try:
                    executor.submit(self._process_and_reply, raw_packet, client_addr)
                except RuntimeError:
                    break

    def _process_and_reply(self, raw_packet: bytes, client_addr: tuple[str, int]) -> None:
        response = self.handle_packet(raw_packet, client_addr[0])
        if not response:
            return
        sock = self._sock
        if sock is not None and not self._stop_event.is_set():
            try:
                sock.sendto(response, client_addr)
            except OSError:
                pass

    def handle_packet(self, raw_packet: bytes, client_ip: str = "127.0.0.1") -> bytes:
        """Run a single DNS query packet through the full sinkhole resolution pipeline."""
        start_ts = time.perf_counter()
        question = parse_dns_query(raw_packet)
        if question is None:
            return b""

        # 1. Local Static Override
        with self._records_lock:
            local_rec = self.local_records.get(question.qname)

        if local_rec is not None and local_rec.enabled:
            response = build_local_record_response(
                raw_packet, question, local_rec.ip_address, ttl=local_rec.ttl
            )
            summary, _ = extract_response_summary_and_ttl(response)
            self._record_query(
                client_ip=client_ip,
                domain=question.qname,
                qtype_name=question.qtype_name,
                action=QueryAction.LOCAL,
                reason=f"Local Override -> {local_rec.ip_address}",
                answer_summary=summary,
                latency_ms=(time.perf_counter() - start_ts) * 1000.0,
            )
            return response

        # 2. Blocklist / Allowlist Evaluation
        is_blocked, matched_category, eval_reason = self.blocklist.evaluate(question.qname)
        if is_blocked:
            response = build_sinkhole_response(raw_packet, question, mode=self.sinkhole_mode)
            summary, _ = extract_response_summary_and_ttl(response)
            self._record_query(
                client_ip=client_ip,
                domain=question.qname,
                qtype_name=question.qtype_name,
                action=QueryAction.BLOCKED,
                reason=eval_reason,
                answer_summary=summary,
                latency_ms=(time.perf_counter() - start_ts) * 1000.0,
            )
            return response

        # 3. Thread-Safe TTL Cache Lookup
        cached = self.cache.get(question.qname, question.qtype, question.txid)
        if cached is not None:
            cached_packet, cached_summary = cached
            cache_reason = (
                "Cache Hit (Allowlisted)"
                if matched_category == RuleCategory.ALLOWLIST
                else "Cache Hit"
            )
            self._record_query(
                client_ip=client_ip,
                domain=question.qname,
                qtype_name=question.qtype_name,
                action=QueryAction.CACHED,
                reason=cache_reason,
                answer_summary=cached_summary,
                latency_ms=(time.perf_counter() - start_ts) * 1000.0,
            )
            return cached_packet

        # 4. Offline Lab Mode or Upstream UDP Forwarder
        if self.offline_mode:
            synth_ip = _OFFLINE_LAB_IPV6 if question.qtype == 28 else _OFFLINE_LAB_IPV4
            response = build_local_record_response(raw_packet, question, synth_ip, ttl=120)
            summary, ttl = extract_response_summary_and_ttl(response)
            self.cache.put(question.qname, question.qtype, response, summary, ttl)
            reason = (
                "Allowlisted (Offline Lab)"
                if matched_category == RuleCategory.ALLOWLIST
                else "Offline Lab Resolver"
            )
            self._record_query(
                client_ip=client_ip,
                domain=question.qname,
                qtype_name=question.qtype_name,
                action=QueryAction.ALLOWED,
                reason=reason,
                answer_summary=summary,
                latency_ms=(time.perf_counter() - start_ts) * 1000.0,
            )
            return response

        upstream_resp = self._forward_upstream(raw_packet)
        if upstream_resp is None:
            servfail = build_servfail_response(raw_packet, question)
            self._record_query(
                client_ip=client_ip,
                domain=question.qname,
                qtype_name=question.qtype_name,
                action=QueryAction.ERROR,
                reason=f"Upstream Timeout ({self.upstream_host})",
                answer_summary="SERVFAIL",
                latency_ms=(time.perf_counter() - start_ts) * 1000.0,
            )
            return servfail

        summary, ttl = extract_response_summary_and_ttl(upstream_resp)
        self.cache.put(question.qname, question.qtype, upstream_resp, summary, ttl)
        fwd_reason = (
            f"Allowlisted -> {self.upstream_host}"
            if matched_category == RuleCategory.ALLOWLIST
            else f"Upstream {self.upstream_host}"
        )
        self._record_query(
            client_ip=client_ip,
            domain=question.qname,
            qtype_name=question.qtype_name,
            action=QueryAction.ALLOWED,
            reason=fwd_reason,
            answer_summary=summary,
            latency_ms=(time.perf_counter() - start_ts) * 1000.0,
        )
        return upstream_resp

    def _forward_upstream(self, raw_packet: bytes) -> Optional[bytes]:
        up_sock: Optional[socket.socket] = None
        try:
            up_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            up_sock.settimeout(self.upstream_timeout)
            up_sock.sendto(raw_packet, (self.upstream_host, self.upstream_port))
            response, _ = up_sock.recvfrom(4096)
            return response
        except OSError:
            return None
        finally:
            if up_sock is not None:
                try:
                    up_sock.close()
                except OSError:
                    pass

    def _record_query(
        self,
        client_ip: str,
        domain: str,
        qtype_name: str,
        action: QueryAction,
        reason: str,
        answer_summary: str,
        latency_ms: float,
    ) -> None:
        with self._stats_lock:
            self._entry_seq += 1
            entry_id = self._entry_seq
            self._total_queries += 1
            self._total_latency_ms += latency_ms

            if action == QueryAction.BLOCKED:
                self._blocked_queries += 1
                self._blocked_counter[domain] += 1
            elif action == QueryAction.CACHED:
                self._cached_queries += 1
            elif action == QueryAction.LOCAL:
                self._local_queries += 1
            elif action == QueryAction.ALLOWED:
                self._forwarded_queries += 1
            elif action == QueryAction.ERROR:
                self._error_queries += 1

        entry = QueryLogEntry(
            entry_id=entry_id,
            timestamp=datetime.now().strftime("%H:%M:%S.%f")[:-3],
            client_ip=client_ip,
            domain=domain,
            qtype_name=qtype_name,
            action=action,
            reason=reason,
            answer_summary=answer_summary,
            latency_ms=round(latency_ms, 3),
        )

        cb = self.on_query_logged
        if cb is not None:
            try:
                cb(entry)
            except Exception:
                pass

    def get_stats(self) -> ServerStats:
        """Return a thread-safe snapshot of resolver telemetry."""
        active_blocks, active_allows = self.blocklist.counts()
        with self._stats_lock:
            avg_lat = (
                self._total_latency_ms / self._total_queries
                if self._total_queries > 0
                else 0.0
            )
            return ServerStats(
                total_queries=self._total_queries,
                blocked_queries=self._blocked_queries,
                cached_queries=self._cached_queries,
                local_queries=self._local_queries,
                forwarded_queries=self._forwarded_queries,
                error_queries=self._error_queries,
                avg_latency_ms=round(avg_lat, 3),
                active_block_rules=active_blocks,
                active_allow_rules=active_allows,
                top_blocked=dict(self._blocked_counter.most_common(10)),
            )
