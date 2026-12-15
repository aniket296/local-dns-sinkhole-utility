"""Built-in RFC 1035 UDP DNS Query Tester and Mixed-Traffic Burst Simulator."""

from __future__ import annotations

import socket
import struct
import time
from typing import Any

from src.core.dns_codec import (
    RCODE_NAMES,
    build_dns_query,
    extract_response_summary_and_ttl,
    qtype_to_name,
)

DEMO_TRAFFIC_SCENARIOS: tuple[tuple[str, int], ...] = (
    ("dev.local", 1),
    ("sinkhole.local", 1),
    ("doubleclick.net", 1),
    ("sub.googlesyndication.com", 1),
    ("telemetry.microsoft.com", 1),
    ("vortex.data.microsoft.com", 1),
    ("coinhive.com", 1),
    ("example.com", 1),
    ("example.com", 1),  # Repeat -> cache hit
    ("github.com", 1),
    ("github.com", 1),   # Repeat -> cache hit
    ("ads.yahoo.com", 1),
    ("taboola.com", 1),
    ("pixel.facebook.com", 1),
    ("watson.telemetry.microsoft.com", 1),
    ("python.org", 1),
    ("python.org", 1),   # Repeat -> cache hit
    ("outbrain.com", 28),
    ("adservice.google.com", 1),
    ("metrics.icloud.com", 1),
    ("malware-test.invalid", 1),
    ("wikipedia.org", 1),
    ("wikipedia.org", 1),  # Repeat -> cache hit
    ("criteo.com", 1),
)


def send_udp_dns_query(
    host: str,
    port: int,
    domain: str,
    qtype: int = 1,
    timeout: float = 2.0,
) -> dict[str, Any]:
    """Send a genuine RFC 1035 UDP DNS query to `(host, port)` and parse the response."""
    query_packet = build_dns_query(domain=domain, qtype=qtype)
    start_ts = time.perf_counter()
    sock: socket.socket | None = None

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(max(0.2, float(timeout)))
        sock.sendto(query_packet, (host, int(port)))
        resp_packet, _ = sock.recvfrom(4096)
        latency_ms = round((time.perf_counter() - start_ts) * 1000.0, 3)

        rcode_val = 0
        if len(resp_packet) >= 4:
            flags = struct.unpack_from("!H", resp_packet, 2)[0]
            rcode_val = flags & 0x000F

        summary, _ttl = extract_response_summary_and_ttl(resp_packet)
        return {
            "domain": domain,
            "qtype": qtype_to_name(qtype),
            "rcode": RCODE_NAMES.get(rcode_val, f"RCODE{rcode_val}"),
            "answer_summary": summary,
            "latency_ms": latency_ms,
            "success": True,
        }
    except OSError as exc:
        latency_ms = round((time.perf_counter() - start_ts) * 1000.0, 3)
        return {
            "domain": domain,
            "qtype": qtype_to_name(qtype),
            "rcode": "TIMEOUT",
            "answer_summary": str(exc),
            "latency_ms": latency_ms,
            "success": False,
        }
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def run_demo_traffic_burst(
    host: str,
    port: int,
    count: int = 24,
    delay_sec: float = 0.0,
) -> list[dict[str, Any]]:
    """Send a realistic burst of mixed UDP DNS queries to demonstrate blocking, local overrides, and cache hits."""
    results: list[dict[str, Any]] = []
    total = max(1, int(count))
    scenario_len = len(DEMO_TRAFFIC_SCENARIOS)

    for idx in range(total):
        domain, qtype = DEMO_TRAFFIC_SCENARIOS[idx % scenario_len]
        res = send_udp_dns_query(host=host, port=port, domain=domain, qtype=qtype)
        results.append(res)
        if delay_sec > 0:
            time.sleep(delay_sec)

    return results
