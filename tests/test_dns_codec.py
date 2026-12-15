"""Unit tests for pure-Python RFC 1035 DNS wire-format parser and response builder."""

from __future__ import annotations

import struct

from src.core.dns_codec import (
    build_dns_query,
    build_local_record_response,
    build_servfail_response,
    build_sinkhole_response,
    extract_response_summary_and_ttl,
    parse_dns_query,
    rewrite_txid,
)
from src.models.dns_models import SinkholeMode


def test_build_and_parse_standard_queries() -> None:
    pkt_a = build_dns_query("Sub.Example.COM.", qtype=1, txid=0x1A2B)
    q_a = parse_dns_query(pkt_a)
    assert q_a is not None
    assert q_a.txid == 0x1A2B
    assert q_a.qname == "sub.example.com"
    assert q_a.qtype == 1
    assert q_a.qtype_name == "A"
    assert q_a.qclass == 1

    pkt_aaaa = build_dns_query("ipv6.example.org", qtype=28, txid=0xBEEF)
    q_aaaa = parse_dns_query(pkt_aaaa)
    assert q_aaaa is not None
    assert q_aaaa.qtype == 28
    assert q_aaaa.qtype_name == "AAAA"

    pkt_txt = build_dns_query("spf.example.net", qtype=16, txid=0x0042)
    q_txt = parse_dns_query(pkt_txt)
    assert q_txt is not None
    assert q_txt.qtype_name == "TXT"


def test_parse_label_pointer_compression() -> None:
    # Build a packet with an inline label at offset 20 and a pointer to it from offset 12
    # Header: 12 bytes, Question QNAME starts at 12: 3 'sub' + pointer to offset 22 ('ads.net\0')
    header = struct.pack("!HHHHHH", 0x3344, 0x0100, 1, 0, 0, 0)
    # Question at 12: \x03sub (4 bytes) + \xc0\x16 (2 bytes -> offset 22) + qtype(2) + qclass(2) = 10 bytes (ends at 22)
    question = b"\x03sub\xc0\x16" + struct.pack("!HH", 1, 1)
    target_labels = b"\x03ads\x03net\x00"
    packet = header + question + target_labels

    parsed = parse_dns_query(packet)
    assert parsed is not None
    assert parsed.txid == 0x3344
    assert parsed.qname == "sub.ads.net"
    assert parsed.qtype == 1


def test_cyclic_pointer_dos_protection_and_truncated_packets() -> None:
    # Self-referencing pointer at offset 12 -> 0xC00C
    cyclic_pkt = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack("!HH", 1, 1)
    assert parse_dns_query(cyclic_pkt) is None

    # Truncated header
    assert parse_dns_query(b"\x00\x01\x02") is None
    assert parse_dns_query(b"") is None

    # Header with qdcount=0
    zero_q = struct.pack("!HHHHHH", 1, 0x0100, 0, 0, 0, 0)
    assert parse_dns_query(zero_q) is None

    # Truncated label length exceeding packet size
    bad_len = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x3fshort"
    assert parse_dns_query(bad_len) is None


def test_sinkhole_zero_ip_and_nxdomain_responses() -> None:
    pkt_a = build_dns_query("doubleclick.net", qtype=1, txid=0x1111)
    q_a = parse_dns_query(pkt_a)
    assert q_a is not None

    resp_zero_a = build_sinkhole_response(pkt_a, q_a, mode=SinkholeMode.ZERO_IP)
    summary_a, ttl_a = extract_response_summary_and_ttl(resp_zero_a)
    assert summary_a == "0.0.0.0"
    assert ttl_a == 60

    resp_nx = build_sinkhole_response(pkt_a, q_a, mode=SinkholeMode.NXDOMAIN)
    summary_nx, _ = extract_response_summary_and_ttl(resp_nx)
    assert summary_nx == "NXDOMAIN"

    pkt_aaaa = build_dns_query("doubleclick.net", qtype=28, txid=0x2222)
    q_aaaa = parse_dns_query(pkt_aaaa)
    assert q_aaaa is not None
    resp_zero_aaaa = build_sinkhole_response(pkt_aaaa, q_aaaa, mode=SinkholeMode.ZERO_IP)
    summary_aaaa, ttl_aaaa = extract_response_summary_and_ttl(resp_zero_aaaa)
    assert summary_aaaa == "::"
    assert ttl_aaaa == 60


def test_local_record_servfail_and_txid_rewrite() -> None:
    pkt_v4 = build_dns_query("dev.local", qtype=1, txid=0x0102)
    q_v4 = parse_dns_query(pkt_v4)
    assert q_v4 is not None

    resp_v4 = build_local_record_response(pkt_v4, q_v4, "127.0.0.1", ttl=300)
    summary_v4, ttl_v4 = extract_response_summary_and_ttl(resp_v4)
    assert summary_v4 == "127.0.0.1"
    assert ttl_v4 == 300

    rewritten = rewrite_txid(resp_v4, 0xCAFE)
    assert rewritten[:2] == b"\xca\xfe"
    assert rewritten[2:] == resp_v4[2:]

    pkt_v6 = build_dns_query("ipv6.local", qtype=28, txid=0x0304)
    q_v6 = parse_dns_query(pkt_v6)
    assert q_v6 is not None
    resp_v6 = build_local_record_response(pkt_v6, q_v6, "::1", ttl=180)
    summary_v6, ttl_v6 = extract_response_summary_and_ttl(resp_v6)
    assert summary_v6 == "::1"
    assert ttl_v6 == 180

    sf = build_servfail_response(pkt_v4, q_v4)
    sf_summary, _ = extract_response_summary_and_ttl(sf)
    assert sf_summary == "SERVFAIL"
