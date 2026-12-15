"""Pure-Python RFC 1035 DNS wire-format parser and binary response builder."""

from __future__ import annotations

import ipaddress
import random
import socket
import struct
from typing import Optional

from src.models.dns_models import DnsQuestion, SinkholeMode, normalize_domain

QTYPE_MAP: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    65: "HTTPS",
    255: "ANY",
}

QTYPE_BY_NAME: dict[str, int] = {name: code for code, name in QTYPE_MAP.items()}

RCODE_NAMES: dict[int, str] = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

_DNS_HEADER_STRUCT = struct.Struct("!HHHHHH")
_MAX_POINTER_JUMPS = 16


def qtype_to_name(qtype: int) -> str:
    """Return human-readable DNS QTYPE name."""
    return QTYPE_MAP.get(int(qtype), f"TYPE{int(qtype)}")


def _decode_dns_name(packet: bytes, offset: int) -> tuple[str, int] | None:
    """Decode an RFC 1035 domain name starting at `offset`, supporting pointer compression.

    Returns `(normalized_name, next_offset_after_name)` or `None` if malformed/cyclic.
    """
    packet_len = len(packet)
    if offset < 0 or offset >= packet_len:
        return None

    labels: list[str] = []
    curr = offset
    next_offset: int | None = None
    jumps = 0
    visited_offsets: set[int] = set()

    while True:
        if curr >= packet_len:
            return None
        if curr in visited_offsets:
            return None
        visited_offsets.add(curr)

        length = packet[curr]
        if length == 0:
            if next_offset is None:
                next_offset = curr + 1
            break

        # Compression pointer: top two bits set (0b1100_0000 = 0xC0)
        if (length & 0xC0) == 0xC0:
            if curr + 1 >= packet_len:
                return None
            pointer = ((length & 0x3F) << 8) | packet[curr + 1]
            if pointer >= packet_len:
                return None
            jumps += 1
            if jumps > _MAX_POINTER_JUMPS:
                return None
            if next_offset is None:
                next_offset = curr + 2
            curr = pointer
            continue

        # Invalid reserved label bits (0x40 or 0x80)
        if (length & 0xC0) != 0:
            return None

        curr += 1
        end = curr + length
        if end > packet_len:
            return None
        raw_label = packet[curr:end]
        try:
            labels.append(raw_label.decode("ascii", errors="replace"))
        except Exception:
            return None
        curr = end

    domain = normalize_domain(".".join(labels))
    assert next_offset is not None
    return domain, next_offset


def _encode_dns_name(domain: str) -> bytes:
    """Encode a domain string into RFC 1035 length-prefixed labels terminated by 0x00."""
    clean = normalize_domain(domain)
    if not clean:
        return b"\x00"
    parts = bytearray()
    for label in clean.split("."):
        encoded = label.encode("ascii", errors="ignore")[:63]
        if not encoded:
            continue
        parts.append(len(encoded))
        parts.extend(encoded)
    parts.append(0)
    return bytes(parts)


def parse_dns_query(packet: bytes) -> Optional[DnsQuestion]:
    """Parse an incoming RFC 1035 DNS query packet safely without raising on malformed data."""
    if not isinstance(packet, (bytes, bytearray)) or len(packet) < _DNS_HEADER_STRUCT.size:
        return None

    try:
        txid, _flags, qdcount, _ancount, _nscount, _arcount = _DNS_HEADER_STRUCT.unpack_from(
            packet, 0
        )
    except struct.error:
        return None

    if qdcount < 1:
        return None

    decoded = _decode_dns_name(packet, 12)
    if decoded is None:
        return None
    qname, qname_end = decoded

    if qname_end + 4 > len(packet):
        return None

    try:
        qtype, qclass = struct.unpack_from("!HH", packet, qname_end)
    except struct.error:
        return None

    return DnsQuestion(
        txid=txid,
        qname=qname,
        qtype=qtype,
        qtype_name=qtype_to_name(qtype),
        qclass=qclass,
        question_end_offset=qname_end + 4,
    )


def build_dns_query(domain: str, qtype: int = 1, txid: Optional[int] = None) -> bytes:
    """Construct a standard recursive RFC 1035 UDP DNS query packet (RD=1)."""
    query_id = random.randint(1, 0xFFFF) if txid is None else (int(txid) & 0xFFFF)
    flags = 0x0100  # Standard query, Recursion Desired (RD=1)
    header = _DNS_HEADER_STRUCT.pack(query_id, flags, 1, 0, 0, 0)
    question = _encode_dns_name(domain) + struct.pack("!HH", int(qtype) & 0xFFFF, 1)
    return header + question


def _build_response_flags(query_packet: bytes, rcode: int) -> int:
    """Build DNS response flags preserving RD/opcode from query and setting QR=1, RA=1."""
    if len(query_packet) >= 4:
        req_flags = struct.unpack_from("!H", query_packet, 2)[0]
    else:
        req_flags = 0x0100
    opcode = req_flags & 0x7800
    rd = req_flags & 0x0100
    qr = 0x8000
    ra = 0x0080
    return qr | opcode | rd | ra | (rcode & 0x000F)


def _extract_question_bytes(query_packet: bytes, question: DnsQuestion) -> bytes:
    """Return the exact question section bytes from the original query packet."""
    if 12 <= question.question_end_offset <= len(query_packet):
        return query_packet[12 : question.question_end_offset]
    return _encode_dns_name(question.qname) + struct.pack("!HH", question.qtype, question.qclass)


def build_sinkhole_response(
    query_packet: bytes,
    question: DnsQuestion,
    mode: SinkholeMode = SinkholeMode.ZERO_IP,
) -> bytes:
    """Synthesize a valid RFC 1035 sinkhole response (0.0.0.0 / :: or NXDOMAIN)."""
    q_bytes = _extract_question_bytes(query_packet, question)

    if mode == SinkholeMode.NXDOMAIN:
        flags = _build_response_flags(query_packet, rcode=3)
        header = _DNS_HEADER_STRUCT.pack(question.txid, flags, 1, 0, 0, 0)
        return header + q_bytes

    # ZERO_IP mode
    flags = _build_response_flags(query_packet, rcode=0)
    if question.qtype == 1:  # A -> 0.0.0.0
        header = _DNS_HEADER_STRUCT.pack(question.txid, flags, 1, 1, 0, 0)
        rdata = socket.inet_pton(socket.AF_INET, "0.0.0.0")
        answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 60, len(rdata)) + rdata
        return header + q_bytes + answer

    if question.qtype == 28:  # AAAA -> ::
        header = _DNS_HEADER_STRUCT.pack(question.txid, flags, 1, 1, 0, 0)
        rdata = socket.inet_pton(socket.AF_INET6, "::")
        answer = struct.pack("!HHHIH", 0xC00C, 28, 1, 60, len(rdata)) + rdata
        return header + q_bytes + answer

    # For other record types (TXT, HTTPS, SVCB, MX, etc.), return NOERROR empty answer
    header = _DNS_HEADER_STRUCT.pack(question.txid, flags, 1, 0, 0, 0)
    return header + q_bytes


def build_local_record_response(
    query_packet: bytes,
    question: DnsQuestion,
    ip_address: str,
    ttl: int = 300,
) -> bytes:
    """Synthesize a valid A or AAAA response for a static local DNS override."""
    q_bytes = _extract_question_bytes(query_packet, question)
    flags = _build_response_flags(query_packet, rcode=0)
    safe_ttl = max(1, int(ttl))

    try:
        ip_obj = ipaddress.ip_address(ip_address.strip())
    except ValueError:
        return build_servfail_response(query_packet, question)

    if ip_obj.version == 4 and question.qtype in (1, 255):
        header = _DNS_HEADER_STRUCT.pack(question.txid, flags, 1, 1, 0, 0)
        rdata = socket.inet_pton(socket.AF_INET, str(ip_obj))
        answer = struct.pack("!HHHIH", 0xC00C, 1, 1, safe_ttl, len(rdata)) + rdata
        return header + q_bytes + answer

    if ip_obj.version == 6 and question.qtype in (28, 255):
        header = _DNS_HEADER_STRUCT.pack(question.txid, flags, 1, 1, 0, 0)
        rdata = socket.inet_pton(socket.AF_INET6, str(ip_obj))
        answer = struct.pack("!HHHIH", 0xC00C, 28, 1, safe_ttl, len(rdata)) + rdata
        return header + q_bytes + answer

    # Record exists for the domain, but queried RR type does not match IP family -> NODATA
    header = _DNS_HEADER_STRUCT.pack(question.txid, flags, 1, 0, 0, 0)
    return header + q_bytes


def build_servfail_response(query_packet: bytes, question: DnsQuestion) -> bytes:
    """Synthesize an RFC 1035 SERVFAIL (RCODE=2) response when upstream is unreachable."""
    q_bytes = _extract_question_bytes(query_packet, question)
    flags = _build_response_flags(query_packet, rcode=2)
    header = _DNS_HEADER_STRUCT.pack(question.txid, flags, 1, 0, 0, 0)
    return header + q_bytes


def rewrite_txid(packet: bytes, new_txid: int) -> bytes:
    """Fast 2-byte transaction ID rewrite for serving cached DNS responses."""
    if len(packet) < 2:
        return packet
    return struct.pack("!H", int(new_txid) & 0xFFFF) + packet[2:]


def extract_response_summary_and_ttl(response_packet: bytes) -> tuple[str, int]:
    """Parse answer RRs from a DNS response packet and return `(summary, min_ttl)`."""
    if not isinstance(response_packet, (bytes, bytearray)) or len(response_packet) < 12:
        return "Malformed", 60

    try:
        _txid, flags, qdcount, ancount, _nscount, _arcount = _DNS_HEADER_STRUCT.unpack_from(
            response_packet, 0
        )
    except struct.error:
        return "Malformed", 60

    rcode = flags & 0x000F
    rcode_name = RCODE_NAMES.get(rcode, f"RCODE{rcode}")

    offset = 12
    # Skip question section(s)
    for _ in range(qdcount):
        decoded = _decode_dns_name(response_packet, offset)
        if decoded is None:
            return rcode_name, 60
        _, next_off = decoded
        if next_off + 4 > len(response_packet):
            return rcode_name, 60
        offset = next_off + 4

    if ancount == 0:
        return rcode_name if rcode != 0 else "NODATA", 60

    answers: list[str] = []
    min_ttl: int | None = None

    for _ in range(ancount):
        decoded = _decode_dns_name(response_packet, offset)
        if decoded is None:
            break
        _, offset = decoded
        if offset + 10 > len(response_packet):
            break
        rtype, _rclass, ttl, rdlength = struct.unpack_from("!HHIH", response_packet, offset)
        offset += 10
        if offset + rdlength > len(response_packet):
            break
        rdata = response_packet[offset : offset + rdlength]
        rdata_offset = offset
        offset += rdlength

        if min_ttl is None or ttl < min_ttl:
            min_ttl = ttl

        if rtype == 1 and rdlength == 4:
            answers.append(socket.inet_ntop(socket.AF_INET, rdata))
        elif rtype == 28 and rdlength == 16:
            answers.append(socket.inet_ntop(socket.AF_INET6, rdata))
        elif rtype in (2, 5, 12):  # NS, CNAME, PTR
            target = _decode_dns_name(response_packet, rdata_offset)
            if target is not None:
                answers.append(f"{qtype_to_name(rtype)}:{target[0]}")
        elif rtype == 16 and rdlength >= 1:  # TXT
            txt_len = rdata[0]
            txt_val = rdata[1 : 1 + txt_len].decode("utf-8", errors="replace")
            answers.append(f'TXT:"{txt_val[:40]}"')
        else:
            answers.append(f"{qtype_to_name(rtype)}({rdlength}B)")

    summary = ", ".join(answers[:4]) if answers else rcode_name
    if len(answers) > 4:
        summary += f" (+{len(answers) - 4})"
    effective_ttl = 60 if min_ttl is None else max(1, int(min_ttl))
    return summary, effective_ttl
