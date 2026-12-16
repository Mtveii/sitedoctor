"""Passive DNS and RDAP signals; every result is an indirect observation."""
from __future__ import annotations

import asyncio
import datetime
import random
import socket
import struct
from typing import Any
from urllib.parse import quote

import httpx

RDAP_ENDPOINT = "https://rdap.org/domain/{}"
DNS_SERVER = "8.8.8.8"
TYPE_A = 1
TYPE_AAAA = 28
TYPE_CNAME = 5
TYPE_MX = 15
TYPE_TXT = 16
TYPE_NS = 2


def _read_name(data: bytes, offset: int) -> tuple[str, int]:
    parts: list[str] = []
    jumps = 0
    while offset < len(data):
        length = data[offset]
        if length & 0xC0 == 0xC0:
            if jumps > 8:
                break
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            offset = pointer
            jumps += 1
            continue
        offset += 1
        if length == 0:
            break
        parts.append(data[offset:offset + length].decode("utf-8", errors="replace"))
        offset += length
    return ".".join(parts), offset


def _dns_query(name: str, record_type: int, server: str = DNS_SERVER, timeout: float = 1.5) -> list[tuple[int, bytes]]:
    labels = b"".join(
        bytes([len(part)]) + part.encode("ascii", "ignore")
        for part in name.rstrip(".").split(".")
    ) + b"\x00"
    packet_id = random.randint(0, 65535)
    packet = (
        struct.pack("!HHHHHH", packet_id, 0x0100, 1, 0, 0, 0)
        + labels
        + struct.pack("!HH", record_type, 1)
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (server, 53))
        response, _ = sock.recvfrom(4096)
    except (OSError, TimeoutError):
        return []
    finally:
        sock.close()
    if len(response) < 12:
        return []
    _identification, _flags, questions, answers, _authority, _extra = struct.unpack(
        "!HHHHHH", response[:12]
    )
    offset = 12
    for _ in range(questions):
        _name, offset = _read_name(response, offset)
        offset += 4
    results: list[tuple[int, bytes]] = []
    for _ in range(min(answers, 20)):
        _name, offset = _read_name(response, offset)
        if offset + 10 > len(response):
            break
        rtype, _rclass, ttl, length = struct.unpack(
            "!HHIH", response[offset:offset + 10]
        )
        offset += 10
        data = response[offset:offset + length]
        offset += length
        results.append((ttl, data))
    return results


def _decode_rdata(record_type: int, data: bytes) -> str | None:
    try:
        if record_type == TYPE_A and len(data) == 4:
            return socket.inet_ntop(socket.AF_INET, data)
        if record_type == TYPE_AAAA and len(data) == 16:
            return socket.inet_ntop(socket.AF_INET6, data)
        if record_type in (TYPE_CNAME, TYPE_NS):
            return _read_name(data, 0)[0]
        if record_type == TYPE_MX and len(data) > 2:
            return _read_name(data, 2)[0]
        if record_type == TYPE_TXT:
            chunks = []
            offset = 0
            while offset < len(data):
                size = data[offset]
                offset += 1
                chunks.append(data[offset:offset + size].decode("utf-8", errors="replace"))
                offset += size
            return "".join(chunks)
    except (ValueError, OSError, IndexError):
        return None
    return None


def _txt_records(host: str) -> list[str]:
    values = []
    for _ttl, data in _dns_query(host, TYPE_TXT):
        decoded = _decode_rdata(TYPE_TXT, data)
        if decoded:
            values.append(decoded)
    return values


async def check_dns(host: str) -> dict[str, Any]:
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return {
            "resolves": False,
            "error": str(exc),
            "note": "косвенный признак; DNS-записи не получены",
        }

    ipv4 = sorted({info[4][0] for info in infos if info[0] == socket.AF_INET})
    ipv6 = sorted({info[4][0] for info in infos if info[0] == socket.AF_INET6})

    def query(record_type: int) -> list[tuple[int, bytes]]:
        return _dns_query(host, record_type)

    a_records, aaaa_records, cname_records, mx_records, ns_records, txt_records = (
        await asyncio.gather(
            asyncio.to_thread(query, TYPE_A),
            asyncio.to_thread(query, TYPE_AAAA),
            asyncio.to_thread(query, TYPE_CNAME),
            asyncio.to_thread(query, TYPE_MX),
            asyncio.to_thread(query, TYPE_NS),
            asyncio.to_thread(_txt_records, host),
        )
    )

    ttl = a_records[0][0] if a_records else None
    cname_chain = [
        value for value in (
            _decode_rdata(TYPE_CNAME, data) for _ttl, data in cname_records
        ) if value
    ]
    dangling_cname = None
    if cname_chain:
        target = cname_chain[0]
        try:
            await loop.getaddrinfo(target, None)
        except socket.gaierror:
            dangling_cname = target

    txt_values = [value for value in txt_records if isinstance(value, str)]
    spf = next((value for value in txt_values if value.startswith("v=spf1")), None)
    dmarc_values = await asyncio.to_thread(_txt_records, f"_dmarc.{host}")
    dmarc = next(
        (value for value in dmarc_values if value.startswith("v=DMARC1")), None
    )
    dkim_values = await asyncio.to_thread(_txt_records, f"default._domainkey.{host}")
    dkim_present = any("v=DKIM1" in value or "p=" in value for value in dkim_values)

    return {
        "resolves": True,
        "a_records": ipv4 + sorted({
            value for value in (
                _decode_rdata(TYPE_A, data) for _ttl, data in a_records
            ) if value
        }),
        "aaaa_records": ipv6 + sorted({
            value for value in (
                _decode_rdata(TYPE_AAAA, data) for _ttl, data in aaaa_records
            ) if value
        }),
        "dual_stack": bool(ipv4 and ipv6),
        "cname_chain": cname_chain,
        "mx": sorted({
            value for value in (
                _decode_rdata(TYPE_MX, data) for _ttl, data in mx_records
            ) if value
        }),
        "ns": sorted({
            value for value in (
                _decode_rdata(TYPE_NS, data) for _ttl, data in ns_records
            ) if value
        }),
        "txt": txt_values[:20],
        "ttl": ttl,
        "dangling_cname": dangling_cname,
        "spf": spf,
        "dkim_present": dkim_present,
        "dmarc": dmarc,
        "note": (
            "Записи получены публичным DNS-запросом; это косвенные признаки, "
            "не доказательство уязвимости."
        ),
    }


async def check_rdap(host: str, timeout: float = 5.0) -> dict[str, Any]:
    endpoint = RDAP_ENDPOINT.format(quote(host))
    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(timeout), follow_redirects=True
        ) as client:
            response = await client.get(endpoint)
            if response.status_code != 200:
                return {"checked": False, "status_code": response.status_code}
            data = response.json()
    except (httpx.HTTPError, ValueError, TypeError) as exc:
        return {"checked": False, "error": str(exc)}

    events = {
        str(item.get("eventAction")): item.get("eventDate")
        for item in data.get("events", [])
        if isinstance(item, dict)
    }
    registrar = next(
        (
            entity.get("handle")
            for entity in data.get("entities", [])
            if isinstance(entity, dict)
            and "registrar" in (entity.get("roles") or [])
        ),
        None,
    )
    registration = events.get("registration")
    age_days = None
    if isinstance(registration, str):
        try:
            registered = datetime.datetime.fromisoformat(registration)
            age_days = max(
                0, (datetime.datetime.now(datetime.UTC) - registered).days
            )
        except ValueError:
            pass

    return {
        "checked": True,
        "registrar": registrar,
        "registration_date": registration,
        "last_changed": events.get("last changed"),
        "expiration_date": events.get("expiration"),
        "domain_age_days": age_days,
        "status": data.get("status") or [],
        "privacy_protection": None,
        "note": "косвенный признак; данные получены из публичного RDAP",
    }
