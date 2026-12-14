"""Passive DNS and RDAP signals; every result is an indirect observation."""
from __future__ import annotations

import asyncio
import datetime
import socket
from urllib.parse import quote

import httpx

RDAP_ENDPOINT = "https://rdap.org/domain/{}"


async def check_dns(host: str) -> dict[str, object]:
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return {
            "resolves": False,
            "error": str(exc),
            "note": "косвенный признак; DNS-записи не получены",
        }

    ipv4 = sorted({
        info[4][0] for info in infos if info[0] == socket.AF_INET
    })
    ipv6 = sorted({
        info[4][0] for info in infos if info[0] == socket.AF_INET6
    })
    return {
        "resolves": True,
        "a_records": ipv4,
        "aaaa_records": ipv6,
        "dual_stack": bool(ipv4 and ipv6),
        "cname_chain": None,
        "mx": None,
        "txt": None,
        "ns": None,
        "ttl": None,
        "dangling_cname": None,
        "spf": None,
        "dmarc": None,
        "note": (
            "A/AAAA получены через системный резолвер; CNAME/MX/TXT/NS и TTL "
            "требуют DNS-библиотеку. Это косвенные признаки, не доказательство."
        ),
    }


async def check_rdap(host: str, timeout: float = 5.0) -> dict[str, object]:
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
