"""Alternative data sources used when the live site cannot serve a page."""
from __future__ import annotations

import asyncio
import re
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx

from app.audit.fetcher import FetchedResource
from app.audit.infra_checker import check_rdap

WAYBACK_API = "https://archive.org/wayback/available"
CRT_SH = "https://crt.sh/"
SECURITY_HEADERS = "https://securityheaders.com/"


def _attempt(source: str, ok: bool, detail: str) -> dict[str, Any]:
    return {"source": source, "ok": ok, "detail": detail}


def _www_variant(url: str) -> str | None:
    parts = urlsplit(url)
    host = parts.hostname or ""
    if host.startswith("www."):
        alternative = host[4:]
    else:
        alternative = f"www.{host}"
    if not alternative:
        return None
    netloc = alternative
    if parts.port:
        netloc = f"{alternative}:{parts.port}"
    return urlunsplit((parts.scheme, netloc, parts.path or "/", parts.query, ""))


async def _wayback_snapshot(url: str, fetcher: Any) -> tuple[FetchedResource | None, dict[str, Any]]:
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(10.0)) as client:
            response = await client.get(WAYBACK_API, params={"url": url})
            response.raise_for_status()
            payload = response.json()
    except Exception as exc:
        return None, _attempt("wayback", False, f"API недоступен: {exc}")

    closest = (payload.get("archived_snapshots") or {}).get("closest") or {}
    if not closest.get("available") or not closest.get("url"):
        return None, _attempt("wayback", False, "архивной копии нет")

    timestamp = str(closest.get("timestamp") or "")
    snapshot_url = str(closest["url"])
    page = await fetcher.fetch(snapshot_url)
    if page.status_code != 200 or not (page.text or "").strip():
        return None, _attempt(
            "wayback", False, f"копия не загружена (HTTP {page.status_code})"
        )

    copied = FetchedResource(
        url=url,
        final_url=url,
        status_code=200,
        content=page.content,
        headers={"content-type": page.headers.get("content-type", "text/html")},
        text=page.text,
        content_length=page.content_length,
        elapsed_ms=page.elapsed_ms,
        redirect_chain=[],
        set_cookies=[],
        error=None,
        truncated=page.truncated,
    )
    return copied, _attempt(
        "wayback", True, f"копия от {timestamp or 'дата неизвестна'}: {snapshot_url}"
    )


async def _certificate_transparency(host: str) -> dict[str, Any]:
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(8.0)) as client:
            response = await client.get(CRT_SH, params={"q": host, "output": "json"})
            if response.status_code != 200:
                return _attempt("crt.sh", False, f"HTTP {response.status_code}")
            entries = response.json()
            if not isinstance(entries, list):
                return _attempt("crt.sh", False, "неожиданный формат ответа")
            dates = [
                str(item.get("not_before"))
                for item in entries[:200]
                if isinstance(item, dict) and item.get("not_before")
            ]
            return _attempt(
                "crt.sh",
                True,
                f"записей: {len(entries)}; первая сертификация: {min(dates) if dates else 'н/д'}",
            )
    except Exception as exc:
        return _attempt("crt.sh", False, f"недоступен: {exc}")


async def _header_grade(host: str) -> dict[str, Any]:
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(8.0)) as client:
            response = await client.get(
                SECURITY_HEADERS, params={"q": host, "followRedirects": "on"}
            )
            if response.status_code != 200:
                return _attempt("securityheaders.com", False, f"HTTP {response.status_code}")
            text = response.text
            for pattern in (r'"grade"\s*:\s*"([A-F][+-]?)"', r'grade[^>]*>\s*([A-F][+-]?)'):
                match = re.search(pattern, text, re.IGNORECASE)
                if match:
                    return _attempt(
                        "securityheaders.com", True, f"оценка заголовков: {match.group(1)}"
                    )
            return _attempt("securityheaders.com", False, "оценка в ответе не найдена")
    except Exception as exc:
        return _attempt("securityheaders.com", False, f"недоступен: {exc}")


async def collect_fallbacks(url: str, fetcher: Any, host: str) -> dict[str, Any]:
    """Try alternative sources; never invent values when none are available."""
    attempts: list[dict[str, Any]] = []
    page: FetchedResource | None = None
    source: str | None = None
    snapshot_date: str | None = None

    alternative = _www_variant(url)
    if alternative and alternative != url:
        candidate = await fetcher.fetch(alternative)
        if candidate.status_code == 200 and candidate.usable_html:
            page = candidate
            source = "www"
            attempts.append(_attempt("www", True, f"страница получена: {alternative}"))
        else:
            attempts.append(
                _attempt("www", False, f"нет пригодной страницы (HTTP {candidate.status_code})")
            )

    wayback_page, wayback_attempt = await _wayback_snapshot(url, fetcher)
    attempts.append(wayback_attempt)
    if page is None and wayback_page is not None:
        page = wayback_page
        source = "wayback"
        detail = wayback_attempt.get("detail", "")
        if "от " in detail:
            snapshot_date = detail.split("от ", 1)[1].split(":", 1)[0]

    crt_task = asyncio.create_task(_certificate_transparency(host))
    rdap_task = asyncio.create_task(check_rdap(host))
    grade_task = asyncio.create_task(_header_grade(host))
    crt_result, rdap_result, grade_result = await asyncio.gather(
        crt_task, rdap_task, grade_task, return_exceptions=True
    )

    for name, value in (
        ("crt.sh", crt_result),
        ("rdap", rdap_result),
        ("securityheaders.com", grade_result),
    ):
        if isinstance(value, BaseException):
            attempts.append(_attempt(name, False, f"ошибка: {value}"))
        elif isinstance(value, dict) and "ok" in value:
            attempts.append(value)
        else:
            detail = f"checked={value.get('checked')}" if isinstance(value, dict) else str(value)
            attempts.append(_attempt(name, False, detail))

    return {
        "attempts": attempts,
        "page": page,
        "source": source,
        "snapshot_date": snapshot_date,
        "collected_at": datetime.now().isoformat(timespec="seconds"),
        "note": (
            "Альтернативные источники не заменяют живой сайт: источник и дата указываются "
            "в отчёте, часть разделов может быть пропущена."
        ),
    }
