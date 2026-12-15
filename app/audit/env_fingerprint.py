"""Indirect environment signals from banners, HTML and known EOL dates."""
from __future__ import annotations

import re
from datetime import date
from typing import Any

BANNER_HEADERS = (
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-django",
    "x-laravel",
    "x-generator",
    "via",
)
VERSION_RE = re.compile(r"([A-Za-z][A-Za-z0-9_.-]*)[/\s]+(\d+(?:\.\d+){1,3})")

STACK_SIGNATURES = (
    ("WordPress", re.compile(r"/wp-content/|wp-includes|content=[\"']WordPress", re.IGNORECASE), "high"),
    ("Drupal", re.compile(r"/sites/default/files/|Drupal\.settings", re.IGNORECASE), "high"),
    ("Joomla", re.compile(r"/media/jui/|Joomla!", re.IGNORECASE), "high"),
    ("Django", re.compile(r"__django|csrftoken|django\.core", re.IGNORECASE), "medium"),
    ("Laravel", re.compile(r"laravel_session|XSRF-TOKEN", re.IGNORECASE), "medium"),
    ("Rails", re.compile(r"_session=|rails", re.IGNORECASE), "low"),
    ("Express", re.compile(r"connect\.sid|express", re.IGNORECASE), "medium"),
    ("Next.js", re.compile(r"/_next/static/", re.IGNORECASE), "high"),
    ("PHP", re.compile(r"\.php(?:\?|[\"'])", re.IGNORECASE), "low"),
)

DEBUG_SIGNATURES = (
    ("django_debug_page", re.compile(
        r"You.re seeing this error because you have DEBUG\s*=\s*True", re.IGNORECASE), "high"),
    ("django_traceback", re.compile(
        r"Traceback \(most recent call last\)[\s\S]{0,500}django", re.IGNORECASE), "medium"),
    ("laravel_ignition", re.compile(r"Ignition|Whoops, looks like something went wrong", re.IGNORECASE), "medium"),
    ("express_stack_trace", re.compile(r"at [\w.<>]+ \([^)]*node_modules", re.IGNORECASE), "medium"),
    ("php_warning", re.compile(r"(?:Warning|Fatal error|Parse error):\s+.{0,120}", re.IGNORECASE), "medium"),
    ("env_value_in_error", re.compile(
        r"\b(?:APP_KEY|DB_PASSWORD|SECRET_KEY|AWS_SECRET_ACCESS_KEY)\s*=", re.IGNORECASE), "high"),
    ("app_debug_enabled", re.compile(r"APP_DEBUG\s*=\s*(?:true|1)\b", re.IGNORECASE), "high"),
)

EOL_TABLE = {
    "php": {
        "5.6": "2018-12-31", "7.0": "2019-12-01", "7.1": "2019-12-01",
        "7.2": "2020-11-30", "7.3": "2021-12-06", "7.4": "2022-11-28",
        "8.0": "2023-11-26", "8.1": "2025-12-31",
    },
    "apache": {"2.2": "2017-07-11"},
    "wordpress": {
        "5.0": "2021-05-01", "5.1": "2021-05-01", "5.2": "2021-05-01",
        "5.3": "2021-05-01", "5.4": "2021-05-01", "5.5": "2021-05-01",
        "5.6": "2021-05-01", "5.7": "2021-05-01", "5.8": "2022-05-01",
        "5.9": "2022-11-01", "6.0": "2023-08-01", "6.1": "2024-08-01",
    },
    "django": {
        "1.11": "2020-04-01", "2.2": "2022-04-01", "3.2": "2024-04-01",
        "4.0": "2023-04-01", "4.1": "2023-12-01",
    },
}

EOL_NOTE = (
    "Офлайн-таблица EOL обновляется вручную; версия из заголовка может быть "
    "устаревшей или подменённой. Это косвенный признак, не доказательство."
)


def parse_banner(value: str) -> dict[str, Any]:
    text = str(value).strip()
    match = VERSION_RE.search(text)
    if match:
        return {
            "product": match.group(1).lower(),
            "version": match.group(2),
            "raw": text[:160],
        }
    return {"product": text.lower()[:80] or None, "version": None, "raw": text[:160]}


def analyze_environment(
    headers: dict[str, Any],
    pages: list,
    tls: dict[str, Any] | None = None,
    set_cookies: list[str] | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "banners": {},
        "stack": [],
        "debug_signals": [],
        "eol": [],
        "deprecated": [],
        "findings": [],
        "limitations": [
            "Переменные окружения сервера недоступны через HTTP напрямую",
            EOL_NOTE,
        ],
    }
    lower = {str(key).lower(): str(value) for key, value in (headers or {}).items()}
    components: list[tuple[str, str | None]] = []

    for header in BANNER_HEADERS:
        value = lower.get(header)
        if not value:
            continue
        info = parse_banner(value)
        result["banners"][header] = info
        components.append((info["product"] or header, info["version"]))

    cookie_names = {
        str(cookie).split("=", 1)[0].strip()
        for cookie in (set_cookies or [])
    }
    for page in pages or []:
        for cookie in getattr(page, "headers", {}) or {}:
            if str(cookie).lower() == "set-cookie":
                cookie_names.add(str(getattr(page, "headers", {}).get(cookie, "")).split("=", 1)[0])
        text = getattr(page, "text", "") or ""
        for name, pattern, confidence in STACK_SIGNATURES:
            if pattern.search(text) and not any(item["name"] == name for item in result["stack"]):
                result["stack"].append({
                    "name": name, "evidence": "HTML", "confidence": confidence
                })
        for name, pattern, confidence in DEBUG_SIGNATURES:
            if pattern.search(text):
                result["debug_signals"].append({
                    "type": name, "evidence": "HTML", "confidence": confidence
                })

    for cookie in cookie_names:
        for name, pattern, confidence in STACK_SIGNATURES:
            if pattern.search(cookie) and not any(item["name"] == name for item in result["stack"]):
                result["stack"].append({
                    "name": name, "evidence": "cookie", "confidence": confidence
                })

    today = date.today().isoformat()
    seen_components: set[tuple[str, str | None]] = set()
    for component, version in components:
        key = (component, version)
        if key in seen_components:
            continue
        seen_components.add(key)
        table = EOL_TABLE.get(component)
        if not table or not version:
            continue
        major_minor = ".".join(version.split(".")[:2])
        eol_date = table.get(major_minor)
        if eol_date and eol_date[:10] < today:
            result["eol"].append({
                "component": component,
                "version": version,
                "eol_date": eol_date,
                "confidence": "medium",
            })

    if "content-security-policy" not in lower and "x-frame-options" in lower:
        result["deprecated"].append({
            "signal": "X-Frame-Options без CSP",
            "confidence": "low",
        })
    if (tls or {}).get("weak_protocol"):
        result["deprecated"].append({
            "signal": f"устаревший TLS: {tls.get('protocol')}",
            "confidence": "high",
        })

    for item in result["debug_signals"]:
        result["findings"].append({
            "severity": "critical" if item["confidence"] == "high" else "high",
            "title": f"Признак debug-режима: {item['type']}",
            "evidence": f"{item['evidence']} (без вывода значений)",
            "confidence": item["confidence"],
            "confirmed": item["confidence"] == "high",
        })
    for item in result["eol"]:
        result["findings"].append({
            "severity": "medium",
            "title": f"Версия {item['component']} {item['version']} может быть EOL",
            "evidence": f"EOL с {item['eol_date']} из офлайн-таблицы",
            "confidence": "medium",
        })
    return result
