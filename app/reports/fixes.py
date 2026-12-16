"""Prioritised, actionable fix list derived from audit findings."""
from __future__ import annotations

from typing import Any

SEVERITY_POINTS = {"critical": 10, "high": 7, "medium": 4, "low": 2}
SEVERITY_PRIORITY = {"critical": "P0", "high": "P1", "medium": "P2", "low": "P3"}

ACTION_HINTS = {
    "csp": "Настройте Content-Security-Policy без unsafe-inline/unsafe-eval.",
    "hsts": "Включите HSTS с max-age≥31536000 и includeSubDomains.",
    "cookie": "Добавьте атрибуты Secure/HttpOnly/SameSite к сессионным cookie.",
    "cors": "Ограничьте Access-Control-Allow-Origin доверенными источниками.",
    "tls": "Обновите TLS-конфигурацию и сертификат.",
    "mixed": "Замените HTTP-ресурсы на HTTPS.",
    "debug": "Отключите debug-режим и уберите traceback из ответов.",
    "env": "Уберите открытый конфигурационный файл из публичного доступа.",
    "broken": "Исправьте или удалите битые внутренние ссылки.",
    "a11y": "Исправьте нарушение доступности по рекомендации.",
}


def _action_for(text: str) -> str:
    lowered = text.lower()
    for key, action in ACTION_HINTS.items():
        if key in lowered:
            return action
    return "Проверьте finding и устраните причину по рекомендации из отчёта."


def build_fixes(data: dict[str, Any], limit: int = 10) -> list[dict[str, Any]]:
    collected: list[dict[str, Any]] = []
    vulnerabilities = data.get("vulnerabilities") or {}
    for finding in (vulnerabilities.get("findings") or []):
        if not isinstance(finding, dict):
            continue
        collected.append({
            "title": str(finding.get("title") or "Без названия"),
            "severity": str(finding.get("severity") or "low"),
            "source": "security",
        })
    for section in ("a11y", "quality"):
        block = data.get(section) or {}
        for finding in ((block.get("static") or {}).get("findings") or []):
            collected.append({
                "title": str(finding.get("issue") or "a11y finding"),
                "severity": str(finding.get("severity") or "medium"),
                "source": "a11y",
            })
    for link in (data.get("broken_internal_links") or []):
        collected.append({
            "title": f"Битая ссылка {link.get('url')}",
            "severity": "medium",
            "source": "seo",
        })

    seen: set[str] = set()
    fixes: list[dict[str, Any]] = []
    for item in collected:
        title = item["title"][:160]
        if title in seen:
            continue
        seen.add(title)
        severity = item["severity"]
        fixes.append({
            "priority": SEVERITY_PRIORITY.get(severity, "P3"),
            "severity": severity,
            "title": title,
            "action": _action_for(title),
            "estimated_score_gain": SEVERITY_POINTS.get(severity, 2),
            "source": item["source"],
        })

    fixes.sort(key=lambda item: (
        SEVERITY_PRIORITY.get(item["priority"], "P3"),
        -item["estimated_score_gain"],
    ))
    return fixes[:limit]
