"""Configuration snapshot diffing and honest staleness signals."""
from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import Any

FIELD_PATHS: dict[str, tuple[str, ...]] = {
    "http.status_code": ("http", "status_code"),
    "headers.server": ("http", "headers", "server"),
    "headers.x-powered-by": ("http", "headers", "x-powered-by"),
    "tls.protocol": ("http", "tls", "protocol"),
    "tls.certificate_valid": ("http", "tls", "certificate_valid"),
    "tls.days_remaining": ("http", "certificate_days_remaining"),
    "seo.canonical": ("seo", "canonical"),
    "seo.robots_txt_present": ("seo", "robots_txt_present"),
    "seo.sitemap_xml_present": ("seo", "sitemap_xml_present"),
    "cors.allow_origin": ("vulnerabilities", "cors", "allow_origin"),
    "dns.a_records": ("dns", "a_records"),
    "rdap.registrar": ("rdap", "registrar"),
}


def _nested(data: dict[str, Any], path: tuple[str, ...]) -> Any:
    current: Any = data
    for key in path:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def _stringify(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        return ",".join(str(item) for item in value)
    return str(value)[:200]


def extract_config_fields(snapshot: dict[str, Any]) -> dict[str, str]:
    fields: dict[str, str] = {}
    for name, path in FIELD_PATHS.items():
        value = _stringify(_nested(snapshot, path))
        if value is not None:
            fields[name] = value
    stack = _nested(snapshot, ("environment", "stack")) or []
    if isinstance(stack, list) and stack:
        fields["environment.stack"] = ",".join(
            str(item.get("name")) for item in stack if isinstance(item, dict)
        )
    return fields


def value_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def diff_snapshots(
    previous: dict[str, Any],
    current: dict[str, Any],
    histories: dict[str, datetime] | None = None,
    stale_days: int = 90,
    now: datetime | None = None,
) -> dict[str, Any]:
    before = extract_config_fields(previous)
    after = extract_config_fields(current)
    changes: list[dict[str, Any]] = []
    for name in sorted(set(before) | set(after)):
        old = before.get(name)
        new = after.get(name)
        if old == new:
            continue
        kind = "added" if old is None else "removed" if new is None else "changed"
        changes.append({"field": name, "type": kind, "old": old, "new": new})

    moment = now or datetime.now(UTC)
    stale: list[dict[str, Any]] = []
    for name, value in sorted(after.items()):
        changed_at = (histories or {}).get(name)
        if changed_at is None:
            continue
        if changed_at.tzinfo is None:
            changed_at = changed_at.replace(tzinfo=UTC)
        days = (moment - changed_at).days
        if days >= stale_days:
            stale.append({
                "field": name,
                "value": value,
                "days_unchanged": days,
            })

    return {
        "changes": changes,
        "stale": stale,
        "stale_threshold_days": stale_days,
        "note": "Признаки устаревшей конфигурации, не доказательство.",
    }
