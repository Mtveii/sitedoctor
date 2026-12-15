"""Opt-in secret scan of client assets and auxiliary configuration files."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin, urlparse

from app.audit.page_quality_checker import SECRET_PATTERNS

SCRIPT_SRC_RE = re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']", re.IGNORECASE)
SOURCEMAP_RE = re.compile(r"sourceMappingURL=([^\s]+)")
AUXILIARY_PATHS = (
    "/robots.txt", "/sitemap.xml", "/manifest.json",
    "/_headers", "/netlify.toml", "/vercel.json",
)
MAX_ASSET_BYTES = 256 * 1024


def scan_text(source: str, text: str) -> list[dict[str, str]]:
    return [
        {"source": source, "type": name}
        for name, pattern in SECRET_PATTERNS
        if pattern.search(text)
    ]


async def scan_client_assets(
    base_url: str,
    pages: list,
    fetcher: Any,
    max_scripts: int = 5,
    max_auxiliary: int = 6,
) -> dict[str, Any]:
    """Fetch a bounded number of public assets; report pattern types only."""
    parsed = urlparse(base_url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    scripts: list[str] = []
    for page in pages or []:
        for match in SCRIPT_SRC_RE.findall(getattr(page, "text", "") or ""):
            absolute = urljoin(getattr(page, "final_url", base_url), match)
            target = urlparse(absolute)
            if target.scheme not in ("http", "https") or absolute in scripts:
                continue
            scripts.append(absolute)

    findings: list[dict[str, str]] = []
    maps_scanned = 0
    scripts_scanned = 0
    for script in scripts[:max_scripts]:
        resource = await fetcher.fetch(script)
        if resource.status_code != 200 or not resource.text or resource.truncated:
            continue
        scripts_scanned += 1
        findings.extend(scan_text(script, resource.text[:MAX_ASSET_BYTES]))
        map_match = SOURCEMAP_RE.search(resource.text[-4096:])
        if map_match and maps_scanned < 2:
            map_url = urljoin(script, map_match.group(1))
            map_resource = await fetcher.fetch(map_url)
            if map_resource.status_code == 200 and map_resource.text:
                maps_scanned += 1
                findings.extend(scan_text(map_url, map_resource.text[:MAX_ASSET_BYTES]))

    auxiliary_scanned = 0
    for path in AUXILIARY_PATHS[:max_auxiliary]:
        resource = await fetcher.fetch(f"{base}{path}")
        if resource.status_code != 200 or not resource.text or resource.truncated:
            continue
        auxiliary_scanned += 1
        findings.extend(scan_text(path, resource.text[:MAX_ASSET_BYTES]))

    return {
        "scripts_scanned": scripts_scanned,
        "maps_scanned": maps_scanned,
        "auxiliary_scanned": auxiliary_scanned,
        "findings": findings[:50],
        "note": (
            "Сканируются только публичные ассеты с ограничением по количеству и размеру; "
            "значения совпадений не выводятся."
        ),
    }
