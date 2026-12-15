"""Real parsers for robots.txt, sitemap.xml and JSON-LD blocks."""
from __future__ import annotations

import gzip
import json
from typing import Any
from xml.etree import ElementTree

ROBOTS_KEYS = {"user-agent", "allow", "disallow", "crawl-delay", "sitemap", "noindex"}
JSONLD_REQUIRED = {
    "Organization": ("name", "url"),
    "Article": ("headline", "datePublished"),
    "NewsArticle": ("headline", "datePublished"),
    "Product": ("name", "offers"),
    "FAQPage": ("mainEntity",),
    "BreadcrumbList": ("itemListElement",),
    "WebSite": ("name", "url"),
}


def parse_robots(text: str) -> dict[str, Any]:
    groups: dict[str, dict[str, Any]] = {}
    noindex_paths: list[str] = []
    agents: list[str] = []
    rules_started = False
    sitemap_directives: list[str] = []

    for raw_line in (text or "").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if key not in ROBOTS_KEYS:
            continue
        if key == "user-agent":
            if rules_started:
                agents = []
                rules_started = False
            agent = value.lower()
            if agent not in agents:
                agents.append(agent)
            groups.setdefault(agent, {
                "allow": [], "disallow": [], "crawl_delay": None
            })
        elif key in ("allow", "disallow"):
            rules_started = True
            for agent in agents or ["*"]:
                group = groups.setdefault(agent, {
                    "allow": [], "disallow": [], "crawl_delay": None
                })
                if value:
                    group[key].append(value)
        elif key == "crawl-delay":
            rules_started = True
            try:
                delay: float | None = float(value)
            except ValueError:
                delay = None
            for agent in agents or ["*"]:
                groups.setdefault(agent, {
                    "allow": [], "disallow": [], "crawl_delay": None
                })["crawl_delay"] = delay
        elif key == "sitemap":
            sitemap_directives.append(value)
        elif key == "noindex" and value:
            noindex_paths.append(value)

    conflicts: list[dict[str, str]] = []
    for agent, group in groups.items():
        for allowed in group["allow"]:
            for disallowed in group["disallow"]:
                if disallowed != "/" and (
                    allowed.startswith(disallowed) or disallowed.startswith(allowed)
                ):
                    conflicts.append({
                        "user_agent": agent,
                        "allow": allowed,
                        "disallow": disallowed,
                    })

    return {
        "groups": groups,
        "sitemaps": sitemap_directives,
        "noindex_paths": noindex_paths,
        "conflicts": conflicts,
        "errors": [],
    }


def _local_name(tag: str) -> str:
    return tag.split("}", 1)[-1]


def parse_sitemap(content: bytes | str) -> dict[str, Any]:
    result: dict[str, Any] = {
        "is_index": False,
        "urls": [],
        "index_urls": [],
        "errors": [],
    }
    if isinstance(content, bytes) and content[:2] == b"\x1f\x8b":
        try:
            content = gzip.decompress(content).decode("utf-8", errors="replace")
        except (OSError, EOFError) as exc:
            result["errors"].append(f"gzip: {exc}")
            return result
    elif isinstance(content, bytes):
        content = content.decode("utf-8", errors="replace")

    try:
        root = ElementTree.fromstring(content)
    except ElementTree.ParseError as exc:
        result["errors"].append(f"XML: {exc}")
        return result

    if _local_name(root.tag) == "sitemapindex":
        result["is_index"] = True
        for node in root.iter():
            if _local_name(node.tag) == "loc" and node.text:
                result["index_urls"].append(node.text.strip())
        return result

    if _local_name(root.tag) != "urlset":
        result["errors"].append("Unexpected root element")
        return result

    for url_node in root:
        if _local_name(url_node.tag) != "url":
            continue
        entry: dict[str, str | None] = {"loc": None, "lastmod": None, "priority": None}
        for child in url_node:
            name = _local_name(child.tag)
            if name in entry:
                entry[name] = (child.text or "").strip() or None
        if entry["loc"]:
            result["urls"].append(entry)
    return result


def validate_json_ld(scripts: list[str]) -> dict[str, Any]:
    requirements = {key.lower(): value for key, value in JSONLD_REQUIRED.items()}
    result: dict[str, Any] = {
        "blocks": len(scripts),
        "valid": 0,
        "types": [],
        "issues": [],
        "duplicates": [],
    }
    seen: set[tuple[str, str]] = set()
    for index, raw in enumerate(scripts):
        try:
            data = json.loads(raw)
        except (ValueError, TypeError) as exc:
            result["issues"].append(f"block {index}: invalid JSON ({exc})")
            continue
        items = data if isinstance(data, list) else [data]
        for item in items:
            if not isinstance(item, dict):
                result["issues"].append(f"block {index}: non-object entry")
                continue
            result["valid"] += 1
            types = item.get("@type")
            names = types if isinstance(types, list) else [types]
            for type_name in names:
                if not isinstance(type_name, str):
                    continue
                type_name = type_name.lower()
                if type_name not in result["types"]:
                    result["types"].append(type_name)
                for field in requirements.get(type_name, ()):
                    if not item.get(field):
                        result["issues"].append(
                            f"block {index}: {type_name} без {field}"
                        )
            identity = (
                str(types),
                str(item.get("name") or item.get("headline") or item.get("url") or ""),
            )
            if identity in seen:
                result["duplicates"].append(identity[1])
            else:
                seen.add(identity)
    return result
