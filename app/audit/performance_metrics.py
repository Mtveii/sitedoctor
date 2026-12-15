"""Static resource metrics used for an honest estimated performance score."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

from bs4 import BeautifulSoup

TRACKER_HOSTS = (
    "googletagmanager.com", "google-analytics.com", "yandex.ru", "yandex.st",
    "facebook.net", "connect.facebook.net", "hotjar.com", "segment.io",
    "amplitude.com", "doubleclick.net", "googlesyndication.com", "vk.com",
)
FONT_FAMILY_RE = re.compile(r"font-family\s*:\s*([^;}]+)", re.IGNORECASE)
FONT_DISPLAY_RE = re.compile(r"font-display\s*:\s*([a-z-]+)", re.IGNORECASE)
HASHED_ASSET_RE = re.compile(r"[.-][a-f0-9]{8,}\.(?:js|css|woff2?)", re.IGNORECASE)
MODERN_IMAGE_RE = re.compile(r"\.(webp|avif)(?:\?|$)", re.IGNORECASE)


def analyze_resources(soup: BeautifulSoup, final_url: str) -> dict[str, Any]:
    root_host = (urlparse(final_url).hostname or "").lower()
    images = soup.find_all("img")
    picture_sources = soup.find_all("source", attrs={"type": re.compile(r"image/(webp|avif)", re.IGNORECASE)})
    modern = sum(
        1 for image in images if MODERN_IMAGE_RE.search(str(image.get("src") or ""))
    ) + len(picture_sources)
    lazy = sum(
        1 for image in images
        if str(image.get("loading") or "").lower() == "lazy"
        or image.get("decoding") == "async"
    )
    srcset = sum(1 for image in images if image.get("srcset"))
    without_dimensions = sum(
        1 for image in images if not image.get("width") or not image.get("height")
    )

    head = soup.find("head")
    scripts = soup.find_all("script", src=True)
    blocking_scripts = []
    for script in scripts:
        script_type = str(script.get("type") or "").lower()
        if script_type == "module" or script.has_attr("async") or script.has_attr("defer"):
            continue
        if head is not None and script.find_parent("head") is not None:
            blocking_scripts.append(str(script.get("src")))
    stylesheets = soup.find_all("link", attrs={"rel": re.compile(r"stylesheet", re.IGNORECASE), "href": True})
    blocking_styles = [
        str(link.get("href")) for link in stylesheets
        if head is not None and link.find_parent("head") is not None
    ]
    preloads = soup.find_all("link", attrs={"rel": re.compile(r"preload", re.IGNORECASE)})
    preconnects = soup.find_all("link", attrs={"rel": re.compile(r"preconnect", re.IGNORECASE)})

    font_displays: list[str] = []
    for style in soup.find_all("style"):
        font_displays.extend(
            match.lower() for match in FONT_DISPLAY_RE.findall(style.get_text() or "")
        )
    google_fonts = any(
        "fonts.googleapis.com" in str(link.get("href") or "") for link in soup.find_all("link")
    )
    font_preloads = [
        link for link in preloads
        if "font" in str(link.get("as") or "") or ".woff" in str(link.get("href") or "")
    ]
    families = set()
    for style in soup.find_all("style"):
        for match in FONT_FAMILY_RE.findall(style.get_text() or ""):
            families.add(match.split(",")[0].strip().strip("\"'").lower())

    third_party_hosts: set[str] = set()
    trackers: set[str] = set()
    for script in scripts:
        host = (urlparse(str(script.get("src"))).hostname or "").lower()
        if host and host != root_host:
            third_party_hosts.add(host)
            if any(tracker in host for tracker in TRACKER_HOSTS):
                trackers.add(host)

    hashed_assets = sum(
        1 for tag in scripts + stylesheets
        if HASHED_ASSET_RE.search(str(tag.get("src") or tag.get("href") or ""))
    )
    resource_count = len(images) + len(scripts) + len(stylesheets)
    return {
        "images": {
            "total": len(images),
            "modern_formats": modern,
            "lazy": lazy,
            "srcset": srcset,
            "without_dimensions": without_dimensions,
        },
        "render": {
            "blocking_scripts": blocking_scripts[:10],
            "blocking_script_count": len(blocking_scripts),
            "blocking_stylesheet_count": len(blocking_styles),
            "preload_count": len(preloads),
            "preconnect_count": len(preconnects),
        },
        "fonts": {
            "font_display": font_displays[:10],
            "google_fonts": google_fonts,
            "preload_count": len(font_preloads),
            "families": sorted(families)[:10],
        },
        "third_party": {
            "hosts": sorted(third_party_hosts)[:20],
            "trackers": sorted(trackers)[:20],
            "script_count": sum(
                1 for script in scripts
                if (urlparse(str(script.get("src"))).hostname or "").lower() != root_host
            ),
        },
        "resource_count": resource_count,
        "hashed_assets": hashed_assets,
    }


def estimate_performance(
    metrics: dict[str, Any],
    headers: dict[str, str],
    document_bytes: int | None,
    redirect_count: int | None,
    response_time_ms: float | None,
) -> dict[str, Any]:
    checks: list[tuple[int, bool]] = []
    lower = {str(key).lower(): str(value) for key, value in (headers or {}).items()}
    encoding = lower.get("content-encoding", "").lower()
    cache_control = lower.get("cache-control", "").lower()

    if isinstance(document_bytes, int):
        checks.append((20, document_bytes <= 512 * 1024))
    if isinstance(redirect_count, int):
        checks.append((15, redirect_count <= 1))
    checks.append((15, "gzip" in encoding or "br" in encoding))
    render = metrics.get("render") or {}
    checks.append((
        15,
        not render.get("blocking_script_count") and not render.get("blocking_stylesheet_count"),
    ))
    checks.append((
        10,
        "max-age=" in cache_control or "immutable" in cache_control,
    ))
    images = metrics.get("images") or {}
    if images.get("total"):
        optimized = images.get("modern_formats", 0) + images.get("lazy", 0) + images.get("srcset", 0)
        checks.append((10, optimized >= max(1, images["total"] // 2)))
    checks.append((
        10,
        (render.get("preload_count", 0) + render.get("preconnect_count", 0)) > 0
        or metrics.get("resource_count", 0) <= 20,
    ))
    if isinstance(response_time_ms, (int, float)):
        checks.append((5, response_time_ms < 1000))

    possible = sum(weight for weight, _ in checks)
    earned = sum(weight for weight, passed in checks if passed)
    score = round(earned * 100 / possible) if possible else None
    return {
        "score": score,
        "checks": len(checks),
        "compression_applied": "gzip" in encoding or "br" in encoding,
        "content_encoding": encoding or None,
        "cache_max_age": _directive(cache_control, "max-age"),
        "cache_s_maxage": _directive(cache_control, "s-maxage"),
        "cache_immutable": "immutable" in cache_control,
        "stale_while_revalidate": _directive(cache_control, "stale-while-revalidate"),
        "etag_present": bool(lower.get("etag")),
        "last_modified_present": bool(lower.get("last-modified")),
        "content_length_present": bool(lower.get("content-length")),
        "chunked": "chunked" in lower.get("transfer-encoding", ""),
        "note": (
            "Эвристическая оценка по статическим метрикам; это не Lighthouse "
            "и не полевые данные реальных посетителей."
        ),
    }


def _directive(cache_control: str, name: str) -> str | None:
    match = re.search(rf"(?:^|,)\s*{re.escape(name)}\s*=\s*([^,;\s]+)", cache_control)
    return match.group(1) if match else None
