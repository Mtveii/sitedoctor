"""On-page SEO analysis: meta robots, hreflang, canonical, social and content."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from app.audit.fetcher import Fetcher

WORD_RE = re.compile(r"\w+", re.UNICODE)
HREFLANG_RE = re.compile(r"^[a-zA-Z]{2,3}(?:-[a-zA-Z]{2,4})?$|^x-default$")


def analyze_onpage(
    soup: BeautifulSoup, final_url: str, robots_data: dict[str, Any] | None = None
) -> dict[str, Any]:
    robots_tag = soup.find("meta", attrs={"name": re.compile(r"^robots$", re.IGNORECASE)})
    directives: dict[str, str] = {}
    if robots_tag and robots_tag.get("content"):
        for token in str(robots_tag["content"]).split(","):
            token = token.strip()
            if not token:
                continue
            if "=" in token:
                key, value = token.split("=", 1)
                directives[key.strip().lower()] = value.strip().lower()
            elif ":" in token:
                key, value = token.split(":", 1)
                directives[key.strip().lower()] = value.strip().lower()
            else:
                directives[token.lower()] = ""

    hreflang_entries: list[dict[str, str | None]] = []
    for link in soup.find_all("link", attrs={"rel": re.compile(r"alternate", re.IGNORECASE)}):
        lang = link.get("hreflang")
        href = link.get("href")
        if not lang and not href:
            continue
        hreflang_entries.append({
            "hreflang": str(lang) if lang else None,
            "href": str(href) if href else None,
        })
    hreflang_issues: list[str] = []
    for entry in hreflang_entries:
        lang = entry.get("hreflang")
        if not lang or not HREFLANG_RE.match(lang):
            hreflang_issues.append(f"некорректный hreflang: {lang}")
        if not entry.get("href"):
            hreflang_issues.append("alternate без href")
    languages = {str(item.get("hreflang", "")).lower() for item in hreflang_entries}
    if hreflang_entries and "x-default" not in languages:
        hreflang_issues.append("нет x-default")
    html_tag = soup.find("html")
    page_lang = str(html_tag.get("lang") or "").lower() if html_tag else ""
    if hreflang_entries and page_lang and page_lang not in languages:
        hreflang_issues.append(f"нет hreflang для языка страницы ({page_lang})")

    canonical_tags = soup.find_all("link", attrs={"rel": re.compile(r"canonical", re.IGNORECASE)})
    canonical = str(canonical_tags[0].get("href") or "") if canonical_tags else None
    canonical_issues: list[str] = []
    if len(canonical_tags) > 1:
        canonical_issues.append("несколько canonical-тегов")
    if canonical:
        original = urlparse(final_url)
        target = urlparse(canonical)
        if target.scheme and target.scheme.lower() != original.scheme.lower():
            canonical_issues.append("canonical указывает на другой scheme")
        if target.netloc and target.netloc.lower() != original.netloc.lower():
            canonical_issues.append("canonical указывает на другой host")
        if original.path.rstrip("/") != target.path.rstrip("/"):
            canonical_issues.append("canonical указывает на другой путь")

    title = soup.find("title")
    title_text = title.get_text(strip=True) if title else ""
    title_length = len(title_text)
    title_recommendation = "ok"
    if title_length < 10:
        title_recommendation = "too_short"
    elif title_length > 60:
        title_recommendation = "too_long"

    description_tag = soup.find("meta", attrs={"name": re.compile(r"^description$", re.IGNORECASE)})
    description = str(description_tag.get("content") or "") if description_tag else ""
    description_recommendation = "ok"
    if description and len(description) < 50:
        description_recommendation = "too_short"
    elif len(description) > 160:
        description_recommendation = "too_long"

    og_tags = soup.find_all("meta", attrs={"property": re.compile(r"^og:", re.IGNORECASE)})
    og = {
        str(tag.get("property", "")).lower(): str(tag.get("content") or "")
        for tag in og_tags
    }
    twitter_tags = soup.find_all("meta", attrs={"name": re.compile(r"^twitter:", re.IGNORECASE)})
    twitter = {
        str(tag.get("name", "")).lower(): str(tag.get("content") or "")
        for tag in twitter_tags
    }
    social_missing = [
        name for name in ("og:title", "og:description", "og:image", "og:url")
        if not og.get(name)
    ]
    if (
        og.get("og:url")
        and urlparse(str(og["og:url"])).netloc.lower()
        != urlparse(final_url).netloc.lower()
    ):
        social_missing.append("og:url host mismatch")

    robots_conflicts: list[str] = []
    if "noindex" in directives and robots_data:
        sitemaps = robots_data.get("sitemaps") or []
        if sitemaps:
            robots_conflicts.append(
                "meta noindex при объявленном в robots.txt sitemap"
            )

    return {
        "meta_robots": {"directives": directives, "conflicts": robots_conflicts},
        "hreflang": {"entries": hreflang_entries, "issues": hreflang_issues},
        "canonical_analysis": {
            "canonical": canonical,
            "issues": canonical_issues,
            "count": len(canonical_tags),
        },
        "title_analysis": {
            "length": title_length,
            "recommendation": title_recommendation,
            "range": [10, 60],
        },
        "description_analysis": {
            "length": len(description),
            "recommendation": description_recommendation,
            "range": [50, 160],
        },
        "social": {
            "open_graph": og,
            "twitter": twitter,
            "missing": social_missing,
        },
    }


def analyze_content(
    soup: BeautifulSoup, pages: list, final_url: str
) -> dict[str, Any]:
    text = soup.get_text(" ", strip=True)
    words = len(WORD_RE.findall(text))
    result: dict[str, Any] = {
        "word_count": words,
        "text_length": len(text),
        "reading_minutes": max(1, round(words / 200)) if words else 0,
        "thin_content": words < 100,
        "duplicate_titles": [],
        "duplicate_descriptions": [],
        "orphan_pages": [],
        "dangling_links": [],
    }

    titles: dict[str, str] = {}
    descriptions: dict[str, str] = {}
    for page in pages or []:
        page_text = getattr(page, "text", "") or ""
        page_soup = BeautifulSoup(page_text, "html.parser")
        page_url = str(getattr(page, "url", ""))
        title_tag = page_soup.find("title")
        if title_tag:
            title = title_tag.get_text(strip=True)
            if title in titles and titles[title] != page_url:
                result["duplicate_titles"].append({
                    "title": title, "first": titles[title], "second": page_url
                })
            else:
                titles[title] = page_url
        desc_tag = page_soup.find("meta", attrs={"name": "description"})
        if desc_tag:
            desc = str(desc_tag.get("content") or "").strip()
            if desc and desc in descriptions and descriptions[desc] != page_url:
                result["duplicate_descriptions"].append({
                    "description": desc[:120],
                    "first": descriptions[desc],
                    "second": page_url,
                })
            elif desc:
                descriptions[desc] = page_url

    root = pages[0] if pages else None
    root_links = {
        Fetcher.normalize(link) for link in (getattr(root, "links", []) or [])
    }
    visited = {Fetcher.normalize(str(getattr(page, "url", ""))) for page in pages or []}
    for page in pages or []:
        if getattr(page, "depth", 0) > 0:
            key = Fetcher.normalize(str(getattr(page, "url", "")))
            if key not in root_links:
                result["orphan_pages"].append(key)
    result["dangling_links"] = sorted(root_links - visited)[:20]
    return result
