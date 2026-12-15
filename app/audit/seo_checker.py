"""SEO audit for a crawled set of pages."""
from __future__ import annotations

import asyncio
from typing import Any
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from app.audit.crawler import find_broken_internal_links
from app.audit.fetcher import Fetcher
from app.audit.http_checker import FetchedPage, safe_fetch
from app.audit.page_quality_checker import PageQualityChecker
from app.audit.page_utils import select_root_page
from app.audit.seo_analysis import analyze_content, analyze_onpage
from app.audit.seo_parsers import parse_robots, parse_sitemap, validate_json_ld

MAX_CONTENT_BYTES = 2 * 1024 * 1024


class SEOChecker:
    def __init__(self, timeout: float = 15.0, max_content_bytes: int = MAX_CONTENT_BYTES):
        self.timeout = timeout
        self.max_content_bytes = max_content_bytes

    @staticmethod
    async def _fetch_url(url: str, fetcher=None) -> tuple[int | None, bytes, str]:
        try:
            if fetcher is not None:
                resource = await fetcher.fetch(url)
                return (
                    resource.status_code,
                    resource.content,
                    resource.text,
                )
            response = await safe_fetch(url, timeout=10.0, max_redirects=3)
            return response.status_code, response.content, response.text
        except Exception:
            return None, b"", ""

    @classmethod
    async def _check_aux_file(
        cls, base_url: str, path: str, fetcher=None
    ) -> bool | None:
        parsed = urlparse(base_url)
        if not parsed.scheme or not parsed.netloc:
            return None
        status, content, _text = await cls._fetch_url(
            f"{parsed.scheme}://{parsed.netloc}{path}", fetcher
        )
        return status == 200 and bool(content)

    async def check(
        self,
        url: str,
        prefetched: FetchedPage | None = None,
        pages: list | None = None,
        fetcher=None,
    ) -> dict[str, Any]:
        result: dict[str, Any] = {
            "url": url,
            "page_retrieved": False,
            "status_code": None,
            "title": None,
            "title_length": 0,
            "meta_description": None,
            "meta_description_length": 0,
            "h1_tags": [],
            "h1_count": 0,
            "canonical": None,
            "robots_tag": None,
            "robots_txt_present": None,
            "sitemap_xml_present": None,
            "robots": {},
            "sitemap": {},
            "structured_data": False,
            "structured_data_details": {},
            "hreflang": {},
            "canonical_analysis": {},
            "meta_robots": {},
            "title_analysis": {},
            "description_analysis": {},
            "social": {},
            "content_analysis": {},
            "language": None,
            "open_graph": {},
            "internal_links": 0,
            "images_without_alt": 0,
            "quality": None,
            "errors": [],
        }
        try:
            page = select_root_page(pages, prefetched)
            if page is not None:
                status_code = page.status_code
                headers_lower = {k.lower(): v for k, v in page.headers.items()}
                content_length = page.content_length
                text = page.text
                final_url = page.final_url
            else:
                response = await safe_fetch(url, timeout=self.timeout)
                status_code = response.status_code
                headers_lower = {k.lower(): v for k, v in response.headers.items()}
                content_length = len(response.content)
                text = response.text
                final_url = str(response.url)

            result["status_code"] = status_code
            if not (200 <= status_code < 300):
                result["errors"].append(f"Page returned HTTP {status_code}; SEO analysis skipped")
                return result
            if content_length > self.max_content_bytes:
                result["errors"].append("Response too large; SEO analysis skipped")
                return result
            if "html" not in headers_lower.get("content-type", "").lower():
                result["errors"].append("Response is not HTML; SEO analysis skipped")
                return result
            result["page_retrieved"] = True
            soup = BeautifulSoup(text, "html.parser")

            title_tag = soup.find("title")
            if title_tag:
                result["title"] = title_tag.get_text(strip=True)
                result["title_length"] = len(result["title"])
            else:
                result["errors"].append("Missing title tag")

            meta_desc = soup.find("meta", attrs={"name": "description"})
            if meta_desc:
                result["meta_description"] = meta_desc.get("content", "")
                result["meta_description_length"] = len(result["meta_description"])
            else:
                result["errors"].append("Missing meta description")

            h1_tags = soup.find_all("h1")
            result["h1_tags"] = [tag.get_text(strip=True) for tag in h1_tags]
            result["h1_count"] = len(h1_tags)
            if len(h1_tags) == 0:
                result["errors"].append("No H1 tag found")
            elif len(h1_tags) > 1:
                result["errors"].append(f"Multiple H1 tags ({len(h1_tags)})")

            canonical = soup.find("link", attrs={"rel": "canonical"})
            if canonical:
                result["canonical"] = canonical.get("href", "")

            robots = soup.find("meta", attrs={"name": "robots"})
            if robots:
                result["robots_tag"] = robots.get("content", "")

            html_tag = soup.find("html")
            if html_tag and html_tag.get("lang"):
                result["language"] = html_tag.get("lang")

            og_tags = soup.find_all("meta", attrs={"property": lambda x: x and x.startswith("og:")})
            for tag in og_tags:
                result["open_graph"][tag.get("property", "")] = tag.get("content", "")

            scripts = soup.find_all("script", attrs={"type": "application/ld+json"})
            result["structured_data"] = len(scripts) > 0

            links = soup.find_all("a", href=True)
            internal = 0
            for link in links:
                href = link.get("href", "")
                if href.startswith("/") or url in href:
                    internal += 1
            result["internal_links"] = internal
            if pages is not None:
                result["pages_analyzed"] = len(pages)
                result["broken_internal_links"] = find_broken_internal_links(pages)

            images = soup.find_all("img")
            result["images_count"] = len(images)
            missing_alt = sum(1 for image in images if not image.get("alt"))
            result["images_without_alt"] = missing_alt
            if missing_alt > 0:
                result["errors"].append(f"{missing_alt} images missing alt text")

            onpage = analyze_onpage(soup, final_url)
            result.update({
                "hreflang": onpage["hreflang"],
                "canonical_analysis": onpage["canonical_analysis"],
                "meta_robots": onpage["meta_robots"],
                "title_analysis": onpage["title_analysis"],
                "description_analysis": onpage["description_analysis"],
                "social": onpage["social"],
            })

            quality_result, robots_aux, sitemap_aux = await asyncio.gather(
                PageQualityChecker().check(final_url, soup, text, content_length),
                self._fetch_url(
                    f"{urlparse(final_url).scheme}://{urlparse(final_url).netloc}/robots.txt",
                    fetcher,
                ),
                self._fetch_url(
                    f"{urlparse(final_url).scheme}://{urlparse(final_url).netloc}/sitemap.xml",
                    fetcher,
                ),
            )
            result["quality"] = quality_result
            robots_ok = robots_aux[0] == 200 and bool(robots_aux[1])
            sitemap_ok = sitemap_aux[0] == 200 and bool(sitemap_aux[1])
            result["robots_txt_present"] = robots_ok
            result["sitemap_xml_present"] = sitemap_ok

            robots_data = parse_robots(robots_aux[2]) if robots_ok else {
                "groups": {}, "sitemaps": [], "noindex_paths": [],
                "conflicts": [], "errors": [],
            }
            robots_data["present"] = robots_ok
            result["robots"] = robots_data
            result["meta_robots"]["conflicts"].extend(
                f"robots.txt: {conflict}" for conflict in robots_data["conflicts"]
            )

            sitemap_data = parse_sitemap(sitemap_aux[1] or sitemap_aux[2]) if sitemap_ok else {
                "is_index": False, "urls": [], "index_urls": [], "errors": [],
            }
            if sitemap_data["is_index"] and fetcher is not None:
                for child in sitemap_data["index_urls"][:3]:
                    child_status, child_content, child_text = await self._fetch_url(child, fetcher)
                    if child_status == 200:
                        child_data = parse_sitemap(child_content or child_text)
                        sitemap_data["urls"].extend(child_data["urls"])
            sitemap_data["present"] = sitemap_ok
            if pages:
                visited = {Fetcher.normalize(str(getattr(item, "url", ""))) for item in pages}
                navigation = {
                    Fetcher.normalize(link)
                    for link in (getattr(pages[0], "links", []) or [])
                }
                sitemap_urls = [
                    Fetcher.normalize(str(entry.get("loc") or ""))
                    for entry in sitemap_data["urls"]
                ]
                sitemap_data["not_found"] = [
                    value for value in sitemap_urls if value and value not in visited
                ]
                sitemap_data["not_in_navigation"] = [
                    value for value in sitemap_urls if value and value not in navigation
                ]
                result["sitemap"]["checked_pages"] = len(visited)
            result["sitemap"] = {**sitemap_data, **result["sitemap"]}

            result["structured_data_details"] = validate_json_ld([
                script.string or script.get_text()
                for script in scripts
            ])
            result["content_analysis"] = analyze_content(soup, pages or [], final_url)
        except Exception as exc:
            result["errors"].append(str(exc))
        return result
