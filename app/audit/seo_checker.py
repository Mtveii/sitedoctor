"""Basic SEO audit for a single page."""
import asyncio
from typing import Any
from urllib.parse import urlparse
from bs4 import BeautifulSoup
from app.audit.crawler import find_broken_internal_links
from app.audit.http_checker import FetchedPage, safe_fetch
from app.audit.page_quality_checker import PageQualityChecker
from app.audit.page_utils import select_root_page

MAX_CONTENT_BYTES = 2 * 1024 * 1024


class SEOChecker:
    def __init__(self, timeout: float = 15.0, max_content_bytes: int = MAX_CONTENT_BYTES):
        self.timeout = timeout
        self.max_content_bytes = max_content_bytes

    @staticmethod
    async def _check_aux_file(base_url: str, path: str, fetcher=None) -> bool | None:
        parsed = urlparse(base_url)
        if not parsed.scheme or not parsed.netloc:
            return None
        target = f"{parsed.scheme}://{parsed.netloc}{path}"
        try:
            if fetcher is not None:
                resource = await fetcher.fetch(target)
                return resource.status_code == 200 and resource.content_length > 0
            r = await safe_fetch(target, timeout=5.0, max_redirects=3)
            return r.status_code == 200 and len(r.content) > 0
        except Exception:
            return False

    async def check(
        self,
        url: str,
        prefetched: FetchedPage | None = None,
        pages: list | None = None,
        fetcher=None,
    ) -> dict[str, Any]:
        result = {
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
            "language": None,
            "open_graph": {},
            "structured_data": False,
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
                r = await safe_fetch(url, timeout=self.timeout)
                status_code = r.status_code
                headers_lower = {k.lower(): v for k, v in r.headers.items()}
                content_length = len(r.content)
                text = r.text
                final_url = str(r.url)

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
            result["h1_tags"] = [h.get_text(strip=True) for h in h1_tags]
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
                prop = tag.get("property", "")
                result["open_graph"][prop] = tag.get("content", "")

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
            missing_alt = sum(1 for img in images if not img.get("alt"))
            result["images_without_alt"] = missing_alt
            if missing_alt > 0:
                result["errors"].append(f"{missing_alt} images missing alt text")

            result["quality"], robots_ok, sitemap_ok = await asyncio.gather(
                PageQualityChecker().check(
                    final_url,
                    soup,
                    text,
                    content_length,
                ),
                self._check_aux_file(final_url, "/robots.txt", fetcher),
                self._check_aux_file(final_url, "/sitemap.xml", fetcher),
            )
            result["robots_txt_present"] = robots_ok
            result["sitemap_xml_present"] = sitemap_ok
        except Exception as e:
            result["errors"].append(str(e))
        return result
