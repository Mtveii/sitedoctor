"""Basic SEO audit for a single page."""
import httpx
from bs4 import BeautifulSoup
from typing import Dict, Any
from app.audit.page_quality_checker import PageQualityChecker

MAX_CONTENT_BYTES = 2 * 1024 * 1024


class SEOChecker:
    def __init__(self, timeout: float = 15.0):
        self.timeout = timeout

    async def check(self, url: str) -> Dict[str, Any]:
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
            "language": None,
            "open_graph": {},
            "structured_data": False,
            "internal_links": 0,
            "broken_internal_links": None,
            "images_without_alt": 0,
            "quality": None,
            "errors": [],
        }
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(self.timeout), follow_redirects=True, max_redirects=5) as client:
                r = await client.get(url)
                result["status_code"] = r.status_code
                if not r.is_success:
                    result["errors"].append(f"Page returned HTTP {r.status_code}; SEO analysis skipped")
                    return result
                if len(r.content) > MAX_CONTENT_BYTES:
                    result["errors"].append("Response too large; SEO analysis skipped")
                    return result
                if "html" not in r.headers.get("content-type", "").lower():
                    result["errors"].append("Response is not HTML; SEO analysis skipped")
                    return result
                result["page_retrieved"] = True
                soup = BeautifulSoup(r.text, "html.parser")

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

                images = soup.find_all("img")
                result["images_count"] = len(images)
                missing_alt = sum(1 for img in images if not img.get("alt"))
                result["images_without_alt"] = missing_alt
                if missing_alt > 0:
                    result["errors"].append(f"{missing_alt} images missing alt text")

                result["quality"] = await PageQualityChecker().check(
                    str(r.url),
                    soup,
                    r.text,
                    len(r.content),
                )
        except Exception as e:
            result["errors"].append(str(e))
        return result
