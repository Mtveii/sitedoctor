"""Mobile adaptation basic checks via HTML inspection."""
from typing import Any

from bs4 import BeautifulSoup

from app.audit.http_checker import FetchedPage, safe_fetch
from app.audit.page_utils import select_root_page


class MobileChecker:
    async def check(
        self,
        url: str,
        prefetched: FetchedPage | None = None,
        pages: list | None = None,
    ) -> dict[str, Any]:
        result = {
            "url": url,
            "page_retrieved": False,
            "status_code": None,
            "viewport_meta": False,
            "viewport_content": None,
            "overflow_detected": None,
            "errors": [],
        }
        try:
            page = select_root_page(pages, prefetched)
            if page is not None:
                status_code = page.status_code
                headers_lower = {k.lower(): v for k, v in page.headers.items()}
                text = page.text
            else:
                r = await safe_fetch(url, timeout=15.0)
                status_code = r.status_code
                headers_lower = {k.lower(): v for k, v in r.headers.items()}
                text = r.text

            result["status_code"] = status_code
            if not (200 <= status_code < 300) or "html" not in headers_lower.get("content-type", "").lower():
                result["errors"].append(f"Usable HTML page unavailable (HTTP {status_code})")
                return result
            result["page_retrieved"] = True
            if pages is not None:
                result["pages_checked"] = len(pages)
            soup = BeautifulSoup(text, "html.parser")
            vp = soup.find("meta", attrs={"name": "viewport"})
            if vp and vp.get("content"):
                result["viewport_meta"] = True
                result["viewport_content"] = vp.get("content")
            else:
                result["errors"].append("Missing viewport meta tag")
            # Heuristic: huge fixed widths
            if "width=device-width" not in (result["viewport_content"] or ""):
                result["errors"].append("Viewport not set to device-width")
        except Exception as e:
            result["errors"].append(str(e))
        return result
