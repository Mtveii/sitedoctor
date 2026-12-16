"""Technical quality checks."""
import re
from typing import Any

from app.audit.http_checker import FetchedPage, safe_fetch
from app.audit.page_utils import select_root_page


def _directive(cache_control: str, name: str) -> str | None:
    match = re.search(
        rf"(?:^|,)\s*{re.escape(name)}\s*=\s*([^,;\s]+)", cache_control
    )
    return match.group(1) if match else None


class TechnicalChecker:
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
            "compression_present": None,
            "compression_applied": None,
            "content_encoding": None,
            "cache_headers_present": None,
            "cache_directives": {},
            "etag_present": None,
            "last_modified_present": None,
            "content_length_present": None,
            "chunked": None,
            "console_errors": None,
            "errors": [],
        }
        try:
            page = select_root_page(pages, prefetched)
            if page is not None:
                status_code = page.status_code
                raw_headers = page.headers
            else:
                r = await safe_fetch(url, timeout=15.0)
                status_code = r.status_code
                raw_headers = dict(r.headers)

            result["status_code"] = status_code
            if not (200 <= status_code < 300):
                result["errors"].append(f"Page returned HTTP {status_code}; technical checks skipped")
                return result
            result["page_retrieved"] = True
            headers = {str(k).lower(): str(v) for k, v in raw_headers.items()}
            encoding = headers.get("content-encoding", "").lower()
            result["compression_present"] = "gzip" in encoding or "br" in encoding
            result["content_encoding"] = encoding or None
            result["compression_applied"] = result["compression_present"]
            result["cache_headers_present"] = any(
                key in headers for key in ("cache-control", "expires", "etag")
            )
            cache_control = headers.get("cache-control", "").lower()
            result["cache_directives"] = {
                "max_age": _directive(cache_control, "max-age"),
                "s_maxage": _directive(cache_control, "s-maxage"),
                "immutable": "immutable" in cache_control,
                "no_store": "no-store" in cache_control,
                "stale_while_revalidate": _directive(
                    cache_control, "stale-while-revalidate"
                ),
            }
            result["etag_present"] = bool(headers.get("etag"))
            result["last_modified_present"] = bool(headers.get("last-modified"))
            result["content_length_present"] = bool(headers.get("content-length"))
            result["chunked"] = "chunked" in headers.get("transfer-encoding", "")
        except Exception as e:
            result["errors"].append(str(e))
        return result
