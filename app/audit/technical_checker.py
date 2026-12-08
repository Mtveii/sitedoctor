"""Technical quality checks."""
from typing import Dict, Any, Optional
from app.audit.http_checker import FetchedPage, safe_fetch


class TechnicalChecker:
    async def check(self, url: str, prefetched: Optional[FetchedPage] = None) -> Dict[str, Any]:
        result = {
            "url": url,
            "page_retrieved": False,
            "status_code": None,
            "compression_present": None,
            "cache_headers_present": None,
            "console_errors": None,
            "errors": [],
        }
        try:
            if prefetched is not None:
                status_code = prefetched.status_code
                raw_headers = prefetched.headers
            else:
                r = await safe_fetch(url, timeout=15.0)
                status_code = r.status_code
                raw_headers = dict(r.headers)

            result["status_code"] = status_code
            if not (200 <= status_code < 300):
                result["errors"].append(f"Page returned HTTP {status_code}; technical checks skipped")
                return result
            result["page_retrieved"] = True
            headers = {k.lower(): v for k, v in raw_headers.items()}
            result["compression_present"] = "gzip" in headers.get("content-encoding", "") or "br" in headers.get("content-encoding", "")
            result["cache_headers_present"] = any(k in headers for k in ("cache-control", "expires", "etag"))
        except Exception as e:
            result["errors"].append(str(e))
        return result
