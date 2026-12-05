"""Technical quality checks."""
from typing import Dict, Any

class TechnicalChecker:
    async def check(self, url: str) -> Dict[str, Any]:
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
            import httpx
            async with httpx.AsyncClient(timeout=15) as client:
                r = await client.get(url, follow_redirects=True, max_redirects=5)
                result["status_code"] = r.status_code
                if not r.is_success:
                    result["errors"].append(f"Page returned HTTP {r.status_code}; technical checks skipped")
                    return result
                result["page_retrieved"] = True
                headers = {k.lower(): v for k, v in r.headers.items()}
                result["compression_present"] = "gzip" in headers.get("content-encoding", "") or "br" in headers.get("content-encoding", "")
                result["cache_headers_present"] = any(k in headers for k in ("cache-control", "expires", "etag"))
        except Exception as e:
            result["errors"].append(str(e))
        return result
