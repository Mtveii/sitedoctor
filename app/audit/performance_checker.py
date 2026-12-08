"""PageSpeed scoring and observed document response metrics."""
import os
from typing import Dict, Any, Optional
import httpx
from app.audit.http_checker import FetchedPage, safe_fetch


class PerformanceChecker:
    def __init__(self, api_key: str = None):
        self.api_key = api_key or os.getenv("LIGHTHOUSE_API_KEY")

    async def check(self, url: str, prefetched: Optional[FetchedPage] = None) -> Dict[str, Any]:
        result = {
            "url": url,
            "performance_score": None,
            "fcp": None,
            "lcp": None,
            "tbt": None,
            "cls": None,
            "speed_index": None,
            "document_bytes": None,
            "redirect_count": None,
            "errors": [],
        }
        try:
            if prefetched is not None:
                result["document_bytes"] = prefetched.content_length
                result["redirect_count"] = max(0, len(prefetched.redirect_chain) - 1)
            else:
                r = await safe_fetch(url, timeout=30.0)
                result["document_bytes"] = len(r.content)
                result["redirect_count"] = len(getattr(r, "_history_urls", []))
        except Exception as e:
            result["errors"].append(str(e))

        if self.api_key:
            try:
                endpoint = "https://www.googleapis.com/pagespeedonline/v5/runPagespeed"
                params = {"url": url, "key": self.api_key, "category": "performance"}
                async with httpx.AsyncClient(timeout=60) as client:
                    r = await client.get(endpoint, params=params)
                    r.raise_for_status()
                    data = r.json()
                    lhr = data.get("lighthouseResult", {})
                    cats = lhr.get("categories", {})
                    perf = cats.get("performance", {})
                    score = perf.get("score")
                    if score is not None:
                        result["performance_score"] = round(score * 100)
                    audits = lhr.get("audits", {})
                    def num(key):
                        v = audits.get(key, {}).get("numericValue")
                        return round(v) if isinstance(v, (int, float)) else None
                    result["fcp"] = num("first-contentful-paint")
                    result["lcp"] = num("largest-contentful-paint")
                    result["tbt"] = num("total-blocking-time")
                    result["cls"] = audits.get("cumulative-layout-shift", {}).get("numericValue")
                    result["speed_index"] = num("speed-index")
            except Exception as e:
                result["errors"].append(f"PageSpeed unavailable: {e}")
        else:
            result["errors"].append("LIGHTHOUSE_API_KEY not set; performance score unavailable")
        return result
