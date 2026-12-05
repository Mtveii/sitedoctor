"""PageSpeed scoring and observed document response metrics."""
import os
from typing import Dict, Any
import httpx


class PerformanceChecker:
    def __init__(self, api_key: str = None):
        self.api_key = api_key or os.getenv("LIGHTHOUSE_API_KEY")

    async def check(self, url: str) -> Dict[str, Any]:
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
            async with httpx.AsyncClient(
                timeout=30, follow_redirects=True, max_redirects=5
            ) as client:
                r = await client.get(url)
                result["document_bytes"] = len(r.content)
                result["redirect_count"] = len(r.history)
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
