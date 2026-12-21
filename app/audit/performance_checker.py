"""PageSpeed scoring plus an always-available honest estimated score."""
from __future__ import annotations

import os
from typing import Any

import httpx
from bs4 import BeautifulSoup

from app.audit.http_checker import FetchedPage, safe_fetch
from app.audit.page_utils import select_root_page
from app.audit.performance_metrics import analyze_resources, estimate_performance


class PerformanceChecker:
    def __init__(self, api_key: str | None = None) -> None:
        self.api_key = api_key or os.getenv("LIGHTHOUSE_API_KEY")

    async def check(
        self,
        url: str,
        prefetched: FetchedPage | None = None,
        pages: list | None = None,
        http_result: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        result: dict[str, Any] = {
            "url": url,
            "performance_score": None,
            "score_source": None,
            "confidence": None,
            "fcp": None,
            "lcp": None,
            "tbt": None,
            "cls": None,
            "speed_index": None,
            "ttfb_ms": None,
            "document_bytes": None,
            "redirect_count": None,
            "resources": {},
            "estimated": {},
            "page_available": None,
            "errors": [],
        }
        try:
            page = select_root_page(pages, prefetched)
            if page is None:
                response = await safe_fetch(url, timeout=30.0)
                status = getattr(response, "status_code", None)
                content_type = str(getattr(response, "headers", {}).get("content-type", ""))
                if (
                    status is not None
                    and 200 <= status < 300
                    and "html" in content_type.lower()
                ):
                    page = response
                    result["document_bytes"] = len(response.content)
                    result["redirect_count"] = len(getattr(response, "_history_urls", []))
                else:
                    result["errors"].append(f"Page unavailable: HTTP {status}")
            else:
                result["document_bytes"] = page.content_length
                result["redirect_count"] = max(0, len(page.redirect_chain) - 1)

            if pages is not None:
                measured = [
                    item for item in pages
                    if isinstance(getattr(item, "status_code", None), int)
                    and 200 <= item.status_code < 300
                    and not getattr(item, "error", None)
                ]
                result["pages_measured"] = len(measured)
                result["total_document_bytes"] = sum(
                    int(getattr(item, "content_length", 0) or 0) for item in measured
                )
                if measured:
                    result["redirect_count"] = max(
                        max(0, len(getattr(item, "redirect_chain", [])) - 1)
                        for item in measured
                    )

            if http_result:
                timing = http_result.get("response_time_ms")
                if isinstance(timing, (int, float)):
                    result["ttfb_ms"] = round(float(timing), 1)

            if page is not None:
                result["page_available"] = True
                headers = dict(page.headers or {})
                html = page.text or ""
                soup = BeautifulSoup(html, "html.parser")
                result["resources"] = analyze_resources(soup, url)
                result["estimated"] = estimate_performance(
                    result["resources"],
                    headers,
                    result["document_bytes"],
                    result["redirect_count"],
                    result["ttfb_ms"],
                )
            else:
                result["page_available"] = False
        except Exception as exc:
            result["errors"].append(str(exc))
            result["page_available"] = False

        if result["page_available"] is False:
            result["score_source"] = "unavailable"
            result["confidence"] = "low"
            return result

        if self.api_key:
            try:
                endpoint = "https://www.googleapis.com/pagespeedonline/v5/runPagespeed"
                params = {"url": url, "key": self.api_key, "category": "performance"}
                async with httpx.AsyncClient(timeout=60) as client:
                    response = await client.get(endpoint, params=params)
                    response.raise_for_status()
                    data = response.json()
                lhr = data.get("lighthouseResult", {})
                perf = lhr.get("categories", {}).get("performance", {})
                score = perf.get("score")
                if score is not None:
                    result["performance_score"] = round(score * 100)
                    result["score_source"] = "pagespeed"
                    result["confidence"] = "high"
                audits = lhr.get("audits", {})

                def number(key: str) -> int | None:
                    value = audits.get(key, {}).get("numericValue")
                    return round(value) if isinstance(value, (int, float)) else None

                result["fcp"] = number("first-contentful-paint")
                result["lcp"] = number("largest-contentful-paint")
                result["tbt"] = number("total-blocking-time")
                result["cls"] = audits.get(
                    "cumulative-layout-shift", {}
                ).get("numericValue")
                result["speed_index"] = number("speed-index")
            except Exception as exc:
                result["errors"].append(f"PageSpeed unavailable: {exc}")
        else:
            result["errors"].append(
                "LIGHTHOUSE_API_KEY not set; using estimated performance score"
            )

        if result["score_source"] is None:
            result["performance_score"] = result.get("estimated", {}).get("score")
            result["score_source"] = "estimated"
            result["confidence"] = "medium"
        return result
