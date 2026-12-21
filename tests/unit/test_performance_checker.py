from types import SimpleNamespace

import httpx
import pytest

from app.audit.performance_checker import PerformanceChecker
from app.audit.technical_checker import TechnicalChecker

URL = "https://example.com/"
HTML = "<html><head><title>Test</title></head><body><main><h1>Hello</h1></main></body></html>"


def make_page():
    return SimpleNamespace(
        url=URL,
        final_url=URL,
        status_code=200,
        headers={"content-type": "text/html", "content-encoding": "gzip",
                 "cache-control": "max-age=31536000, immutable"},
        text=HTML,
        content_length=len(HTML),
        redirect_chain=[URL],
        error=None,
    )


@pytest.mark.asyncio
async def test_error_page_does_not_receive_a_performance_score(monkeypatch):
    monkeypatch.setattr(
        "app.audit.performance_checker.os.getenv",
        lambda key, default=None: None,
    )

    async def fake_fetch(url, timeout=30.0):
        return SimpleNamespace(
            status_code=503,
            content=b"error page",
            headers={"content-type": "text/html"},
            text="error page",
            _history_urls=[],
        )

    monkeypatch.setattr("app.audit.performance_checker.safe_fetch", fake_fetch)
    failed = SimpleNamespace(
        url=URL,
        final_url=URL,
        status_code=503,
        headers={"content-type": "text/html"},
        text="error page",
        content_length=10,
        redirect_chain=[],
        error="HTTP 503",
        usable_html=False,
    )

    result = await PerformanceChecker().check(URL, pages=[failed])

    assert result["performance_score"] is None
    assert result["score_source"] == "unavailable"
    assert any("503" in item for item in result["errors"])


@pytest.mark.asyncio
async def test_performance_score_is_estimated_without_api_key(monkeypatch):
    monkeypatch.setattr(
        "app.audit.performance_checker.os.getenv",
        lambda key, default=None: None,
    )

    result = await PerformanceChecker().check(
        URL, pages=[make_page()], http_result={"response_time_ms": 150.0}
    )

    assert isinstance(result["performance_score"], int)
    assert result["score_source"] == "estimated"
    assert result["confidence"] == "medium"
    assert result["ttfb_ms"] == 150.0
    assert result["estimated"]["compression_applied"] is True
    assert result["resources"]["resource_count"] >= 0


@pytest.mark.asyncio
async def test_pagespeed_score_takes_precedence(monkeypatch):
    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url, params=None):
            return httpx.Response(
                200,
                json={
                    "lighthouseResult": {
                        "categories": {"performance": {"score": 0.91}},
                        "audits": {
                            "first-contentful-paint": {"numericValue": 1200},
                            "largest-contentful-paint": {"numericValue": 2400},
                        },
                    }
                },
                request=httpx.Request("GET", url),
            )

    monkeypatch.setattr(
        "app.audit.performance_checker.httpx.AsyncClient",
        lambda **kwargs: FakeClient(),
    )
    result = await PerformanceChecker(api_key="fake").check(URL, pages=[make_page()])

    assert result["performance_score"] == 91
    assert result["score_source"] == "pagespeed"
    assert result["confidence"] == "high"
    assert result["fcp"] == 1200


@pytest.mark.asyncio
async def test_technical_checker_reports_compression_and_cache_directives():
    page = SimpleNamespace(
        status_code=200,
        headers={
            "content-type": "text/html",
            "content-encoding": "br",
            "cache-control": "max-age=31536000, s-maxage=600, immutable",
            "etag": "abc",
            "transfer-encoding": "chunked",
        },
    )

    result = await TechnicalChecker().check(URL, pages=[page])

    assert result["compression_applied"] is True
    assert result["content_encoding"] == "br"
    assert result["cache_directives"]["max_age"] == "31536000"
    assert result["cache_directives"]["s_maxage"] == "600"
    assert result["cache_directives"]["immutable"] is True
    assert result["chunked"] is True
