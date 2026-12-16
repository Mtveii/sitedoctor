import asyncio

import pytest

from app.ai.summarizer import AISummarizer
from app.audit.fetcher import FetchedResource
from app.audit.http_checker import HTTPChecker
from app.audit.orchestrator import AuditOrchestrator
from app.core.config import AuditConfig
from app.reports.text_report_generator import TextReportGenerator

ROOT = "https://public.example/"
BODY = (
    "<html><head><title>Example site</title>"
    "<meta name='description' content='A useful site description'></head>"
    "<body><main><h1>Example</h1></main><a href='/broken'>broken</a></body></html>"
)


def resource(url: str, body: str = "", status: int = 200) -> FetchedResource:
    return FetchedResource(
        url=url,
        final_url=url,
        status_code=status,
        headers={"content-type": "text/html; charset=utf-8"},
        content=body.encode(),
        text=body,
        content_length=len(body.encode()),
        redirect_chain=[url],
    )


@pytest.mark.asyncio
async def test_orchestrator_reports_crawl_metadata(monkeypatch):
    class FakeFetcher:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def fetch(self, url: str) -> FetchedResource:
            if url.endswith("/robots.txt"):
                return FetchedResource(
                    url=url, final_url=url, status_code=404, headers={}
                )
            if url == ROOT:
                return resource(url, BODY)
            if url == "https://public.example/broken":
                return resource(url, "", 404)
            return resource(url, "")

    async def fake_http_check(self, url, prefetched=None, fetcher=None):
        return {
            "url": url,
            "status_code": 200,
            "final_url": url,
            "headers": {},
            "https_available": True,
            "certificate_valid": True,
            "certificate_days_remaining": 60,
            "redirect_chain": [url],
            "errors": [],
        }

    async def fake_summary(audit_result, config=None):
        return None

    monkeypatch.setattr(
        "app.audit.orchestrator.Fetcher", lambda **kwargs: FakeFetcher()
    )
    monkeypatch.setattr(HTTPChecker, "check", fake_http_check)
    monkeypatch.setattr(AISummarizer, "summarize", staticmethod(fake_summary))

    result = await AuditOrchestrator(
        AuditConfig(max_pages=3, max_depth=1)
    ).run(ROOT, 1)

    assert result["schema_version"] == 1
    assert result["pages_scanned"] == 1
    assert result["pages_failed"] == 1
    assert result["pages_discovered"] >= 2
    assert len(result["pages"]) == 2
    assert result["broken_internal_links"][0]["status_code"] == 404
    assert result["scores"]["page_coverage_percent"] == 50
    assert result["a11y"]["mode"] == "static-only"
    assert result["a11y"]["confidence"] == "low"
    assert isinstance(result["a11y"]["static"]["findings"], list)


@pytest.mark.asyncio
async def test_browser_audit_opt_in_is_reported(monkeypatch):
    class FakeFetcher:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def fetch(self, url: str) -> FetchedResource:
            if url.endswith("/robots.txt"):
                return FetchedResource(url=url, final_url=url, status_code=404, headers={})
            if url == ROOT:
                return resource(url, BODY)
            return FetchedResource(url=url, final_url=url, status_code=404, headers={})

    async def fake_http_check(self, url, prefetched=None, fetcher=None):
        return {
            "url": url,
            "status_code": 200,
            "final_url": url,
            "headers": {},
            "set_cookies": [],
            "https_available": True,
            "certificate_valid": True,
            "certificate_days_remaining": 60,
            "redirect_chain": [url],
            "errors": [],
        }

    async def fake_summary(audit_result, config=None):
        return None

    async def fake_browser(url, timeout_seconds=30, screenshots=False):
        return {
            "enabled": True,
            "error": None,
            "findings": [{
                "selector": "button#go",
                "issue": "low contrast",
                "source": "contrast",
            }],
            "js_errors": [],
            "dom_nodes": 42,
            "screenshots": [],
        }

    monkeypatch.setattr(
        "app.audit.orchestrator.Fetcher", lambda **kwargs: FakeFetcher()
    )
    monkeypatch.setattr(HTTPChecker, "check", fake_http_check)
    monkeypatch.setattr(AISummarizer, "summarize", staticmethod(fake_summary))
    monkeypatch.setattr("app.audit.orchestrator.audit_with_browser", fake_browser)

    result = await AuditOrchestrator(
        AuditConfig(max_pages=2, max_depth=1, browser_audit_enabled=True)
    ).run(ROOT, 1)

    assert result["a11y"]["mode"] == "browser"
    assert result["a11y"]["confidence"] == "high"
    assert result["a11y"]["browser"]["findings"][0]["selector"] == "button#go"


@pytest.mark.asyncio
async def test_open_env_file_becomes_critical_vulnerability(monkeypatch):
    class FakeFetcher:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def fetch(self, url: str) -> FetchedResource:
            if url.endswith("/robots.txt"):
                return FetchedResource(url=url, final_url=url, status_code=404, headers={})
            if url == "https://public.example/.env":
                body = "APP_ENV=production\nAPP_DEBUG=true\nSECRET_KEY=supersecretvalue123"
                return FetchedResource(
                    url=url,
                    final_url=url,
                    status_code=200,
                    headers={"content-type": "text/plain"},
                    content=body.encode(),
                    text=body,
                    content_length=len(body),
                )
            if url == ROOT:
                return resource(url, BODY)
            return FetchedResource(url=url, final_url=url, status_code=404, headers={})

    async def fake_http_check(self, url, prefetched=None, fetcher=None):
        return {
            "url": url,
            "status_code": 200,
            "final_url": url,
            "headers": {},
            "set_cookies": [],
            "https_available": True,
            "certificate_valid": True,
            "certificate_days_remaining": 60,
            "redirect_chain": [url],
            "errors": [],
        }

    async def fake_summary(audit_result, config=None):
        return None

    monkeypatch.setattr(
        "app.audit.orchestrator.Fetcher", lambda **kwargs: FakeFetcher()
    )
    monkeypatch.setattr(HTTPChecker, "check", fake_http_check)
    monkeypatch.setattr(AISummarizer, "summarize", staticmethod(fake_summary))

    result = await AuditOrchestrator(
        AuditConfig(max_pages=2, max_depth=1, deep_probe_enabled=True)
    ).run(ROOT, 1)

    assert result["config_probe"]["exposed"][0]["path"] == "/.env"
    assert "supersecretvalue123" not in repr(result)
    confirmed = result["vulnerabilities"]["vulnerabilities"]
    assert any(v["severity"] == "critical" for v in confirmed)
    assert "[CRITICAL]" in TextReportGenerator.build_text(result)


@pytest.mark.asyncio
async def test_cancel_stops_audit_at_checkpoint(monkeypatch):
    class FakeFetcher:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def fetch(self, url: str) -> FetchedResource:
            if url.endswith("/robots.txt"):
                return FetchedResource(url=url, final_url=url, status_code=404, headers={})
            return resource(url, BODY)

    async def fake_http_check(self, url, prefetched=None, fetcher=None):
        return {"url": url, "status_code": 200, "final_url": url, "headers": {}}

    monkeypatch.setattr(
        "app.audit.orchestrator.Fetcher", lambda **kwargs: FakeFetcher()
    )
    monkeypatch.setattr(HTTPChecker, "check", fake_http_check)

    async def cancel_progress(stage):
        asyncio.current_task().cancel()

    with pytest.raises(asyncio.CancelledError):
        await AuditOrchestrator(AuditConfig(max_pages=2)).run(
            ROOT, 1, progress=cancel_progress
        )
