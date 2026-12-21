from types import SimpleNamespace

import pytest

from app.audit import fallback_sources
from app.audit.fallback_sources import _www_variant, collect_fallbacks
from app.audit.fetcher import FetchedResource


def resource(url: str, status: int, text: str = "") -> FetchedResource:
    return FetchedResource(
        url=url,
        final_url=url,
        status_code=status,
        headers={"content-type": "text/html"} if text else {},
        text=text,
        content_length=len(text),
        redirect_chain=[],
    )


class FakeClient:
    def __init__(self, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return None

    async def get(self, url, params=None, **kwargs):
        if url == fallback_sources.WAYBACK_API:
            if self._no_snapshot():
                return SimpleNamespace(
                    status_code=200,
                    raise_for_status=lambda: None,
                    json=lambda: {"archived_snapshots": {}},
                )
            return SimpleNamespace(
                status_code=200,
                raise_for_status=lambda: None,
                json=lambda: {
                    "archived_snapshots": {
                        "closest": {
                            "available": True,
                            "url": "https://web.archive.org/web/20240101/https://example.com/",
                            "timestamp": "20240101000000",
                        }
                    }
                },
            )
        if url == fallback_sources.CRT_SH:
            return SimpleNamespace(status_code=200, json=lambda: [
                {"not_before": "2020-01-01T00:00:00"},
                {"not_before": "2021-01-01T00:00:00"},
            ])
        return SimpleNamespace(
            status_code=200,
            text='<span class="grade">A</span>',
        )

    def _no_snapshot(self):
        return getattr(self, "_empty", False)


class FetcherStub:
    def __init__(self, pages: dict[str, FetchedResource]):
        self.pages = pages

    async def fetch(self, url: str):
        return self.pages.get(url, resource(url, 503))


def test_www_variant_uses_alternate_host():
    assert _www_variant("https://example.com/path?q=1") == "https://www.example.com/path?q=1"
    assert _www_variant("https://www.example.com/") == "https://example.com/"


@pytest.mark.asyncio
async def test_www_page_is_used_as_fallback(monkeypatch):
    monkeypatch.setattr(fallback_sources.httpx, "AsyncClient", FakeClient)
    monkeypatch.setattr(fallback_sources, "check_rdap", lambda host: _fake_rdap())
    original = "https://example.com/"
    www = "https://www.example.com/"
    fetcher = FetcherStub({www: resource(www, 200, "<html><body>Hi</body></html>")})

    result = await collect_fallbacks(original, fetcher, "example.com")

    assert result["source"] == "www"
    assert result["page"] is not None
    assert any(item["source"] == "wayback" for item in result["attempts"])


@pytest.mark.asyncio
async def test_wayback_page_is_used_when_www_fails(monkeypatch):
    monkeypatch.setattr(fallback_sources.httpx, "AsyncClient", FakeClient)
    monkeypatch.setattr(fallback_sources, "check_rdap", lambda host: _fake_rdap())
    original = "https://example.com/"
    snapshot = "https://web.archive.org/web/20240101/https://example.com/"
    fetcher = FetcherStub({snapshot: resource(snapshot, 200, "<html><body>Archive</body></html>")})

    result = await collect_fallbacks(original, fetcher, "example.com")

    assert result["source"] == "wayback"
    assert result["snapshot_date"] == "20240101000000"
    assert result["page"] is not None


@pytest.mark.asyncio
async def test_no_source_returns_no_page_and_records_attempts(monkeypatch):
    class EmptyClient(FakeClient):
        def __init__(self, **kwargs):
            super().__init__(**kwargs)
            self._empty = True

    monkeypatch.setattr(fallback_sources.httpx, "AsyncClient", EmptyClient)
    monkeypatch.setattr(fallback_sources, "check_rdap", lambda host: _fake_rdap())

    result = await collect_fallbacks(
        "https://example.com/", FetcherStub({}), "example.com"
    )

    assert result["page"] is None
    assert result["source"] is None
    assert any(item["source"] == "wayback" and not item["ok"] for item in result["attempts"])


async def _fake_rdap():
    return {"checked": True, "registrar": "Example Registrar"}
