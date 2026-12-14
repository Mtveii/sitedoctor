import httpx
import pytest

from app.audit.fetcher import Fetcher


def test_normalize_canonicalizes_host_fragment_and_trailing_slash():
    fetcher = Fetcher()

    assert fetcher.normalize("HTTPS://Example.COM:443/a/b/#frag") == "https://example.com:443/a/b"
    assert fetcher.normalize("https://example.com") == "https://example.com/"
    assert fetcher.normalize("https://example.com/a/") == "https://example.com/a"


@pytest.mark.asyncio
async def test_fetch_uses_cache_for_equivalent_urls():
    calls = []

    class FakeClient:
        async def get(self, url):
            calls.append(url)
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                content=b"ok",
                request=httpx.Request("GET", url),
            )

    fetcher = Fetcher()
    first = await fetcher.fetch("https://public.example/a#one", client=FakeClient())
    second = await fetcher.fetch("https://public.example/a", client=FakeClient())

    assert first is second
    assert len(calls) == 1


@pytest.mark.asyncio
async def test_fetch_rejects_redirect_to_private_address():
    class FakeClient:
        async def get(self, url):
            return httpx.Response(
                302,
                headers={"location": "http://127.0.0.1/admin"},
                request=httpx.Request("GET", url),
            )

    resource = await Fetcher().fetch("https://public.example/", client=FakeClient())

    assert resource.status_code is None
    assert "Unsafe redirect" in resource.error
