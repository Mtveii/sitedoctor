import pytest

from app.audit.crawler import Crawler, find_broken_internal_links
from app.audit.fetcher import FetchedResource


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


class FakeFetcher:
    def __init__(self, pages: dict[str, FetchedResource]) -> None:
        self.pages = pages
        self.calls: list[str] = []

    async def fetch(self, url: str) -> FetchedResource:
        self.calls.append(url)
        if url.endswith("/robots.txt"):
            return FetchedResource(url=url, final_url=url, status_code=404, headers={})
        return self.pages.get(
            url,
            FetchedResource(url=url, final_url=url, status_code=404, headers={}),
        )


@pytest.mark.asyncio
async def test_crawl_respects_max_pages_and_reports_truncation():
    root = "https://public.example/"
    pages = {root: resource(root, "<a href='/p1'>1</a>")}
    for number in range(1, 12):
        url = f"https://public.example/p{number}"
        link = f"<a href='/p{number + 1}'>next</a>" if number < 11 else ""
        pages[url] = resource(url, link)

    fetcher = FakeFetcher(pages)
    result = await Crawler(fetcher, max_pages=5, max_depth=10).crawl(root)

    assert len(result.pages) == 5
    assert result.truncated is True
    assert "max_pages" in result.skipped_reason
    assert result.pages_discovered == 6
    assert result.pages_discovered > len(result.pages)
    assert fetcher.calls.count("https://public.example/robots.txt") == 1


@pytest.mark.asyncio
async def test_duplicate_urls_are_crawled_once():
    root = "https://public.example/"
    pages = {
        root: resource(
            root,
            "<a href='/p/'>one</a><a href='/p'>two</a><a href='/p#x'>three</a>",
        ),
        "https://public.example/p": resource("https://public.example/p", "ok"),
    }

    result = await Crawler(FakeFetcher(pages), max_pages=5, max_depth=1).crawl(root)

    assert len(result.pages) == 2


@pytest.mark.asyncio
async def test_broken_internal_links_are_detected():
    root = "https://public.example/"
    pages = {
        root: resource(root, "<a href='/missing'>missing</a><a href='/ok'>ok</a>"),
        "https://public.example/ok": resource("https://public.example/ok", "ok"),
    }

    result = await Crawler(FakeFetcher(pages), max_pages=5, max_depth=1).crawl(root)
    broken = find_broken_internal_links([*result.pages, *result.failed])

    assert [item["url"] for item in broken] == ["https://public.example/missing"]
    assert broken[0]["status_code"] == 404


@pytest.mark.asyncio
async def test_missing_anchor_is_reported():
    root = "https://public.example/"
    target = "https://public.example/page"
    pages = {
        root: resource(root, f'<a href="{target}#nope">x</a>'),
        target: resource(target, "<h1 id='exists'>ok</h1>"),
    }

    result = await Crawler(FakeFetcher(pages), max_pages=5, max_depth=1).crawl(root)
    broken = find_broken_internal_links([*result.pages, *result.failed])

    assert any(item.get("reason") == "missing_anchor" for item in broken)


@pytest.mark.asyncio
async def test_robots_disallows_are_skipped():
    root = "https://public.example/"

    class RobotsFetcher(FakeFetcher):
        async def fetch(self, url: str) -> FetchedResource:
            if url.endswith("/robots.txt"):
                return FetchedResource(
                    url=url,
                    final_url=url,
                    status_code=200,
                    text="User-agent: *\nDisallow: /private",
                    headers={},
                )
            return await super().fetch(url)

    fetcher = RobotsFetcher(
        {root: resource(root, "<a href='/private'>private</a>")}
    )
    result = await Crawler(fetcher, max_pages=5, max_depth=1).crawl(root)

    assert result.robots_respected is True
    assert any("robots.txt" in item for item in result.skipped)
    assert "https://public.example/private" not in [page.url for page in result.pages]
