import pytest

from app.audit.crawler import PageResult
from app.audit.seo_checker import SEOChecker

ROOT = "https://example.com/"
ROBOTS = "User-agent: *\nDisallow: /admin\nSitemap: https://example.com/sitemap.xml"
SITEMAP = (
    "<?xml version='1.0'?><urlset xmlns='http://www.sitemaps.org/schemas/sitemap/0.9'>"
    "<url><loc>https://example.com/</loc></url>"
    "<url><loc>https://example.com/404</loc></url>"
    "<url><loc>https://example.com/ghost</loc></url></urlset>"
)
HTML = (
    "<html lang='en'><head><title>Example home page</title>"
    "<meta name='description' content='A sufficiently long and useful site description'>"
    "<link rel='canonical' href='https://example.com/'>"
    "<script type='application/ld+json'>"
    '{"@type":"Organization","name":"Acme","url":"https://example.com"}'
    "</script></head><body><main><h1>Home</h1></main>"
    "<a href='/404'>broken</a></body></html>"
)


def page(url: str, text: str, status: int = 200, links=None) -> PageResult:
    return PageResult(
        url=url,
        final_url=url,
        status_code=status,
        headers={"content-type": "text/html; charset=utf-8"},
        text=text,
        content_length=len(text.encode()),
        redirect_chain=[url],
        depth=0,
        links=links or [],
        raw_links=links or [],
    )


@pytest.mark.asyncio
async def test_seo_check_uses_real_robots_sitemap_and_jsonld_parsers():
    bodies = {
        f"{ROOT}robots.txt": ROBOTS,
        f"{ROOT}sitemap.xml": SITEMAP,
        ROOT: HTML,
    }

    class FakeFetcher:
        async def fetch(self, url):
            body = bodies.get(url, "")
            return type("Resource", (), {
                "status_code": 200 if url in bodies else 404,
                "content": body.encode(),
                "text": body,
                "content_length": len(body.encode()),
                "truncated": False,
            })()

    broken = page(f"{ROOT}404", "", status=404)
    root = page(ROOT, HTML, links=[f"{ROOT}404"])
    result = await SEOChecker().check(
        ROOT, pages=[root, broken], fetcher=FakeFetcher()
    )

    assert result["robots"]["groups"]["*"]["disallow"] == ["/admin"]
    assert result["robots"]["sitemaps"] == ["https://example.com/sitemap.xml"]
    assert len(result["sitemap"]["urls"]) == 3
    assert "https://example.com/ghost" in result["sitemap"]["not_found"]
    assert result["structured_data_details"]["valid"] == 1
    assert any(
        item["url"] == f"{ROOT}404"
        for item in result["broken_internal_links"]
    )
    assert result["content_analysis"]["word_count"] > 0
