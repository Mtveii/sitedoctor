import gzip

from app.audit.seo_parsers import parse_robots, parse_sitemap, validate_json_ld


def test_parse_robots_groups_directives_and_conflicts():
    text = (
        "User-agent: *\nDisallow: /admin\nAllow: /admin/public\n"
        "Crawl-delay: 2\nSitemap: https://example.com/sitemap.xml\n"
        "User-agent: bot2\nDisallow: /\nNoindex: /private\n"
    )
    parsed = parse_robots(text)

    assert parsed["groups"]["*"]["disallow"] == ["/admin"]
    assert parsed["groups"]["*"]["allow"] == ["/admin/public"]
    assert parsed["groups"]["*"]["crawl_delay"] == 2.0
    assert parsed["sitemaps"] == ["https://example.com/sitemap.xml"]
    assert parsed["noindex_paths"] == ["/private"]
    assert parsed["conflicts"]


def test_parse_sitemap_handles_urlset_index_and_gzip():
    urlset = (
        "<?xml version='1.0'?><urlset xmlns='http://www.sitemaps.org/schemas/sitemap/0.9'>"
        "<url><loc>https://example.com/</loc><lastmod>2026-01-01</lastmod>"
        "<priority>1.0</priority></url></urlset>"
    )
    parsed = parse_sitemap(urlset)
    assert parsed["urls"][0]["loc"] == "https://example.com/"
    assert parsed["urls"][0]["lastmod"] == "2026-01-01"

    packed = parse_sitemap(gzip.compress(urlset.encode()))
    assert packed["urls"] == parsed["urls"]

    index = (
        "<?xml version='1.0'?><sitemapindex xmlns='http://www.sitemaps.org/schemas/sitemap/0.9'>"
        "<sitemap><loc>https://example.com/sitemap-1.xml</loc></sitemap></sitemapindex>"
    )
    assert parse_sitemap(index)["index_urls"] == ["https://example.com/sitemap-1.xml"]


def test_validate_json_ld_reports_missing_fields_and_duplicates():
    scripts = [
        '{"@type":"Organization","name":"Acme","url":"https://example.com"}',
        '{"@type":"Article","headline":"News"}',
        '{"@type":"Article","headline":"News"}',
        "not json",
    ]
    result = validate_json_ld(scripts)

    assert result["blocks"] == 4
    assert result["valid"] == 3
    assert "article" in result["types"]
    assert any("datePublished" in issue for issue in result["issues"])
    assert result["duplicates"] == ["News"]
