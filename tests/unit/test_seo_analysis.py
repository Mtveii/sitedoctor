from bs4 import BeautifulSoup

from app.audit.seo_analysis import analyze_content, analyze_onpage


def test_analyze_onpage_reports_robots_hreflang_canonical_and_social():
    soup = BeautifulSoup(
        "<html lang='en'><head>"
        "<title>A</title>"
        "<meta name='description' content='Short'>"
        "<meta name='robots' content='index, nofollow, max-snippet:120'>"
        "<link rel='canonical' href='https://other.example/'>"
        "<link rel='alternate' hreflang='de' href='https://example.com/de'>"
        "<meta property='og:title' content='Title'>"
        "</head><body></body></html>",
        "html.parser",
    )

    result = analyze_onpage(soup, "https://example.com/")

    assert result["meta_robots"]["directives"]["nofollow"] == ""
    assert result["meta_robots"]["directives"]["max-snippet"] == "120"
    assert result["hreflang"]["issues"]
    assert result["canonical_analysis"]["issues"]
    assert result["title_analysis"]["recommendation"] == "too_short"
    assert result["description_analysis"]["recommendation"] == "too_short"
    assert "og:description" in result["social"]["missing"]


def test_analyze_content_detects_duplicates_orphans_and_dangling():
    root = type("Page", (), {
        "url": "https://example.com/",
        "text": "<html><head><title>Home</title></head><body>" + "word " * 150 + "</body></html>",
        "depth": 0,
        "links": ["https://example.com/linked", "https://example.com/missing"],
    })()
    linked = type("Page", (), {
        "url": "https://example.com/linked",
        "text": "<html><head><title>Home</title></head><body>thin</body></html>",
        "depth": 1,
        "links": [],
    })()
    other = type("Page", (), {
        "url": "https://example.com/orphan",
        "text": "<html><head><title>Other</title></head><body>text</body></html>",
        "depth": 1,
        "links": [],
    })()

    result = analyze_content(
        BeautifulSoup(root.text, "html.parser"),
        [root, linked, other],
        "https://example.com/",
    )

    assert result["word_count"] > 100
    assert result["duplicate_titles"]
    assert "https://example.com/orphan" in result["orphan_pages"]
    assert "https://example.com/missing" in result["dangling_links"]
