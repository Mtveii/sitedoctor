from types import SimpleNamespace

from app.audit.exposure_scan import scan_repository_exposure


def page(url: str, text: str) -> SimpleNamespace:
    return SimpleNamespace(url=url, text=text)


def test_github_link_is_reported_as_low_severity_signal():
    result = scan_repository_exposure([
        page("https://example.com", '<a href="https://github.com/acme/site">Source</a>')
    ])

    assert result["checked"] == 1
    assert len(result["findings"]) == 1
    finding = result["findings"][0]
    assert finding["category"] == "exposure"
    assert finding["severity"] == "low"
    assert finding["confirmed"] is False
    assert "github_http" in finding["evidence"]


def test_git_path_is_medium_and_duplicates_are_removed():
    result = scan_repository_exposure([
        page("https://example.com", 'src="/.git/config"'),
        page("https://example.com/2", '<!-- /.git/HEAD -->'),
    ])

    assert len(result["findings"]) == 1
    assert result["findings"][0]["severity"] == "medium"


def test_plain_page_has_no_exposure_findings():
    result = scan_repository_exposure([
        page("https://example.com", "<html><body>Hello</body></html>")
    ])

    assert result["findings"] == []
