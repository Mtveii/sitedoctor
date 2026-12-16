from bs4 import BeautifulSoup

from app.audit.a11y_checker import analyze_static_a11y, analyze_static_mobile


def test_static_a11y_reports_concrete_selectors():
    html = (
        "<html><head></head><body>"
        "<div id='dup'></div><span id='dup'></span>"
        "<div role='superman'>x</div>"
        "<button tabindex='5' aria-hidden='true'>Ok</button>"
        "<a href='/next'></a><img src='/a.png'>"
        "<video autoplay></video>"
        "<input type='text'>"
        "</body></html>"
    )
    result = analyze_static_a11y(BeautifulSoup(html, "html.parser"))
    issues = [item["issue"] for item in result["findings"]]

    assert any("lang" in issue for issue in issues)
    assert any("title" in issue for issue in issues)
    assert any("дублирующийся id" in issue.lower() for issue in issues)
    assert any("Неизвестная ARIA-роль" in issue for issue in issues)
    assert any("tabindex" in issue for issue in issues)
    assert any("aria-hidden" in issue for issue in issues)
    assert any("alt" in issue for issue in issues)
    assert any("автовоспроизведение" in issue.lower() for issue in issues)
    assert all(item.get("selector") for item in result["findings"])
    assert result["confidence"] == "high"


def test_static_mobile_flags_zoom_lock_and_fixed_width():
    html = (
        "<html><head><meta name='viewport' "
        "content='width=device-width, user-scalable=no'></head>"
        "<body><button style='min-height: 30px'>Go</button></body></html>"
    )
    result = analyze_static_mobile(
        BeautifulSoup(html, "html.parser"),
        [".wrap { width: 1200px; font-size: 10px; }"],
    )
    issues = [item["issue"] for item in result["findings"]]

    assert any("Масштабирование" in issue for issue in issues)
    assert any("1200px" in issue for issue in issues)
    assert any("30px" in issue for issue in issues)
    assert result["confidence"] == "low"
