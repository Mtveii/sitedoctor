from bs4 import BeautifulSoup

from app.audit.content_quality import analyze_content_quality, readability


def test_content_metrics_are_measurable_and_honest():
    html = (
        "<html><head><title>Test</title></head><body>"
        "<h1>Главная</h1><h3>Пропущен h2</h3>"
        "<p>Раскройте свой потенциал с передовыми технологиями. "
        "Инновационный подход и бесшовный опыт для вашего бизнеса.</p>"
        "<!-- TODO: remove lorem ipsum; contact dev@internal.local -->"
        "</body></html>"
    )
    result = analyze_content_quality(BeautifulSoup(html, "html.parser"), html)

    assert result["lexical_diversity"]["words"] > 0
    assert 0 <= result["lexical_diversity"]["unique_ratio"] <= 1
    assert result["cliches"]["ru"] >= 1
    assert result["language"]["dominant"] == "ru"
    assert result["headings"]["skips"]
    assert result["comments"]["dev_markers"] >= 1
    assert result["comments"]["internal_hosts"] >= 1
    assert "не детектор ИИ" in result["disclaimer"]


def test_ai_slop_heuristic_flags_templated_copy():
    sentence = "В современном мире важно отметить, что это не просто решение. "
    html = f"<html><body><main><p>{sentence * 8}</p></main></body></html>"
    result = analyze_content_quality(BeautifulSoup(html, "html.parser"), html)
    slop = result["ai_slop"]

    assert slop["score"] is not None and slop["score"] > 0
    assert slop["signals"]
    assert "не детектор ИИ" in slop["note"]


def test_readability_uses_flesch_for_english_only():
    text = (
        "This is a simple test. The quick brown fox jumps over the lazy dog. "
        "Short words and short sentences are easy to read."
    )
    en = readability(text, "en")
    ru = readability("Это простой тест для проверки читаемости.", "ru")

    assert en["reading_ease"] is not None
    assert "Flesch" in en["method"]
    assert ru["reading_ease"] is None
