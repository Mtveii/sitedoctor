from app.audit.scoring import ScoringEngine
from app.core.schema import SCHEMA_VERSION, get_schema_version
from app.reports.text_report_generator import TextReportGenerator
from app.services.report_service import ReportService


def test_build_text_report_includes_sections_and_aux_seo():
    sample = {
        "url": "https://example.com",
        "scores": {
            "overall_score": 88.5,
            "coverage_percent": 90,
            "confidence": "high",
            "scores": {
                "performance": 85,
                "seo": 92,
                "mobile": 100,
                "security": 80,
                "technical": 100,
                "design": 90,
                "optimization": 85,
            },
        },
        "http": {"status_code": 200, "final_url": "https://example.com", "https_available": True},
        "seo": {
            "title": "Example",
            "title_length": 7,
            "meta_description": "Desc",
            "meta_description_length": 4,
            "h1_count": 1,
            "robots_txt_present": True,
            "sitemap_xml_present": False,
            "images_without_alt": 0,
        },
        "vulnerabilities": {"vulnerabilities": [], "warnings": ["Missing CSP"]},
        "ai_summary": "1. Add CSP header.",
    }
    text = ReportService.build_text_report(sample)
    assert "Overall score: 88.5/100" in text
    assert "robots.txt present: True" in text
    assert "sitemap.xml present: False" in text
    assert "[WARNING] Missing CSP" in text
    assert "1. Add CSP header." in text
    assert TextReportGenerator.build_text(sample) == text


def test_report_renders_unmeasured_sections_as_na():
    scores = ScoringEngine.calculate({"http": {"status_code": None}})
    text = TextReportGenerator.build_text({
        "url": "https://example.org",
        "scores": scores,
        "performance": {"fcp": None, "lcp": 2500},
        "http": {"certificate_days_remaining": None},
    })

    assert "None" not in text
    assert "Overall score: N/A/100" in text
    assert "Performance (PageSpeed lab / estimate): N/A/100" in text
    assert "Certificate days remaining: N/A" in text
    assert "FCP: N/A ms" in text
    assert "Crawl: ?/? pages scanned" in text
    assert "Note: The overall score is a weighted average" in text
    assert "Not scored: performance, seo, mobile, security, technical, design, optimization" in text
    assert "HTML structure & a11y (not visual design): N/A/100" in text


def test_report_shows_content_signals_with_disclaimer():
    text = TextReportGenerator.build_text({
        "url": "https://example.org",
        "quality": {
            "content_signals": {
                "signals": [
                    {"type": "placeholder_copy", "count": 2},
                    {"type": "repeated_copy", "count": 3},
                ],
                "disclaimer": "Signals cannot determine AI authorship.",
            }
        },
    })

    assert "--- Content Signals ---" in text
    assert "- placeholder copy: 2" in text
    assert "- repeated text blocks: 3" in text
    assert "Signals cannot determine AI authorship." in text


def test_schema_version_helper_handles_legacy_snapshots():
    assert SCHEMA_VERSION == 1
    assert get_schema_version({"schema_version": SCHEMA_VERSION}) == 1
    assert get_schema_version({}) == 0
    assert get_schema_version({"schema_version": "1"}) == 0
