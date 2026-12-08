from app.reports.pdf_generator import PDFGenerator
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
    assert PDFGenerator.build_text(sample) == text
