from pathlib import Path

from app.reports.exporters import build_json, build_markdown
from app.reports.fixes import build_fixes
from app.reports.pdf_report import build_pdf

RESULT = {
    "schema_version": 1,
    "url": "https://example.com/",
    "scores": {
        "overall_score": 72.5,
        "coverage_percent": 80,
        "confidence": "high",
        "scores": {"performance": 80, "seo": 70},
    },
    "pages_scanned": 3,
    "pages_failed": 1,
    "broken_internal_links": [{"url": "https://example.com/404", "status_code": 404}],
    "vulnerabilities": {
        "status": "critical",
        "findings": [
            {
                "severity": "critical",
                "title": "CORS wildcard with credentials",
                "evidence": "ACAO:* + ACAC:true",
                "confidence": "high",
            }
        ],
    },
    "http": {"status_code": 200, "final_url": "https://example.com/"},
    "performance": {"performance_score": 80, "score_source": "estimated"},
}


def test_build_fixes_prioritises_critical():
    fixes = build_fixes(RESULT)

    assert fixes[0]["priority"] == "P0"
    assert fixes[0]["estimated_score_gain"] == 10
    assert any(item["source"] == "seo" for item in fixes)
    assert all(item["action"] for item in fixes)


def test_json_and_markdown_exports_are_structured():
    fixes = build_fixes(RESULT)
    exported_json = build_json(RESULT, fixes)
    markdown = build_markdown(RESULT, fixes)

    assert '"overall_score": 72.5' in exported_json
    assert '"fixes"' in exported_json
    assert "| performance | 80 |" in markdown
    assert "**P0**" in markdown


def test_pdf_is_a_real_pdf(tmp_path: Path):
    target = tmp_path / "report.pdf"

    assert build_pdf(RESULT, str(target), build_fixes(RESULT)) is True
    assert target.read_bytes()[:5] == b"%PDF-"
    assert target.stat().st_size > 1000
