from app.audit.scoring import ScoringEngine
from app.audit.vulnerability_monitor import VulnerabilityMonitor
from app.reports.text_report_generator import TextReportGenerator


def test_unavailable_site_is_not_marked_critical():
    result = VulnerabilityMonitor.check(
        "https://example.org",
        {"status_code": None, "https_available": False, "headers": {}},
    )

    assert result["vulnerabilities"] == []
    assert result["status"] != "critical"
    assert ScoringEngine.calculate({"http": {"status_code": None}})["scores"]["security"] is None


def test_missing_pagespeed_does_not_produce_zero():
    scores = ScoringEngine.calculate({"performance": {"performance_score": None}})

    assert scores["scores"]["performance"] is None
    assert scores["overall_score"] is None


def test_text_report_labels_unknown_values_as_na():
    text = TextReportGenerator.build_text({"url": "https://example.org"})

    assert "N/A" in text
    assert "None" not in text
