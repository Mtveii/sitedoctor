from types import SimpleNamespace

from app.audit.page_utils import select_root_page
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


def test_unavailable_site_receives_no_overall_score():
    result = ScoringEngine.calculate({
        "http": {
            "status_code": 503,
            "https_available": True,
            "certificate_valid": True,
            "headers": {"strict-transport-security": "max-age=31536000"},
        },
        "availability": {"ok": False, "reason": "ошибка сервера (HTTP 503)"},
    })

    assert result["overall_score"] is None
    assert result["scores"]["security"] is not None
    assert all(
        value is None
        for key, value in result["scores"].items()
        if key != "security"
    )
    assert result["confidence"] == "low"


def test_failed_page_is_not_used_as_root_page():
    failed = SimpleNamespace(
        status_code=503,
        headers={"content-type": "text/html"},
        error="HTTP 503",
        usable_html=False,
    )

    assert select_root_page([failed]) is None


def test_text_report_labels_unknown_values_as_na():
    text = TextReportGenerator.build_text({"url": "https://example.org"})

    assert "N/A" in text
    assert "None" not in text
