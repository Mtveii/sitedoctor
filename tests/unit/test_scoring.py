from app.audit.scoring import ScoringEngine


def test_missing_checks_are_excluded_and_reported_in_coverage():
    result = ScoringEngine.calculate({
        "performance": {"performance_score": None},
        "seo": {"page_retrieved": True, "title": "A useful title", "title_length": 14,
                "meta_description": "A meaningful description that is long enough for a useful search snippet.",
                "meta_description_length": 74,
                "h1_count": 1, "language": "en", "canonical": "/",
                "structured_data": True, "open_graph": {"og:title": "Title"},
                "images_count": 0},
        "mobile": {"page_retrieved": True, "viewport_meta": True,
                   "viewport_content": "width=device-width, initial-scale=1"},
        "http": {"status_code": 200, "https_available": True, "certificate_valid": True,
                 "certificate_days_remaining": 60,
                 "headers": {"content-security-policy": "default-src 'self'",
                             "strict-transport-security": "max-age=31536000",
                             "x-frame-options": "DENY",
                             "x-content-type-options": "nosniff",
                             "referrer-policy": "no-referrer",
                             "permissions-policy": "camera=()"}},
        "technical": {"page_retrieved": True, "compression_present": True,
                      "cache_headers_present": True},
        "quality": {"design": {"score": 100}, "optimization": {"score": 100},
                    "data_leaks": {"scan_complete": True, "findings": []}},
    })

    assert result["scores"]["performance"] is None
    assert result["scores"]["seo"] == 100
    assert result["scores"]["mobile"] == 100
    assert result["scores"]["security"] == 100
    assert result["scores"]["technical"] == 100
    assert result["overall_score"] == 100
    assert result["coverage_percent"] == 75
    assert result["confidence"] == "medium"
    assert result["unscored_sections"] == ["performance"]
    assert "not visual design" in result["section_labels"]["design"]
    assert "weighted average" in result["disclaimer"]


def test_failed_page_checks_do_not_receive_default_scores():
    result = ScoringEngine.calculate({
        "performance": {"performance_score": None},
        "seo": {"page_retrieved": False},
        "mobile": {"page_retrieved": False},
        "http": {"status_code": None},
        "technical": {"page_retrieved": False},
    })

    assert result["overall_score"] is None
    assert result["coverage_percent"] == 0
    assert result["confidence"] == "low"
    assert all(value is None for value in result["scores"].values())


def test_unmeasured_performance_is_not_assigned_a_score():
    result = ScoringEngine.calculate({
        "performance": {"performance_score": None, "errors": ["API not configured"]},
    })

    assert result["scores"]["performance"] is None


def test_partial_crawl_reduces_coverage_and_confidence():
    data = {"quality": {"design": {"score": 100}, "optimization": {"score": 100}}}
    full = ScoringEngine.calculate(data)
    partial = ScoringEngine.calculate(
        {**data, "pages_scanned": 1, "pages_discovered": 4}
    )

    assert full["page_coverage_percent"] is None
    assert partial["page_coverage_percent"] == 25
    assert partial["coverage_percent"] == 5
    assert partial["confidence"] == "low"


def test_secret_pattern_finding_lowers_security_score():
    http = {"status_code": 200, "https_available": True, "headers": {}}
    no_leaks = ScoringEngine._security_score(
        http, {"scan_complete": True, "findings": []}
    )
    possible_leak = ScoringEngine._security_score(
        http, {"scan_complete": True, "findings": [{"type": "aws_access_key"}]}
    )

    assert possible_leak < no_leaks
