from app.audit.security_headers import (
    audit_security_headers,
    confirmed_vulnerabilities,
    parse_csp,
)


def test_parse_csp_splits_directives():
    parsed = parse_csp("default-src 'self'; script-src 'self' 'unsafe-inline'")

    assert parsed["default-src"] == ["'self'"]
    assert "'unsafe-inline'" in parsed["script-src"]


def test_unsafe_csp_and_short_hsts_produce_findings():
    result = audit_security_headers(
        {
            "content-security-policy": "script-src * 'unsafe-inline' 'unsafe-eval'",
            "strict-transport-security": "max-age=3600",
        },
        https_response=True,
    )

    kinds = {item["kind"] for item in result["findings"]}
    assert {"csp_unsafe", "csp_no_default_src", "csp_wildcard_script",
            "hsts_short_max_age", "hsts_no_subdomains", "hsts_no_preload"} <= kinds
    assert result["hsts"]["max_age"] == 3600
    assert all(item.get("severity") and item.get("confidence") for item in result["findings"])


def test_hsts_long_and_frame_ancestors_conflict():
    result = audit_security_headers(
        {
            "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
            "strict-transport-security": (
                "max-age=31536000; includeSubDomains; preload"
            ),
            "x-frame-options": "ALLOW-FROM https://example.com",
            "x-content-type-options": "snapshot",
            "referrer-policy": "unsafe-url",
        },
        https_response=True,
    )

    kinds = {item["kind"] for item in result["findings"]}
    assert {"xfo_invalid", "xfo_csp_conflict", "nosniff_missing",
            "referrer_unsafe"} <= kinds
    assert "hsts_short_max_age" not in kinds
    assert result["hsts"]["include_subdomains"] is True
    assert result["hsts"]["preload"] is True


def test_confirmed_vulnerabilities_requires_direct_observation():
    findings = [
        {"severity": "critical", "confidence": "high", "confirmed": True,
         "title": "debug"},
        {"severity": "high", "confidence": "medium", "confirmed": True,
         "title": "guess"},
        {"severity": "medium", "confidence": "high", "confirmed": True,
         "title": "low"},
    ]

    confirmed = confirmed_vulnerabilities(findings)
    assert [item["title"] for item in confirmed] == ["debug"]
