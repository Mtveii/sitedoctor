from app.audit.config_probe import parse_env_file
from app.audit.vulnerability_monitor import VulnerabilityMonitor
from app.reports.exporters import build_json
from app.reports.text_report_generator import TextReportGenerator

TOKEN = "AKIAIOSFODNN7EXAMPLE"


def test_env_file_parsing_returns_keys_only():
    parsed = parse_env_file(f"APP_ENV=production\nAWS_KEY={TOKEN}\nAPP_DEBUG=true")

    assert "AWS_KEY" in parsed["keys"]
    assert TOKEN not in repr(parsed)
    assert "debug_enabled" in parsed["signals"]


def test_finding_evidence_is_not_echoed_as_secret_value():
    result = VulnerabilityMonitor.check(
        "https://example.org",
        {
            "status_code": 200,
            "https_available": True,
            "final_url": "https://example.org/",
            "headers": {},
        },
    )
    report = TextReportGenerator.build_text({"vulnerabilities": result})

    assert "[CRITICAL]" not in report
    assert TOKEN not in report
    assert TOKEN not in build_json({"vulnerabilities": result})
