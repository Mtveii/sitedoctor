from datetime import UTC, datetime, timedelta

from app.audit.drift import diff_snapshots, extract_config_fields, value_hash


def first():
    return {
        "http": {
            "status_code": 200,
            "headers": {"server": "nginx/1.18.0"},
            "certificate_days_remaining": 60,
            "tls": {"protocol": "TLSv1.3", "certificate_valid": True},
        },
        "environment": {"stack": [{"name": "WordPress"}]},
        "dns": {"a_records": ["1.2.3.4"]},
    }


def second():
    snapshot = first()
    snapshot["http"]["headers"]["server"] = "nginx/1.24.0"
    snapshot["dns"]["a_records"] = ["5.6.7.8"]
    return snapshot


def test_extract_config_fields_is_flat_and_deterministic():
    fields = extract_config_fields(first())

    assert fields["headers.server"] == "nginx/1.18.0"
    assert fields["environment.stack"] == "WordPress"
    assert fields["dns.a_records"] == "1.2.3.4"
    assert value_hash("x") == value_hash("x")


def test_diff_reports_changes_and_stale_fields():
    old_changed = datetime.now(UTC) - timedelta(days=100)
    result = diff_snapshots(
        first(),
        second(),
        histories={"tls.protocol": old_changed},
        stale_days=90,
    )

    kinds = {item["field"]: item["type"] for item in result["changes"]}
    assert kinds["headers.server"] == "changed"
    assert kinds["dns.a_records"] == "changed"
    assert any(item["field"] == "tls.protocol" for item in result["stale"])
    assert result["note"]


def test_diff_without_history_has_no_stale_claims():
    result = diff_snapshots(first(), second(), stale_days=90)
    assert result["stale"] == []
