import sys

import pytest

from app.audit.browser_checker import _enrich, audit_with_browser


def test_enrich_adds_severity_and_recommendation():
    items = _enrich("contrast", [{
        "selector": "button#go",
        "kind": "low_contrast",
        "issue": "contrast ratio 2.1 < 4.5",
    }])

    assert items[0]["source"] == "contrast"
    assert items[0]["severity"] == "high"
    assert items[0]["confidence"] == "medium"
    assert "4.5" in items[0]["recommendation"]


@pytest.mark.asyncio
async def test_browser_audit_degrades_gracefully_without_playwright(monkeypatch):
    monkeypatch.setitem(sys.modules, "playwright.async_api", None)

    result = await audit_with_browser("https://example.com/")

    assert result["enabled"] is True
    assert result["error"]
    assert result["findings"] == []
    assert result["confidence"] == "none"
