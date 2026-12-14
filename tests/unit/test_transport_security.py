from types import SimpleNamespace

import httpx
import pytest

from app.audit.fetcher import Fetcher
from app.audit.port_checker import check_reachability
from app.audit.vulnerability_monitor import VulnerabilityMonitor


def monitor_result(**http_overrides):
    base = {
        "status_code": 200,
        "https_available": True,
        "final_url": "https://example.org/",
        "headers": {},
        "set_cookies": [],
        "tls": {},
    }
    base.update(http_overrides)
    return VulnerabilityMonitor.check("https://example.org/", base)


def test_cors_wildcard_with_credentials_is_critical():
    result = monitor_result(headers={
        "access-control-allow-origin": "*",
        "access-control-allow-credentials": "true",
    })

    assert result["status"] == "critical"
    assert any(item["severity"] == "critical" for item in result["findings"])


def test_cookie_without_secure_and_httponly_produces_findings():
    result = monitor_result(set_cookies=["sid=abc; Path=/"])

    assert result["cookies"][0]["secure"] is False
    assert result["cookies"][0]["session"] is True
    titles = [item["title"] for item in result["findings"]]
    assert any("Secure" in title for title in titles)
    assert any("HttpOnly" in title for title in titles)


def test_mixed_content_ignores_navigation_links():
    page = SimpleNamespace(
        url="https://example.org/",
        text=(
            '<img src="http://insecure.example/a.png">'
            '<a href="http://insecure.example/landing">link</a>'
        ),
    )

    result = VulnerabilityMonitor.check(
        "https://example.org/",
        {
            "status_code": 200,
            "https_available": True,
            "final_url": "https://example.org/",
            "headers": {},
        },
        pages=[page],
    )

    urls = [item["url"] for item in result["mixed_content"]["resources"]]
    assert urls == ["http://insecure.example/a.png"]
    assert any("Смешанное содержимое" in item["title"] for item in result["findings"])


@pytest.mark.asyncio
async def test_fetcher_captures_multiple_set_cookie_headers():
    class FakeClient:
        async def get(self, url):
            return httpx.Response(
                200,
                headers=httpx.Headers([
                    ("content-type", "text/html"),
                    ("set-cookie", "a=1; Secure"),
                    ("set-cookie", "b=2; HttpOnly"),
                ]),
                request=httpx.Request("GET", url),
            )

    resource = await Fetcher().fetch("https://public.example/", client=FakeClient())

    assert resource.set_cookies == ["a=1; Secure", "b=2; HttpOnly"]


@pytest.mark.asyncio
async def test_fetcher_detects_redirect_loop():
    class FakeClient:
        async def get(self, url):
            return httpx.Response(
                302,
                headers={"location": "/again"},
                request=httpx.Request("GET", url),
            )

    resource = await Fetcher().fetch("https://public.example/", client=FakeClient())

    assert resource.status_code is None
    assert "Redirect loop" in resource.error


@pytest.mark.asyncio
async def test_port_checker_rejects_private_hosts():
    result = await check_reachability("127.0.0.1")

    assert result["allowed"] is False
    assert result["ports"] == {}
