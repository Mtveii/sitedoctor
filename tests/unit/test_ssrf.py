import socket

import httpx
import pytest

from app.audit.fetcher import Fetcher
from app.core.security import SecurityValidator, URLValidationError


def test_metadata_endpoints_are_blocked():
    assert SecurityValidator.is_blocked_host("metadata.google.internal")
    assert SecurityValidator.is_blocked_host("metadata")
    assert SecurityValidator.is_private_ip("169.254.169.254")


def test_dns_rebinding_is_detected(monkeypatch):
    def fake_getaddrinfo(host, port, **kwargs):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    assert SecurityValidator.is_private_ip("public.example") is True
    with pytest.raises(URLValidationError):
        SecurityValidator.normalize_url("https://public.example")


@pytest.mark.asyncio
async def test_redirect_to_metadata_ip_is_refused():
    class FakeClient:
        async def get(self, url):
            return httpx.Response(
                302,
                headers={"location": "http://169.254.169.254/latest/meta-data"},
                request=httpx.Request("GET", url),
            )

    resource = await Fetcher().fetch("https://public.example/", client=FakeClient())

    assert resource.status_code is None
    assert "Unsafe redirect" in resource.error
