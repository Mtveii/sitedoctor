import asyncio
import socket

import httpx
import pytest

from app.audit import infra_checker
from app.audit.infra_checker import check_dns, check_rdap


@pytest.mark.asyncio
async def test_check_dns_reports_a_and_aaaa_records(monkeypatch):
    class FakeLoop:
        async def getaddrinfo(self, host, *args, **kwargs):
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:2800::1", 0)),
            ]

    monkeypatch.setattr(asyncio, "get_running_loop", lambda: FakeLoop())
    monkeypatch.setattr(infra_checker, "_dns_query", lambda *args, **kwargs: [])
    monkeypatch.setattr(infra_checker, "_txt_records", lambda *args, **kwargs: [])
    result = await check_dns("example.com")

    assert result["resolves"] is True
    assert result["a_records"] == ["93.184.216.34"]
    assert result["aaaa_records"] == ["2606:2800::1"]
    assert result["dual_stack"] is True
    assert result["mx"] == []


@pytest.mark.asyncio
async def test_check_rdap_reads_domain_age_from_events(monkeypatch):
    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url):
            return httpx.Response(
                200,
                json={
                    "events": [{
                        "eventAction": "registration",
                        "eventDate": "2020-01-01T00:00:00Z",
                    }],
                    "entities": [{"handle": "Registrar LLC", "roles": ["registrar"]}],
                    "status": ["active"],
                },
                request=httpx.Request("GET", url),
            )

    monkeypatch.setattr(
        "app.audit.infra_checker.httpx.AsyncClient",
        lambda **kwargs: FakeClient(),
    )
    result = await check_rdap("example.com")

    assert result["checked"] is True
    assert result["registrar"] == "Registrar LLC"
    assert result["domain_age_days"] > 0


def test_dns_rdata_decoding():
    cname_bytes = b"\x05local\x00"
    assert infra_checker._decode_rdata(infra_checker.TYPE_CNAME, cname_bytes) == "local"
    txt_bytes = b"\x06v=spf1\x04-all"
    assert infra_checker._decode_rdata(infra_checker.TYPE_TXT, txt_bytes) == "v=spf1-all"
