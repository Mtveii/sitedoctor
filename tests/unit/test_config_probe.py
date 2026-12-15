import pytest

from app.audit.config_probe import parse_env_file, probe_config_files


def test_parse_env_file_does_not_return_values():
    parsed = parse_env_file(
        "# comment\nAPP_ENV=production\nAPP_DEBUG=true\nDB_PASSWORD=root\nSECRET_KEY=changeme\n"
    )

    assert parsed["keys"] == ["APP_ENV", "APP_DEBUG", "DB_PASSWORD", "SECRET_KEY"]
    assert "APP_DEBUG=true" not in repr(parsed)
    assert set(parsed["signals"]) >= {"debug_enabled", "default_password", "default_secret"}


@pytest.mark.asyncio
async def test_probe_reports_exposed_env_without_values():
    class FakeFetcher:
        def __init__(self):
            self.urls = []

        async def fetch(self, url):
            self.urls.append(url)
            if url == "https://example.org/.env":
                return type("Resource", (), {
                    "status_code": 200,
                    "content_length": 60,
                    "truncated": False,
                    "text": "APP_ENV=production\nSECRET_KEY=supersecretvalue1234567890",
                })()
            return type("Resource", (), {
                "status_code": 404, "content_length": 0, "truncated": False, "text": ""
            })()

    fetcher = FakeFetcher()
    result = await probe_config_files(
        "https://example.org/", fetcher, max_requests=5, delay=0
    )

    assert result["enabled"] is True
    assert len(result["exposed"]) == 1
    assert result["exposed"][0]["path"] == "/.env"
    assert result["exposed"][0]["type"] == "env"
    assert "supersecretvalue1234567890" not in repr(result)
    assert len(fetcher.urls) == 5
