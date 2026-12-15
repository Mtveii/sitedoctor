import pytest

from app.audit.asset_scan import scan_client_assets, scan_text


def test_scan_text_returns_pattern_types_only():
    findings = scan_text(
        "app.js",
        "const key = 'AKIAIOSFODNN7EXAMPLE';",
    )

    assert findings == [{"source": "app.js", "type": "aws_access_key"}]
    assert "AKIAIOSFODNN7EXAMPLE" not in repr(findings)


@pytest.mark.asyncio
async def test_asset_scan_reads_scripts_and_auxiliary_files():
    class FakeFetcher:
        async def fetch(self, url):
            body = (
                "const key='AKIAIOSFODNN7EXAMPLE';\n//# sourceMappingURL=bundle.js.map"
                if url.endswith("bundle.js")
                else "//# sourceMappingURL=bundle.js.map"
                if url.endswith(".map")
                else "User-agent: *"
            )
            return type("Resource", (), {
                "status_code": 200,
                "text": body,
                "truncated": False,
            })()

    page = type("Page", (), {
        "text": '<script src="/bundle.js"></script>',
        "final_url": "https://example.org/",
    })()
    result = await scan_client_assets(
        "https://example.org/", [page], FakeFetcher(), max_auxiliary=1
    )

    assert result["scripts_scanned"] == 1
    assert result["maps_scanned"] == 1
    assert result["auxiliary_scanned"] == 1
    assert any(item["type"] == "aws_access_key" for item in result["findings"])
    assert "AKIAIOSFODNN7EXAMPLE" not in repr(result)
