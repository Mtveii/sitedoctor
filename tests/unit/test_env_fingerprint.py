from app.audit.env_fingerprint import (
    analyze_environment,
    parse_banner,
)


def test_parse_banner_extracts_product_and_version():
    assert parse_banner("nginx/1.18.0 (Ubuntu)") == {
        "product": "nginx",
        "version": "1.18.0",
        "raw": "nginx/1.18.0 (Ubuntu)",
    }
    assert parse_banner("cloudflare")["version"] is None


def test_environment_detects_stack_debug_and_eol():
    page = type("Page", (), {
        "text": (
            "<html><script src='/wp-content/plugins/x.js'></script>"
            "You're seeing this error because you have DEBUG = True</html>"
        ),
        "headers": {},
    })()
    result = analyze_environment(
        {"server": "Apache/2.2.15", "x-powered-by": "PHP/7.4.3"},
        [page],
        {"weak_protocol": True, "protocol": "TLSv1"},
        ["laravel_session=abc; Secure"],
    )

    assert result["banners"]["server"]["version"] == "2.2.15"
    assert any(item["name"] == "WordPress" for item in result["stack"])
    assert any(item["type"] == "django_debug_page" for item in result["debug_signals"])
    assert any(item["component"] == "php" for item in result["eol"])
    assert any("TLS" in item["signal"] for item in result["deprecated"])
    assert all(item.get("confidence") for item in result["findings"])


def test_environment_without_signals_is_empty():
    result = analyze_environment({}, [], {}, [])
    assert result["banners"] == {}
    assert result["debug_signals"] == []
    assert result["findings"] == []
