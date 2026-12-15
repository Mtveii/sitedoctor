from bs4 import BeautifulSoup

from app.audit.performance_metrics import analyze_resources, estimate_performance


def test_analyze_resources_collects_images_blocking_and_third_party():
    html = (
        "<html><head>"
        "<script src='/app.js'></script>"
        "<script src='https://www.google-analytics.com/analytics.js' defer></script>"
        "<link rel='stylesheet' href='/style.css'>"
        "<link rel='preload' href='/font.woff2' as='font'>"
        "<link rel='preconnect' href='https://cdn.example.com'>"
        "<link href='https://fonts.googleapis.com/css?family=Roboto' rel='stylesheet'>"
        "<style>@font-face{font-display:swap;font-family:Roboto}</style>"
        "</head><body>"
        "<img src='/a.webp' loading='lazy' srcset='/a.webp 1x' width='10' height='10'>"
        "<img src='/b.jpg'>"
        "</body></html>"
    )
    metrics = analyze_resources(BeautifulSoup(html, "html.parser"), "https://example.com/")

    assert metrics["images"]["modern_formats"] == 1
    assert metrics["images"]["lazy"] == 1
    assert metrics["images"]["without_dimensions"] == 1
    assert metrics["render"]["blocking_script_count"] == 1
    assert metrics["render"]["preload_count"] == 1
    assert metrics["fonts"]["font_display"] == ["swap"]
    assert metrics["fonts"]["google_fonts"] is True
    assert "www.google-analytics.com" in metrics["third_party"]["trackers"]


def test_estimate_performance_is_available_without_pagespeed():
    metrics = {
        "images": {"total": 2, "modern_formats": 1, "lazy": 1, "srcset": 0},
        "render": {
            "blocking_script_count": 0, "blocking_stylesheet_count": 0,
            "preload_count": 1, "preconnect_count": 1,
        },
        "resource_count": 8,
    }
    optimized = estimate_performance(
        metrics,
        {
            "content-encoding": "br",
            "cache-control": "max-age=31536000, immutable, stale-while-revalidate=60",
            "etag": "abc",
        },
        document_bytes=100_000,
        redirect_count=0,
        response_time_ms=200.0,
    )
    poor = estimate_performance(
        metrics,
        {},
        document_bytes=2_000_000,
        redirect_count=4,
        response_time_ms=3000.0,
    )

    assert optimized["score"] is not None and poor["score"] is not None
    assert optimized["score"] > poor["score"]
    assert optimized["compression_applied"] is True
    assert optimized["cache_max_age"] == "31536000"
    assert optimized["cache_immutable"] is True
    assert optimized["etag_present"] is True
    assert poor["compression_applied"] is False
