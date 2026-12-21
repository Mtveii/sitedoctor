import asyncio

import httpx
import pytest
from bs4 import BeautifulSoup

from app.audit.page_quality_checker import PageQualityChecker
from app.audit.seo_checker import SEOChecker


def analyze(html, css=(), unscanned_stylesheets=0):
    soup = BeautifulSoup(html, "html.parser")
    return PageQualityChecker._analyze(
        soup,
        html,
        list(css),
        len(html.encode("utf-8")),
        scanned_stylesheets=len(css),
        unscanned_stylesheets=unscanned_stylesheets,
    )


def test_detects_placeholder_copy_and_redacts_secret_values():
    aws_token = "AKIAIOSFODNN7EXAMPLE"
    jwt_token = f"eyJ{'A' * 12}.{'B' * 12}.{'C' * 12}"
    html = (
        "<main><h1>Welcome</h1><p>Your company name here</p>"
        "<p>As an AI language model, here is a draft.</p>"
        f"<script>const access = '{aws_token}';"
        f"const session = '{jwt_token}';</script></main>"
    )
    result = analyze(html)

    assert {"type": "placeholder_copy", "count": 1} in result["content_signals"][
        "signals"
    ]
    leak_types = {finding["type"] for finding in result["data_leaks"]["findings"]}
    assert {"aws_access_key", "jwt_like_token"} <= leak_types
    assert aws_token not in repr(result)
    assert jwt_token not in repr(result)
    assert {"type": "llm_artifact", "count": 1} in result["content_signals"]["signals"]


def test_flags_motion_without_reduced_motion_but_not_absence_of_animation():
    html = "<main><h1>Welcome</h1></main>"
    animated = analyze(
        html,
        [
            ".hero { animation: pulse 2s infinite; } "
            "@keyframes pulse { from { opacity: 0; } }"
        ],
    )
    static = analyze(html)

    assert any(
        "prefers-reduced-motion" in item for item in animated["design"]["findings"]
    )
    assert animated["design"]["animation"]["declarations"] == 1
    assert any(
        "отсутствие само по себе" in item for item in static["design"]["findings"]
    )


def test_does_not_claim_full_motion_coverage_when_stylesheets_are_unscanned():
    result = analyze(
        "<main><h1>Welcome</h1></main>",
        [".hero { animation: pulse 2s infinite; }"],
        unscanned_stylesheets=1,
    )

    assert result["design"]["animation"]["reduced_motion_found"] is None
    assert not any(
        "prefers-reduced-motion" in item for item in result["design"]["findings"]
    )
    assert any("неполная" in item for item in result["design"]["findings"])


def test_honors_reduced_motion_and_flags_transition_all():
    result = analyze(
        "<main><h1>Welcome</h1></main>",
        [
            ".hero { transition: all 200ms; } "
            "@media (prefers-reduced-motion) { .hero { transition: none; } }"
        ],
    )

    assert result["design"]["animation"]["reduced_motion_found"] is True
    assert any("transition: all" in item for item in result["design"]["findings"])


def test_reports_accessibility_and_static_optimization_findings():
    html = (
        "<main><h1>Page</h1><h3>Skipped level</h3>"
        "<input type='email'><a href='/next'></a><button></button>"
        "<script src='/app.js'></script><img src='/photo.jpg'></main>"
    )
    result = analyze(html)

    assert result["design"]["score"] < 100
    assert result["optimization"]["metrics"]["blocking_scripts"] == 1
    assert result["optimization"]["metrics"]["images_without_dimensions"] == 1
    assert any("Поля формы" in item for item in result["design"]["findings"])
    assert any("width/height" in item for item in result["optimization"]["findings"])


def test_reports_concrete_design_errors():
    html = (
        "<html><body><main><h1>One</h1><h1>Two</h1>"
        "<div id='dup'></div><div id='dup'></div>"
        "<img src='/a.png'><img src='/b.png'></main></body></html>"
    )
    result = analyze(html)
    findings = " ".join(result["design"]["findings"])

    assert "Изображения без alt" in findings
    assert "Повторяющиеся id" in findings
    assert "атрибут lang" in findings
    assert "Количество H1" in findings


def test_marks_repeated_and_generic_marketing_copy_as_signals():
    paragraph = (
        "Unlock your potential with cutting-edge solutions and a seamless "
        "experience that will transform your business today."
    )
    html = (
        "<main><h1>Welcome</h1>"
        f"<p>{paragraph}</p><p>{paragraph}</p>"
        "<p>Innovative solutions help you unlock your potential.</p>"
        "</main>"
    )
    result = analyze(html)
    signal_types = {signal["type"] for signal in result["content_signals"]["signals"]}

    assert "repeated_copy" in signal_types
    assert "generic_marketing_phrases" in signal_types


@pytest.mark.asyncio
async def test_external_stylesheet_fetch_rejects_private_address():
    async with httpx.AsyncClient(follow_redirects=False) as client:
        result = await PageQualityChecker._fetch_stylesheet(
            client,
            asyncio.Semaphore(1),
            "http://127.0.0.1/private.css",
        )

    assert result == ("", False)


@pytest.mark.asyncio
async def test_seo_audit_includes_page_quality_results(monkeypatch, html_response):
    url = "https://public.example"
    body = (
        "<html lang='en'><head><title>Example site</title>"
        "<meta name='description' content='A useful site description'></head>"
        "<body><main><h1>Example</h1></main></body></html>"
    )
    page_response = html_response(url, body)
    aux_response = html_response(url, "auxiliary file")

    async def fake_fetch(target, **kwargs):
        if target.endswith(("/robots.txt", "/sitemap.xml")):
            return aux_response
        return page_response

    monkeypatch.setattr("app.audit.seo_checker.safe_fetch", fake_fetch)

    result = await SEOChecker().check(url)

    assert result["page_retrieved"] is True
    assert result["robots_txt_present"] is True
    assert result["sitemap_xml_present"] is True
    assert result["quality"]["design"]["score"] is not None
    assert result["quality"]["data_leaks"]["scan_complete"] is True
