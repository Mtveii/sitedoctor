"""JSON/Markdown exports for CI and human readers (values already redacted)."""
from __future__ import annotations

import json
from typing import Any

JSON_FIELDS = (
    "schema_version", "url", "scores", "pages_scanned", "pages_failed",
    "pages_discovered", "crawl_truncated", "skipped_reason",
    "broken_internal_links", "dns", "rdap",
)


def build_json(data: dict[str, Any], fixes: list[dict[str, Any]] | None = None) -> str:
    payload = {key: data.get(key) for key in JSON_FIELDS}
    http = data.get("http") or {}
    payload["http"] = {
        key: http.get(key)
        for key in ("status_code", "final_url", "https_available",
                    "response_time_ms", "redirect_analysis")
    }
    seo = data.get("seo") or {}
    payload["seo"] = {
        key: seo.get(key)
        for key in ("title", "h1_count", "canonical", "robots_txt_present",
                    "sitemap_xml_present", "structured_data",
                    "broken_internal_links")
    }
    performance = data.get("performance") or {}
    payload["performance"] = {
        key: performance.get(key)
        for key in ("performance_score", "score_source", "confidence",
                    "ttfb_ms", "document_bytes")
    }
    vulnerabilities = data.get("vulnerabilities") or {}
    payload["vulnerabilities"] = {
        "status": vulnerabilities.get("status"),
        "findings": vulnerabilities.get("findings") or [],
    }
    payload["fixes"] = fixes or []
    return json.dumps(payload, ensure_ascii=False, indent=2, default=str) + "\n"


def build_markdown(data: dict[str, Any], fixes: list[dict[str, Any]] | None = None) -> str:
    scores = data.get("scores") or {}
    sections = scores.get("scores") or {}
    lines = [
        f"# SiteDoctor — {data.get('url', 'N/A')}",
        "",
        (
            f"**Overall:** {scores.get('overall_score', 'N/A')}/100 "
            f"(coverage {scores.get('coverage_percent', 'N/A')}%)"
        ),
        "",
        "| Section | Score |",
        "|---|---:|",
    ]
    for name, value in sections.items():
        lines.append(f"| {name} | {value if value is not None else 'n/a'} |")
    lines.extend([
        "",
        (
            f"Pages scanned: {data.get('pages_scanned', 'N/A')} "
            f"(failed {data.get('pages_failed', 'N/A')}, "
            f"truncated={data.get('crawl_truncated', 'N/A')})"
        ),
        "",
        "## Top fixes",
        "",
    ])
    for fix in (fixes or [])[:10]:
        lines.append(
            f"- **{fix.get('priority')}** {fix.get('title')} — {fix.get('action')} "
            f"(~+{fix.get('estimated_score_gain')})"
        )
    return "\n".join(lines) + "\n"
