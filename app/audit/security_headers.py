"""Validation of security header values, not just their presence."""
from __future__ import annotations

import re
from typing import Any

MAX_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.IGNORECASE)

SEVERITY_MATRIX = {
    "csp_unsafe": "medium",
    "csp_no_default_src": "low",
    "csp_no_frame_ancestors": "low",
    "csp_wildcard_script": "medium",
    "csp_report_only": "low",
    "hsts_short_max_age": "high",
    "hsts_no_subdomains": "low",
    "hsts_no_preload": "low",
    "xfo_invalid": "medium",
    "xfo_csp_conflict": "low",
    "nosniff_missing": "low",
    "referrer_unsafe": "medium",
    "coop_missing": "low",
    "coep_missing": "low",
    "corp_missing": "low",
}


def _finding(
    kind: str,
    title: str,
    evidence: str,
    confidence: str = "high",
    confirmed: bool = False,
) -> dict[str, Any]:
    return {
        "severity": SEVERITY_MATRIX.get(kind, "low"),
        "kind": kind,
        "title": title,
        "evidence": evidence[:200],
        "confidence": confidence,
        "confirmed": confirmed,
    }


def parse_csp(value: str) -> dict[str, Any]:
    directives: dict[str, list[str]] = {}
    for part in value.split(";"):
        tokens = part.strip().split()
        if tokens:
            directives[tokens[0].lower()] = [token.lower() for token in tokens[1:]]
    return directives


def audit_security_headers(
    lower_headers: dict[str, str], https_response: bool
) -> dict[str, Any]:
    """Return observed header values plus findings with explicit severity."""
    findings: list[dict[str, Any]] = []

    def raw(name: str) -> str:
        return str(lower_headers.get(name, "")).strip()

    csp_raw = raw("content-security-policy")
    csp_report_only = raw("content-security-policy-report-only")
    csp = parse_csp(csp_raw) if csp_raw else {}
    script_src = csp.get("script-src", [])
    if any(token in script_src for token in ("'unsafe-inline'", "'unsafe-eval'")):
        findings.append(_finding(
            "csp_unsafe",
            "CSP разрешает unsafe-inline/unsafe-eval",
            f"script-src: {' '.join(script_src[:8])}",
            confirmed=True,
        ))
    if csp_raw and "default-src" not in csp:
        findings.append(_finding(
            "csp_no_default_src", "CSP без default-src", "default-src отсутствует"
        ))
    if csp_raw and "*" in script_src:
        findings.append(_finding(
            "csp_wildcard_script", "script-src содержит '*'", "script-src: *",
            confirmed=True,
        ))
    if csp_raw and "frame-ancestors" not in csp:
        findings.append(_finding(
            "csp_no_frame_ancestors", "CSP без frame-ancestors",
            "защита от встраивания не задана через CSP",
        ))
    if not csp_raw and csp_report_only:
        findings.append(_finding(
            "csp_report_only", "CSP только в режиме Report-Only",
            "content-security-policy-report-only без enforcement",
        ))

    hsts_raw = raw("strict-transport-security")
    hsts: dict[str, Any] = {"present": bool(hsts_raw)}
    if hsts_raw:
        match = MAX_AGE_RE.search(hsts_raw)
        max_age = int(match.group(1)) if match else None
        hsts["max_age"] = max_age
        hsts["include_subdomains"] = "includesubdomains" in hsts_raw.lower()
        hsts["preload"] = "preload" in hsts_raw.lower()
        if max_age is not None and max_age < 31536000:
            findings.append(_finding(
                "hsts_short_max_age", "HSTS max-age меньше года",
                f"max-age={max_age}",
            ))
        if not hsts["include_subdomains"]:
            findings.append(_finding(
                "hsts_no_subdomains", "HSTS без includeSubDomains", hsts_raw[:120]
            ))
        if not hsts["preload"]:
            findings.append(_finding(
                "hsts_no_preload", "HSTS без preload", hsts_raw[:120]
            ))
    else:
        hsts["max_age"] = None
        hsts["include_subdomains"] = False
        hsts["preload"] = False
    if hsts_raw and not https_response:
        findings.append(_finding(
            "hsts_short_max_age", "HSTS установлен на HTTP-ответе",
            "HSTS имеет смысл только по HTTPS",
        ))

    xfo = raw("x-frame-options")
    xfo_valid = xfo.upper() in {"DENY", "SAMEORIGIN"} if xfo else None
    if xfo and not xfo_valid:
        findings.append(_finding(
            "xfo_invalid", "Некорректное значение X-Frame-Options", xfo[:120]
        ))
    if xfo and "frame-ancestors" in csp:
        findings.append(_finding(
            "xfo_csp_conflict", "X-Frame-Options и CSP frame-ancestors одновременно",
            f"x-frame-options={xfo}; frame-ancestors={' '.join(csp['frame-ancestors'][:5])}",
        ))

    nosniff = "nosniff" in raw("x-content-type-options").lower()
    if raw("x-content-type-options") and not nosniff:
        findings.append(_finding(
            "nosniff_missing", "X-Content-Type-Options без nosniff",
            raw("x-content-type-options")[:120],
        ))

    referrer = raw("referrer-policy")
    unsafe_referrer = {
        "unsafe-url", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin"
    }
    referrer_value = referrer.lower().split(",")[0].strip()
    if referrer_value in unsafe_referrer:
        findings.append(_finding(
            "referrer_unsafe", "Referrer-Policy раскрывает URL",
            f"referrer-policy={referrer_value}",
        ))

    return {
        "csp": {"present": bool(csp_raw), "report_only": bool(csp_report_only),
                "directives": csp},
        "hsts": hsts,
        "x_frame_options": {"raw": xfo or None, "valid": xfo_valid},
        "x_content_type_options": {"nosniff": nosniff},
        "referrer_policy": referrer or None,
        "permissions_policy": raw("permissions-policy")[:500] or None,
        "cross_origin_opener_policy": raw("cross-origin-opener-policy") or None,
        "cross_origin_embedder_policy": raw("cross-origin-embedder-policy") or None,
        "cross_origin_resource_policy": raw("cross-origin-resource-policy") or None,
        "expect_ct": raw("expect-ct") or None,
        "findings": findings,
    }


def confirmed_vulnerabilities(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Only directly observed, high-confidence findings become vulnerabilities."""
    return [
        item for item in findings
        if item.get("confirmed") is True
        and item.get("confidence") == "high"
        and item.get("severity") in {"critical", "high"}
    ]
