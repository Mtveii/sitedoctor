"""Scoring engine based on real audit results."""
from typing import Any, Dict

SCORING_WEIGHTS = {
    "performance": 0.25,
    "seo": 0.20,
    "mobile": 0.10,
    "security": 0.15,
    "technical": 0.10,
    "design": 0.10,
    "optimization": 0.10,
}

SECTION_LABELS = {
    "performance": "Performance (PageSpeed lab / estimate)",
    "seo": "SEO (on-page facts)",
    "mobile": "Mobile (viewport heuristic)",
    "security": "Security (HTTP/TLS headers)",
    "technical": "Technical (compression + cache)",
    "design": "HTML structure & a11y (not visual design)",
    "optimization": "Optimization (static HTML/CSS)",
}

SCORE_DISCLAIMER = (
    "The overall score is a weighted average of the sections that could be measured; "
    "it is not a rating of visual design, UX or real content quality. "
    "Unscored sections are excluded, not treated as zero."
)

SCORE_DISCLAIMER_RU = (
    "Общий балл — взвешенное среднее по тем разделам, которые удалось измерить; "
    "это не оценка визуального дизайна, UX или реального качества контента. "
    "Неоценённые разделы исключаются, а не считаются нулём."
)


class ScoringEngine:
    @staticmethod
    def calculate(overall: Dict[str, Any]) -> Dict[str, Any]:
        scores: Dict[str, Any] = {}
        performance = overall.get("performance", {})
        perf_score = performance.get("performance_score")
        scores["performance"] = (
            max(0, min(100, perf_score))
            if isinstance(perf_score, (int, float))
            else None
        )

        seo_result = overall.get("seo", {})
        scores["seo"] = ScoringEngine._seo_score(seo_result)

        http = overall.get("http", {})
        quality = overall.get("quality", {}) or {}
        scores["security"] = ScoringEngine._security_score(
            http,
            quality.get("data_leaks", {}),
            overall.get("vulnerabilities") or [],
        )

        mobile = overall.get("mobile", {})
        if mobile.get("page_retrieved") is True:
            viewport = mobile.get("viewport_content") or ""
            if not mobile.get("viewport_meta"):
                scores["mobile"] = 0
            elif "width=device-width" in viewport.lower():
                scores["mobile"] = 100
            else:
                scores["mobile"] = 50
        else:
            scores["mobile"] = None

        technical = overall.get("technical", {})
        tech_checks = [
            value for value in (
                technical.get("compression_present"),
                technical.get("cache_headers_present"),
            )
            if isinstance(value, bool)
        ]
        scores["technical"] = (
            round(sum(tech_checks) * 100 / len(tech_checks))
            if technical.get("page_retrieved") is True and tech_checks
            else None
        )
        scores["design"] = ScoringEngine._quality_score(
            quality.get("design", {})
        )
        scores["optimization"] = ScoringEngine._quality_score(
            quality.get("optimization", {})
        )

        availability = overall.get("availability") or {}
        force_no_overall = False
        if availability.get("ok") is False:
            force_no_overall = True
            fallback_source = availability.get("fallback_source")
            if not fallback_source:
                for key in ("performance", "seo", "mobile", "technical", "design", "optimization"):
                    scores[key] = None
            elif fallback_source == "wayback":
                scores["performance"] = None
                scores["technical"] = None

        available_weight = sum(
            weight for key, weight in SCORING_WEIGHTS.items()
            if scores.get(key) is not None
        )
        weighted_total = sum(
            scores[key] * weight
            for key, weight in SCORING_WEIGHTS.items()
            if scores.get(key) is not None
        )
        overall_score = (
            round(weighted_total / available_weight, 1)
            if available_weight and not force_no_overall
            else None
        )
        pages_scanned = overall.get("pages_scanned")
        pages_discovered = overall.get("pages_discovered")
        page_coverage_percent: int | None = None
        if (
            isinstance(pages_scanned, int)
            and isinstance(pages_discovered, int)
            and pages_discovered > 0
        ):
            page_coverage_percent = round(
                min(1.0, pages_scanned / pages_discovered) * 100
            )
        crawl_factor = (
            page_coverage_percent / 100 if page_coverage_percent is not None else 1.0
        )
        coverage_percent = round(available_weight * crawl_factor * 100)
        confidence = (
            "high" if coverage_percent >= 90
            else "medium" if coverage_percent >= 70
            else "low"
        )
        unscored_sections = [
            key for key in SCORING_WEIGHTS if scores.get(key) is None
        ]
        return {
            "scores": scores,
            "overall_score": overall_score,
            "weights": SCORING_WEIGHTS,
            "section_labels": SECTION_LABELS,
            "disclaimer": SCORE_DISCLAIMER,
            "disclaimer_ru": SCORE_DISCLAIMER_RU,
            "coverage_percent": coverage_percent,
            "performance_source": performance.get("score_source"),
            "performance_confidence": performance.get("confidence"),
            "page_coverage_percent": page_coverage_percent,
            "confidence": confidence,
            "unscored_sections": unscored_sections,
        }

    @staticmethod
    def _seo_score(seo: Dict[str, Any]) -> Any:
        if seo.get("page_retrieved") is not True:
            return None

        checks = []

        def add_check(weight: int, passed: bool) -> None:
            checks.append((weight, passed))

        title = seo.get("title")
        add_check(20, bool(title))
        if title:
            length = seo.get("title_length", len(title))
            add_check(10, 10 <= length <= 60)

        description = seo.get("meta_description")
        add_check(15, bool(description))
        if description:
            length = seo.get("meta_description_length", len(description))
            add_check(10, 50 <= length <= 160)

        h1_count = seo.get("h1_count")
        if isinstance(h1_count, int):
            add_check(15, h1_count == 1)

        add_check(10, bool(seo.get("language")))
        add_check(5, bool(seo.get("canonical")))
        add_check(5, bool(seo.get("structured_data")))
        add_check(5, bool(seo.get("open_graph")))

        broken = seo.get("broken_internal_links")
        if isinstance(broken, list):
            add_check(10, not broken)
        for key, weight in (
            ("robots", 5), ("sitemap", 5), ("structured_data_details", 5),
            ("hreflang", 5), ("content_analysis", 5),
        ):
            section = seo.get(key)
            if not isinstance(section, dict):
                continue
            issue_key = {
                "robots": "conflicts",
                "sitemap": "not_found",
                "structured_data_details": "issues",
                "hreflang": "issues",
                "content_analysis": "thin_content",
            }[key]
            if issue_key in section:
                value = section[issue_key]
                add_check(weight, not value)

        images_count = seo.get("images_count")
        if isinstance(images_count, int) and images_count > 0:
            missing_alt = seo.get("images_without_alt")
            if isinstance(missing_alt, int):
                add_check(5, missing_alt == 0)

        possible_points = sum(weight for weight, _ in checks)
        earned_points = sum(weight for weight, passed in checks if passed)
        return round(earned_points * 100 / possible_points) if possible_points else None

    @staticmethod
    def _security_score(
        http: Dict[str, Any],
        data_leak_scan: Dict[str, Any] | None = None,
        vulnerabilities: list | None = None,
    ) -> Any:
        if http.get("status_code") is None:
            return None

        checks = []
        confirmed_critical = any(
            isinstance(item, dict)
            and item.get("severity") in ("critical", "high")
            and item.get("confirmed") is True
            for item in (vulnerabilities or [])
        )
        checks.append((15, not confirmed_critical))
        https_available = http.get("https_available")
        if isinstance(https_available, bool):
            checks.append((30, https_available))

        certificate_valid = http.get("certificate_valid")
        if isinstance(certificate_valid, bool):
            checks.append((20, certificate_valid))

        days_remaining = http.get("certificate_days_remaining")
        if isinstance(days_remaining, int):
            checks.append((10, days_remaining >= 30))

        headers = {str(key).lower(): value for key, value in (http.get("headers") or {}).items()}
        header_checks = [
            ("content-security-policy", 10),
            ("x-frame-options", 10),
            ("x-content-type-options", 10),
            ("referrer-policy", 5),
            ("permissions-policy", 5),
        ]
        final_url = str(http.get("final_url", ""))
        if final_url.startswith("https://"):
            header_checks.append(("strict-transport-security", 10))
        checks.extend((weight, name in headers) for name, weight in header_checks)
        if (data_leak_scan or {}).get("scan_complete") is True:
            checks.append((20, not (data_leak_scan or {}).get("findings")))

        possible_points = sum(weight for weight, _ in checks)
        earned_points = sum(weight for weight, passed in checks if passed)
        return round(earned_points * 100 / possible_points) if possible_points else None

    @staticmethod
    def _quality_score(section: Dict[str, Any]) -> Any:
        score = section.get("score")
        return (
            max(0, min(100, score))
            if isinstance(score, (int, float))
            else None
        )
