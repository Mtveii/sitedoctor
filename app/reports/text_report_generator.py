"""Text report generation."""
from typing import Any, Dict


def _fmt(value: Any, fallback: str = "N/A") -> str:
    return fallback if value is None else str(value)


class TextReportGenerator:
    @staticmethod
    def build_text(data: Dict[str, Any]) -> str:
        scores_data = data.get("scores", {}) or {}
        scores = scores_data.get("scores", {}) or {}
        labels = scores_data.get("section_labels") or {}
        http_data = data.get("http", {}) or {}
        seo_data = data.get("seo", {}) or {}
        perf_data = data.get("performance", {}) or {}
        vuln_data = data.get("vulnerabilities", {}) or {}
        quality = data.get("quality", {}) or {}
        tls = http_data.get("tls", {}) or {}
        redirects = http_data.get("redirect_analysis", {}) or {}
        availability = data.get("availability", {}) or {}

        lines = [
            "=== SiteDoctor Technical Audit Report ===",
            f"Site: {data.get('url', 'N/A')}",
            f"Overall score: {_fmt(scores_data.get('overall_score'))}/100",
            f"Coverage: {_fmt(scores_data.get('coverage_percent'), '0')}% "
            f"({_fmt(scores_data.get('confidence'))})",
            f"Crawl: {_fmt(data.get('pages_scanned'), '?')}/"
            f"{_fmt(data.get('pages_discovered'), '?')} pages scanned; "
            f"truncated={_fmt(data.get('crawl_truncated'))}",
            "",
            "--- Section Scores ---",
        ]
        default_labels = {
            "performance": "Performance",
            "seo": "SEO",
            "mobile": "Mobile",
            "security": "Security",
            "technical": "Technical",
            "design": "Design & A11y",
            "optimization": "Optimization",
        }
        lines.extend(
            f"{labels.get(key, default)}: {_fmt(scores.get(key))}/100"
            for key, default in default_labels.items()
        )
        if scores_data.get("disclaimer"):
            lines.extend(["", f"Note: {scores_data['disclaimer']}"])
        unscored = scores_data.get("unscored_sections") or []
        if unscored:
            lines.append(f"Not scored: {', '.join(str(item) for item in unscored)}")
        lines.extend(
            [
                "",
                "--- HTTP & TLS ---",
                f"Status: {_fmt(http_data.get('status_code'))}",
                f"Availability: {_fmt(availability.get('ok'))} "
                f"({_fmt(availability.get('reason'), 'не проверялось')}); "
                f"usable pages: {_fmt(availability.get('usable_pages'), '?')}",
                f"Source: live={_fmt(availability.get('ok'))}, "
                f"fallback={_fmt(availability.get('fallback_source'), 'none')}",
                f"Final URL: {_fmt(http_data.get('final_url'))}",
                f"HTTPS available: {_fmt(http_data.get('https_available'))}",
                f"Certificate valid: {_fmt(http_data.get('certificate_valid'))}",
                f"Certificate days remaining: {_fmt(http_data.get('certificate_days_remaining'))}",
                f"TLS protocol / cipher: {_fmt(tls.get('protocol'))} / {_fmt(tls.get('cipher'))}",
                f"Certificate chain: {_fmt(tls.get('chain_length'))} certs, "
                f"complete={_fmt(tls.get('chain_complete'))}, "
                f"self_signed={_fmt(tls.get('self_signed'))}",
                f"Hostname match / wildcard: {_fmt(tls.get('hostname_match'))} / "
                f"{_fmt(tls.get('wildcard'))}",
                f"Redirect hops: {_fmt(redirects.get('hop_count'))}, "
                f"http_to_https={_fmt(redirects.get('http_to_https'))}, "
                f"loop={_fmt(redirects.get('loop'))}",
                "",
                "--- SEO ---",
                f"Title ({_fmt(seo_data.get('title_length'), '0')} chars): "
                f"{seo_data.get('title') or 'N/A'}",
                f"Meta description ({_fmt(seo_data.get('meta_description_length'), '0')} chars): "
                f"{seo_data.get('meta_description') or 'N/A'}",
                f"H1 count: {_fmt(seo_data.get('h1_count'), '0')}",
                f"Canonical: {seo_data.get('canonical') or 'N/A'}",
                f"robots.txt present: {_fmt(seo_data.get('robots_txt_present'))}",
                f"sitemap.xml present: {_fmt(seo_data.get('sitemap_xml_present'))}",
                f"Images without alt: {_fmt(seo_data.get('images_without_alt'), '0')}",
            ]
        )
        fallback = data.get("fallback") or {}
        if fallback:
            lines.append("--- Alternative Sources ---")
            lines.append(
                f"Used: {_fmt(fallback.get('used'))}; "
                f"source: {_fmt(fallback.get('source'))}; "
                f"snapshot date: {_fmt(fallback.get('snapshot_date'))}"
            )
            for attempt in fallback.get("attempts") or []:
                if not isinstance(attempt, dict):
                    continue
                lines.append(
                    f"- {_fmt(attempt.get('source'))}: "
                    f"{'ok' if attempt.get('ok') else 'unavailable'} — "
                    f"{_fmt(attempt.get('detail'))}"
                )
        robots_data = seo_data.get("robots") or {}
        sitemap_data = seo_data.get("sitemap") or {}
        structured = seo_data.get("structured_data_details") or {}
        content = seo_data.get("content_analysis") or {}
        seo_details = []
        if robots_data.get("conflicts"):
            seo_details.append(f"robots.txt conflicts: {len(robots_data['conflicts'])}")
        if robots_data.get("sitemaps"):
            seo_details.append(f"robots.txt sitemaps: {len(robots_data['sitemaps'])}")
        if sitemap_data.get("urls"):
            seo_details.append(f"sitemap URLs: {len(sitemap_data['urls'])}")
        if sitemap_data.get("not_found"):
            seo_details.append(f"sitemap URLs not crawled: {len(sitemap_data['not_found'])}")
        if structured.get("issues"):
            seo_details.append(f"JSON-LD issues: {len(structured['issues'])}")
        hreflang = seo_data.get("hreflang") or {}
        canonical_analysis = seo_data.get("canonical_analysis") or {}
        if hreflang.get("issues"):
            seo_details.append(f"hreflang issues: {len(hreflang['issues'])}")
        if canonical_analysis.get("issues"):
            seo_details.append(
                f"canonical issues: {len(canonical_analysis['issues'])}"
            )
        if content.get("word_count") is not None:
            seo_details.append(f"content words: {content['word_count']}")
        if seo_data.get("broken_internal_links"):
            seo_details.append(
                f"broken internal links: {len(seo_data['broken_internal_links'])}"
            )
        if seo_details:
            lines.extend(["", "--- SEO Details ---"])
            lines.extend(f"- {item}" for item in seo_details)

        estimated = perf_data.get("estimated", {}) or {}
        resources = perf_data.get("resources", {}) or {}
        render = resources.get("render", {}) or {}
        images = resources.get("images", {}) or {}
        lines.extend([
            "",
            "--- Performance ---",
            (
                f"Score: {_fmt(perf_data.get('performance_score'))}/100 "
                f"(source={_fmt(perf_data.get('score_source'))}, "
                f"confidence={_fmt(perf_data.get('confidence'))})"
            ),
            (
                f"TTFB: {_fmt(perf_data.get('ttfb_ms'))} ms; "
                f"document bytes: {_fmt(perf_data.get('document_bytes'))}; "
                f"pages measured: {_fmt(perf_data.get('pages_measured'))}"
            ),
            (
                f"Compression applied: {_fmt(estimated.get('compression_applied'))}; "
                f"cache max-age: {_fmt(estimated.get('cache_max_age'))}; "
                f"immutable: {_fmt(estimated.get('immutable', estimated.get('cache_immutable')))}"
            ),
            (
                f"Blocking scripts/styles: {_fmt(render.get('blocking_script_count'))}/"
                f"{_fmt(render.get('blocking_stylesheet_count'))}; "
                f"preload/preconnect: {_fmt(render.get('preload_count'))}/"
                f"{_fmt(render.get('preconnect_count'))}"
            ),
            (
                f"Images: total={_fmt(images.get('total'))}, "
                f"modern={_fmt(images.get('modern_formats'))}, "
                f"lazy={_fmt(images.get('lazy'))}, "
                f"srcset={_fmt(images.get('srcset'))}"
            ),
        ])
        if perf_data.get("lcp") is not None or perf_data.get("fcp") is not None:
            lines.extend([
                "--- PageSpeed Lab vitals ---",
                f"FCP: {_fmt(perf_data.get('fcp'))} ms",
                f"LCP: {_fmt(perf_data.get('lcp'))} ms",
                f"TBT: {_fmt(perf_data.get('tbt'))} ms",
                f"CLS: {_fmt(perf_data.get('cls'))}",
                f"Speed Index: {_fmt(perf_data.get('speed_index'))} ms",
            ])

        vulns = vuln_data.get("vulnerabilities", []) or []
        findings = vuln_data.get("findings", []) or []
        warnings = vuln_data.get("warnings", []) or []
        if vulns or findings or warnings:
            lines.extend(["", "--- Security Findings ---"])
            for v in vulns:
                if isinstance(v, dict):
                    lines.append(
                        f"[{str(v.get('severity', 'critical')).upper()}] "
                        f"{v.get('title')}: {v.get('evidence')}"
                    )
                else:
                    lines.append(f"[CRITICAL] {v}")
            category_counts: dict[str, int] = {}
            for item in findings:
                if not isinstance(item, dict):
                    continue
                category = str(item.get("category", "other"))
                category_counts[category] = category_counts.get(category, 0) + 1
            if category_counts:
                lines.append(
                    "Categories: "
                    + ", ".join(f"{name}={count}" for name, count in sorted(category_counts.items()))
                )
            for item in findings:
                if not isinstance(item, dict):
                    lines.append(f"[WARNING] {item}")
                    continue
                severity = str(item.get("severity", "warning")).upper()
                category = str(item.get("category", "other"))
                lines.append(
                    f"[{severity}/{category}] {item.get('title')}: {item.get('evidence')}"
                )
                if item.get("note"):
                    lines.append(f"  note: {item['note']}")
            for w in warnings:
                lines.append(f"[WARNING] {w}")
        repo_exposure = vuln_data.get("repository_exposure") or {}
        if repo_exposure.get("note"):
            lines.append(f"Repository scan: {repo_exposure['note']}")

        environment = data.get("environment", {}) or {}
        if environment:
            lines.extend(["", "--- Environment & Configuration ---"])
            for name, info in (environment.get("banners") or {}).items():
                label = f"{name}: {info.get('product') or 'N/A'}"
                if info.get("version"):
                    label += f" {info['version']}"
                lines.append(label)
            stack = [str(item.get("name")) for item in (environment.get("stack") or []) if isinstance(item, dict)]
            if stack:
                lines.append(f"Stack: {', '.join(stack[:10])}")
            for item in (environment.get("debug_signals") or [])[:5]:
                lines.append(f"[DEBUG] {item.get('type')} (confidence={item.get('confidence')})")
            for item in (environment.get("eol") or [])[:5]:
                lines.append(f"[EOL] {item.get('component')} {item.get('version')} since {item.get('eol_date')}")
            lines.append("note: server env vars are not directly observable via HTTP")

        probe = data.get("config_probe") or {}
        for entry in (probe.get("exposed") or [])[:10]:
            lines.append(
                f"[EXPOSED] {entry.get('path')} (type={entry.get('type')}, values redacted)"
            )
        asset_scan = data.get("asset_scan") or {}
        for item in (asset_scan.get("findings") or [])[:10]:
            lines.append(f"[ASSET_SECRET] {item.get('type')} @ {item.get('source')}")

        a11y = data.get("a11y") or {}
        if a11y:
            lines.extend(["", "--- Accessibility & Rendering ---"])
            lines.append(
                f"Mode: {_fmt(a11y.get('mode'))}; confidence={_fmt(a11y.get('confidence'))}"
            )
            static_a11y = a11y.get("static") or {}
            for item in (static_a11y.get("findings") or [])[:10]:
                lines.append(f"[A11Y] {item.get('selector')}: {item.get('issue')}")
            mobile = a11y.get("mobile_static") or {}
            for item in (mobile.get("findings") or [])[:5]:
                lines.append(f"[MOBILE] {item.get('issue')}")
            browser = a11y.get("browser") or {}
            if browser.get("error"):
                lines.append(f"Browser check unavailable: {browser['error']}")
            elif browser:
                lines.append(
                    f"Browser: DOM nodes={_fmt(browser.get('dom_nodes'))}, "
                    f"JS errors={len(browser.get('js_errors') or [])}, "
                    f"findings={len(browser.get('findings') or [])}"
                )
                for item in (browser.get("findings") or [])[:10]:
                    lines.append(
                        f"[BROWSER/{item.get('source')}] "
                        f"{item.get('selector')}: {item.get('issue')}"
                    )
                for path in (browser.get("screenshots") or []):
                    lines.append(f"Screenshot: {path}")

        ai_summary = data.get("ai_summary")
        if ai_summary:
            lines.extend(["", "--- AI Summary ---", str(ai_summary)])

        content_metrics = quality.get("content_metrics") or {}
        if content_metrics:
            diversity = content_metrics.get("lexical_diversity") or {}
            language = content_metrics.get("language") or {}
            headings = content_metrics.get("headings") or {}
            cliches = content_metrics.get("cliches") or {}
            readability = content_metrics.get("readability") or {}
            lines.extend(["", "--- Content Metrics ---"])
            lines.append(
                f"Words: {_fmt(diversity.get('words'))}; "
                f"unique ratio: {_fmt(diversity.get('unique_ratio'))}"
            )
            lines.append(
                f"Language: {_fmt(language.get('dominant'))}; "
                f"mixed: {_fmt(language.get('mixed'))}"
            )
            lines.append(
                f"Headings: h1={_fmt(headings.get('h1_count'))}, "
                f"skips={len(headings.get('skips') or [])}"
            )
            lines.append(
                f"Clichés: en={_fmt(cliches.get('en'))}, ru={_fmt(cliches.get('ru'))}; "
                f"avg sentence: {_fmt(readability.get('avg_sentence_length'))}"
            )
            lines.append(content_metrics.get("disclaimer", ""))
            ai_slop = content_metrics.get("ai_slop") or {}
            if ai_slop:
                lines.append(
                    f"AI-slop score: {_fmt(ai_slop.get('score'))} "
                    f"({_fmt(ai_slop.get('label'))})"
                )

        signals_block = quality.get("content_signals") or {}
        signals = signals_block.get("signals") or []
        if signals or signals_block.get("disclaimer"):
            lines.extend(["", "--- Content Signals ---"])
            signal_labels = {
                "llm_artifact": "LLM artifact phrase",
                "placeholder_copy": "placeholder copy",
                "repeated_copy": "repeated text blocks",
                "generic_marketing_phrases": "generic marketing phrases",
                "ai_slop": "AI-slop patterns",
            }
            for item in signals[:10]:
                label = signal_labels.get(item.get("type"), "text signal")
                lines.append(f"- {label}: {_fmt(item.get('count'), '0')}")
                details = item.get("details")
                if isinstance(details, list) and details:
                    lines.append(f"  details: {'; '.join(str(part) for part in details)}")
            if signals_block.get("disclaimer"):
                lines.append(str(signals_block["disclaimer"]))

        if quality:
            design_findings = (quality.get("design", {}) or {}).get("findings", []) or []
            opt_findings = (quality.get("optimization", {}) or {}).get("findings", []) or []
            if design_findings or opt_findings:
                lines.extend(["", "--- Quality & Optimization Findings ---"])
                for item in design_findings + opt_findings:
                    lines.append(f"- {item}")

        return "\n".join(lines) + "\n"

    @staticmethod
    def write_text_report(data: dict, output_path: str) -> bool:
        try:
            content = TextReportGenerator.build_text(data)
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(content)
            return True
        except Exception:
            return False
