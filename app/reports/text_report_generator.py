"""Text report generation."""
from typing import Any, Dict


class TextReportGenerator:
    @staticmethod
    def build_text(data: Dict[str, Any]) -> str:
        scores_data = data.get("scores", {}) or {}
        scores = scores_data.get("scores", {}) or {}
        http_data = data.get("http", {}) or {}
        seo_data = data.get("seo", {}) or {}
        perf_data = data.get("performance", {}) or {}
        vuln_data = data.get("vulnerabilities", {}) or {}
        quality = data.get("quality", {}) or {}
        tls = http_data.get("tls", {}) or {}
        redirects = http_data.get("redirect_analysis", {}) or {}

        lines = [
            "=== SiteDoctor Technical Audit Report ===",
            f"Site: {data.get('url', 'N/A')}",
            f"Overall score: {scores_data.get('overall_score', 'N/A')}/100",
            f"Coverage: {scores_data.get('coverage_percent', 0)}% ({scores_data.get('confidence', 'N/A')})",
            "",
            "--- Section Scores ---",
            f"Performance: {scores.get('performance', 'N/A')}/100",
            f"SEO: {scores.get('seo', 'N/A')}/100",
            f"Mobile: {scores.get('mobile', 'N/A')}/100",
            f"Security: {scores.get('security', 'N/A')}/100",
            f"Technical: {scores.get('technical', 'N/A')}/100",
            f"Design & A11y: {scores.get('design', 'N/A')}/100",
            f"Optimization: {scores.get('optimization', 'N/A')}/100",
            "",
            "--- HTTP & TLS ---",
            f"Status: {http_data.get('status_code', 'N/A')}",
            f"Final URL: {http_data.get('final_url', 'N/A')}",
            f"HTTPS available: {http_data.get('https_available', 'N/A')}",
            f"Certificate valid: {http_data.get('certificate_valid', 'N/A')}",
            f"Certificate days remaining: {http_data.get('certificate_days_remaining', 'N/A')}",
            f"TLS protocol / cipher: {tls.get('protocol', 'N/A')} / {tls.get('cipher', 'N/A')}",
            f"Certificate chain: {tls.get('chain_length', 'N/A')} certs, complete={tls.get('chain_complete', 'N/A')}, self_signed={tls.get('self_signed', 'N/A')}",
            f"Hostname match / wildcard: {tls.get('hostname_match', 'N/A')} / {tls.get('wildcard', 'N/A')}",
            f"Redirect hops: {redirects.get('hop_count', 'N/A')}, http_to_https={redirects.get('http_to_https', 'N/A')}, loop={redirects.get('loop', 'N/A')}",
            "",
            "--- SEO ---",
            f"Title ({seo_data.get('title_length', 0)} chars): {seo_data.get('title') or 'N/A'}",
            f"Meta description ({seo_data.get('meta_description_length', 0)} chars): {seo_data.get('meta_description') or 'N/A'}",
            f"H1 count: {seo_data.get('h1_count', 0)}",
            f"Canonical: {seo_data.get('canonical') or 'N/A'}",
            f"robots.txt present: {seo_data.get('robots_txt_present', 'N/A')}",
            f"sitemap.xml present: {seo_data.get('sitemap_xml_present', 'N/A')}",
            f"Images without alt: {seo_data.get('images_without_alt', 0)}",
        ]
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
                f"Score: {perf_data.get('performance_score', 'N/A')}/100 "
                f"(source={perf_data.get('score_source', 'N/A')}, "
                f"confidence={perf_data.get('confidence', 'N/A')})"
            ),
            (
                f"TTFB: {perf_data.get('ttfb_ms', 'N/A')} ms; "
                f"document bytes: {perf_data.get('document_bytes', 'N/A')}; "
                f"pages measured: {perf_data.get('pages_measured', 'N/A')}"
            ),
            (
                f"Compression applied: {estimated.get('compression_applied', 'N/A')}; "
                f"cache max-age: {estimated.get('cache_max_age', 'N/A')}; "
                f"immutable: {estimated.get('immutable', estimated.get('cache_immutable', 'N/A'))}"
            ),
            (
                f"Blocking scripts/styles: {render.get('blocking_script_count', 'N/A')}/"
                f"{render.get('blocking_stylesheet_count', 'N/A')}; "
                f"preload/preconnect: {render.get('preload_count', 'N/A')}/"
                f"{render.get('preconnect_count', 'N/A')}"
            ),
            (
                f"Images: total={images.get('total', 'N/A')}, "
                f"modern={images.get('modern_formats', 'N/A')}, "
                f"lazy={images.get('lazy', 'N/A')}, "
                f"srcset={images.get('srcset', 'N/A')}"
            ),
        ])
        if perf_data.get("lcp") is not None or perf_data.get("fcp") is not None:
            lines.extend([
                "--- PageSpeed Lab vitals ---",
                f"FCP: {perf_data.get('fcp', 'N/A')} ms",
                f"LCP: {perf_data.get('lcp', 'N/A')} ms",
                f"TBT: {perf_data.get('tbt', 'N/A')} ms",
                f"CLS: {perf_data.get('cls', 'N/A')}",
                f"Speed Index: {perf_data.get('speed_index', 'N/A')} ms",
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
            for item in findings:
                severity = str(item.get("severity", "warning")).upper()
                lines.append(f"[{severity}] {item.get('title')}: {item.get('evidence')}")
            for w in warnings:
                lines.append(f"[WARNING] {w}")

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
                f"Mode: {a11y.get('mode', 'N/A')}; confidence={a11y.get('confidence', 'N/A')}"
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
                    f"Browser: DOM nodes={browser.get('dom_nodes', 'N/A')}, "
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
                f"Words: {diversity.get('words', 'N/A')}; "
                f"unique ratio: {diversity.get('unique_ratio', 'N/A')}"
            )
            lines.append(
                f"Language: {language.get('dominant', 'N/A')}; "
                f"mixed: {language.get('mixed', 'N/A')}"
            )
            lines.append(
                f"Headings: h1={headings.get('h1_count', 'N/A')}, "
                f"skips={len(headings.get('skips') or [])}"
            )
            lines.append(
                f"Clichés: en={cliches.get('en', 'N/A')}, ru={cliches.get('ru', 'N/A')}; "
                f"avg sentence: {readability.get('avg_sentence_length', 'N/A')}"
            )
            lines.append(content_metrics.get("disclaimer", ""))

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
