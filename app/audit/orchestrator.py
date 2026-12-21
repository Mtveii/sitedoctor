"""Audit orchestrator that collects pages, analyses them and scores the result."""
from __future__ import annotations

import asyncio
from typing import Any
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from app.ai.summarizer import AISummarizer
from app.audit.a11y_checker import analyze_static_a11y, analyze_static_mobile
from app.audit.asset_scan import scan_client_assets
from app.audit.browser_checker import audit_with_browser
from app.audit.config_probe import probe_config_files
from app.audit.crawler import Crawler, find_broken_internal_links
from app.audit.env_fingerprint import analyze_environment
from app.audit.exposure_scan import scan_repository_exposure
from app.audit.fallback_sources import collect_fallbacks
from app.audit.fetcher import Fetcher
from app.audit.http_checker import HTTPChecker
from app.audit.infra_checker import check_dns, check_rdap
from app.audit.mobile_checker import MobileChecker
from app.audit.page_utils import select_root_page
from app.audit.performance_checker import PerformanceChecker
from app.audit.port_checker import check_reachability
from app.audit.scoring import ScoringEngine
from app.audit.security_headers import confirmed_vulnerabilities
from app.audit.seo_checker import SEOChecker
from app.audit.technical_checker import TechnicalChecker
from app.audit.url_validator import URLValidator
from app.audit.vulnerability_monitor import VulnerabilityMonitor
from app.core.config import AuditConfig
from app.core.schema import SCHEMA_VERSION


class AuditOrchestrator:
    def __init__(self, audit_config: AuditConfig | None = None) -> None:
        self.config = audit_config or AuditConfig()
        self.http_checker = HTTPChecker(timeout=self.config.timeout_seconds)
        self.seo_checker = SEOChecker(
            timeout=self.config.timeout_seconds,
            max_content_bytes=self.config.max_content_length,
        )
        self.perf_checker = PerformanceChecker()
        self.mobile_checker = MobileChecker()
        self.technical_checker = TechnicalChecker()

    async def run(self, url: str, user_id: int, progress=None) -> dict[str, Any]:
        validated_url = URLValidator.validate(url)

        async def notify(stage: str) -> None:
            if progress is not None:
                try:
                    await progress(stage)
                except Exception:
                    pass

        def checkpoint() -> None:
            task = asyncio.current_task()
            if task is not None and task.cancelled():
                raise asyncio.CancelledError()

        await notify("🌐 Готовлю обход сайта...")
        checkpoint()
        async with Fetcher(
            timeout=self.config.timeout_seconds,
            max_content_length=self.config.max_content_length,
            max_redirects=10,
            concurrency=self.config.max_concurrency,
        ) as fetcher:
            crawler = Crawler(
                fetcher,
                max_pages=self.config.max_pages,
                max_depth=self.config.max_depth,
                respect_robots=True,
                timeout_seconds=self.config.timeout_seconds,
            )
            crawl = await crawler.crawl(validated_url, progress=notify)
            checkpoint()
            pages = [*crawl.pages, *crawl.failed]
            root_page = select_root_page(pages, None)

            await notify("🌐 Проверяю HTTP/TLS...")
            http_result = await self.http_checker.check(
                validated_url, prefetched=root_page, fetcher=fetcher
            )

            fallback = None
            fallback_page = None
            live_html_available = any(
                getattr(page, "usable_html", False) for page in pages
            )
            if not live_html_available:
                await notify("🗄 Ищу альтернативные источники данных...")
                fallback = await collect_fallbacks(
                    validated_url,
                    fetcher,
                    urlparse(validated_url).hostname or "",
                )
                fallback_page = fallback["page"]

            await notify("🔎 Анализирую страницы: SEO, производительность, мобильность...")
            semaphore = asyncio.Semaphore(self.config.max_concurrency)

            async def limited(check):
                async with semaphore:
                    return await check()

            (
                seo_result,
                perf_result,
                mobile_result,
                technical_result,
            ) = await asyncio.gather(
                limited(lambda: self.seo_checker.check(
                    validated_url, prefetched=fallback_page, pages=pages, fetcher=fetcher
                )),
                limited(lambda: self.perf_checker.check(
                    validated_url, prefetched=fallback_page, pages=pages,
                    http_result=http_result
                )),
                limited(lambda: self.mobile_checker.check(
                    validated_url, prefetched=fallback_page, pages=pages
                )),
                limited(lambda: self.technical_checker.check(
                    validated_url, prefetched=fallback_page, pages=pages
                )),
            )

            env_result = analyze_environment(
                http_result.get("headers", {}),
                pages,
                http_result.get("tls"),
                http_result.get("set_cookies"),
            )
            config_probe_result = None
            asset_scan_result = None
            if self.config.deep_probe_enabled:
                await notify("🔍 Проверяю открытые конфиги и клиентские ассеты...")
                config_probe_result = await probe_config_files(validated_url, fetcher)
                asset_scan_result = await scan_client_assets(
                    validated_url, pages, fetcher
                )

        quality_result = seo_result.pop("quality", None)
        checkpoint()

        await notify("♿ Проверяю доступность и адаптивность...")
        root_soup = (
            BeautifulSoup(root_page.text or "", "html.parser")
            if root_page is not None else None
        )
        static_a11y = (
            analyze_static_a11y(root_soup)
            if root_soup is not None
            else {"findings": [], "confidence": "low", "note": "нет HTML для разбора"}
        )
        static_mobile = (
            analyze_static_mobile(root_soup)
            if root_soup is not None
            else {"findings": [], "confidence": "low"}
        )
        a11y: dict[str, Any] = {
            "static": static_a11y,
            "mobile_static": static_mobile,
            "browser": None,
            "mode": "static-only",
            "confidence": "low",
        }
        if self.config.browser_audit_enabled:
            browser_result = await audit_with_browser(
                validated_url,
                timeout_seconds=self.config.browser_timeout_seconds,
                screenshots=self.config.screenshots_enabled,
            )
            a11y["browser"] = browser_result
            if browser_result.get("error") is None:
                a11y["mode"] = "browser"
                a11y["confidence"] = "high"
            else:
                a11y["note"] = browser_result["error"]

        await notify("🛡 Анализирую заголовки и признаки утечки...")
        vuln_result = VulnerabilityMonitor.check(
            validated_url, http_result, pages=pages
        )
        repo_exposure = scan_repository_exposure(pages)
        vuln_result["repository_exposure"] = repo_exposure
        vuln_result["findings"].extend(repo_exposure["findings"])
        for item in env_result["findings"]:
            item.setdefault("category", "environment")
        vuln_result["findings"].extend(env_result["findings"])
        for item in (quality_result or {}).get("optimization", {}).get("findings", []) or []:
            vuln_result["findings"].append({
                "category": "optimization",
                "severity": "low",
                "title": f"Оптимизация: {item}",
                "evidence": "статический анализ HTML/CSS; не влияет на балл безопасности",
                "confidence": "medium",
                "confirmed": False,
            })
        if config_probe_result is not None:
            for entry in config_probe_result["exposed"]:
                severity = (
                    "critical" if entry["type"] in ("env", "debug_endpoint")
                    else "high"
                )
                vuln_result["findings"].append({
                    "category": "config_exposure",
                    "severity": severity,
                    "title": f"Открытый конфиг/ендпоинт: {entry['path']}",
                    "evidence": f"type={entry['type']}; значения не выводятся",
                    "confidence": "high",
                    "confirmed": True,
                })
        if asset_scan_result is not None:
            for item in asset_scan_result["findings"]:
                vuln_result["findings"].append({
                    "category": "asset_secret",
                    "severity": "high",
                    "title": f"Секретоподобный шаблон в ассете: {item['type']}",
                    "evidence": f"source={item['source']}; значение скрыто",
                    "confidence": "medium",
                })
        vuln_result["vulnerabilities"] = (
            confirmed_vulnerabilities(vuln_result["findings"])
            if http_result.get("status_code") is not None
            else []
        )
        if vuln_result["findings"] and vuln_result["status"] == "ok":
            vuln_result["status"] = "warning"
        host = urlparse(validated_url).hostname or ""
        if self.config.port_check_opt_in and host:
            vuln_result["port_checks"] = await check_reachability(host)

        await notify("🌐 Собираю DNS/RDAP-сигналы...")
        dns_result = await check_dns(host) if host else {"resolves": False}
        rdap_result = (
            await check_rdap(host) if host and self.config.rdap_enabled else None
        )

        await notify("📊 Считаю итоговый балл...")
        checkpoint()
        results: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "url": validated_url,
            "user_id": user_id,
            "http": http_result,
            "seo": seo_result,
            "performance": perf_result,
            "mobile": mobile_result,
            "technical": technical_result,
            "vulnerabilities": vuln_result,
            "quality": quality_result,
            "a11y": a11y,
            "environment": env_result,
            "config_probe": config_probe_result,
            "asset_scan": asset_scan_result,
            "dns": dns_result,
            "rdap": rdap_result,
            "pages_scanned": len(crawl.pages),
            "pages_failed": len(crawl.failed),
            "pages_discovered": crawl.pages_discovered,
            "crawl_truncated": crawl.truncated,
            "skipped_reason": crawl.skipped_reason,
            "skipped": crawl.skipped[:20],
            "robots_respected": crawl.robots_respected,
            "internal_links_found": crawl.internal_links_found,
            "external_links_found": crawl.external_links_found,
            "resources_found": crawl.resources_found,
            "broken_internal_links": find_broken_internal_links(pages),
            "pages": [page.summary() for page in pages],
        }
        status_code = http_result.get("status_code")
        live_usable = sum(
            1 for page in crawl.pages if getattr(page, "usable_html", False)
        )
        fallback_info = None
        if fallback is not None:
            fallback_info = {key: value for key, value in fallback.items() if key != "page"}
            fallback_info["used"] = fallback_page is not None
        usable_pages = live_usable + (1 if fallback_page is not None else 0)
        if status_code is None:
            reason = "нет ответа от сервера"
        elif status_code >= 500:
            reason = f"ошибка сервера (HTTP {status_code})"
        elif status_code >= 400:
            reason = f"ошибка запроса (HTTP {status_code})"
        elif live_usable == 0:
            reason = "нет пригодного HTML для анализа"
        else:
            reason = "нормальный ответ"
        if fallback_info is not None:
            results["fallback"] = fallback_info
            if fallback_info["used"]:
                reason += f"; страница из источника «{fallback_info['source']}»"
            else:
                reason += "; альтернативные источники страницы не дали"
        results["availability"] = {
            "status_code": status_code,
            "ok": status_code is not None and 200 <= status_code < 300 and live_usable > 0,
            "usable_pages": live_usable,
            "analyzed_pages": usable_pages,
            "reason": reason,
            "final_url": http_result.get("final_url"),
            "fallback_source": (fallback_info or {}).get("source"),
        }
        scores = ScoringEngine.calculate(results)
        if scores["scores"].get("performance") is None:
            perf_result["performance_score"] = None
            perf_result["estimated"] = {}
            perf_result["score_source"] = "unavailable"
        results["scores"] = scores

        ai_summary = await AISummarizer.summarize(results)
        if ai_summary:
            results["ai_summary"] = ai_summary

        return results
