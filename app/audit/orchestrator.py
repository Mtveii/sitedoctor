"""Audit orchestrator that runs all checks and aggregates results."""
from typing import Dict, Any
import asyncio
from app.audit.url_validator import URLValidator
from app.audit.http_checker import HTTPChecker
from app.audit.seo_checker import SEOChecker
from app.audit.performance_checker import PerformanceChecker
from app.audit.mobile_checker import MobileChecker
from app.audit.technical_checker import TechnicalChecker
from app.audit.vulnerability_monitor import VulnerabilityMonitor
from app.audit.scoring import ScoringEngine
from app.ai.summarizer import AISummarizer


class AuditOrchestrator:
    def __init__(self):
        self.http_checker = HTTPChecker()
        self.seo_checker = SEOChecker()
        self.perf_checker = PerformanceChecker()
        self.mobile_checker = MobileChecker()
        self.technical_checker = TechnicalChecker()

    async def run(self, url: str, user_id: int, progress=None) -> Dict[str, Any]:
        validated_url = URLValidator.validate(url)

        async def notify(stage: str):
            if progress is not None:
                try:
                    await progress(stage)
                except Exception:
                    pass

        await notify("🌐 Загружаю страницу и проверяю HTTP/TLS...")
        http_result = await self.http_checker.check(validated_url)
        prefetched = http_result.pop("_fetched_page", None)

        await notify("🔎 Проверяю SEO, производительность, мобильную версию и технические параметры...")
        (
            seo_result,
            perf_result,
            mobile_result,
            technical_result,
        ) = await asyncio.gather(
            self.seo_checker.check(validated_url, prefetched=prefetched),
            self.perf_checker.check(validated_url, prefetched=prefetched),
            self.mobile_checker.check(validated_url, prefetched=prefetched),
            self.technical_checker.check(validated_url, prefetched=prefetched),
        )
        quality_result = seo_result.pop("quality", None)

        await notify("🛡 Анализирую заголовки и признаки утечки...")
        vuln_result = VulnerabilityMonitor.check(validated_url, http_result)

        await notify("📊 Считаю итоговый балл...")
        results = {
            "url": validated_url,
            "user_id": user_id,
            "http": http_result,
            "seo": seo_result,
            "performance": perf_result,
            "mobile": mobile_result,
            "technical": technical_result,
            "vulnerabilities": vuln_result,
            "quality": quality_result,
        }
        scores = ScoringEngine.calculate(results)
        results["scores"] = scores

        ai_summary = await AISummarizer.summarize(results)
        if ai_summary:
            results["ai_summary"] = ai_summary

        return results
