"""Optional AI summary generator using configured LLM provider."""
import json
import logging
from typing import Any, Dict, Optional

import httpx

from app.core.config import LLMConfig

logger = logging.getLogger(__name__)


class AISummarizer:
    """Generates a concise 3-step fix summary when an LLM API key is configured."""

    @staticmethod
    async def summarize(audit_result: Dict[str, Any], config: Optional[LLMConfig] = None) -> Optional[str]:
        cfg = config or LLMConfig()
        provider = (cfg.provider or "openai").lower()

        api_key = cfg.api_key
        base_url = cfg.base_url.rstrip("/")
        model = cfg.model

        if provider == "groq" and cfg.groq_api_key:
            api_key = cfg.groq_api_key
            if base_url == "https://api.openai.com/v1":
                base_url = "https://api.groq.com/openai/v1"
        elif provider == "cosmo" and cfg.cosmo_api_key:
            api_key = cfg.cosmo_api_key
            base_url = cfg.cosmo_api_url.rstrip("/")
        elif provider == "gemini" and cfg.gemini_api_key:
            return await AISummarizer._summarize_gemini(audit_result, cfg.gemini_api_key, model)

        if not api_key:
            return None

        prompt = AISummarizer._build_prompt(audit_result)
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.post(
                    f"{base_url}/chat/completions",
                    headers={
                        "Authorization": f"Bearer {api_key}",
                        "Content-Type": "application/json",
                    },
                    json={
                        "model": model,
                        "messages": [
                            {
                                "role": "system",
                                "content": "Ты технический веб-аудитор. Дай ровно 3 коротких приоритетных шага на русском языке, что исправить на сайте по результатам аудита. Без воды.",
                            },
                            {"role": "user", "content": prompt},
                        ],
                        "max_tokens": 300,
                        "temperature": 0.3,
                    },
                )
                resp.raise_for_status()
                data = resp.json()
                choices = data.get("choices") or []
                if choices:
                    content = (choices[0].get("message") or {}).get("content", "").strip()
                    return content or None
        except Exception as e:
            logger.warning("AI summary unavailable: %s", e)
        return None

    @staticmethod
    async def _summarize_gemini(audit_result: Dict[str, Any], api_key: str, model: str) -> Optional[str]:
        gemini_model = model if "gemini" in model.lower() else "gemini-2.0-flash"
        prompt = (
            "Ты технический веб-аудитор. Дай ровно 3 коротких приоритетных шага на русском языке, "
            "что исправить на сайте по результатам аудита:\n"
            + AISummarizer._build_prompt(audit_result)
        )
        try:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{gemini_model}:generateContent"
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.post(
                    url,
                    params={"key": api_key},
                    json={"contents": [{"parts": [{"text": prompt}]}]},
                )
                resp.raise_for_status()
                data = resp.json()
                candidates = data.get("candidates") or []
                if candidates:
                    parts = (candidates[0].get("content") or {}).get("parts") or []
                    if parts:
                        return (parts[0].get("text") or "").strip() or None
        except Exception as e:
            logger.warning("Gemini summary unavailable: %s", e)
        return None

    @staticmethod
    def _build_prompt(audit_result: Dict[str, Any]) -> str:
        compact = {
            "url": audit_result.get("url"),
            "scores": audit_result.get("scores"),
            "http": {
                k: (audit_result.get("http") or {}).get(k)
                for k in ("status_code", "https_available", "certificate_valid", "certificate_days_remaining", "errors")
            },
            "seo_errors": (audit_result.get("seo") or {}).get("errors", []),
            "robots_txt_present": (audit_result.get("seo") or {}).get("robots_txt_present"),
            "sitemap_xml_present": (audit_result.get("seo") or {}).get("sitemap_xml_present"),
            "vulnerabilities": audit_result.get("vulnerabilities"),
        }
        return json.dumps(compact, ensure_ascii=False)
