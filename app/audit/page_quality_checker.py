"""Static page-quality checks for content, design, performance and exposed secrets."""

import asyncio
import re
from collections import Counter
from typing import Any, Dict, List, Tuple
from urllib.parse import urljoin

import httpx
from bs4 import BeautifulSoup, Comment, Tag

from app.audit.content_quality import analyze_content_quality
from app.audit.url_validator import URLValidator
from app.core.security import URLValidationError

MAX_STYLESHEETS = 8
MAX_STYLESHEET_BYTES = 128 * 1024

PLACEHOLDER_PATTERNS = (
    re.compile(r"\blorem\s+ipsum\b", re.IGNORECASE),
    re.compile(r"\b(?:TODO|FIXME)\b", re.IGNORECASE),
    re.compile(
        r"\byour\s+(?:company|business|brand|headline|text)\s+(?:name|here)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\binsert\s+(?:your\s+)?(?:text|headline|description)\b", re.IGNORECASE
    ),
    re.compile(r"\bsample\s+(?:text|content)\b", re.IGNORECASE),
    re.compile(
        r"(?:текст-заполнитель|вставьте\s+(?:текст|заголовок)|название\s+компании)",
        re.IGNORECASE,
    ),
)

GENERIC_PHRASES = (
    re.compile(r"\bin today's fast-paced world\b", re.IGNORECASE),
    re.compile(
        r"\b(?:cutting-edge|game-changing|innovative solutions)\b", re.IGNORECASE
    ),
    re.compile(r"\bseamless experience\b", re.IGNORECASE),
    re.compile(r"\bunlock your potential\b", re.IGNORECASE),
    re.compile(r"\btransform your business\b", re.IGNORECASE),
    re.compile(
        r"(?:в современном мире|инновационные решения|передовые технологии)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:вывести на новый уровень|индивидуальный подход|уникальные решения)",
        re.IGNORECASE,
    ),
)

LLM_ARTIFACT_PATTERNS = (
    re.compile(r"\bas an ai (?:language model|assistant)\b", re.IGNORECASE),
    re.compile(r"(?:как языковая модель ИИ|как ИИ-ассистент)", re.IGNORECASE),
)

SECRET_PATTERNS = (
    (
        "private_key",
        re.compile(
            r"-----BEGIN (?:(?:RSA|EC|OPENSSH|DSA|ENCRYPTED) )?PRIVATE KEY-----"
        ),
    ),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "github_token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b")),
    ("gitlab_token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("stripe_live_key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    (
        "jwt_like_token",
        re.compile(
            r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
        ),
    ),
    (
        "bearer_token",
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{20,}"),
    ),
    (
        "database_connection_string",
        re.compile(
            r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?)://"
            r"[^:/\s]+:[^@\s]{8,}@"
        ),
    ),
    (
        "generic_secret_assignment",
        re.compile(
            r"""(?i)\b(?:api[_-]?key|client[_-]?secret|access[_-]?token|secret[_-]?key)\b"""
            r"""\s*[:=]\s*['"]?[A-Za-z0-9/+=_-]{24,}"""
        ),
    ),
)


class PageQualityChecker:
    async def check(
        self,
        page_url: str,
        soup: BeautifulSoup,
        html: str,
        document_bytes: int,
    ) -> Dict[str, Any]:
        css_texts, scanned_count, unscanned_count = await self._load_css(page_url, soup)
        return self._analyze(
            soup,
            html,
            css_texts,
            document_bytes,
            scanned_count,
            unscanned_count,
        )

    async def _load_css(
        self,
        page_url: str,
        soup: BeautifulSoup,
    ) -> Tuple[List[str], int, int]:
        css_texts = [style.get_text() for style in soup.find_all("style")]
        css_texts.extend(
            str(tag.get("style"))
            for tag in soup.find_all(style=True)
            if tag.get("style")
        )
        stylesheet_links = [
            link.get("href")
            for link in soup.find_all("link", href=True)
            if any(str(rel).lower() == "stylesheet" for rel in (link.get("rel") or []))
        ]
        unscanned_count = max(0, len(stylesheet_links) - MAX_STYLESHEETS)
        stylesheet_links = stylesheet_links[:MAX_STYLESHEETS]
        scanned_count = 0

        if stylesheet_links:
            semaphore = asyncio.Semaphore(4)
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(5.0),
                follow_redirects=False,
                headers={"Accept": "text/css"},
            ) as client:
                results = await asyncio.gather(
                    *(
                        self._fetch_stylesheet(
                            client,
                            semaphore,
                            urljoin(page_url, str(href)),
                        )
                        for href in stylesheet_links
                    )
                )
            for css_text, scanned in results:
                if css_text:
                    css_texts.append(css_text)
                if scanned:
                    scanned_count += 1
                else:
                    unscanned_count += 1

        # CSS imports and capped responses mean some rules may not be visible.
        unscanned_count += sum(
            len(re.findall(r"@import\b", css, re.IGNORECASE)) for css in css_texts
        )
        return css_texts, scanned_count, unscanned_count

    @staticmethod
    async def _fetch_stylesheet(
        client: httpx.AsyncClient,
        semaphore: asyncio.Semaphore,
        stylesheet_url: str,
    ) -> Tuple[str, bool]:
        try:
            validated_url = URLValidator.validate(stylesheet_url)
            async with semaphore:
                async with client.stream("GET", validated_url) as response:
                    if response.status_code != 200:
                        return "", False
                    content_type = response.headers.get("content-type", "").lower()
                    if "css" not in content_type and not validated_url.lower().split(
                        "?"
                    )[0].endswith(".css"):
                        return "", False

                    chunks = []
                    byte_count = 0
                    async for chunk in response.aiter_bytes():
                        byte_count += len(chunk)
                        if byte_count > MAX_STYLESHEET_BYTES:
                            return b"".join(chunks).decode(
                                "utf-8", errors="replace"
                            ), False
                        chunks.append(chunk)
                    return b"".join(chunks).decode("utf-8", errors="replace"), True
        except (URLValidationError, httpx.HTTPError, ValueError):
            return "", False

    @staticmethod
    def _analyze(
        soup: BeautifulSoup,
        html: str,
        css_texts: List[str],
        document_bytes: int,
        scanned_stylesheets: int = 0,
        unscanned_stylesheets: int = 0,
    ) -> Dict[str, Any]:
        css = re.sub(r"/\*.*?\*/", "", "\n".join(css_texts), flags=re.DOTALL)
        css_complete = unscanned_stylesheets == 0
        declarations = re.findall(
            r"(?im)(?:^|[;{])\s*((?:animation|transition)(?:-[\w-]+)?)\s*:\s*([^;}]+)",
            css,
        )
        active_declarations = [
            (name.lower(), value.strip().lower())
            for name, value in declarations
            if value.strip().lower() not in {"none", "0s", "0ms"}
        ]
        motion_declarations = [
            item
            for item in active_declarations
            if item[0].startswith(("animation", "transition"))
        ]
        animation_declarations = [
            item for item in active_declarations if item[0].startswith("animation")
        ]
        keyframes = re.findall(r"(?i)@(?:-\w+-)?keyframes\s+[-\w]+", css)
        transition_all_count = len(
            re.findall(r"(?im)(?:^|[;{])\s*transition\s*:\s*all\b", css)
        )
        reduced_motion_found = bool(
            re.search(
                r"(?i)prefers-reduced-motion(?:\s*:\s*reduce)?\s*\)",
                css,
            )
        )
        focus_style_found = bool(
            re.search(r":focus(?:-visible)?(?![\w-])", css, re.IGNORECASE)
        )

        design_findings: List[str] = []
        design_checks: List[Tuple[int, bool]] = []

        has_main = bool(soup.find("main") or soup.find(attrs={"role": "main"}))
        design_checks.append((15, has_main))
        if not has_main:
            design_findings.append("Не найден основной landmark <main> или role=main.")

        heading_levels = [
            int(tag.name[1]) for tag in soup.find_all(re.compile(r"^h[1-6]$"))
        ]
        heading_order_valid = bool(heading_levels) and heading_levels[0] == 1
        heading_order_valid = heading_order_valid and all(
            current <= previous + 1
            for previous, current in zip(heading_levels, heading_levels[1:])
        )
        design_checks.append((15, heading_order_valid))
        if not heading_order_valid:
            design_findings.append(
                "Проверьте структуру заголовков: нужен H1 и без пропусков уровней."
            )

        fields = [
            control
            for control in soup.find_all(["input", "select", "textarea"])
            if (
                control.name != "input"
                or str(control.get("type", "text")).lower()
                not in {"hidden", "submit", "button", "reset", "image"}
            )
        ]
        unlabeled_fields = sum(
            1
            for field in fields
            if not PageQualityChecker._has_field_label(field, soup)
        )
        if fields:
            design_checks.append((20, unlabeled_fields == 0))
            if unlabeled_fields:
                design_findings.append(
                    f"Поля формы без доступной подписи: {unlabeled_fields}."
                )

        interactive = [
            *soup.find_all("button"),
            *soup.find_all("a", href=True),
        ]
        unnamed_interactive = sum(
            1
            for element in interactive
            if not PageQualityChecker._has_accessible_name(element)
        )
        if interactive:
            design_checks.append((20, unnamed_interactive == 0))
            if unnamed_interactive:
                design_findings.append(
                    f"Кнопки или ссылки без доступного имени: {unnamed_interactive}."
                )

        images = soup.find_all("img")
        images_without_dimensions = sum(
            1 for image in images if not image.get("width") or not image.get("height")
        )
        images_without_alt = sum(
            1 for image in images if not str(image.get("alt") or "").strip()
        )
        if images:
            design_checks.append((10, images_without_alt == 0))
            if images_without_alt:
                design_findings.append(
                    f"Изображения без alt: {images_without_alt}."
                )

        ids = [
            str(tag.get("id"))
            for tag in soup.find_all(attrs={"id": True})
        ]
        duplicate_ids = len(ids) - len(set(ids))
        design_checks.append((10, duplicate_ids == 0))
        if duplicate_ids:
            design_findings.append(f"Повторяющиеся id в HTML: {duplicate_ids}.")

        html_tag = soup.find("html")
        design_checks.append((10, bool(html_tag and html_tag.get("lang"))))
        if not (html_tag and html_tag.get("lang")):
            design_findings.append("У тега <html> не указан атрибут lang.")

        if heading_levels:
            h1_count = heading_levels.count(1)
            design_checks.append((10, h1_count == 1))
            if h1_count != 1:
                design_findings.append(f"Количество H1: {h1_count} (ожидается 1).")

        has_interactive = bool(interactive or fields)
        if has_interactive and css_complete:
            design_checks.append((10, focus_style_found))
            if not focus_style_found:
                design_findings.append(
                    "В проверенных CSS не найден стиль :focus/:focus-visible."
                )

        if motion_declarations and css_complete:
            design_checks.append((10, reduced_motion_found))
            if not reduced_motion_found:
                design_findings.append(
                    "Есть CSS-анимации/переходы, но не найдено правило "
                    "prefers-reduced-motion."
                )
        elif motion_declarations and not css_complete:
            design_findings.append(
                "Проверка reduced motion неполная: не все CSS удалось прочитать."
            )

        if transition_all_count:
            design_checks.append((10, False))
            design_findings.append(
                f"Найдено transition: all ({transition_all_count}); задавайте "
                "свойства явно."
            )
        if len(animation_declarations) > 5:
            design_findings.append(
                "В CSS больше 5 animation-деклараций; это сигнал для ручной "
                "проверки, не доказательство избытка."
            )
        if not motion_declarations and css_complete:
            if keyframes:
                design_findings.append(
                    "Найдены keyframes, но CSS-деклараций animation/transition нет."
                )
            else:
                design_findings.append(
                    "Анимации в проверенном CSS не обнаружены; их отсутствие само по "
                    "себе не является проблемой."
                )

        possible_design_weight = sum(weight for weight, _ in design_checks)
        design_score = (
            round(
                sum(weight for weight, passed in design_checks if passed)
                * 100
                / possible_design_weight
            )
            if possible_design_weight
            else None
        )

        external_scripts = [
            script
            for script in soup.find_all("script", src=True)
            if str(script.get("type", "")).lower() != "module"
            and not script.has_attr("async")
            and not script.has_attr("defer")
        ]
        resource_count = (
            len(images)
            + len(soup.find_all("script", src=True))
            + len(soup.find_all("link", rel="stylesheet", href=True))
        )
        optimization_findings: List[str] = []
        optimization_checks: List[Tuple[int, bool]] = [
            (30, not external_scripts),
            (20, resource_count <= 40),
            (20, document_bytes <= 512 * 1024),
        ]
        if external_scripts:
            optimization_findings.append(
                f"Скрипты без async/defer/type=module: {len(external_scripts)}."
            )
        if images:
            optimization_checks.append((30, images_without_dimensions == 0))
            if images_without_dimensions:
                optimization_findings.append(
                    f"Изображения без width/height: {images_without_dimensions}."
                )
        if resource_count > 40:
            optimization_findings.append(
                f"Много ресурсных тегов в HTML: {resource_count}; динамические "
                "запросы не учитываются."
            )
        if document_bytes > 512 * 1024:
            optimization_findings.append(
                f"HTML-документ крупный ({document_bytes // 1024} KiB); "
                "это не размер всей страницы."
            )

        optimization_weight = sum(weight for weight, _ in optimization_checks)
        optimization_score = round(
            sum(weight for weight, passed in optimization_checks if passed)
            * 100
            / optimization_weight
        )

        visible_text = PageQualityChecker._visible_text(soup)
        placeholder_matches = sum(
            len(pattern.findall(visible_text)) for pattern in PLACEHOLDER_PATTERNS
        )
        generic_phrase_matches = sum(
            len(pattern.findall(visible_text)) for pattern in GENERIC_PHRASES
        )
        llm_artifact_matches = sum(
            len(pattern.findall(visible_text)) for pattern in LLM_ARTIFACT_PATTERNS
        )
        repeated_blocks = PageQualityChecker._repeated_copy_count(soup)
        content_signals = []
        if llm_artifact_matches:
            content_signals.append(
                {
                    "type": "llm_artifact",
                    "count": llm_artifact_matches,
                }
            )
        if placeholder_matches:
            content_signals.append(
                {
                    "type": "placeholder_copy",
                    "count": placeholder_matches,
                }
            )
        if repeated_blocks:
            content_signals.append(
                {
                    "type": "repeated_copy",
                    "count": repeated_blocks,
                }
            )
        if generic_phrase_matches >= 3:
            content_signals.append(
                {
                    "type": "generic_marketing_phrases",
                    "count": generic_phrase_matches,
                }
            )

        content_metrics = analyze_content_quality(soup, html)
        ai_slop = content_metrics["ai_slop"]
        if ai_slop.get("signals"):
            content_signals.append({
                "type": "ai_slop",
                "count": len(ai_slop["signals"]),
                "details": ai_slop["signals"],
                "score": ai_slop["score"],
            })

        data_leaks = PageQualityChecker._scan_for_secrets(html, soup)
        return {
            "design": {
                "score": design_score,
                "findings": design_findings,
                "animation": {
                    "declarations": len(animation_declarations),
                    "keyframes": len(keyframes),
                    "reduced_motion_found": reduced_motion_found
                    if css_complete
                    else None,
                    "css_scan_complete": css_complete,
                    "external_stylesheets_scanned": scanned_stylesheets,
                    "css_sources_unscanned": unscanned_stylesheets,
                },
            },
            "optimization": {
                "score": optimization_score,
                "findings": optimization_findings,
                "metrics": {
                    "document_bytes": document_bytes,
                    "resource_tags": resource_count,
                    "blocking_scripts": len(external_scripts),
                    "images": len(images),
                    "images_without_dimensions": images_without_dimensions,
                },
            },
            "content_metrics": content_metrics,
            "content_signals": {
                "signals": content_signals,
                "disclaimer": (
                    "Signals indicate placeholders or repetitive boilerplate only; "
                    "they cannot determine whether content was written by AI."
                ),
            },
            "data_leaks": {
                "scan_complete": True,
                "findings": data_leaks,
                "scope": (
                    "Fetched HTML only; external JavaScript bundles are not scanned."
                ),
            },
        }

    @staticmethod
    def _has_field_label(field: Tag, soup: BeautifulSoup) -> bool:
        if (
            field.get("aria-label")
            or field.get("aria-labelledby")
            or field.get("title")
        ):
            return True
        field_id = field.get("id")
        if field_id and soup.find("label", attrs={"for": field_id}):
            return True
        return field.find_parent("label") is not None

    @staticmethod
    def _has_accessible_name(element: Tag) -> bool:
        if (
            element.get("aria-label")
            or element.get("aria-labelledby")
            or element.get("title")
        ):
            return True
        if element.get_text(" ", strip=True):
            return True
        return any(image.get("alt", "").strip() for image in element.find_all("img"))

    @staticmethod
    def _visible_text(soup: BeautifulSoup) -> str:
        excluded = {"script", "style", "noscript", "template"}
        return " ".join(
            text.strip()
            for text in soup.find_all(string=True)
            if (
                not isinstance(text, Comment)
                and text.parent
                and text.parent.name not in excluded
                and text.strip()
            )
        )

    @staticmethod
    def _repeated_copy_count(soup: BeautifulSoup) -> int:
        normalized_blocks = []
        for element in soup.find_all(["p", "h1", "h2", "h3", "li", "button"]):
            text = re.sub(r"\s+", " ", element.get_text(" ", strip=True).lower())
            if len(text) >= 80:
                normalized_blocks.append(text)
        return sum(
            count - 1 for count in Counter(normalized_blocks).values() if count > 1
        )

    @staticmethod
    def _scan_for_secrets(html: str, soup: BeautifulSoup) -> List[Dict[str, Any]]:
        findings = []
        for name, pattern in SECRET_PATTERNS:
            matches = sum(1 for _ in pattern.finditer(html))
            if matches:
                findings.append(
                    {
                        "type": name,
                        "confidence": "high"
                        if name != "generic_secret_assignment"
                        else "review",
                        "count": matches,
                        "evidence": "value redacted",
                    }
                )

        password_values = sum(
            1
            for field in soup.find_all(
                "input",
                attrs={"type": lambda value: str(value).lower() == "password"},
            )
            if field.get("value")
        )
        if password_values:
            findings.append(
                {
                    "type": "password_value_in_html",
                    "confidence": "high",
                    "count": password_values,
                    "evidence": "value redacted",
                }
            )

        sensitive_comments = sum(
            1
            for comment in soup.find_all(
                string=lambda value: isinstance(value, Comment)
            )
            if re.search(
                r"(?i)\b(?:password|secret|token|api[_-]?key|private[_-]?key)\b",
                str(comment),
            )
        )
        if sensitive_comments:
            findings.append(
                {
                    "type": "sensitive_html_comment",
                    "confidence": "review",
                    "count": sensitive_comments,
                    "evidence": "comment text omitted",
                }
            )
        return findings
