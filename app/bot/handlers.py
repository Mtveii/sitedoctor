import asyncio
import html
import logging
import os
import tempfile
import time
from pathlib import Path
from urllib.parse import urlparse

from aiogram import F, Router
from aiogram.filters import Command, CommandObject
from aiogram.types import BufferedInputFile, Message

from app.audit.drift import diff_snapshots
from app.audit.orchestrator import AuditOrchestrator
from app.audit.url_validator import URLValidator
from app.bot.keyboards import AUDIT_KEYBOARD, MAIN_MENU
from app.core.config import AppConfig
from app.reports.exporters import build_json, build_markdown
from app.reports.fixes import build_fixes
from app.reports.pdf_report import build_pdf
from app.services.audit_cache import AuditCache
from app.services.audit_queue import AuditQueue
from app.services.audit_service import AuditService
from app.services.report_service import ReportService

logger = logging.getLogger(__name__)
router = Router()

_COOLDOWN_SECONDS = 20
_TELEGRAM_MAX_LEN = 4000
_last_audit: dict[int, float] = {}
_active_tasks: dict[int, asyncio.Task] = {}
_user_language: dict[int, str] = {}
_user_report_mode: dict[int, str] = {}
REPORT_MODES = ("short", "detailed", "none")
_audit_counts: dict[int, tuple[int, float]] = {}
_audit_cache = AuditCache(AppConfig().audit.cache_ttl_seconds)
_audit_queue: AuditQueue | None = None
_DEFAULT_LANGUAGE = os.getenv("REPORT_LANGUAGE", "ru").lower()[:2]


def set_audit_queue(queue: AuditQueue | None) -> None:
    global _audit_queue
    _audit_queue = queue


def _lang(user_id: int) -> str:
    return _user_language.get(user_id, _DEFAULT_LANGUAGE if _DEFAULT_LANGUAGE in ("ru", "en") else "ru")


def _txt(user_id: int, ru: str, en: str) -> str:
    return ru if _lang(user_id) == "ru" else en


def _report_mode(user_id: int | None) -> str:
    mode = _user_report_mode.get(user_id, "short")
    return mode if mode in REPORT_MODES else "short"


async def _send_html_chunks(message: Message, text: str, reply_markup=None) -> None:
    if len(text) <= _TELEGRAM_MAX_LEN:
        await message.answer(text, reply_markup=reply_markup, parse_mode="HTML")
        return

    chunks = []
    current = ""
    for line in text.splitlines(keepends=True):
        if len(current) + len(line) > _TELEGRAM_MAX_LEN:
            if current:
                chunks.append(current)
                current = ""
            while len(line) > _TELEGRAM_MAX_LEN:
                chunks.append(line[:_TELEGRAM_MAX_LEN])
                line = line[_TELEGRAM_MAX_LEN:]
        current += line
    if current:
        chunks.append(current)

    for idx, chunk in enumerate(chunks):
        markup = reply_markup if idx == len(chunks) - 1 else None
        marker = f"<b>Часть {idx + 1}/{len(chunks)}</b>\n" if len(chunks) > 1 else ""
        await message.answer(marker + chunk, reply_markup=markup, parse_mode="HTML")


def _format_summary_report(
    validated: str,
    result: dict,
    user_id: int | None = None,
    mode: str | None = None,
) -> str:
    uid = user_id or 0
    safe_url = html.escape(validated)
    score_data = result.get("scores", {})
    scores = score_data.get("scores", {})
    overall = score_data.get("overall_score")
    overall_text = f"{overall:.1f}" if isinstance(overall, (int, float)) else "Недостаточно данных"
    overall_suffix = "/100" if isinstance(overall, (int, float)) else ""
    confidence_labels = {
        "high": "высокая",
        "medium": "средняя",
        "low": "низкая",
    }
    confidence = confidence_labels.get(score_data.get("confidence"), "не определена")
    score_labels = {
        "performance": "производительность",
        "seo": "SEO",
        "mobile": "мобильная версия",
        "security": "безопасность",
        "technical": "техническое качество",
        "design": "структура HTML и доступность",
        "optimization": "оптимизация",
    }
    unscored = [
        score_labels.get(name, name)
        for name in score_data.get("unscored_sections", [])
    ]
    unscored_text = f"\nНе оценено: {', '.join(unscored)}." if unscored else ""
    score_note = _txt(
        uid,
        str(score_data.get("disclaimer_ru") or score_data.get("disclaimer") or ""),
        str(score_data.get("disclaimer") or ""),
    )
    note_text = f"ℹ️ {html.escape(score_note)}\n" if score_note else ""
    fallback = result.get("fallback") or {}
    fallback_text = ""
    if fallback:
        source = str(fallback.get("source") or "нет данных")
        attempts = "; ".join(
            f"{item.get('source')}:{'ok' if item.get('ok') else 'нет'}"
            for item in (fallback.get("attempts") or [])
            if isinstance(item, dict)
        )
        fallback_text = (
            f"🗄 Источник данных: {html.escape(source)} "
            f"({html.escape(attempts)}).\n"
        )

    def display_score(name: str) -> str:
        value = scores.get(name)
        return f"{value}/100" if isinstance(value, (int, float)) else "недостаточно данных"

    mode = mode if mode in REPORT_MODES else _report_mode(user_id)
    http_data = result.get("http", {})
    seo_data = result.get("seo", {})
    findings = []
    status_code = http_data.get("status_code")
    if status_code is None:
        findings.append("❌ Сайт не отвечает или недоступен.")
    elif isinstance(status_code, int) and status_code >= 400:
        findings.append(
            f"⚠️ Сайт отвечает ошибкой HTTP {status_code}: страницы для анализа недоступны."
        )
    else:
        findings.append(f"✅ Сайт отвечает (HTTP {status_code}).")
    if http_data.get("https_available") is False:
        findings.append("⚠️ HTTPS не удалось подтвердить (TLS/соединение).")
    else:
        findings.append("✅ HTTPS доступен.")

    robots_ok = seo_data.get("robots_txt_present")
    sitemap_ok = seo_data.get("sitemap_xml_present")
    if robots_ok is not None or sitemap_ok is not None:
        r_label = "есть" if robots_ok else "нет"
        s_label = "есть" if sitemap_ok else "нет"
        findings.append(f"📄 robots.txt: {r_label}; sitemap.xml: {s_label}.")
    broken_links = seo_data.get("broken_internal_links") or []
    if broken_links:
        findings.append(f"🔗 Битых внутренних ссылок: {len(broken_links)}.")
    sitemap_data = seo_data.get("sitemap") or {}
    if sitemap_data.get("not_found"):
        findings.append(
            f"🗺 URL в sitemap без обхода: {len(sitemap_data['not_found'])}."
        )

    vuln = result.get("vulnerabilities", {})
    vuln_text = []
    if vuln.get("vulnerabilities"):
        vuln_text.append("🔴 Подтверждённые проблемы:")
        for v in vuln.get("vulnerabilities", [])[:3]:
            if isinstance(v, dict):
                label = (
                    f"[{str(v.get('severity', 'critical')).upper()}] "
                    f"{v.get('title')}: {v.get('evidence')}"
                )
            else:
                label = str(v)
            vuln_text.append(f"  • {html.escape(label)}")
    if vuln.get("warnings"):
        vuln_text.append("🟠 Предупреждения:")
        for warning in vuln.get("warnings", [])[:3]:
            vuln_text.append(f"  • {html.escape(str(warning))}")
    for item in (vuln.get("findings") or [])[:3]:
        category = str(item.get("category", "other"))
        vuln_text.append(
            f"  • [{str(item.get('severity', 'warning')).upper()}/{html.escape(category)}] "
            f"{html.escape(str(item.get('title')))}"
        )
    if vuln.get("leaks"):
        vuln_text.append("ℹ️ Информация о заголовках сервера:")
        for leak in vuln.get("leaks", [])[:2]:
            vuln_text.append(f"  • {html.escape(str(leak))}")
    if not vuln_text:
        vuln_text.append("Отмеченных проблем в проверенных пунктах нет.")

    quality = result.get("quality") or {}
    design = quality.get("design", {})
    optimization = quality.get("optimization", {})
    content_signals = quality.get("content_signals", {}).get("signals", [])
    signal_labels = {
        "llm_artifact": "фраза-шаблон ответа ИИ",
        "placeholder_copy": "текст-заполнитель",
        "repeated_copy": "повторяющиеся текстовые блоки",
        "generic_marketing_phrases": "много общих рекламных фраз",
        "ai_slop": "шаблонные ИИ-фразы",
    }
    if content_signals:
        copy_text = "Возможные шаблонные сигналы: " + ", ".join(
            f"{signal_labels.get(item.get('type'), 'текстовый сигнал')} "
            f"({item.get('count', 0)})"
            for item in content_signals[:3]
        )
    else:
        copy_text = (
            "Явных шаблонных сигналов в HTML не найдено."
            if quality.get("content_signals") is not None
            else "Проверка шаблонного текста не выполнена."
        )

    animation = design.get("animation", {})
    if not quality:
        animation_text = "Проверка CSS-анимаций не выполнена."
    elif animation.get("css_scan_complete"):
        if animation.get("declarations", 0):
            reduced_motion = "найдено" if animation.get("reduced_motion_found") else "не найдено"
            animation_text = (
                f"CSS: {animation.get('declarations', 0)} animation-правил, "
                f"{animation.get('keyframes', 0)} keyframes; "
                f"prefers-reduced-motion: {reduced_motion}."
            )
        elif animation.get("keyframes", 0):
            animation_text = (
                f"В CSS определено {animation.get('keyframes')} keyframes, "
                "но animation/transition-деклараций не найдено."
            )
        else:
            animation_text = (
                "В проверенном CSS анимаций не найдено; их отсутствие не считается проблемой."
            )
    else:
        animation_text = (
            "Проверка CSS-анимаций частичная: "
            "не удалось проверить CSS-файлов/импортов: "
            f"{animation.get('css_sources_unscanned', 0)}."
        )

    leak_scan = quality.get("data_leaks", {})
    leak_findings = leak_scan.get("findings", [])
    if leak_findings:
        leak_labels = {
            "private_key": "приватный ключ",
            "aws_access_key": "ключ AWS",
            "github_token": "токен GitHub",
            "slack_token": "токен Slack",
            "gitlab_token": "токен GitLab",
            "stripe_live_key": "секретный ключ Stripe",
            "google_api_key": "ключ Google API",
            "jwt_like_token": "похожий на JWT токен",
            "bearer_token": "Bearer-токен",
            "database_connection_string": "строка подключения к БД",
            "generic_secret_assignment": "возможный секрет в присваивании",
            "password_value_in_html": "значение password в HTML",
            "sensitive_html_comment": "чувствительный HTML-комментарий",
        }
        leak_text = "Возможные секреты в HTML (значения скрыты): " + ", ".join(
            leak_labels.get(item.get("type"), "неизвестный шаблон")
            for item in leak_findings[:3]
        )
    elif leak_scan.get("scan_complete"):
        leak_text = "Совпадений с шаблонами секретов в HTML не найдено."
    else:
        leak_text = "Проверка HTML на секреты не завершена."

    quality_findings = (
        design.get("findings", [])[:2]
        + optimization.get("findings", [])[:2]
    )
    quality_findings_text = (
        "\n".join(f"• {html.escape(item)}" for item in quality_findings)
        if quality_findings
        else (
            "Явных проблем в статических проверках не найдено."
            if quality
            else "Статические проверки не выполнены."
        )
    )
    performance = result.get("performance", {})
    vitals = []
    for key, label in (("lcp", "LCP"), ("tbt", "TBT")):
        if isinstance(performance.get(key), (int, float)):
            vitals.append(f"{label} {performance[key]} мс")
    if isinstance(performance.get("cls"), (int, float)):
        vitals.append(f"CLS {performance['cls']:.3f}")
    perf_score = performance.get("performance_score")
    perf_source = performance.get("score_source") or "н/д"
    ttfb = performance.get("ttfb_ms")
    base_text = (
        f"Оценка ({perf_source}): {perf_score}/100"
        if isinstance(perf_score, (int, float))
        else f"Оценка ({perf_source}): недостаточно данных"
    )
    if isinstance(ttfb, (int, float)):
        base_text += f"; TTFB {ttfb} мс"
    vitals_text = base_text + (". PageSpeed Lab: " + ", ".join(vitals) if vitals else ".")

    env = result.get("environment") or {}
    env_parts = []
    banners = env.get("banners") or {}
    if banners.get("server"):
        server_info = banners["server"]
        env_parts.append(
            f"Server: {server_info.get('product') or 'н/д'}{' ' + str(server_info['version']) if server_info.get('version') else ''}"
        )
    stack_names = [
        str(item.get("name")) for item in (env.get("stack") or []) if isinstance(item, dict)
    ]
    if stack_names:
        env_parts.append("стек: " + ", ".join(stack_names[:5]))
    if env.get("eol"):
        env_parts.append(f"EOL-признаков: {len(env['eol'])}")
    if env.get("debug_signals"):
        env_parts.append(f"debug-сигналов: {len(env['debug_signals'])}")
    env_line = (
        f"\n🌐 Окружение: {'; '.join(env_parts)}."
        if env_parts
        else "\n🌐 Окружение: явных признаков не найдено."
    )

    ai_block = ""
    if result.get("ai_summary"):
        ai_block = f"\n\n🤖 <b>Рекомендации ИИ:</b>\n{html.escape(str(result['ai_summary']))}"
    asset_note = (
        "Клиентские ассеты проверены в рамках deep probe; значения не выводятся."
        if result.get("asset_scan")
        else "Внешние JavaScript-бандлы не сканируются."
    )
    a11y_data = result.get("a11y") or {}
    if a11y_data:
        static_count = len((a11y_data.get("static") or {}).get("findings") or [])
        a11y_text = (
            f"\n♿ Доступность: {a11y_data.get('mode')} "
            f"({a11y_data.get('confidence')}), замечаний: {static_count}."
        )
    else:
        a11y_text = ""

    base = (
        f"🩺 <b>{_txt(uid, 'SiteDoctor — отчёт', 'SiteDoctor — report')}</b>\n\n"
        f"{_txt(uid, 'Сайт', 'Site')}: <code>{safe_url}</code>\n"
        f"{_txt(uid, 'Общий результат', 'Overall score')}: <b>{overall_text}{overall_suffix}</b>\n"
        f"{_txt(uid, 'Покрытие проверок', 'Coverage')}: <b>{score_data.get('coverage_percent', 0)}%</b>; "
        f"полнота по покрытию: <b>{confidence}</b>{unscored_text}\n"
        f"{note_text}"
        f"{fallback_text}"
    )
    mode_hint = _txt(
        uid,
        "Подробно: /format detailed · Кратко: /format short",
        "Detailed: /format detailed · Brief: /format short",
    )
    if mode == "none":
        return f"{base}\n{mode_hint}\n"

    sections = (
        f"⚡ Производительность: {display_score('performance')}\n"
        f"📱 Мобильная версия: {display_score('mobile')}\n"
        f"🔎 SEO: {display_score('seo')}\n"
        f"🔒 Безопасность: {display_score('security')}\n"
        f"🛠 Техническое качество: {display_score('technical')}\n"
        f"🧱 Структура HTML и доступность: {display_score('design')}\n"
        f"⚙️ Оптимизация: {display_score('optimization')}\n\n"
        f"📈 {html.escape(vitals_text)}\n"
    )
    finding_limit = 5 if mode == "detailed" else 3
    risk_limit = None if mode == "detailed" else 3
    findings_block = (
        _txt(uid, "🔍 Основные замечания:\n", "🔍 Key findings:\n")
        + "\n".join(findings[:finding_limit]) + "\n\n"
        + _txt(uid, "🛡 Проверенные риски:\n", "🛡 Checked risks:\n")
        + "\n".join(vuln_text[:risk_limit]) + "\n\n"
    )
    slop_line = f"🧩 {html.escape(copy_text)}\n"

    if mode == "short":
        return f"{base}{sections}{findings_block}{slop_line}{mode_hint}\n"

    return (
        f"{base}{sections}{findings_block}"
        f"{slop_line}"
        + f"🎞 Анимации: {html.escape(animation_text)}\n"
        + f"🔐 Утечки данных: {html.escape(leak_text)}\n"
        + f"🧱 Структура HTML/оптимизация:\n{quality_findings_text}"
        + f"{env_line}"
        + f"{a11y_text}"
        + f"{ai_block}\n\n"
        + "Сигналы текста не определяют, написан ли он ИИ. Оценка относится к одной странице; "
        + (
            "мобильная адаптация оценивается по статическим признакам"
            if not (a11y_data.get("browser") or {}).get("findings")
            else "мобильная адаптация проверялась в браузере"
        )
        + ". Это пассивная проверка, не полный "
        + f"пентест; {asset_note}\n{mode_hint}\n"
    )


def _rate_limited(user_id: int) -> bool:
    limit = AppConfig().audit.max_audits_per_hour
    count, started = _audit_counts.get(user_id, (0, time.monotonic()))
    if time.monotonic() - started >= 3600:
        count, started = 0, time.monotonic()
    if count >= limit:
        _audit_counts[user_id] = (count, started)
        return True
    _audit_counts[user_id] = (count + 1, started)
    return False


async def _run_and_send_audit(
    message: Message, validated: str, force: bool = False
) -> None:
    user_id = message.from_user.id
    now = time.monotonic()
    last = _last_audit.get(user_id, 0)
    if now - last < _COOLDOWN_SECONDS:
        remaining = int(_COOLDOWN_SECONDS - (now - last))
        await message.answer(f"⏳ Подождите {remaining} сек. перед следующей проверкой.", reply_markup=MAIN_MENU)
        return
    if user_id in _active_tasks and not _active_tasks[user_id].done():
        await message.answer("⏳ Предыдущая проверка ещё выполняется. Отправьте /cancel для отмены.", reply_markup=MAIN_MENU)
        return
    if _rate_limited(user_id):
        await message.answer(
            f"⏳ Лимит {AppConfig().audit.max_audits_per_hour} аудитов в час исчерпан.",
            reply_markup=MAIN_MENU,
        )
        return

    cached = None if force else _audit_cache.get(validated)
    if cached is not None:
        await _send_html_chunks(
            message,
            _format_summary_report(validated, cached, user_id)
            + "\n\n(результат из кэша)",
            reply_markup=AUDIT_KEYBOARD,
        )
        return

    _last_audit[user_id] = now
    safe_url = html.escape(validated)
    status = await message.answer(
        f"🔍 Начинаю проверку <b>{safe_url}</b>...\n"
        "Обычно это занимает до минуты; замер PageSpeed может длиться дольше.",
        parse_mode="HTML",
    )

    async def progress(stage: str):
        try:
            await status.edit_text(f"{stage}\nСайт: <code>{safe_url}</code>", parse_mode="HTML")
        except Exception:
            pass

    orchestrator = AuditOrchestrator()

    async def run_audit():
        return await orchestrator.run(validated, user_id, progress=progress)

    submission = (
        _audit_queue.submit(run_audit)
        if _audit_queue is not None
        else run_audit()
    )
    task = asyncio.create_task(asyncio.wait_for(submission, timeout=120))
    _active_tasks[user_id] = task

    try:
        result = await task
        try:
            await status.edit_text(f"✅ Проверка завершена.\nСайт: <code>{safe_url}</code>", parse_mode="HTML")
        except Exception:
            pass

        try:
            await AuditService.save_audit(
                telegram_id=user_id,
                url=validated,
                result=result,
                username=message.from_user.username,
            )
        except Exception as db_err:
            logger.warning("Failed to save audit for %s: %s", user_id, db_err)

        _audit_cache.put(validated, result)
        text = _format_summary_report(validated, result, user_id)
        await _send_html_chunks(message, text, reply_markup=AUDIT_KEYBOARD)
    except asyncio.CancelledError:
        try:
            await status.edit_text(f"🛑 Проверка отменена.\nСайт: <code>{safe_url}</code>", parse_mode="HTML")
        except Exception:
            pass
    except asyncio.TimeoutError:
        await message.answer("⏱ Проверка заняла слишком много времени. Попробуйте повторить позже.", reply_markup=MAIN_MENU)
    except Exception as e:
        logger.exception("Audit failed for %s: %s", validated, e)
        await message.answer("❌ Ошибка при проверке. Попробуйте /cancel и начните заново.", reply_markup=MAIN_MENU)
    finally:
        if _active_tasks.get(user_id) is task:
            _active_tasks.pop(user_id, None)


@router.message(Command("start"))
async def cmd_start(message: Message):
    text = (
        "🩺 <b>SiteDoctor</b> — технический аудит сайтов прямо в Telegram.\n\n"
        "Отправь ссылку на сайт, и я проверю:\n"
        "• Скорость загрузки\n"
        "• Мобильную версию\n"
        "• SEO, метаданные, robots.txt и sitemap.xml\n"
        "• HTTPS и безопасность\n"
        "• Доступность, дизайн и оптимизация\n"
        "• Признаки шаблонного текста и утечки секретов\n\n"
        "Отчёт по умолчанию краткий. Подробности: /format detailed, "
        "только балл: /format none.\n\n"
        "Нажми «Проверить сайт» или отправь URL."
    )
    await message.answer(text, reply_markup=MAIN_MENU, parse_mode="HTML")


@router.message(F.text == "🔍 Проверить сайт")
@router.message(Command("audit"))
async def audit_start(message: Message):
    await message.answer(
        "Отправь ссылку на сайт для проверки (например, https://example.com).\n"
        "⚠️ Только http:// или https://.\n"
        "Отправь /cancel для отмены."
    )


@router.message(F.text.startswith(("http://", "https://")))
async def receive_url(message: Message):
    url = message.text.strip()
    try:
        validated = URLValidator.validate(url)
    except Exception as e:
        await message.answer("❌ Некорректный или небезопасный URL.\nПопробуйте другой адрес.", reply_markup=MAIN_MENU)
        logger.warning("Invalid URL from %s: %s", message.from_user.id, e)
        return
    await _run_and_send_audit(message, validated)


@router.message(F.text == "📊 Мои отчёты")
@router.message(Command("report"))
async def cmd_report(message: Message):
    latest = await AuditService.get_latest_for_user(message.from_user.id)
    if not latest or not latest.get("result"):
        await message.answer(
            "📊 Сохранённых отчётов пока нет. Отправьте ссылку на сайт или нажмите «🔍 Проверить сайт».",
            reply_markup=MAIN_MENU,
        )
        return
    text = _format_summary_report(
        latest["url"], latest["result"], message.from_user.id
    )
    await _send_html_chunks(message, text, reply_markup=AUDIT_KEYBOARD)


@router.message(F.text == "📜 История")
@router.message(Command("history"))
async def cmd_history(message: Message, command: CommandObject | None = None):
    try:
        page = max(1, int(((command.args if command else None) or "1").split()[0]))
    except (ValueError, IndexError):
        page = 1
    per_page = 10
    items = await AuditService.get_history_for_user(
        message.from_user.id, limit=per_page, offset=(page - 1) * per_page
    )
    if not items:
        await message.answer(
            "📜 История проверок пока пуста. Запустите первый аудит командой /audit.",
            reply_markup=MAIN_MENU,
        )
        return

    blocks = "▁▂▃▄▅▆▇█"
    scores = [
        item["overall_score"] for item in reversed(items)
        if isinstance(item.get("overall_score"), (int, float))
    ]
    spark = "".join(
        blocks[min(7, max(0, int(score / 100 * 7)))] for score in scores
    )
    lines = [f"📜 <b>История проверок</b> (страница {page})\n"]
    if spark:
        lines.append(f"Динамика: <code>{spark}</code>\n")
    for idx, item in enumerate(items, (page - 1) * per_page + 1):
        score = f"{item['overall_score']:.1f}/100" if isinstance(item.get("overall_score"), (int, float)) else "н/д"
        dt = item["completed_at"].strftime("%d.%m %H:%M") if item.get("completed_at") else "—"
        lines.append(f"{idx}. <code>{html.escape(item['url'])}</code> — <b>{score}</b> ({dt})")
    lines.append(f"\nСтраница {page + 1}: /history {page + 1}")
    await message.answer("\n".join(lines), reply_markup=MAIN_MENU, parse_mode="HTML")


@router.message(F.text == "⚖️ Сравнить")
@router.message(Command("compare"))
async def cmd_compare(message: Message):
    pair = await AuditService.get_last_two_for_compare(message.from_user.id)
    if not pair:
        await message.answer(
            "⚖️ Для сравнения нужно минимум два завершённых аудита.",
            reply_markup=MAIN_MENU,
        )
        return

    prev, curr = pair
    prev_scores = (prev.get("result") or {}).get("scores", {}) or {}
    curr_scores = (curr.get("result") or {}).get("scores", {}) or {}

    def fmt_delta(a, b) -> str:
        if not isinstance(a, (int, float)) or not isinstance(b, (int, float)):
            return "н/д"
        diff = round(b - a, 1)
        sign = "+" if diff > 0 else ""
        return f"{a} → {b} ({sign}{diff})"

    def bar_delta(a, b) -> str:
        if not isinstance(a, (int, float)) or not isinstance(b, (int, float)):
            return ""
        diff = b - a
        if abs(diff) < 0.5:
            return " ="
        count = min(5, max(1, int(abs(diff) // 5) + 1))
        return (" ↑" if diff > 0 else " ↓") + "▮" * count

    labels = {
        "performance": "⚡ Производительность",
        "seo": "🔎 SEO",
        "mobile": "📱 Мобильная версия",
        "security": "🔒 Безопасность",
        "technical": "🛠 Техническое качество",
        "design": "🧱 Структура HTML и доступность",
        "optimization": "⚙️ Оптимизация",
    }
    lines = [
        "⚖️ <b>Сравнение аудитов</b>\n",
        f"Предыдущий: <code>{html.escape(prev['url'])}</code>",
        f"Текущий: <code>{html.escape(curr['url'])}</code>",
        f"Общий балл: <b>{fmt_delta(prev_scores.get('overall_score'), curr_scores.get('overall_score'))}</b>\n",
    ]
    p_sec = prev_scores.get("scores", {}) or {}
    c_sec = curr_scores.get("scores", {}) or {}
    for key, title in labels.items():
        old, new = p_sec.get(key), c_sec.get(key)
        lines.append(f"{title}: {fmt_delta(old, new)}{bar_delta(old, new)}")
    lines.append("\nКонфигурацию: /drift")
    await _send_html_chunks(message, "\n".join(lines), reply_markup=MAIN_MENU)


@router.message(Command("drift"))
async def cmd_drift(message: Message, command: CommandObject):
    target = (command.args or "").strip()
    if target:
        try:
            url = URLValidator.validate(target)
        except Exception:
            await message.answer("❌ Некорректный или небезопасный URL.", reply_markup=MAIN_MENU)
            return
    else:
        latest = await AuditService.get_latest_for_user(message.from_user.id)
        if not latest:
            await message.answer(
                "🧭 Нет сохранённых аудитов. Отправьте URL или укажите адрес: /drift https://example.com",
                reply_markup=MAIN_MENU,
            )
            return
        url = latest["url"]

    audits = await AuditService.get_audits_for_url(message.from_user.id, url, limit=2)
    if len(audits) < 2:
        await message.answer(
            "🧭 Для сравнения нужно минимум два аудита одного адреса.",
            reply_markup=MAIN_MENU,
        )
        return

    domain = urlparse(url).hostname or ""
    histories = await AuditService.get_config_history(message.from_user.id, domain)
    stale_days = AppConfig().audit.stale_days
    diff = diff_snapshots(
        audits[1]["result"], audits[0]["result"],
        histories=histories, stale_days=stale_days,
    )

    lines = [
        "🧭 <b>Дрейф конфигурации</b>",
        f"Сайт: <code>{html.escape(url)}</code>",
        "",
    ]
    if diff["changes"]:
        lines.append("Изменения в отслеживаемых полях:")
        for item in diff["changes"][:10]:
            old = html.escape(str(item.get("old") or "—"))
            new = html.escape(str(item.get("new") or "—"))
            lines.append(f"• {html.escape(item['field'])}: {old} → {new} ({item['type']})")
    else:
        lines.append("Изменений в отслеживаемых полях нет.")

    if diff["stale"]:
        lines.extend([
            "",
            f"Не менялись ≥ {stale_days} дней (признак устаревшей конфигурации):",
        ])
        for item in diff["stale"][:10]:
            lines.append(
                f"• {html.escape(item['field'])}: "
                f"{html.escape(str(item['value']))} ({item['days_unchanged']} дн.)"
            )
    lines.append("\nЭто косвенные признаки, не доказательство.")
    await _send_html_chunks(message, "\n".join(lines), reply_markup=MAIN_MENU)


@router.message(F.text == "🔄 Повторить аудит")
async def btn_repeat_audit(message: Message):
    latest = await AuditService.get_latest_for_user(message.from_user.id)
    if not latest:
        await message.answer("Нет предыдущего аудита для повтора. Отправьте URL сайта.", reply_markup=MAIN_MENU)
        return
    await _run_and_send_audit(message, latest["url"], force=True)


@router.message(F.text == "📥 Скачать отчёт")
async def btn_download_report(message: Message):
    latest = await AuditService.get_latest_for_user(message.from_user.id)
    if not latest or not latest.get("result"):
        await message.answer("Нет сохранённого отчёта для скачивания.", reply_markup=MAIN_MENU)
        return
    report_text = ReportService.build_text_report(latest["result"])
    host = urlparse(latest["url"]).hostname or "site"
    filename = f"sitedoctor_{host}.txt"
    doc = BufferedInputFile(report_text.encode("utf-8"), filename=filename)
    await message.answer_document(doc, caption=f"📄 Отчёт для {latest['url']}")


@router.message(F.text == "📥 PDF")
@router.message(Command("pdf"))
async def cmd_pdf(message: Message):
    latest = await AuditService.get_latest_for_user(message.from_user.id)
    if not latest or not latest.get("result"):
        await message.answer("Нет сохранённого отчёта для PDF.", reply_markup=MAIN_MENU)
        return
    fixes = build_fixes(latest["result"])
    with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as handle:
        path = handle.name
    try:
        if not build_pdf(latest["result"], path, fixes):
            await message.answer("Не удалось сформировать PDF.", reply_markup=MAIN_MENU)
            return
        host = urlparse(latest["url"]).hostname or "site"
        document = BufferedInputFile(
            Path(path).read_bytes(), filename=f"sitedoctor_{host}.pdf"
        )
        await message.answer_document(
            document, caption=f"📄 PDF для {latest['url']}\nТXT доступен кнопкой «Скачать отчёт»."
        )
    finally:
        Path(path).unlink(missing_ok=True)


@router.message(Command("export"))
async def cmd_export(message: Message, command: CommandObject):
    fmt = (command.args or "md").strip().lower()
    if fmt not in {"md", "markdown", "json"}:
        await message.answer("Формат: /export md или /export json", reply_markup=MAIN_MENU)
        return
    latest = await AuditService.get_latest_for_user(message.from_user.id)
    if not latest or not latest.get("result"):
        await message.answer("Нет сохранённого отчёта для экспорта.", reply_markup=MAIN_MENU)
        return
    fixes = build_fixes(latest["result"])
    payload = (
        build_json(latest["result"], fixes)
        if fmt == "json"
        else build_markdown(latest["result"], fixes)
    )
    suffix = "json" if fmt == "json" else "md"
    host = urlparse(latest["url"]).hostname or "site"
    document = BufferedInputFile(
        payload.encode("utf-8"), filename=f"sitedoctor_{host}.{suffix}"
    )
    await message.answer_document(document, caption=f"📦 Экспорт {suffix.upper()}")


@router.message(Command("lang"))
async def cmd_lang(message: Message, command: CommandObject):
    value = (command.args or "").strip().lower()
    if value not in {"ru", "en"}:
        await message.answer(
            f"Текущий язык: {_lang(message.from_user.id)}. Использование: /lang ru|en"
        )
        return
    _user_language[message.from_user.id] = value
    await message.answer(f"Язык отчёта: {value}", reply_markup=MAIN_MENU)


@router.message(Command("format"))
async def cmd_format(message: Message, command: CommandObject):
    aliases = {
        "detailed": "detailed", "подробно": "detailed",
        "short": "short", "кратко": "short",
        "none": "none", "нет": "none",
    }
    value = aliases.get((command.args or "").strip().lower())
    if value is None:
        await message.answer(
            f"Текущий режим: {_report_mode(message.from_user.id)}. "
            "Использование: /format detailed|short|none"
        )
        return
    _user_report_mode[message.from_user.id] = value
    await message.answer(f"Режим отчёта: {value}", reply_markup=MAIN_MENU)


@router.message(F.text == "📊 Подробный отчёт")
async def btn_detailed_report(message: Message):
    latest = await AuditService.get_latest_for_user(message.from_user.id)
    if not latest or not latest.get("result"):
        await message.answer("Нет сохранённого отчёта.", reply_markup=MAIN_MENU)
        return

    res = latest["result"]
    http_data = res.get("http", {}) or {}
    seo_data = res.get("seo", {}) or {}
    tech_data = res.get("technical", {}) or {}
    tls_data = http_data.get("tls", {}) or {}
    vuln_data = res.get("vulnerabilities", {}) or {}
    quality = res.get("quality", {}) or {}

    lines = [
        f"📊 <b>Подробный отчёт:</b> <code>{html.escape(latest['url'])}</code>\n",
        "<b>HTTP и TLS:</b>",
        f"• Статус: {http_data.get('status_code', 'н/д')}, время ответа: {round(http_data.get('response_time_ms') or 0)} мс",
        f"• Конечный URL: <code>{html.escape(str(http_data.get('final_url') or 'н/д'))}</code>",
        f"• Сертификат: {'валиден' if http_data.get('certificate_valid') else 'не подтверждён'} "
        f"(осталось дней: {http_data.get('certificate_days_remaining', 'н/д')})",
        f"• TLS: {tls_data.get('protocol', 'н/д')}, шифр: {tls_data.get('cipher', 'н/д')}",
        (
            f"• Цепочка: {tls_data.get('chain_length', 'н/д')} серт., "
            f"полная={tls_data.get('chain_complete', 'н/д')}, "
            f"совпадение хоста={tls_data.get('hostname_match', 'н/д')}"
        ),
        "",
        "<b>SEO:</b>",
        f"• Title ({seo_data.get('title_length', 0)} симв.): {html.escape(str(seo_data.get('title') or 'нет'))}",
        f"• Description ({seo_data.get('meta_description_length', 0)} симв.): {html.escape(str(seo_data.get('meta_description') or 'нет'))}",
        f"• H1: {seo_data.get('h1_count', 0)}, язык: {html.escape(str(seo_data.get('language') or 'не указан'))}",
        f"• Canonical: {html.escape(str(seo_data.get('canonical') or 'нет'))}",
        f"• Изображений без alt: {seo_data.get('images_without_alt', 0)}",
        f"• robots.txt: {'да' if seo_data.get('robots_txt_present') else 'нет'}, sitemap.xml: {'да' if seo_data.get('sitemap_xml_present') else 'нет'}",
        "",
        "<b>Техническое качество:</b>",
        f"• Сжатие (gzip/br): {'да' if tech_data.get('compression_present') else 'нет'}",
        f"• Кеширующие заголовки: {'да' if tech_data.get('cache_headers_present') else 'нет'}",
    ]

    all_vulns = []
    for item in (vuln_data.get("vulnerabilities") or []):
        if isinstance(item, dict):
            all_vulns.append(
                f"[{str(item.get('severity', 'critical')).upper()}] "
                f"{item.get('title')}: {item.get('evidence')}"
            )
        else:
            all_vulns.append(str(item))
    all_vulns.extend(vuln_data.get("warnings") or [])
    for item in (vuln_data.get("findings") or [])[:10]:
        all_vulns.append(
            f"[{str(item.get('severity', 'warning')).upper()}] "
            f"{item.get('title')}: {item.get('evidence')}"
        )
    if all_vulns:
        lines.extend(["", "<b>Замечания безопасности:</b>"])
        for item in all_vulns[:10]:
            lines.append(f"• {html.escape(str(item))}")

    design_findings = (quality.get("design", {}) or {}).get("findings", []) or []
    opt_findings = (quality.get("optimization", {}) or {}).get("findings", []) or []
    if design_findings or opt_findings:
        lines.extend(["", "<b>Дизайн и оптимизация:</b>"])
        for item in (design_findings + opt_findings)[:10]:
            lines.append(f"• {html.escape(str(item))}")

    await _send_html_chunks(message, "\n".join(lines), reply_markup=AUDIT_KEYBOARD)


@router.message(F.text == "🏠 Меню")
async def btn_home_menu(message: Message):
    await message.answer("🏠 Главное меню.", reply_markup=MAIN_MENU)


@router.message(F.text == "📈 Тарифы")
@router.message(F.text == "❓ Помощь")
@router.message(Command("help"))
async def cmd_help(message: Message):
    await message.answer(
        "❓ <b>SiteDoctor — помощь</b>\n\n"
        "• Отправь ссылку на сайт для аудита\n"
        "• Проверяются производительность, SEO, robots.txt/sitemap.xml, мобильная версия, заголовки, утечки в HTML, "
        "доступность и оптимизация\n"
        "• /report — последний отчёт, /history — история проверок, /compare — сравнить два аудита\n"
        "• В отчёте указаны покрытие проверок и уверенность оценки\n"
        "• Анализируется одна страница; это не полный пентест\n"
        "• Для отмены текущей проверки отправь /cancel",
        parse_mode="HTML",
    )


@router.message(Command("cancel"))
async def cmd_cancel(message: Message):
    user_id = message.from_user.id
    task = _active_tasks.get(user_id)
    if task and not task.done():
        task.cancel()
        await message.answer("🛑 Текущая проверка отменяется. Возвращаюсь в меню.", reply_markup=MAIN_MENU)
    else:
        await message.answer("✅ Активных операций нет. Возвращаюсь в меню.", reply_markup=MAIN_MENU)


@router.message(F.text)
async def unknown_text(message: Message):
    await message.answer(
        "Не распознал команду. Отправь URL сайта (https://...) "
        "или посмотри /start и /help.",
        reply_markup=MAIN_MENU,
    )
