import asyncio
import html
import logging
import time
from aiogram import Router, F
from aiogram.types import Message
from aiogram.filters import Command
from app.bot.keyboards import MAIN_MENU, AUDIT_KEYBOARD
from app.audit.url_validator import URLValidator
from app.audit.orchestrator import AuditOrchestrator

logger = logging.getLogger(__name__)
router = Router()

_COOLDOWN_SECONDS = 20
_last_audit: dict[int, float] = {}


@router.message(Command("start"))
async def cmd_start(message: Message):
    text = (
        "🩺 <b>SiteDoctor</b> — технический аудит сайтов прямо в Telegram.\n\n"
        "Отправь ссылку на сайт, и я проверю:\n"
        "• Скорость загрузки\n"
        "• Мобильную версию\n"
        "• SEO и метаданные\n"
        "• HTTPS и безопасность\n"
        "• Доступность, дизайн и оптимизация\n"
        "• Признаки шаблонного текста и утечки секретов\n\n"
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

    now = time.monotonic()
    last = _last_audit.get(message.from_user.id, 0)
    if now - last < _COOLDOWN_SECONDS:
        remaining = int(_COOLDOWN_SECONDS - (now - last))
        await message.answer(f"⏳ Подождите {remaining} сек. перед следующей проверкой.", reply_markup=MAIN_MENU)
        return
    _last_audit[message.from_user.id] = now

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
    try:
        result = await asyncio.wait_for(
            orchestrator.run(validated, message.from_user.id, progress=progress),
            timeout=120,
        )
        try:
            await status.edit_text(f"✅ Проверка завершена.\nСайт: <code>{safe_url}</code>", parse_mode="HTML")
        except Exception:
            pass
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
            "design": "дизайн и доступность",
            "optimization": "оптимизация",
        }
        unscored = [
            score_labels.get(name, name)
            for name in score_data.get("unscored_sections", [])
        ]
        unscored_text = f"\nНе оценено: {', '.join(unscored)}." if unscored else ""

        def display_score(name: str) -> str:
            value = scores.get(name)
            return f"{value}/100" if isinstance(value, (int, float)) else "недостаточно данных"

        findings = []
        if result.get("http", {}).get("status_code") is None:
            findings.append("❌ Сайт не отвечает или недоступен.")
        else:
            findings.append(f"✅ Сайт отвечает (HTTP {result['http']['status_code']}).")
        if result.get("http", {}).get("https_available") is False:
            findings.append("⚠️ HTTPS не удалось подтвердить.")
        else:
            findings.append("✅ HTTPS доступен.")

        vuln = result.get("vulnerabilities", {})
        vuln_text = []
        if vuln.get("vulnerabilities"):
            vuln_text.append("🔴 Подтверждённые проблемы:")
            for v in vuln.get("vulnerabilities", [])[:3]:
                vuln_text.append(f"  • {html.escape(str(v))}")
        if vuln.get("warnings"):
            vuln_text.append("🟠 Предупреждения:")
            for warning in vuln.get("warnings", [])[:3]:
                vuln_text.append(f"  • {html.escape(str(warning))}")
        if vuln.get("leaks"):
            vuln_text.append("ℹ️ Информация о заголовках сервера:")
            for l in vuln.get("leaks", [])[:2]:
                vuln_text.append(f"  • {html.escape(str(l))}")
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
                reduced_motion = (
                    "найдено"
                    if animation.get("reduced_motion_found")
                    else "не найдено"
                )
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
        vitals_text = (
            "PageSpeed Lab: " + ", ".join(vitals) + "."
            if vitals
            else "Метрики PageSpeed Lab не получены."
        )

        text = (
            f"🩺 <b>SiteDoctor — отчёт</b>\n\n"
            f"Сайт: <code>{safe_url}</code>\n"
            f"Общий результат: <b>{overall_text}{overall_suffix}</b>\n"
            f"Покрытие проверок: <b>{score_data.get('coverage_percent', 0)}%</b>; "
            f"полнота по покрытию: <b>{confidence}</b>{unscored_text}\n\n"
            f"⚡ Производительность: {display_score('performance')}\n"
            f"📱 Мобильная версия: {display_score('mobile')}\n"
            f"🔎 SEO: {display_score('seo')}\n"
            f"🔒 Безопасность: {display_score('security')}\n"
            f"🛠 Техническое качество: {display_score('technical')}\n\n"
            f"🎨 Дизайн и доступность: {display_score('design')}\n"
            f"⚙️ Оптимизация: {display_score('optimization')}\n\n"
            f"📈 {html.escape(vitals_text)}\n"
            f"🔍 Основные замечания:\n" + "\n".join(findings[:5]) + "\n\n"
            "🛡 Проверенные риски:\n" + "\n".join(vuln_text) + "\n\n"
            f"🧩 AI slop-сигналы: {html.escape(copy_text)}\n"
            f"🎞 Анимации: {html.escape(animation_text)}\n"
            f"🔐 Утечки данных: {html.escape(leak_text)}\n"
            f"🎨 Дизайн/оптимизация:\n{quality_findings_text}\n\n"
            "Сигналы текста не определяют, написан ли он ИИ. Оценка относится к одной странице; "
            "мобильная адаптация оценивается по viewport, "
            "а не по браузерному рендерингу. Это пассивная проверка, не полный "
            "пентест; HTML-скан не проверяет внешние JavaScript-бандлы. "
            "Производительность оценивается PageSpeed только при настроенном API. "
            "Полнота не является статистической гарантией точности."
        )
        await message.answer(text, reply_markup=AUDIT_KEYBOARD, parse_mode="HTML")
    except asyncio.TimeoutError:
        await message.answer("⏱ Проверка заняла слишком много времени. Попробуйте повторить позже.", reply_markup=MAIN_MENU)
    except Exception as e:
        logger.exception("Audit failed for %s: %s", validated, e)
        await message.answer("❌ Ошибка при проверке. Попробуйте /cancel и начните заново.", reply_markup=MAIN_MENU)


@router.message(F.text == "📊 Мои отчёты")
@router.message(Command("report"))
async def cmd_report(message: Message):
    await message.answer("📊 История отчётов пока не сохраняется. Запустите новый аудит командой /audit.", reply_markup=MAIN_MENU)


@router.message(F.text == "📜 История")
@router.message(Command("history"))
async def cmd_history(message: Message):
    await message.answer("📜 История проверок пока не сохраняется. Запустите новый аудит командой /audit.", reply_markup=MAIN_MENU)


@router.message(F.text == "📈 Тарифы")
@router.message(Command("plan"))
async def cmd_plan(message: Message):
    await message.answer(
        "📈 <b>Тарифы SiteDoctor</b>\n\n"
        "<b>Free</b>: базовые проверки, ограничение по страницам\n"
        "<b>Pro (9–19 €)</b>: расширенные отчёты, PDF, история, сравнение\n"
        "<b>Agency (39–99 €)</b>: несколько проектов, брендинг, клиентские PDF\n\n"
        "Для активации тарифа обратитесь к администратору.",
        parse_mode="HTML"
    )


@router.message(F.text == "❓ Помощь")
@router.message(Command("help"))
async def cmd_help(message: Message):
    await message.answer(
        "❓ <b>SiteDoctor — помощь</b>\n\n"
        "• Отправь ссылку на сайт для аудита\n"
        "• Проверяются производительность, SEO, мобильная версия, заголовки, утечки в HTML, "
        "доступность и оптимизация\n"
        "• AI slop-сигналы не определяют авторство ИИ; анимации анализируются только "
        "в доступных CSS\n"
        "• В отчёте указаны покрытие проверок и уверенность оценки\n"
        "• Анализируется одна страница; это не полный пентест\n"
        "• Для отмены задачи отправь /cancel",
        parse_mode="HTML"
    )


@router.message(Command("cancel"))
async def cmd_cancel(message: Message):
    await message.answer("✅ Операция отменена. Возвращаюсь в меню.", reply_markup=MAIN_MENU)
