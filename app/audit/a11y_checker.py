"""Static accessibility and mobile heuristics (no JS execution, no rendering)."""
from __future__ import annotations

import re
from typing import Any

from bs4 import BeautifulSoup, Tag

VALID_ROLES = {
    "alert", "banner", "button", "checkbox", "complementary", "contentinfo",
    "dialog", "form", "heading", "img", "link", "list", "listitem", "main",
    "navigation", "none", "presentation", "radio", "region", "search",
    "status", "tab", "table", "tablist", "textbox",
}
SKIP_LINK_RE = re.compile(r"(?:^|#)(?:main|content|skip|top)", re.IGNORECASE)
FOCUSABLE = {"a", "button", "input", "select", "textarea", "iframe"}
FIXED_WIDTH_RE = re.compile(r"(?:min-)?width\s*:\s*(\d{3,})px", re.IGNORECASE)
SMALL_TOUCH_RE = re.compile(
    r"(?:min-)?(?:height|width)\s*:\s*(\d{1,2})px", re.IGNORECASE
)
SMALL_FONT_RE = re.compile(r"font-size\s*:\s*(\d{1,2})px", re.IGNORECASE)


def _selector(tag: Tag) -> str:
    name = tag.name or "element"
    identifier = tag.get("id")
    if identifier:
        return f"{name}#{identifier}"
    classes = tag.get("class") or []
    if isinstance(classes, str):
        classes = classes.split()
    if classes:
        return f"{name}.{'.'.join(str(item) for item in classes[:2])}"
    return name


def _accessible_name(tag: Tag, soup: BeautifulSoup) -> bool:
    for attribute in ("aria-label", "title", "alt"):
        if str(tag.get(attribute) or "").strip():
            return True
    labelled_by = tag.get("aria-labelledby")
    if labelled_by:
        return any(
            soup.find(id=str(token)) for token in str(labelled_by).split()
        )
    tag_id = tag.get("id")
    if tag_id and soup.find("label", attrs={"for": tag_id}):
        return True
    if tag.find_parent("label") is not None:
        return True
    return bool(tag.get_text(strip=True))


def analyze_static_a11y(soup: BeautifulSoup) -> dict[str, Any]:
    findings: list[dict[str, str]] = []

    def add(selector: str, issue: str, recommendation: str) -> None:
        findings.append({
            "selector": selector,
            "issue": issue,
            "recommendation": recommendation,
            "confidence": "high",
        })

    html_tag = soup.find("html")
    if not html_tag or not html_tag.get("lang"):
        add("html", "Нет атрибута lang", "Укажите язык документа, например lang='ru'")
    if not soup.find("title"):
        add("title", "Отсутствует <title>", "Добавьте осмысленный заголовок страницы")

    for landmark in ("main", "nav", "header", "footer"):
        if landmark == "main":
            continue
        if soup.find(landmark) is None and soup.find(attrs={"role": landmark}) is None:
            add("body", f"Нет landmark {landmark}", "Добавьте семантический тег или role")

    seen_ids: set[str] = set()
    for tag in soup.find_all(attrs={"id": True}):
        identifier = str(tag["id"])
        if identifier in seen_ids:
            add(_selector(tag), f"Дублирующийся id '{identifier}'", "Сделайте id уникальными")
        seen_ids.add(identifier)

    for tag in soup.find_all(attrs={"role": True}):
        role = str(tag["role"]).lower()
        if role not in VALID_ROLES:
            add(_selector(tag), f"Неизвестная ARIA-роль '{role}'", "Используйте валидную роль")

    for tag in soup.find_all(attrs={"tabindex": True}):
        try:
            value = int(str(tag["tabindex"]))
        except ValueError:
            add(_selector(tag), "Некорректный tabindex", "Используйте 0, -1 или положительное число")
            continue
        if value > 0:
            add(_selector(tag), f"Положительный tabindex={value}", "Положительный tabindex ломает порядок фокуса")

    for tag in soup.find_all(attrs={"aria-hidden": "true"}):
        if tag.name in FOCUSABLE and not tag.has_attr("disabled"):
            add(_selector(tag), "aria-hidden на фокусируемом элементе", "Уберите aria-hidden или отключите фокус")

    links = soup.find_all("a", href=True)
    if links and not any(
        SKIP_LINK_RE.search(str(link.get("href") or ""))
        for link in links
    ):
        add("body", "Не найден skip-link", "Добавьте ссылку перехода к основному содержимому")

    for field in soup.find_all(["input", "select", "textarea"]):
        field_type = str(field.get("type") or "text").lower()
        if field_type in {"hidden", "submit", "button", "reset", "image"}:
            continue
        if not _accessible_name(field, soup):
            add(_selector(field), "Поле формы без доступной подписи", "Свяжите <label> или добавьте aria-label")

    for tag in [*soup.find_all("button"), *links]:
        if not _accessible_name(tag, soup):
            add(_selector(tag), "Кнопка/ссылка без доступного имени", "Добавьте текст, aria-label или title")

    for image in soup.find_all("img"):
        if not image.has_attr("alt"):
            add(_selector(image), "Изображение без alt", "Добавьте alt или alt='' для декоративных изображений")

    radio_groups = soup.find_all("input", attrs={"type": re.compile(r"^(radio|checkbox)$", re.IGNORECASE)})
    for field in radio_groups:
        if field.find_parent("fieldset") is None and not _accessible_name(field, soup):
            add(_selector(field), "Группа radio/checkbox без fieldset/legend", "Объедините в fieldset с legend")

    for tag in soup.find_all(["video", "audio"], attrs={"autoplay": True}):
        add(_selector(tag), "Автовоспроизведение медиа", "Отключите autoplay или добавьте управление")
    for tag in soup.find_all(["marquee", "blink"]):
        add(_selector(tag), "Устаревший мигающий элемент", "Уберите мигающий контент")

    return {
        "findings": findings,
        "checks": len(findings),
        "confidence": "high",
        "note": "Статический разбор HTML; контраст и фокус в браузере не проверяются.",
    }


def analyze_static_mobile(soup: BeautifulSoup, css_texts: list[str] | None = None) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    viewport = soup.find("meta", attrs={"name": re.compile(r"^viewport$", re.IGNORECASE)})
    content = str(viewport.get("content") or "") if viewport else ""
    if "user-scalable=no" in content.lower() or "maximum-scale=1" in content.lower():
        findings.append({
            "issue": "Масштабирование запрещено в viewport",
            "recommendation": "Уберите user-scalable=no и maximum-scale=1",
            "confidence": "high",
        })
    if "width=device-width" not in content.lower():
        findings.append({
            "issue": "Viewport не использует width=device-width",
            "recommendation": "Добавьте <meta name='viewport' content='width=device-width, initial-scale=1'>",
            "confidence": "high",
        })

    css = "\n".join(css_texts or [])
    for width in FIXED_WIDTH_RE.findall(css):
        if int(width) > 480:
            findings.append({
                "issue": f"Фиксированная ширина {width}px в CSS",
                "recommendation": "Используйте адаптивные единицы и media queries",
                "confidence": "low",
            })
            break
    for tag in [*soup.find_all("button"), *soup.find_all("a", href=True)]:
        style = str(tag.get("style") or "")
        for value in SMALL_TOUCH_RE.findall(style):
            if int(value) < 44:
                findings.append({
                    "selector": _selector(tag),
                    "issue": f"Тач-цель {value}px меньше 44px",
                    "recommendation": "Увеличьте минимальный размер до 44px",
                    "confidence": "medium",
                })
                break
    for size in SMALL_FONT_RE.findall(css):
        if int(size) < 12:
            findings.append({
                "issue": f"Мелкий шрифт {size}px в CSS",
                "recommendation": "Используйте размер не менее 12–14px",
                "confidence": "low",
            })
            break

    return {
        "findings": findings[:20],
        "confidence": "low",
        "note": "Статические эвристики; реальные размеры элементов нужны в браузере.",
    }
