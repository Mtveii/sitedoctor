"""Opt-in headless browser accessibility audit (Playwright)."""
from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import urlparse

JS_A11Y = """
() => {
  const out = [];
  const sel = el => el.tagName.toLowerCase() + (el.id ? '#' + el.id : '');
  const allowed = ['button','link','checkbox','radio','textbox','tab','heading','img','presentation','none'];
  document.querySelectorAll('button, a[href], input, select, textarea, [role]').forEach(el => {
    const name = (el.getAttribute('aria-label') || el.getAttribute('title') || el.innerText || '').trim();
    if (!name && !el.getAttribute('aria-labelledby')) {
      out.push({selector: sel(el), kind: 'no_accessible_name', issue: 'no accessible name'});
    }
    const role = el.getAttribute('role');
    if (role && !allowed.includes(role.toLowerCase())) {
      out.push({selector: sel(el), kind: 'invalid_role', issue: 'invalid role: ' + role});
    }
    const tabindex = parseInt(el.getAttribute('tabindex') || '0', 10);
    if (tabindex > 0) {
      out.push({selector: sel(el), kind: 'positive_tabindex', issue: 'positive tabindex: ' + tabindex});
    }
  });
  document.querySelectorAll('img:not([alt])').forEach(el => {
    out.push({selector: sel(el), kind: 'missing_alt', issue: 'missing alt'});
  });
  document.querySelectorAll('video[autoplay], audio[autoplay]').forEach(el => {
    out.push({selector: sel(el), kind: 'autoplay', issue: 'autoplay media'});
  });
  return out.slice(0, 50);
}
"""

JS_CONTRAST = """
() => {
  const parse = value => {
    const match = String(value).match(/rgba?\\(([^)]+)\\)/);
    if (!match) return null;
    const parts = match[1].split(',').map(Number);
    return {r: parts[0], g: parts[1], b: parts[2], a: parts.length > 3 ? parts[3] : 1};
  };
  const luminance = color => {
    const channel = value => {
      value /= 255;
      return value <= 0.03928 ? value / 12.92 : Math.pow((value + 0.055) / 1.055, 2.4);
    };
    return 0.2126 * channel(color.r) + 0.7152 * channel(color.g) + 0.0722 * channel(color.b);
  };
  const background = element => {
    let current = element;
    while (current) {
      const color = parse(getComputedStyle(current).backgroundColor);
      if (color && color.a > 0) return color;
      current = current.parentElement;
    }
    return {r: 255, g: 255, b: 255, a: 1};
  };
  const out = [];
  document.querySelectorAll('p, span, a, h1, h2, h3, h4, li, button, label').forEach(el => {
    const text = (el.innerText || '').trim();
    if (!text) return;
    const foreground = parse(getComputedStyle(el).color);
    if (!foreground) return;
    const first = luminance(foreground);
    const second = luminance(background(el));
    const ratio = (Math.max(first, second) + 0.05) / (Math.min(first, second) + 0.05);
    if (ratio < 4.5) {
      out.push({
        selector: el.tagName.toLowerCase() + (el.id ? '#' + el.id : ''),
        kind: 'low_contrast',
        issue: 'contrast ratio ' + (Math.round(ratio * 100) / 100).toFixed(2) + ' < 4.5'
      });
    }
  });
  return out.slice(0, 30);
}
"""

JS_FOCUS = """
() => {
  const out = [];
  document.querySelectorAll('button, a[href], input, select, textarea').forEach(el => {
    const style = getComputedStyle(el);
    if ((style.outlineStyle === 'none' || style.outlineWidth === '0px') && !style.boxShadow) {
      out.push({
        selector: el.tagName.toLowerCase() + (el.id ? '#' + el.id : ''),
        kind: 'no_focus_style',
        issue: 'focus indicator removed'
      });
    }
  });
  return out.slice(0, 20);
}
"""


def _enrich(source: str, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "selector": item.get("selector", "document"),
            "issue": item.get("issue", ""),
            "kind": item.get("kind", source),
            "source": source,
            "severity": "high" if item.get("kind") == "low_contrast" else "medium",
            "recommendation": (
                "Обеспечьте контраст не ниже 4.5:1 (WCAG AA)"
                if item.get("kind") == "low_contrast"
                else "Исправьте разметку и доступное имя элемента"
            ),
            "confidence": "medium",
        }
        for item in items
    ]


async def audit_with_browser(
    url: str,
    timeout_seconds: int = 30,
    screenshots: bool = False,
    screenshot_dir: str = "data/screenshots",
) -> dict[str, Any]:
    """Run a real browser audit; never breaks the main audit on browser failure."""
    result: dict[str, Any] = {
        "enabled": True,
        "error": None,
        "rendered_title": None,
        "dom_nodes": None,
        "js_errors": [],
        "findings": [],
        "screenshots": [],
        "confidence": "none",
        "note": "Требует установленного Chromium (playwright install chromium).",
    }
    try:
        from playwright.async_api import Error as PlaywrightError
        from playwright.async_api import async_playwright
    except ImportError as exc:
        result["error"] = f"Playwright недоступен: {exc}"
        return result

    try:
        async with async_playwright() as playwright:
            browser = await playwright.chromium.launch(headless=True)
            try:
                context = await browser.new_context(viewport={"width": 1280, "height": 900})
                page = await context.new_page()
                js_errors: list[str] = []
                page.on("pageerror", lambda error: js_errors.append(str(error)))
                await page.goto(
                    url, wait_until="domcontentloaded", timeout=timeout_seconds * 1000
                )
                await page.wait_for_timeout(300)
                result["rendered_title"] = await page.title()
                result["dom_nodes"] = await page.evaluate("() => document.querySelectorAll('*').length")
                result["js_errors"] = js_errors[:10]
                raw = await page.evaluate(JS_A11Y)
                contrast = await page.evaluate(JS_CONTRAST)
                focus = await page.evaluate(JS_FOCUS)
                result["findings"] = [
                    *_enrich("dom", raw),
                    *_enrich("contrast", contrast),
                    *_enrich("focus", focus),
                ]
                result["confidence"] = "high"

                if screenshots:
                    target = Path(screenshot_dir)
                    target.mkdir(parents=True, exist_ok=True)
                    host = urlparse(url).hostname or "site"
                    desktop = target / f"{host}_desktop.png"
                    await page.screenshot(path=str(desktop), full_page=False)
                    result["screenshots"].append(str(desktop))
                    await page.set_viewport_size({"width": 390, "height": 844})
                    mobile = target / f"{host}_mobile.png"
                    await page.screenshot(path=str(mobile), full_page=False)
                    result["screenshots"].append(str(mobile))
            finally:
                await browser.close()
    except (PlaywrightError, OSError, TimeoutError, ValueError) as exc:
        result["error"] = str(exc)
        result["findings"] = []
        result["confidence"] = "none"
    return result
