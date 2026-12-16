"""Real PDF report built with reportlab (Cyrillic via DejaVu when available)."""
from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas

FONT_CANDIDATES = (
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf",
)
SEVERITY_COLORS = {
    "critical": colors.HexColor("#B00020"),
    "high": colors.HexColor("#D84315"),
    "medium": colors.HexColor("#F9A825"),
    "low": colors.HexColor("#607D8B"),
}


def _register_font() -> str:
    for path in FONT_CANDIDATES:
        if not Path(path).exists():
            continue
        try:
            pdfmetrics.registerFont(TTFont("SiteDoctor", path))
            return "SiteDoctor"
        except (OSError, ValueError):
            continue
    return "Helvetica"


def _clean(text: object, font: str) -> str:
    value = str(text if text is not None else "")
    if font == "Helvetica":
        return value.encode("ascii", "ignore").decode("ascii") or "-"
    return value[:300]


def build_pdf(
    data: dict[str, Any], output_path: str, fixes: list[dict[str, Any]] | None = None
) -> bool:
    try:
        font = _register_font()
        pdf = canvas.Canvas(str(output_path), pagesize=A4)
        width, height = A4
        scores = data.get("scores") or {}
        sections = scores.get("scores") or {}
        y = height - 22 * mm

        pdf.setFillColor(colors.HexColor("#1F4E79"))
        pdf.rect(0, height - 18 * mm, width, 18 * mm, stroke=0, fill=1)
        pdf.setFillColor(colors.white)
        pdf.setFont(font, 16)
        pdf.drawString(18 * mm, height - 12 * mm, _clean("SiteDoctor — Audit Report", font))

        pdf.setFillColor(colors.black)
        pdf.setFont(font, 10)
        pdf.drawString(18 * mm, y, _clean(f"URL: {data.get('url', 'N/A')}", font))
        y -= 6 * mm
        pdf.drawString(
            18 * mm, y,
            _clean(f"Date: {datetime.now(UTC).strftime('%Y-%m-%d %H:%M UTC')}", font),
        )
        y -= 6 * mm
        pdf.drawString(
            18 * mm, y,
            _clean(
                f"Overall: {scores.get('overall_score', 'N/A')}/100 "
                f"(coverage {scores.get('coverage_percent', 'N/A')}%)",
                font,
            ),
        )
        y -= 10 * mm

        pdf.setFont(font, 12)
        pdf.drawString(18 * mm, y, _clean("Section scores", font))
        y -= 8 * mm
        for name, value in sections.items():
            if y < 40 * mm:
                pdf.showPage()
                y = height - 20 * mm
            pdf.setFont(font, 9)
            pdf.drawString(18 * mm, y, _clean(name, font))
            value_text = "n/a" if value is None else f"{value}/100"
            pdf.drawRightString(width - 18 * mm, y, value_text)
            if isinstance(value, (int, float)):
                bar_width = (width - 60 * mm) * max(0, min(100, value)) / 100
                pdf.setFillColor(colors.HexColor("#4CAF50"))
                pdf.rect(18 * mm, y - 4 * mm, bar_width, 2.5 * mm, stroke=0, fill=1)
                pdf.setFillColor(colors.black)
            y -= 8 * mm

        y -= 4 * mm
        pdf.setFont(font, 12)
        pdf.drawString(18 * mm, y, _clean("Security findings", font))
        y -= 8 * mm
        vulnerabilities = data.get("vulnerabilities") or {}
        for item in (vulnerabilities.get("findings") or [])[:15]:
            if y < 40 * mm:
                pdf.showPage()
                y = height - 20 * mm
            severity = str(item.get("severity") or "low")
            pdf.setFillColor(SEVERITY_COLORS.get(severity, colors.gray))
            pdf.setFont(font, 9)
            pdf.drawString(18 * mm, y, _clean(f"[{severity.upper()}]", font))
            pdf.setFillColor(colors.black)
            pdf.drawString(34 * mm, y, _clean(item.get("title"), font))
            y -= 6 * mm

        y -= 4 * mm
        pdf.setFont(font, 12)
        pdf.drawString(18 * mm, y, _clean("Top fixes", font))
        y -= 8 * mm
        for fix in (fixes or [])[:10]:
            if y < 40 * mm:
                pdf.showPage()
                y = height - 20 * mm
            pdf.setFont(font, 8)
            pdf.drawString(
                18 * mm, y,
                _clean(
                    f"{fix.get('priority')}: {fix.get('title')} — {fix.get('action')} "
                    f"(~+{fix.get('estimated_score_gain')})",
                    font,
                ),
            )
            y -= 6 * mm

        pdf.setFont(font, 8)
        pdf.setFillColor(colors.gray)
        pdf.drawString(
            18 * mm, 12 * mm,
            _clean("Heuristic audit; not a pentest or Lighthouse report.", font),
        )
        pdf.save()
        return True
    except (OSError, ValueError, TypeError):
        return False
