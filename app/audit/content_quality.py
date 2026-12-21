"""Measurable content heuristics; explicitly not an AI or spelling detector."""
from __future__ import annotations

import re
from collections import Counter
from itertools import pairwise
from typing import Any

from bs4 import BeautifulSoup, Comment

WORD_RE = re.compile(r"[A-Za-zА-Яа-яЁё0-9]+(?:[-'][A-Za-zА-Яа-яЁё0-9]+)*")
RU_RE = re.compile(r"[А-Яа-яЁё]")
EN_RE = re.compile(r"[A-Za-z]")
SENTENCE_RE = re.compile(r"[.!?]+(?:\s|$)")
VOWELS_RE = re.compile(r"[aeiouyAEIOUY]")

CLICHES = {
    "en": (
        re.compile(r"\b(?:unlock your potential|cutting[- ]edge|seamless experience|game[- ]changer|take it to the next level)\b", re.IGNORECASE),
        re.compile(r"\b(?:in today's (?:fast[- ]paced|digital) world|look no further|best[- ]in[- ]class)\b", re.IGNORECASE),
    ),
    "ru": (
        re.compile(r"(?:раскройте свой потенциал|передовые технологии|бесшовный опыт|выведите бизнес на новый уровень|не упустите возможность)", re.IGNORECASE),
        re.compile(r"(?:в современном мире|лучшее решение|инновационный подход)", re.IGNORECASE),
    ),
}
DEV_MARKERS = re.compile(r"\b(?:TODO|FIXME|HACK|XXX|PLACEHOLDER|LOREM IPSUM)\b", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b")
PHONE_RE = re.compile(r"(?:\+?7|8)[\s-]?\(?\d{3}\)?[\s-]?\d{3}[\s-]?\d{2}[\s-]?\d{2}")
INTERNAL_HOST_RE = re.compile(
    r"\b(?:[\w-]+\.(?:local|internal|lan|test|dev)|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+)\b",
    re.IGNORECASE,
)
FILLER_PATTERNS = (
    re.compile(
        r"(?:в современном мире|в сегодняшнем мире|в век технологий|не просто "
        r"|более того|важно отметить|стоит отметить|давайте разберёмся|давайте разберемся"
        r"|в заключение|подводя итог|если вы ищете|не упустите возможность)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:in today's (?:fast-paced|digital) world|it's important to note"
        r"|let's dive in|in conclusion|look no further|take it to the next level"
        r"|when it comes to)",
        re.IGNORECASE,
    ),
)
CTA_PATTERNS = re.compile(
    r"(?:узнать больше|подробнее|связаться с нами|начните прямо сейчас"
    r"|learn more|contact us|get started|read more)",
    re.IGNORECASE,
)
EM_DASH_RE = re.compile(r"—|--")


def _words(text: str) -> list[str]:
    return WORD_RE.findall(text)


def lexical_diversity(text: str) -> dict[str, Any]:
    words = [word.lower() for word in _words(text)]
    if not words:
        return {"words": 0, "unique_ratio": None, "avg_word_length": None}
    unique = set(words)
    return {
        "words": len(words),
        "unique_words": len(unique),
        "unique_ratio": round(len(unique) / len(words), 3),
        "avg_word_length": round(sum(len(word) for word in words) / len(words), 2),
    }


def cliche_counts(text: str) -> dict[str, int]:
    return {
        language: sum(len(pattern.findall(text)) for pattern in patterns)
        for language, patterns in CLICHES.items()
    }


def language_consistency(text: str) -> dict[str, Any]:
    ru = len(RU_RE.findall(text))
    en = len(EN_RE.findall(text))
    total = ru + en
    if not total:
        return {"ru_chars": 0, "en_chars": 0, "dominant": None, "mixed": False}
    dominant = "ru" if ru >= en else "en"
    minority = min(ru, en) / total
    return {
        "ru_chars": ru,
        "en_chars": en,
        "dominant": dominant,
        "mixed": minority > 0.2,
        "note": "Эвристика по символам; орфография не проверяется.",
    }


def heading_hierarchy(soup: BeautifulSoup) -> dict[str, Any]:
    levels = [int(tag.name[1]) for tag in soup.find_all(re.compile(r"^h[1-6]$"))]
    skips = [
        {"from": previous, "to": current}
        for previous, current in pairwise(levels)
        if current > previous + 1
    ]
    return {
        "levels": levels[:20],
        "h1_count": levels.count(1),
        "skips": skips[:10],
        "valid": bool(levels) and levels[0] == 1 and not skips and levels.count(1) == 1,
    }


def comment_signals(soup: BeautifulSoup) -> dict[str, Any]:
    comment_text = "\n".join(
        str(node) for node in soup.find_all(string=lambda value: isinstance(value, Comment))
    )
    return {
        "dev_markers": len(DEV_MARKERS.findall(comment_text)),
        "emails": len(EMAIL_RE.findall(comment_text)),
        "phones": len(PHONE_RE.findall(comment_text)),
        "internal_hosts": len(INTERNAL_HOST_RE.findall(comment_text)),
        "note": "Только текстовые комментарии HTML; JS/CSS не разбираются.",
    }


def readability(text: str, language: str | None = None) -> dict[str, Any]:
    words = _words(text)
    sentences = [part for part in SENTENCE_RE.split(text) if part.strip()]
    if not words or not sentences:
        return {"reading_ease": None, "avg_sentence_length": None, "note": "мало текста"}
    avg_sentence = len(words) / len(sentences)
    result: dict[str, Any] = {
        "words": len(words),
        "sentences": len(sentences),
        "avg_sentence_length": round(avg_sentence, 1),
    }
    if language == "en":
        syllables = sum(
            max(1, len(VOWELS_RE.findall(word.lower())))
            for word in words
        )
        result["reading_ease"] = round(
            206.835
            - 1.015 * avg_sentence
            - 84.6 * (syllables / len(words)),
            1,
        )
        result["method"] = "Flesch Reading Ease (approximation)"
    else:
        result["reading_ease"] = None
        result["method"] = "RU heuristic: avg sentence length only"
    result["note"] = "Рекомендация по читаемости, не оценка качества контента."
    return result


def analyze_ai_slop(soup: BeautifulSoup, visible_text: str) -> dict[str, Any]:
    """Heuristic signals of templated/boilerplate copy, not an AI detector."""
    words = _words(visible_text)
    word_count = len(words)
    if not words:
        return {
            "score": None,
            "label": "insufficient_text",
            "signals": [],
            "note": "Мало текста для оценки шаблонности.",
        }

    filler = sum(len(pattern.findall(visible_text)) for pattern in FILLER_PATTERNS)
    cta = len(CTA_PATTERNS.findall(visible_text))
    sentences = [part.strip() for part in SENTENCE_RE.split(visible_text) if part.strip()]
    openers = Counter(
        " ".join(word.lower() for word in _words(sentence)[:2])
        for sentence in sentences if len(_words(sentence)) >= 2
    )
    repeated_openers = sum(count - 1 for count in openers.values() if count >= 3)
    em_dashes = len(EM_DASH_RE.findall(visible_text))

    def per_thousand(value: int) -> float:
        return round(value * 1000 / word_count, 2)

    filler_rate = per_thousand(filler)
    dash_rate = per_thousand(em_dashes)
    signals: list[str] = []
    if filler_rate >= 8:
        signals.append("много общих фраз-заполнителей")
    if repeated_openers >= 2:
        signals.append("повторяющиеся начала предложений")
    if cta >= 3:
        signals.append("много одинаковых призывов к действию")
    if dash_rate >= 5:
        signals.append("избыточные тире в тексте")

    score = min(100, round(filler_rate * 3 + repeated_openers * 8 + cta * 5 + dash_rate * 3))
    label = "high" if score >= 50 else "medium" if score >= 25 else "low"
    return {
        "score": score,
        "label": label,
        "signals": signals,
        "metrics": {
            "words": word_count,
            "filler_per_1000_words": filler_rate,
            "repeated_sentence_openers": repeated_openers,
            "cta_count": cta,
            "em_dashes_per_1000_words": dash_rate,
        },
        "note": "Эвристика шаблонности текста, не детектор ИИ и не оценка качества.",
    }


def analyze_content_quality(soup: BeautifulSoup, html: str) -> dict[str, Any]:
    visible_text = soup.get_text(" ", strip=True)
    language = language_consistency(visible_text)
    return {
        "lexical_diversity": lexical_diversity(visible_text),
        "cliches": cliche_counts(visible_text),
        "language": language,
        "headings": heading_hierarchy(soup),
        "comments": comment_signals(soup),
        "readability": readability(visible_text, language.get("dominant")),
        "ai_slop": analyze_ai_slop(soup, visible_text),
        "disclaimer": "Эвристики текста; не детектор ИИ и не проверка орфографии.",
    }
