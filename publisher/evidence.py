"""Evidence pictures for a published report, drawn here from Atari's evidence cards.

Atari writes each card as data (campaigns/feeds/evidence.json there): a title, a day, up to four
numbered rows and one caption per row. This module checks every word of a card before anything is
drawn, then draws the picture: numbered boxes around each value, captions printed under the picture
in the report. Because the picture is drawn from text that was already checked, there is nothing to
read back out of the pixels and nothing to redact. The PNG carries no metadata.

A card that fails a check holds the whole report, the same as a research trail step.
"""

from __future__ import annotations

import io
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple

MAX_CARDS = 6
MAX_ROWS = 4
WIDTH = 1200
_KEY = re.compile(r"^card-[a-z0-9-]{1,30}$")
_DAY = re.compile(r"^(\d{4}-\d{2}-\d{2})?$")
# What may stand inside a box: counts, days, fixed words, a family name. Nothing with a dot or a slash.
_VALUE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 &_-]{0,39}$")
_WORDS = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ,;&'()-]{0,119}$")
FONT_DIRS = ("/usr/share/fonts/truetype/dejavu", "/usr/share/fonts/dejavu", "/Library/Fonts", "C:/Windows/Fonts")
BG, LINE, TEXT, DIM, ACCENT = (13, 17, 23), (43, 51, 61), (230, 237, 243), (139, 148, 158), (63, 210, 139)


def load_evidence(atari: Path) -> Dict[str, Any]:
    """campaigns/feeds/evidence.json from Atari: {finding id: [cards]}. Missing or unreadable means none."""
    try:
        data = json.loads((atari / "campaigns" / "feeds" / "evidence.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def public_cards(cards: Any, leaks) -> Tuple[List[Dict[str, Any]], List[str]]:
    """(cards to draw, problems). Hidden cards are left out. `leaks` is the trail's (what, pattern) list."""
    out: List[Dict[str, Any]] = []
    problems: List[str] = []
    for card in cards if isinstance(cards, list) else []:
        if not isinstance(card, dict) or card.get("hidden"):
            continue
        key = str(card.get("key") or "")
        rows, captions = card.get("rows"), card.get("captions")
        name = f"evidence picture '{key[:40]}'"
        if not _KEY.match(key) or not isinstance(rows, list) or not isinstance(captions, list) \
                or not 1 <= len(rows) <= MAX_ROWS or len(captions) != len(rows) or not _DAY.match(str(card.get("day") or "")):
            problems.append(f"{name} is malformed")
            continue
        title = str(card.get("title") or "")
        clean_rows, clean_captions, words = [], [], [title]
        for n, (row, cap) in enumerate(zip(rows, captions), 1):
            if not isinstance(row, dict) or not isinstance(cap, dict) or row.get("n") != n or cap.get("n") != n:
                problems.append(f"{name} is malformed")
                break
            label, value, text = str(row.get("label") or ""), str(row.get("value") or ""), str(cap.get("text") or "")
            if not _VALUE.match(value) and not _DAY.match(value) or not value:
                problems.append(f"{name} has a value that is not a count, day or plain word")
                break
            clean_rows.append({"n": n, "label": label, "value": value})
            clean_captions.append(text)
            words += [label, value, text]
        else:
            if not all(_WORDS.match(w) for w in words if not _DAY.match(w)):
                problems.append(f"{name} has text outside the allowed characters")
                continue
            hits = sorted({what for w in words for what, pattern in leaks if pattern.search(w) and not _DAY.match(w)})
            if hits:
                problems.append(f"{name} contains {', '.join(hits)}")
                continue
            alt = f"{title}: " + "; ".join(f"{r['label']} {r['value']}" for r in clean_rows) + "."
            out.append({"key": key, "title": title, "day": str(card.get("day") or ""), "rows": clean_rows,
                        "captions": clean_captions, "alt": alt})
    return out[:MAX_CARDS], problems


def _font(size: int, bold: bool = False):
    from PIL import ImageFont

    name = "DejaVuSansMono-Bold.ttf" if bold else "DejaVuSansMono.ttf"
    for folder in FONT_DIRS:
        path = Path(folder) / name
        if path.is_file():
            return ImageFont.truetype(str(path), size)
    return ImageFont.load_default(size)


def draw(card: Dict[str, Any]) -> bytes:
    """The picture for one checked card, as PNG bytes with no metadata."""
    from PIL import Image, ImageDraw

    pad, row_h = 48, 92
    height = pad + 70 + row_h * len(card["rows"]) + 70
    img = Image.new("RGB", (WIDTH, height), BG)
    d = ImageDraw.Draw(img)
    d.rectangle([1, 1, WIDTH - 2, height - 2], outline=LINE, width=2)
    head, body, small, num = _font(30, True), _font(30), _font(20), _font(26, True)
    d.text((pad, pad), card["title"].upper(), font=head, fill=TEXT)
    if card["day"]:
        d.text((WIDTH - pad, pad), card["day"], font=body, fill=DIM, anchor="ra")
    y = pad + 56
    d.line([pad, y, WIDTH - pad, y], fill=LINE, width=2)
    y += 22
    for row in card["rows"]:
        d.text((pad, y + row_h / 2 - 8), row["label"], font=body, fill=DIM, anchor="lm")
        text_w = d.textlength(row["value"], font=head)
        box_w = int(text_w) + 44 + 40
        x1, x0, top, bottom = WIDTH - pad, WIDTH - pad - box_w, y + 10, y + row_h - 26
        d.rectangle([x0, top, x1, bottom], outline=ACCENT, width=4)
        d.rectangle([x0, top, x0 + 40, bottom], fill=ACCENT)
        d.text((x0 + 20, (top + bottom) / 2), str(row["n"]), font=num, fill=BG, anchor="mm")
        d.text((x0 + 40 + 22, (top + bottom) / 2), row["value"], font=head, fill=TEXT, anchor="lm")
        y += row_h
    d.text((WIDTH - pad, height - pad + 8), "RONINSEC THREAT INTELLIGENCE", font=small, fill=(110, 118, 129), anchor="rs")
    buffer = io.BytesIO()
    img.save(buffer, format="PNG")  # a fresh image: no text chunks, no EXIF, nothing from anywhere else
    return buffer.getvalue()


def markdown(pictures: List[Dict[str, Any]], raw_base: str) -> List[str]:
    """Each picture with its numbered captions underneath."""
    lines: List[str] = []
    for pic in pictures:
        lines += [f"![{pic['alt']}]({raw_base + pic['file']})", ""]
        lines += [f"{n}. {text}" for n, text in enumerate(pic["captions"], 1)] + [""]
    return lines
