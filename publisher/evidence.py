"""Evidence pictures for a published report, drawn here from Atari's evidence cards.

Atari writes each card as data (campaigns/feeds/evidence.json there): a title, a day, up to four
numbered rows and one caption per row. This module checks every word of a card before anything is
drawn, then draws the picture: numbered boxes around each value, captions printed under the picture
in the report. A drawn card comes only from checked text, so there is nothing to read back.

Tool screenshots (`kind: shot`) are different: their text is read back with Tesseract and every
address or host name in it must be one of the report's own indicators (public_shots). Both kinds
are re-encoded with no metadata.

A card or screenshot that fails a check holds the whole report, the same as a research trail step.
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
    for order, card in enumerate(cards if isinstance(cards, list) else []):
        if not isinstance(card, dict) or card.get("hidden") or card.get("kind") == "shot":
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
            out.append({"key": key, "kind": "card", "order": order, "title": title, "day": str(card.get("day") or ""), "rows": clean_rows,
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


# --------------------------------------------------------------------------- screenshots

# Real screenshots from Kaginawa and Shikoro. The tool drew an already redacted view, but these are
# pixels, so before release the text is read back out of each one (Tesseract) and checked: no
# address, key, handle, link or host name may appear unless it is one of the report's own
# indicators. If the text cannot be read, or anything is in doubt, the report is held.
_SHOT_KEY = re.compile(r"^shot-(kaginawa|shikoro)-[1-9]\d?$")
_SHOT_FILE = re.compile(r"^evidence/shots/(kaginawa|shikoro)\.rj-[0-9a-f]{10}\.[1-9]\.png$")
MAX_SHOT_BYTES = 200 * 1024
MAX_SHOT_W, MAX_SHOT_H = 1200, 1600
_CAPTION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ,;&'()-]{0,119}$")
# Words OCR may read that look like host names but are file names.
_FILE_EXT = {"exe", "dll", "sys", "json", "txt", "bat", "ps1", "vbs", "js", "tmp", "dat", "log", "ini", "cfg", "xml", "yar",
             "yaml", "yml", "lnk", "zip", "rar", "7z", "msi", "png", "jpg", "pdf", "doc", "docx", "xls", "xlsx", "apk", "dex", "so"}
_HOSTLIKE = re.compile(r"\b[A-Za-z0-9-]+(?:(?:\.|\[\.\])[A-Za-z0-9-]+)*(?:\.|\[\.\])([A-Za-z]{2,24})\b")
_IPLIKE = re.compile(r"\b\d{1,3}(?:(?:\.|\[\.\])\d{1,3}){3}\b")
_HASHLIKE = re.compile(r"\b[A-Fa-f0-9]{32,}\b")
# Always a hold, whatever the report lists.
_NEVER = (
    ("an email address", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z]{2,}")),
    ("an onion address", re.compile(r"\.onion\b", re.I)),
    ("a handle", re.compile(r"(?<![\w.])@[A-Za-z0-9_]{2,}")),
    ("a wallet address", re.compile(r"\b(?:bc1[a-z0-9]{20,}|0x[a-fA-F0-9]{40})\b")),
    ("a key or token", re.compile(r"(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_|AKIA[0-9A-Z]{16}|xox[abpr]-|eyJ[A-Za-z0-9_-]{20,}|token=|api[_-]?key)", re.I)),
    ("a private or loopback address", re.compile(r"\b(?:10|127)(?:\.|\[\.\])\d+(?:\.|\[\.\])\d+(?:\.|\[\.\])\d+\b|\b192(?:\.|\[\.\])168(?:\.|\[\.\])|\b172(?:\.|\[\.\])(?:1[6-9]|2\d|3[01])(?:\.|\[\.\])")),
)


def _norm(value: str) -> str:
    return value.replace("[.]", ".").replace("(.)", ".").strip(".,;:()[]'\"").lower()


def allowed_values(iocs: List[Dict[str, Any]]) -> set:
    """The report's own indicators, refanged and lower-case, with each URL's host."""
    out = set()
    for row in iocs:
        value = _norm(str(row.get("value") or ""))
        if value:
            out.add(value)
            host = re.sub(r"^[a-z]+://", "", value).split("/")[0].split(":")[0]
            out.add(host)
    return out


def read_text(png: bytes) -> str | None:
    """The words in a picture, read by Tesseract at double size. None when Tesseract is missing or fails."""
    import shutil
    import subprocess
    import tempfile

    from PIL import Image, ImageOps, ImageStat

    exe = shutil.which("tesseract")
    if not exe:
        return None
    img = Image.open(io.BytesIO(png)).convert("L")
    img = img.resize((img.width * 2, img.height * 2))
    if ImageStat.Stat(img).mean[0] < 128:  # dark screens read better inverted
        img = ImageOps.invert(img)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "shot.png"
        img.save(path)
        try:
            done = subprocess.run([exe, str(path), "stdout", "--psm", "11"], capture_output=True, timeout=120)
        except (OSError, subprocess.TimeoutExpired):
            return None
    return done.stdout.decode("utf-8", "replace") if done.returncode == 0 else None


def text_problems(text: str, allowed: set) -> List[str]:
    """What in a screenshot's text stops a release."""
    found = sorted({what for what, pattern in _NEVER if pattern.search(text)})
    for match in _IPLIKE.finditer(text):
        if _norm(match.group()) not in allowed:
            found.append(f"the address {match.group()[:40]}, which is not one of this report's indicators")
    for match in _HASHLIKE.finditer(text):
        if _norm(match.group()) not in allowed:
            found.append("a long hash or secret that is not one of this report's indicators")
    for match in _HOSTLIKE.finditer(text):
        if match.group(1).lower() in _FILE_EXT or _IPLIKE.fullmatch(match.group()):
            continue
        if _norm(match.group()) not in allowed:
            found.append(f"the name {match.group()[:60]}, which is not one of this report's indicators")
    return list(dict.fromkeys(found))[:5]


def mark(png: bytes, boxes: List[Dict[str, int]]) -> bytes:
    """The screenshot with its numbered boxes drawn in, re-encoded with no metadata."""
    from PIL import Image, ImageDraw

    src = Image.open(io.BytesIO(png)).convert("RGB")
    img = Image.new("RGB", src.size, BG)  # a fresh image: nothing of the original file but its pixels
    img.paste(src)
    d = ImageDraw.Draw(img)
    num = _font(18, True)
    for box in boxes:
        x0, y0, x1, y1 = box["x"], box["y"], box["x"] + box["w"], box["y"] + box["h"]
        d.rectangle([x0, y0, x1, y1], outline=ACCENT, width=4)
        # The number sits just left of its box, so it never covers the box above or below.
        tag_x = x0 - 28 if x0 >= 28 else x0
        d.rectangle([tag_x, y0, tag_x + 28, y1], fill=ACCENT)
        d.text((tag_x + 14, (y0 + y1) / 2), str(box["n"]), font=num, fill=BG, anchor="mm")
    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    return buffer.getvalue()


def public_shots(cards: Any, atari: Path, iocs: List[Dict[str, Any]], reader=read_text,
                 protected=None) -> Tuple[List[Dict[str, Any]], List[str]]:
    """(screenshots ready to publish, problems). Hidden ones are left out; any problem holds the report."""
    from PIL import Image

    out: List[Dict[str, Any]] = []
    problems: List[str] = []
    allowed = allowed_values(iocs)
    listed = cards if isinstance(cards, list) else []
    for order, card in enumerate(listed):
        if not isinstance(card, dict) or card.get("kind") != "shot" or card.get("hidden"):
            continue
        key, rel = str(card.get("key") or ""), str(card.get("file") or "")
        name = f"screenshot '{key[:40]}'"
        boxes, captions = card.get("boxes"), card.get("captions")
        if not _SHOT_KEY.match(key) or not _SHOT_FILE.match(rel) or not isinstance(boxes, list) or not isinstance(captions, list) \
                or not 1 <= len(boxes) <= 8 or len(captions) != len(boxes) or not _DAY.match(str(card.get("day") or "")):
            problems.append(f"{name} is malformed")
            continue
        path = atari / "campaigns" / rel
        try:
            png = path.read_bytes()
            with Image.open(io.BytesIO(png)) as img:
                img.verify()
                size = img.size
            fmt_ok = png.startswith(b"\x89PNG")
        except (OSError, ValueError, SyntaxError):
            problems.append(f"{name} cannot be read")
            continue
        if not fmt_ok or len(png) > MAX_SHOT_BYTES or size[0] > MAX_SHOT_W or size[1] > MAX_SHOT_H:
            problems.append(f"{name} is not a PNG within the size limits")
            continue
        try:
            clean_boxes = [{"n": n, **{k: int(b[k]) for k in ("x", "y", "w", "h")}} for n, b in enumerate(boxes, 1)]
        except (KeyError, TypeError, ValueError):
            problems.append(f"{name} is malformed")
            continue
        texts = [" ".join(str(c.get("text") if isinstance(c, dict) else "").split()) for c in captions]
        title = str(card.get("title") or "")
        if any(b["x"] < 0 or b["y"] < 0 or b["x"] + b["w"] > size[0] or b["y"] + b["h"] > size[1] for b in clean_boxes) \
                or not all(_CAPTION.match(t) for t in texts + [title]):
            problems.append(f"{name} has a box outside the picture or a caption outside plain words")
            continue
        text = reader(png)
        if text is None:
            problems.append(f"{name} could not be read back (is Tesseract installed?), so it was not checked")
            continue
        hits = text_problems(text + "\n" + "\n".join(texts), allowed)
        if protected and protected.find(text):  # the publisher's real identity, by number only
            hits.append("a protected identifier from PROTECTED_IDENTIFIERS")
        if hits:
            problems.append(f"{name} shows {'; '.join(hits)}")
            continue
        alt = f"Screenshot, {title}: " + "; ".join(f"{n}. {t}" for n, t in enumerate(texts, 1)) + "."
        out.append({"key": key, "kind": "shot", "order": order, "title": title, "alt": alt,
                    "captions": texts, "png": mark(png, clean_boxes)})
    return out, problems


def shot_digest(atari: Path, cards: Any) -> str:
    """A digest of the screenshot files a finding lists, so a new picture under the same name re-renders."""
    import hashlib

    digest = hashlib.sha256()
    for card in cards if isinstance(cards, list) else []:
        rel = str(card.get("file") or "") if isinstance(card, dict) else ""
        if _SHOT_FILE.match(rel):
            try:
                digest.update(rel.encode() + (atari / "campaigns" / rel).read_bytes())
            except OSError:
                digest.update(rel.encode())
    return digest.hexdigest()[:16]
