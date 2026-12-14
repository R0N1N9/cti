"""Keep the publisher's real identity out of everything this public repo releases.

The identifiers to protect (real names, personal emails, usernames, phones, places, employers) are never
written into this repo. They come from the PROTECTED_IDENTIFIERS secret, one per line, which the
Kemuridama layer of Katana fills in ("Copy for the cti release check"). Without the secret nothing is
matched and a warning says so.

Two uses:
  * publish.py asks `problems(texts)` for every report it is about to release (finding, review note,
    research trail, evidence captions, screenshot text, STIX, YARA). A hit holds the report.
  * The workflow runs this file on everything the publish run changed before it commits
    (`--changed`), or on the whole tree on request (`--all`). A hit fails the run, so nothing is pushed.
    It also fails on a picture that still carries metadata (PNG text/EXIF chunks, JPEG EXIF/XMP/comments).

Output never repeats a protected identifier: Actions logs of a public repo are public. Hits are named
by file, line and the identifier's number in the list.
"""
from __future__ import annotations

import argparse
import os
import re
import struct
import subprocess
import sys
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Tuple

ENV = "PROTECTED_IDENTIFIERS"
_WORD = r"0-9A-Za-zÀ-￿"
TEXT_EXT = {".md", ".json", ".csv", ".yar", ".yml", ".yaml", ".txt", ".html", ".xml", ".stix"}
SKIP_DIRS = {".git", ".atari", "node_modules", "__pycache__"}


def load_terms(raw: Optional[str] = None) -> List[str]:
    raw = os.environ.get(ENV, "") if raw is None else raw
    out: List[str] = []
    for line in re.split(r"[\n;]", raw):
        t = " ".join(line.split())
        if t and not t.startswith("#") and t not in out:
            out.append(t)
    return out


def _pattern(term: str):
    parts = [p for p in re.split(rf"[^{_WORD}]+", term) if p]
    if not parts or sum(len(p) for p in parts) < 3:
        return None
    body = r"[\W_]*".join(re.escape(p) for p in parts)
    return re.compile(rf"(?<![{_WORD}]){body}(?![{_WORD}])", re.I)


class Matcher:
    """Finds protected identifiers however they are spaced or punctuated; phones by their digits."""

    def __init__(self, terms: Sequence[str]):
        self.rules: List[Tuple[int, object]] = []
        for n, term in enumerate(terms, 1):
            digits = re.sub(r"\D", "", term)
            if len(digits) >= 7 and len(digits) >= len(re.sub(r"[\s()+.-]", "", term)) - 1:
                self.rules.append((n, ("phone", digits[-9:])))
                continue
            rx = _pattern(term)
            if rx:
                self.rules.append((n, rx))
            if "@" in term:
                local = term.split("@")[0]
                lrx = _pattern(local) if len(re.sub(r"\W", "", local)) >= 5 else None
                if lrx:
                    self.rules.append((n, lrx))

    def __bool__(self) -> bool:
        return bool(self.rules)

    def find(self, text: str) -> List[Tuple[int, int]]:
        """[(identifier number, line)] for every hit in `text`."""
        hits = set()
        for n, rule in self.rules:
            if isinstance(rule, tuple):
                for m in re.finditer(r"\+?\d[\d\s().-]{5,}\d", text):
                    if re.sub(r"\D", "", m.group()).endswith(rule[1]):
                        hits.add((n, text.count("\n", 0, m.start()) + 1))
            else:
                for m in rule.finditer(text):
                    hits.add((n, text.count("\n", 0, m.start()) + 1))
        return sorted(hits)


def problems(texts: Iterable[str], matcher: Optional[Matcher] = None) -> List[str]:
    """Release problems for publish.py. Never includes the identifier itself."""
    matcher = matcher if matcher is not None else Matcher(load_terms())
    if not matcher:
        return []
    found = sorted({n for t in texts for n, _ in matcher.find(str(t or ""))})
    if not found:
        return []
    return [f"it contains protected identifier(s) #{', #'.join(map(str, found))} from {ENV}"]


def picture_metadata(data: bytes) -> List[str]:
    """Metadata left in a PNG or JPEG, by name only."""
    out: List[str] = []
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        i = 8
        while i + 8 <= len(data):
            ln = struct.unpack(">I", data[i:i + 4])[0]
            kind = data[i + 4:i + 8]
            if kind in (b"tEXt", b"zTXt", b"iTXt", b"eXIf", b"tIME"):
                out.append(f"PNG {kind.decode()} chunk")
            if kind == b"IEND":
                break
            i += 12 + ln
    elif data.startswith(b"\xff\xd8"):
        i = 2
        while i + 4 <= len(data) and data[i] == 0xFF:
            marker = data[i + 1]
            if marker == 0xDA:
                break
            ln = struct.unpack(">H", data[i + 2:i + 4])[0]
            if marker == 0xE1:
                out.append("JPEG EXIF/XMP segment")
            elif marker == 0xFE:
                out.append("JPEG comment")
            i += 2 + ln
    return sorted(set(out))


def changed_files(root: Path) -> List[Path]:
    done = subprocess.run(["git", "-C", str(root), "status", "--porcelain", "-uall"], capture_output=True, text=True)
    out = []
    for line in done.stdout.splitlines():
        path = line[3:].split(" -> ")[-1].strip('"')
        if line[:2].strip() != "D" and (root / path).is_file() and not (set(Path(path).parts) & SKIP_DIRS):
            out.append(root / path)
    return out


def all_files(root: Path) -> List[Path]:
    return [p for p in root.rglob("*") if p.is_file() and not (set(p.relative_to(root).parts) & SKIP_DIRS)]


def scan(files: Sequence[Path], root: Path, matcher: Matcher) -> List[str]:
    errors = []
    for p in files:
        rel = p.relative_to(root) if p.is_relative_to(root) else p
        try:
            data = p.read_bytes()
        except OSError:
            continue
        if p.suffix.lower() in (".png", ".jpg", ".jpeg"):
            for what in picture_metadata(data):
                errors.append(f"{rel}: picture still carries metadata ({what})")
            continue
        if p.suffix.lower() not in TEXT_EXT or b"\x00" in data[:4096]:
            continue
        for n, line in matcher.find(data.decode("utf-8", "replace")):
            errors.append(f"{rel}:{line}: protected identifier #{n}")
    return errors


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Fail when released files carry a protected identifier or picture metadata")
    ap.add_argument("--root", type=Path, default=Path("."))
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--changed", action="store_true", help="only files changed or added in the working tree (default)")
    group.add_argument("--all", action="store_true", help="every file in the repo")
    ap.add_argument("files", nargs="*", type=Path)
    a = ap.parse_args(argv)
    root = a.root.resolve()
    matcher = Matcher(load_terms())
    if not matcher:
        print(f"::warning::{ENV} is not set, so released files are not checked for the publisher's real identity. "
              "Pictures are still checked for metadata.")
    files = [f.resolve() for f in a.files] if a.files else (all_files(root) if a.all else changed_files(root))
    errors = scan(files, root, matcher)
    for e in errors:
        print(f"::error::{e}")
    print(f"persona guard: {len(files)} file(s) checked, {len(errors)} problem(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
