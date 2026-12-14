"""The publisher's real identity never goes out. All identities here are made up."""
import json
import struct
import subprocess
import sys
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import persona_guard as pg  # noqa: E402
import publish  # noqa: E402
from test_publish import NOW, LATER, TRAIL, finding, make_atari, with_trails  # noqa: E402

TERMS = "Jane Q Example\njane.example@mail.test\n# a comment\n+1 (555) 010-4477\nAl\n"


def test_terms_and_matching():
    terms = pg.load_terms(TERMS)
    assert terms == ["Jane Q Example", "jane.example@mail.test", "+1 (555) 010-4477", "Al"]
    m = pg.Matcher(terms)
    assert m.find("by jane.q.example") == [(1, 1)]
    assert m.find("line one\nmail jane.example@mail.test") == [(2, 2)]
    assert m.find("ping jane_example") == [(2, 1)]          # the email's local part alone
    assert m.find("call 555-010-4477") == [(3, 1)]
    assert m.find("Al went home; Janet Q Examples") == []  # too short, or a different name
    assert not pg.Matcher([])


def test_problems_never_repeat_the_identifier():
    m = pg.Matcher(pg.load_terms(TERMS))
    msg = pg.problems(["note by Jane Q Example"], m)
    assert msg and "Jane" not in msg[0] and "#1" in msg[0]
    assert pg.problems(["clean"], m) == []
    assert pg.problems(["Jane Q Example"], pg.Matcher([])) == []


def test_a_report_naming_the_publisher_is_held(tmp_path, monkeypatch):
    monkeypatch.setenv(pg.ENV, TERMS)
    atari = make_atari(tmp_path, [finding("at-a"), finding("at-b")],
                       "at-a: {verdict: confirmed, note: 'Seen by Jane Q Example at work'}\nat-b: {verdict: confirmed}\n")
    out = tmp_path / "cti"
    out.mkdir()
    stats = publish.publish(atari, out, NOW)
    assert stats["held"] == 1 and stats["published"] == 1
    assert set(json.loads((out / "index.json").read_text())["reports"]) == {"at-b"}
    # Without the secret the same note goes out: the check needs the list.
    monkeypatch.delenv(pg.ENV)
    assert publish.publish(atari, out, LATER)["published"] == 1


def test_trail_and_finding_text_are_checked(tmp_path, monkeypatch):
    monkeypatch.setenv(pg.ENV, "Springfield")
    trail = [dict(TRAIL[0]), dict(TRAIL[1], public="An infrastructure pivot from Springfield found 2 related indicators.")]
    atari = make_atari(tmp_path, [finding("at-a")], "at-a: {verdict: confirmed}\n")
    with_trails(atari, {"at-a": trail})
    out = tmp_path / "cti"
    out.mkdir()
    assert publish.publish(atari, out, NOW)["held"] == 1


def _png(text=False):
    def ck(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    raw = b"\x89PNG\r\n\x1a\n" + ck(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
    if text:
        raw += ck(b"tEXt", b"Author\x00someone")
    return raw + ck(b"IDAT", zlib.compress(b"\x00\x00\x00\x00")) + ck(b"IEND", b"")


def test_picture_metadata():
    assert pg.picture_metadata(_png()) == []
    assert pg.picture_metadata(_png(True)) == ["PNG tEXt chunk"]
    jpeg = b"\xff\xd8" + b"\xff\xe1" + struct.pack(">H", 8) + b"Exif\x00\x00" + b"\xff\xda"
    assert pg.picture_metadata(jpeg) == ["JPEG EXIF/XMP segment"]


def test_guard_command_on_changed_files(tmp_path, monkeypatch, capsys):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / ".atari").mkdir()
    (tmp_path / ".atari" / "x.md").write_text("Jane Q Example")        # the Atari checkout is not released
    (tmp_path / "reports").mkdir()
    (tmp_path / "reports" / "ok.md").write_text("A clean report.\n")
    (tmp_path / "reports" / "shot.png").write_bytes(_png())
    monkeypatch.setenv(pg.ENV, TERMS)
    assert pg.main(["--root", str(tmp_path), "--changed"]) == 0
    (tmp_path / "reports" / "bad.md").write_text("Title\n\nThanks jane.q.example\n")
    (tmp_path / "reports" / "meta.png").write_bytes(_png(True))
    assert pg.main(["--root", str(tmp_path), "--changed"]) == 1
    out = capsys.readouterr().out
    assert "reports/bad.md:3: protected identifier #1" in out
    assert "reports/meta.png: picture still carries metadata" in out
    assert "jane" not in out.lower()
    monkeypatch.delenv(pg.ENV)
    assert pg.main(["--root", str(tmp_path), "--all"]) == 1   # metadata is still checked
    assert "is not set" in capsys.readouterr().out
