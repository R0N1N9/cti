import csv
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import misp  # noqa: E402
import publish  # noqa: E402
from test_publish import ANALYST, LATER, NOW, finding, make_atari  # noqa: E402


def events(out):
    return {p.stem: json.loads(p.read_text())["Event"] for p in (out / "misp").glob("*-*-*.json")}


def setup(tmp_path, review="at-a: {verdict: confirmed}\n", **kw):
    atari = make_atari(tmp_path, [finding("at-a", **kw)], review)
    (atari / "campaigns" / "feeds" / "rules.json").write_text(json.dumps([
        {"finding_id": "at-a", "fmt": "yara", "basis": "custom", "body": ANALYST}]))
    out = tmp_path / "cti"
    out.mkdir()
    return atari, out


def test_a_published_report_becomes_one_event_with_manifest_and_hashes(tmp_path):
    atari, out = setup(tmp_path)
    publish.publish(atari, out, NOW)
    evs = events(out)
    assert len(evs) == 1
    (uid, ev), = evs.items()
    assert ev["uuid"] == uid and ev["info"].startswith("CTI-2026-0001: ") and ev["published"] is True
    assert {"name": "tlp:clear", "colour": "#ffffff"} in ev["Tag"]
    by_type = {a["type"]: a for a in ev["Attribute"]}
    assert by_type["domain"]["value"] == "evil.example" and by_type["domain"]["to_ids"] is True
    assert by_type["domain"]["category"] == "Network activity"
    assert "rule " in by_type["yara"]["value"] and by_type["yara"]["to_ids"] is True
    assert by_type["link"]["to_ids"] is False
    manifest = json.loads((out / "misp" / "manifest.json").read_text())
    assert list(manifest) == [uid] and manifest[uid]["timestamp"] == ev["timestamp"]
    rows = list(csv.reader((out / "misp" / "hashes.csv").read_text().splitlines()))
    assert [hashlib.md5(b"evil.example").hexdigest(), uid] in rows
    assert len(rows) == len(ev["Attribute"])


def test_uuids_and_timestamps_hold_until_the_report_changes(tmp_path):
    atari, out = setup(tmp_path)
    publish.publish(atari, out, NOW)
    before = {p.name: p.read_text() for p in (out / "misp").iterdir()}
    publish.publish(atari, out, LATER)
    assert {p.name: p.read_text() for p in (out / "misp").iterdir()} == before

    (atari / "campaigns" / "findings" / "at-a.json").write_text(json.dumps(finding(
        "at-a", content_hash="h2", indicators=[
            {"indicator_type": "domain", "defanged_value": "evil[.]example", "category": "c2", "labels": []},
            {"indicator_type": "ipv4", "defanged_value": "203.0.113[.]9", "category": "c2", "labels": []}])))
    publish.publish(atari, out, LATER)
    (uid, ev), = events(out).items()
    assert f"{uid}.json" in before
    old = json.loads(before[f"{uid}.json"])["Event"]
    assert int(ev["timestamp"]) > int(old["timestamp"])
    ip = [a for a in ev["Attribute"] if a["type"] == "ip-dst"]
    assert ip and ip[0]["value"] == "203.0.113.9"
    same = {a["uuid"] for a in old["Attribute"] if a["type"] == "domain"}
    assert same == {a["uuid"] for a in ev["Attribute"] if a["type"] == "domain"}


def test_a_withdrawn_report_leaves_the_feed_and_is_listed_for_deletion(tmp_path):
    atari, out = setup(tmp_path)
    publish.publish(atari, out, NOW)
    (uid, _), = events(out).items()
    (atari / "campaigns" / "review.yml").write_text("at-a: {verdict: confirmed, publish: false}\n")
    publish.publish(atari, out, LATER)
    assert events(out) == {}
    assert json.loads((out / "misp" / "manifest.json").read_text()) == {}
    assert (out / "misp" / "hashes.csv").read_text() == ""
    gone = json.loads((out / "misp" / "withdrawn.json").read_text())["events"]
    assert gone == {uid: {"report": "CTI-2026-0001", "withdrawn": "2026-12-14"}}
    assert "evil" not in (out / "misp" / "withdrawn.json").read_text()

    (atari / "campaigns" / "review.yml").write_text("at-a: {verdict: confirmed}\n")
    publish.publish(atari, out, LATER)
    assert list(events(out)) == [uid]
    assert not (out / "misp" / "withdrawn.json").exists()


def test_a_non_clear_marking_or_a_held_report_never_reaches_the_feed(tmp_path):
    atari, out = setup(tmp_path, review="at-a: {verdict: confirmed, tlp: amber}\n")
    publish.publish(atari, out, NOW)
    assert events(out) == {}
    # a finding the release check holds (a first-party source) writes nothing, so no event either
    atari2, out2 = setup(tmp_path / "b", indicators=[
        {"indicator_type": "ipv4", "defanged_value": "198.51.100[.]7", "providers": ["wana"], "labels": []}])
    stats = publish.publish(atari2, out2, NOW)
    assert stats["held"] == 1 and events(out2) == {}


def test_a_cve_report_carries_the_vulnerability(tmp_path):
    atari, out = setup(tmp_path, kind="exploitation", handle="CVE-2026-0001", indicators=[])
    publish.publish(atari, out, NOW)
    (_, ev), = events(out).items()
    assert {"vulnerability", "link"} <= {a["type"] for a in ev["Attribute"]}
    assert all(a["to_ids"] is False for a in ev["Attribute"] if a["type"] != "yara")


def test_cli_rebuilds_from_index_alone(tmp_path):
    atari, out = setup(tmp_path)
    publish.publish(atari, out, NOW)
    before = {p.name: p.read_text() for p in (out / "misp").iterdir()}
    assert misp.main(["--out", str(out)]) == 0
    assert {p.name: p.read_text() for p in (out / "misp").iterdir()} == before
