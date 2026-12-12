import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import publish  # noqa: E402

NOW = datetime(2026, 12, 12, 6, 0, tzinfo=timezone.utc)
LATER = datetime(2026, 12, 14, 6, 0, tzinfo=timezone.utc)


def finding(fid, **kw):
    base = {
        "finding_id": fid, "handle": "AT-I-12345", "kind": "infrastructure", "title": "Test cluster",
        "summary": "Three assets share a certificate.", "confidence": 72, "content_hash": "h1",
        "first_seen": "2026-12-10T00:00:00Z", "last_seen": "2026-12-11T00:00:00Z", "lifecycle": "NEW",
        "labels": ["Acme"], "categories": ["c2"], "cves": [], "mitre_techniques": ["T1071.001"],
        "attributes": {"asset_count": 3}, "attribution": {"candidates": []},
        "novelty": {"reporting_state": "UNREPORTED", "corpus_size": 10},
        "indicators": [{"indicator_type": "domain", "defanged_value": "evil[.]example", "category": "c2",
                        "labels": [], "first_seen": "2026-12-10T00:00:00Z"}],
        "pivots": [], "timeline": [], "evidence": [{"url": "https://feed.example/x", "source": "feed"}],
        "recommended_actions": ["Search logs for the indicators below."],
        "verification": {"gates": [{"passed": True}]},
    }
    base.update(kw)
    return base


def make_atari(tmp, findings, review):
    root = tmp / "atari"
    for sub in ("findings", "stix", "exports", "feeds"):
        (root / "campaigns" / sub).mkdir(parents=True)
    for f in findings:
        (root / "campaigns" / "findings" / f"{f['finding_id']}.json").write_text(json.dumps(f))
        (root / "campaigns" / "stix" / f"{f['finding_id']}.json").write_text('{"type": "bundle"}')
    (root / "campaigns" / "review.yml").write_text(review)
    return root


def test_only_confirmed_findings_are_published(tmp_path):
    atari = make_atari(tmp_path, [finding("at-a"), finding("at-b"), finding("at-c"), finding("at-d")], """
at-a: {verdict: confirmed, note: Seen in our telemetry, by: jr}
at-b: {verdict: watching}
at-c: {verdict: dismissed}
at-d: {verdict: confirmed, publish: false}
""")
    out = tmp_path / "cti"
    out.mkdir()
    stats = publish.publish(atari, out, NOW)
    assert stats["published"] == 1
    index = json.loads((out / "index.json").read_text())
    assert list(index["reports"]) == ["at-a"]
    entry = index["reports"]["at-a"]
    assert entry["id"] == "CTI-2026-0001"
    md = (out / entry["path"]).read_text()
    assert "tlp: CLEAR" in md and "## Analyst comment" in md and "Seen in our telemetry" in md
    assert "`evil[.]example`" in md
    assert "indicators in this report" in md
    assert (out / entry["stix"]).exists()
    assert "CTI-2026-0001" in (out / "README.md").read_text()


def test_rerun_is_stable_and_changes_update(tmp_path):
    atari = make_atari(tmp_path, [finding("at-a")], "at-a: {verdict: confirmed}\n")
    out = tmp_path / "cti"
    out.mkdir()
    publish.publish(atari, out, NOW)
    before = (out / "index.json").read_text()
    assert publish.publish(atari, out, LATER)["unchanged"] == 1
    assert (out / "index.json").read_text() == before

    (atari / "campaigns" / "findings" / "at-a.json").write_text(json.dumps(finding("at-a", content_hash="h2")))
    assert publish.publish(atari, out, LATER)["updated"] == 1
    entry = json.loads((out / "index.json").read_text())["reports"]["at-a"]
    assert entry["published"] == "2026-12-12" and entry["updated"] == "2026-12-14"


def test_dismissal_after_publishing_withdraws(tmp_path):
    atari = make_atari(tmp_path, [finding("at-a")], "at-a: {verdict: confirmed}\n")
    (atari / "campaigns" / "exports" / "at-a.yar").write_text("rule x { condition: true }")
    out = tmp_path / "cti"
    out.mkdir()
    publish.publish(atari, out, NOW)
    entry = json.loads((out / "index.json").read_text())["reports"]["at-a"]
    rule = out / (entry["path"][:-3] + ".yar")
    assert rule.exists()
    (atari / "campaigns" / "review.yml").write_text("at-a: {verdict: dismissed, note: shared hosting}\n")
    assert publish.publish(atari, out, LATER)["withdrawn"] == 1
    md = (out / entry["path"]).read_text()
    assert "status: withdrawn" in md and "shared hosting." in md
    assert not rule.exists()


def test_ids_are_sequential_and_titles_cleaned(tmp_path):
    a = finding("at-a")
    b = finding("at-cve-1", kind="exploitation", title="CVE-2025-1: CVE-2025-1: no public description yet",
                cves=["CVE-2025-1"], attributes={"in_kev": False, "epss": 0.12, "epss_7d_ago": 0.02})
    atari = make_atari(tmp_path, [a, b], "at-a: {verdict: confirmed}\nat-cve-1: {verdict: confirmed}\n")
    out = tmp_path / "cti"
    out.mkdir()
    publish.publish(atari, out, NOW)
    reports = json.loads((out / "index.json").read_text())["reports"]
    assert sorted(e["id"] for e in reports.values()) == ["CTI-2026-0001", "CTI-2026-0002"]
    md = (out / reports["at-cve-1"]["path"]).read_text()
    assert "# CTI-2026-0002: CVE-2025-1: no public description yet" in md
    assert "not yet listed in CISA KEV" in md and "12.0%" in md


def test_malformed_review_publishes_nothing(tmp_path):
    atari = make_atari(tmp_path, [finding("at-a")], "at-a: [unclosed\n")
    out = tmp_path / "cti"
    out.mkdir()
    assert publish.publish(atari, out, NOW)["published"] == 0
