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
    (atari / "campaigns" / "feeds" / "rules.json").write_text(json.dumps([
        {"finding_id": "at-a", "fmt": "yara", "basis": "custom", "body": ANALYST}]))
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


UNIQUE = """rule Atari_cluster_strict {
    meta:
        author = "RoninSec, Atari (generated draft: review before use)"
    strings:
        $u1 = "agent_win exception: %s" ascii
        $u2 = "%sdsh-agent-%lu.log" ascii
    condition:
        uint16(0) == 0x5A4D and all of ($u*)
}"""
HASHES = 'rule Atari_hashes { condition: hash.sha256(0, filesize) == "aa" }'
ANALYST = 'rule Analyst_rule { strings: $a = "unique marker" condition: $a }'.replace("strings:", "\n strings:\n ").replace("condition:", "\n condition:\n ")


def test_package_has_iocs_yara_feed_and_tweet(tmp_path):
    f = finding("at-a", kind="malware", title="Acme loader at evil.example")
    atari = make_atari(tmp_path, [f], "at-a: {verdict: confirmed}\n")
    exp, feeds = atari / "campaigns" / "exports", atari / "campaigns" / "feeds"
    (exp / "at-a.yar").write_text(HASHES)
    (exp / "at-a.sigma.yml").write_text("title: listed indicators\n")
    (exp / "at-a.csv").write_text("type,indicator_defanged\ndomain,evil[.]example\n")
    (feeds / "rules.json").write_text(json.dumps([
        {"finding_id": "at-a", "fmt": "yara", "basis": "indicators", "body": HASHES},
        {"finding_id": "at-a", "fmt": "yara", "basis": "pattern", "body": 'rule Imp { condition: pe.imphash() == "x" }'},
        {"finding_id": "at-a", "fmt": "yara", "basis": "custom", "body": ANALYST},
        {"finding_id": "at-a", "fmt": "yara", "basis": "custom", "body": HASHES.replace("Atari_hashes", "Analyst_hashes")},
        {"finding_id": "at-a", "fmt": "yara", "basis": "custom", "withheld": "too broad",
         "body": ANALYST.replace("Analyst_rule", "Held_back")},
        {"finding_id": "at-a", "fmt": "sigma", "basis": "indicators", "body": "title: x"},
    ]))
    (feeds / "autonomy.json").write_text(json.dumps({"ready_rules": {"at-a": {"id": "at-a:strict"}}}))
    (feeds / "signature_drafts.json").write_text(json.dumps([
        {"id": "at-a:strict", "finding_id": "at-a", "fmt": "yara", "fp_risk": {"level": "low"},
         "coverage": {"matched": 3, "parsed": 3}, "title": "Cluster draft (strict)", "body": UNIQUE},
        {"id": "at-a:broad", "finding_id": "at-a", "fmt": "yara", "fp_risk": {"level": "medium"},
         "body": UNIQUE.replace("strict", "broad")},
    ]))
    out = tmp_path / "cti"
    out.mkdir()
    publish.publish(atari, out, NOW, site_url="https://site.example/cti/")
    entry = json.loads((out / "index.json").read_text())["reports"]["at-a"]
    base = entry["path"][:-3]
    yar = (out / f"{base}.yar").read_text()
    # Shared: the analyst's rule and the generated rule that passed every gate. Not shared: anything
    # that only lists indicators or a bare fingerprint, withheld rules, and drafts above low risk.
    assert "rule Analyst_rule" in yar and "rule Atari_cluster_strict" in yar
    for name in ("Atari_hashes", "Analyst_hashes", "Imp", "Held_back", "broad"):
        assert name not in yar
    assert "generated draft" not in yar and "passed automated false-positive gates" in yar
    assert not (out / f"{base}.sigma.yml").exists()
    iocs = json.loads((out / f"{base}.iocs.json").read_text())["indicators"]
    assert iocs[0]["value"] == "evil.example" and iocs[0]["defanged"] == "evil[.]example"
    assert (out / f"{base}.iocs.csv").read_text().startswith("type,indicator_defanged")
    feed = json.loads((out / "feed.json").read_text())["reports"][0]
    assert feed["url"] == "https://site.example/cti/?r=CTI-2026-0001"
    assert feed["files"]["yara"].startswith("https://raw.githubusercontent.com/R0N1N9/cti/main/reports/2026/")
    assert set(feed["files"]) == {"stix", "iocs_csv", "iocs_json", "yara"}
    tweet = feed["tweet"]
    assert publish.tweet_len(tweet) <= 280 and feed["url"] in tweet and "#YARA" in tweet
    assert "evil.example" not in tweet and "evil[.]example" in tweet
    md = (out / entry["path"]).read_text()
    assert "```yara" in md and "Analyst_rule" in md and "listed indicators" not in md and "url: https://site.example/cti/?r=CTI-2026-0001" in md

    # Withdrawing removes the indicator and rule files and the post, and keeps the report.
    (atari / "campaigns" / "review.yml").write_text("at-a: {verdict: dismissed, note: benign}\n")
    publish.publish(atari, out, LATER, site_url="https://site.example/cti/")
    assert not (out / f"{base}.yar").exists() and not (out / f"{base}.iocs.json").exists()
    feed = json.loads((out / "feed.json").read_text())["reports"][0]
    assert feed["status"] == "withdrawn" and feed["tweet"] == "" and "yara" not in feed["files"]


def test_tweet_fits_with_a_very_long_title(tmp_path):
    f = finding("at-a", title="A very long title " * 30)
    entry = {"id": "CTI-2026-0001", "confidence": "high", "url": "https://github.com/R0N1N9/cti/blob/main/" + "x" * 90}
    tweet = publish.compose_tweet(f, entry, ["a.yar"])
    assert publish.tweet_len(tweet) <= 280 and entry["url"] in tweet and tweet.startswith("CTI-2026-0001: A very")


def test_no_yara_is_published_when_nothing_passes(tmp_path):
    atari = make_atari(tmp_path, [finding("at-a")], "at-a: {verdict: confirmed}\n")
    (atari / "campaigns" / "exports" / "at-a.yar").write_text(HASHES)
    (atari / "campaigns" / "feeds" / "rules.json").write_text(json.dumps([
        {"finding_id": "at-a", "fmt": "yara", "basis": "indicators", "body": HASHES}]))
    out = tmp_path / "cti"
    out.mkdir()
    publish.publish(atari, out, NOW)
    entry = json.loads((out / "index.json").read_text())["reports"]["at-a"]
    assert "yara" not in entry["files"] and "#YARA" not in entry["tweet"]
    assert not list(out.glob("reports/*/*.yar"))


def test_ioc_only_detection():
    assert publish.ioc_only(HASHES) and publish.ioc_only('rule X { strings: $a = "a"\n condition: filesize < 1 }'.replace("strings:", "\n strings:\n"))
    assert not publish.ioc_only(UNIQUE)


def test_blog_choice_reaches_the_feed(tmp_path):
    atari = make_atari(tmp_path, [finding("at-a"), finding("at-b")], """
at-a: {verdict: confirmed, blog: true}
at-b: {verdict: confirmed}
""")
    out = tmp_path / "cti"
    out.mkdir()
    publish.publish(atari, out, NOW)
    feed = {r["id"]: r for r in json.loads((out / "feed.json").read_text())["reports"]}
    assert feed["CTI-2026-0001"]["blog"] is True and feed["CTI-2026-0002"]["blog"] is False
    # Turning it on later re-renders the entry; withdrawing turns it off.
    (atari / "campaigns" / "review.yml").write_text("at-a: {verdict: dismissed, blog: true}\nat-b: {verdict: confirmed, blog: true}\n")
    stats = publish.publish(atari, out, LATER)
    feed = {r["id"]: r for r in json.loads((out / "feed.json").read_text())["reports"]}
    assert stats["updated"] == 1 and feed["CTI-2026-0002"]["blog"] is True and feed["CTI-2026-0001"]["blog"] is False


def test_generated_rule_carries_its_test_record(tmp_path):
    f = finding("at-a", kind="malware")
    atari = make_atari(tmp_path, [f], "at-a: {verdict: confirmed}\n")
    feeds = atari / "campaigns" / "feeds"
    (feeds / "autonomy.json").write_text(json.dumps({"generated_at": "2026-12-13T12:30:00Z", "ready_rules": {"at-a": {"id": "at-a:strict"}}}))
    (feeds / "signature_drafts.json").write_text(json.dumps([
        {"id": "at-a:strict", "finding_id": "at-a", "fmt": "yara", "body": UNIQUE, "title": "Cluster draft (strict)",
         "fp_risk": {"level": "low", "reasons": ["Checked against 14,742,182 strings from clean Windows and Office files."]},
         "coverage": {"matched": 3, "parsed": 3, "total": 5},
         "strings": [{"tier": "unique"}, {"tier": "unique"}, {"tier": "support"}],
         "tests": [{"expect": True}, {"expect": True}, {"expect": False}]}]))
    out = tmp_path / "cti"
    out.mkdir()
    publish.publish(atari, out, NOW)
    entry = json.loads((out / "index.json").read_text())["reports"]["at-a"]
    yar = (out / entry["files"]["yara"]).read_text()
    assert "// Test record" in yar
    assert "Tested on 2026-12-13: matches 3 of 3 parsed samples of this finding (5 known)" in yar
    assert "2 of its strings occur in no other finding and are absent from 14,742,182 strings" in yar
    assert "Unit tests: 2 case(s) that must match and 1 that must not; all pass." in yar
    assert yar.index("// Test record") < yar.index("rule ")


def test_incomplete_or_private_findings_are_held_and_others_still_publish(tmp_path):
    missing = finding("at-a", indicators=[{"indicator_type": "domain", "defanged_value": "evil[.]example"},
                                          {"indicator_type": "ip", "defanged_value": ""}])
    private = finding("at-b", indicators=[{"indicator_type": "ip", "defanged_value": "198[.]51[.]100[.]7", "providers": ["wana"]}])
    good = finding("at-c")
    atari = make_atari(tmp_path, [missing, private, good],
                       "at-a: {verdict: confirmed}\nat-b: {verdict: confirmed}\nat-c: {verdict: confirmed}\n")
    out = tmp_path / "cti"
    out.mkdir()
    stats = publish.publish(atari, out, NOW)
    assert stats["held"] == 2 and stats["published"] == 1
    assert set(json.loads((out / "index.json").read_text())["reports"]) == {"at-c"}
    assert publish.release_problems(good, publish.ioc_rows(good), json.dumps({"objects": [{"x_atari_honeynet": 1}]}))
    assert publish.release_problems(good, publish.ioc_rows(good), '{"objects": []}') == []


def test_short_atari_csv_is_replaced_by_the_full_list(tmp_path):
    f = finding("at-a", indicators=[{"indicator_type": "domain", "defanged_value": "a[.]example"},
                                    {"indicator_type": "domain", "defanged_value": "b[.]example"}])
    atari = make_atari(tmp_path, [f], "at-a: {verdict: confirmed}\n")
    (atari / "campaigns" / "exports" / "at-a.csv").write_text("type,indicator_defanged\ndomain,a[.]example\n")
    out = tmp_path / "cti"
    out.mkdir()
    publish.publish(atari, out, NOW)
    entry = json.loads((out / "index.json").read_text())["reports"]["at-a"]
    assert publish.csv_rows((out / entry["files"]["iocs_csv"]).read_text()) == 2 == entry["indicator_count"]


def test_combined_bundle_holds_active_reports_only(tmp_path):
    atari = make_atari(tmp_path, [finding("at-a"), finding("at-b", title="Other")], "at-a: {verdict: confirmed}\nat-b: {verdict: confirmed}\n")
    stix = atari / "campaigns" / "stix"
    (stix / "at-a.json").write_text(json.dumps({"type": "bundle", "objects": [{"id": "indicator--1"}, {"id": "identity--x"}]}))
    (stix / "at-b.json").write_text(json.dumps({"type": "bundle", "objects": [{"id": "indicator--2"}, {"id": "identity--x"}]}))
    out = tmp_path / "cti"
    out.mkdir()
    publish.publish(atari, out, NOW)
    bundle = json.loads((out / "stix" / "all.stix.json").read_text())
    assert [o["id"] for o in bundle["objects"]] == ["identity--x", "indicator--1", "indicator--2"]
    assert json.loads((out / "feed.json").read_text())["bundle"].endswith("/stix/all.stix.json")
    (atari / "campaigns" / "review.yml").write_text("at-a: {verdict: confirmed}\nat-b: {verdict: dismissed}\n")
    publish.publish(atari, out, LATER)
    assert [o["id"] for o in json.loads((out / "stix" / "all.stix.json").read_text())["objects"]] == ["identity--x", "indicator--1"]


def test_blog_choice_writes_a_post_from_the_template(tmp_path):
    f = finding("at-a", title="Loader at evil.example")
    atari = make_atari(tmp_path, [f], "at-a: {verdict: confirmed, blog: true, note: Seen twice.}\n")
    out = tmp_path / "cti"
    out.mkdir()
    publish.publish(atari, out, NOW, site_url="https://site.example/cti")
    entry = json.loads((out / "index.json").read_text())["reports"]["at-a"]
    post = (out / entry["post"]).read_text()
    assert post.startswith("# Loader at evil[.]example")
    for heading in ("## What we found", "## Why it matters", "## How to detect it", "## Get the data"):
        assert heading in post
    assert "> Seen twice." in post and "**Indicators:** 1 in the full list (1 domain)" in post
    assert "**YARA:** none published" in post and "https://site.example/cti/?r=" in post
    row = json.loads((out / "feed.json").read_text())["reports"][0]
    assert row["post"].endswith(".post.md")
    (atari / "campaigns" / "review.yml").write_text("at-a: {verdict: confirmed}\n")
    publish.publish(atari, out, LATER, site_url="https://site.example/cti")
    assert not (out / entry["post"]).exists()
    assert json.loads((out / "feed.json").read_text())["reports"][0]["post"] == ""


def test_taking_a_report_back_withdraws_it_and_approving_again_restores_it(tmp_path):
    atari = make_atari(tmp_path, [finding("at-a")], "at-a: {verdict: confirmed, blog: true}\n")
    out = tmp_path / "cti"
    out.mkdir()
    publish.publish(atari, out, NOW)
    entry = json.loads((out / "index.json").read_text())["reports"]["at-a"]
    assert (out / entry["post"]).exists() and (out / entry["files"]["iocs_csv"]).exists()

    (atari / "campaigns" / "review.yml").write_text("at-a: {verdict: confirmed, publish: false}\n")
    stats = publish.publish(atari, out, LATER)
    assert stats["withdrawn"] == 1
    entry = json.loads((out / "index.json").read_text())["reports"]["at-a"]
    assert entry["status"] == "withdrawn" and "post" not in entry and "iocs_csv" not in entry["files"]
    md = (out / entry["path"]).read_text()
    assert "took this report back" in md and "dismissed" not in md
    row = json.loads((out / "feed.json").read_text())["reports"][0]
    assert row["status"] == "withdrawn" and row["blog"] is False and row["post"] == "" and row["tweet"] == ""
    assert not list(out.glob("reports/*/*.post.md")) and not list(out.glob("reports/*/*.iocs.*"))

    (atari / "campaigns" / "review.yml").write_text("at-a: {verdict: confirmed}\n")
    publish.publish(atari, out, LATER)
    entry = json.loads((out / "index.json").read_text())["reports"]["at-a"]
    assert entry["status"] == "active" and entry["id"] == "CTI-2026-0001"
    assert "Withdrawn" not in (out / entry["path"]).read_text()


def test_removing_the_blog_choice_removes_the_post_and_keeps_the_report(tmp_path):
    atari = make_atari(tmp_path, [finding("at-a")], "at-a: {verdict: confirmed, blog: true}\n")
    out = tmp_path / "cti"
    out.mkdir()
    publish.publish(atari, out, NOW)
    (atari / "campaigns" / "review.yml").write_text("at-a: {verdict: confirmed}\n")
    publish.publish(atari, out, LATER)
    entry = json.loads((out / "index.json").read_text())["reports"]["at-a"]
    assert entry["status"] == "active" and entry["blog"] is False and "post" not in entry
    assert not list(out.glob("reports/*/*.post.md")) and (out / entry["path"]).exists()


def test_hand_edits_survive_a_later_publish_until_the_file_is_deleted(tmp_path):
    atari = make_atari(tmp_path, [finding("at-a")], "at-a: {verdict: confirmed, blog: true}\n")
    out = tmp_path / "cti"
    out.mkdir()
    publish.publish(atari, out, NOW)
    entry = json.loads((out / "index.json").read_text())["reports"]["at-a"]
    report, post = out / entry["path"], out / entry["post"]
    post.write_text("# My own words\n")
    report.write_text(report.read_text() + "\nA line I added.\n")

    # The finding changes, so the publisher would normally write both files again.
    (atari / "campaigns" / "findings" / "at-a.json").write_text(json.dumps(finding("at-a", content_hash="h2", summary="New summary.")))
    assert publish.publish(atari, out, LATER)["updated"] == 1
    entry = json.loads((out / "index.json").read_text())["reports"]["at-a"]
    assert post.read_text() == "# My own words\n" and "A line I added." in report.read_text()
    assert entry["edited"] == ["post", "report"] and entry["summary"] == "New summary."

    post.unlink()
    (atari / "campaigns" / "findings" / "at-a.json").write_text(json.dumps(finding("at-a", content_hash="h3", summary="Newer summary.")))
    publish.publish(atari, out, LATER)
    entry = json.loads((out / "index.json").read_text())["reports"]["at-a"]
    assert "Newer summary." in post.read_text() and entry["edited"] == ["report"]

    # A withdrawal always rewrites the report, edited or not.
    (atari / "campaigns" / "review.yml").write_text("at-a: {verdict: confirmed, publish: false}\n")
    publish.publish(atari, out, LATER)
    assert "**Withdrawn.**" in report.read_text() and "A line I added." not in report.read_text()


def test_the_chosen_order_leads_the_list_without_touching_dates(tmp_path):
    atari = make_atari(tmp_path, [finding("at-a"), finding("at-b"), finding("at-c")],
                       "at-a: {verdict: confirmed}\nat-b: {verdict: confirmed}\nat-c: {verdict: confirmed}\n")
    out = tmp_path / "cti"
    out.mkdir()
    publish.publish(atari, out, NOW)
    ids = lambda: [r["id"] for r in json.loads((out / "feed.json").read_text())["reports"]]  # noqa: E731
    assert ids() == ["CTI-2026-0003", "CTI-2026-0002", "CTI-2026-0001"]

    (atari / "campaigns" / "review.yml").write_text(
        "at-a: {verdict: confirmed, order: 1}\nat-b: {verdict: confirmed}\nat-c: {verdict: confirmed, order: 2}\n")
    stats = publish.publish(atari, out, LATER)
    assert stats["unchanged"] == 3 and ids() == ["CTI-2026-0001", "CTI-2026-0003", "CTI-2026-0002"]
    index = json.loads((out / "index.json").read_text())
    assert index["reports"]["at-a"]["updated"] == "2026-12-12" and index["generated_at"].startswith("2026-12-14")
    readme = (out / "README.md").read_text()
    assert readme.index("CTI-2026-0001") < readme.index("CTI-2026-0003") < readme.index("CTI-2026-0002")

    (atari / "campaigns" / "review.yml").write_text(
        "at-a: {verdict: confirmed}\nat-b: {verdict: confirmed}\nat-c: {verdict: confirmed}\n")
    publish.publish(atari, out, LATER)
    assert ids() == ["CTI-2026-0003", "CTI-2026-0002", "CTI-2026-0001"]


def test_only_tlp_clear_is_published_and_a_later_marking_withdraws(tmp_path):
    atari = make_atari(tmp_path, [finding("at-a"), finding("at-b")],
                       "at-a: {verdict: confirmed, tlp: AMBER, blog: true}\nat-b: {verdict: confirmed, tlp: clear}\n")
    out = tmp_path / "cti"
    out.mkdir()
    assert publish.publish(atari, out, NOW)["published"] == 1
    assert list(json.loads((out / "index.json").read_text())["reports"]) == ["at-b"]
    (atari / "campaigns" / "review.yml").write_text("at-a: {verdict: confirmed, tlp: AMBER}\nat-b: {verdict: confirmed, tlp: green}\n")
    assert publish.publish(atari, out, LATER)["withdrawn"] == 1
    entry = json.loads((out / "index.json").read_text())["reports"]["at-b"]
    assert entry["status"] == "withdrawn" and not list(out.glob("reports/*/*.iocs.*"))
    assert "at-a" not in json.loads((out / "index.json").read_text())["reports"]


def test_analyst_confidence_replaces_the_automated_score(tmp_path):
    atari = make_atari(tmp_path, [finding("at-a")], "at-a: {verdict: confirmed, blog: true}\n")
    out = tmp_path / "cti"
    out.mkdir()
    publish.publish(atari, out, NOW)
    entry = json.loads((out / "index.json").read_text())["reports"]["at-a"]
    assert entry["confidence"] == "high"
    (atari / "campaigns" / "review.yml").write_text("at-a: {verdict: confirmed, blog: true, confidence: 35}\n")
    assert publish.publish(atari, out, LATER)["updated"] == 1
    entry = json.loads((out / "index.json").read_text())["reports"]["at-a"]
    md = (out / entry["path"]).read_text()
    assert entry["confidence"] == "low" and "Confidence: low" in md and "with low confidence" in md
    assert "as assessed by the analyst (35/100). The automated score was 72/100." in md
    assert "low confidence*" in (out / entry["post"]).read_text() and "Low confidence" in entry["tweet"]
    assert json.loads((out / "feed.json").read_text())["reports"][0]["confidence"] == "low"
    # Out-of-range or non-numeric values are ignored.
    (atari / "campaigns" / "review.yml").write_text("at-a: {verdict: confirmed, blog: true, confidence: 400}\n")
    publish.publish(atari, out, LATER)
    assert json.loads((out / "index.json").read_text())["reports"]["at-a"]["confidence"] == "high"


TRAIL = [
    {"key": "collected", "day": "2026-12-10", "title": "First seen", "public": "First seen in public threat feeds (2 independent sources).",
     "private": "3 indicators from tweetfeed, seller xX_seller_Xx on exploit.in", "hidden": False},
    {"key": "research-kaginawa", "day": "2026-12-11", "title": "Infrastructure pivot",
     "public": "An infrastructure pivot found 2 related indicators through certificate records.", "private": "sibling.example", "hidden": False},
    {"key": "research-kusa", "day": "2026-12-12", "title": "Dark-web check",
     "public": "A dark-web check found mentions on 1 dark-web forum, first seen 2026-12-01.", "private": "handle kept private", "hidden": True},
]


def with_trails(atari, trails):
    (atari / "campaigns" / "feeds" / "trails.json").write_text(json.dumps(trails))


def test_research_trail_is_printed_without_private_or_hidden_steps(tmp_path):
    atari = make_atari(tmp_path, [finding("at-a")], "at-a: {verdict: confirmed, blog: true}\n")
    with_trails(atari, {"at-a": TRAIL})
    out = tmp_path / "cti"
    out.mkdir()
    assert publish.publish(atari, out, NOW)["published"] == 1
    entry = json.loads((out / "index.json").read_text())["reports"]["at-a"]
    md = (out / entry["path"]).read_text()
    assert "## How we found this" in md
    assert "1. **2026-12-10** First seen in public threat feeds (2 independent sources)." in md
    assert "2. **2026-12-11** An infrastructure pivot found 2 related indicators through certificate records." in md
    everything = md + (out / entry["post"]).read_text() + (out / "feed.json").read_text() + (out / "index.json").read_text()
    for private in ("xX_seller_Xx", "exploit.in", "sibling.example", "dark-web forum", "handle kept private", "tweetfeed"):
        assert private not in everything, private
    assert "## How we found this" in (out / entry["post"]).read_text()
    row = json.loads((out / "feed.json").read_text())["reports"][0]
    assert row["trail"] == [{"day": "2026-12-10", "title": "First seen", "text": TRAIL[0]["public"]},
                            {"day": "2026-12-11", "title": "Infrastructure pivot", "text": TRAIL[1]["public"]}]
    # Showing the hidden step again changes the report on the next run.
    with_trails(atari, {"at-a": [dict(s, hidden=False) for s in TRAIL]})
    assert publish.publish(atari, out, LATER)["updated"] == 1
    assert "3. **2026-12-12** A dark-web check" in (out / entry["path"]).read_text()


def test_one_step_is_not_a_trail_and_no_file_means_no_section(tmp_path):
    atari = make_atari(tmp_path, [finding("at-a"), finding("at-b")], "at-a: {verdict: confirmed}\nat-b: {verdict: confirmed}\n")
    with_trails(atari, {"at-a": TRAIL[:1]})
    out = tmp_path / "cti"
    out.mkdir()
    assert publish.publish(atari, out, NOW)["published"] == 2
    index = json.loads((out / "index.json").read_text())["reports"]
    assert all("trail" not in e and "How we found this" not in (out / e["path"]).read_text() for e in index.values())


def test_a_trail_that_carries_anything_identifying_holds_the_report(tmp_path):
    for bad in ("Seen on exploit[.]in by a seller.", "Posted by @seller99 last week.", "Contact seller@example.org for access.",
                "Hosted at 203.0.113.7 since May.", "See http://abcdefghijklmnop.onion for the listing.",
                "Sample d41d8cd98f00b204e9800998ecf8427e matched.", "Token ghp_abcdefghijklmnopqrstuvwx found."):
        root = tmp_path / str(abs(hash(bad)))
        root.mkdir()
        atari = make_atari(root, [finding("at-a"), finding("at-b")], "at-a: {verdict: confirmed}\nat-b: {verdict: confirmed}\n")
        with_trails(atari, {"at-a": [TRAIL[0], dict(TRAIL[1], public=bad)], "at-b": TRAIL[:2]})
        out = root / "cti"
        out.mkdir()
        stats = publish.publish(atari, out, NOW)
        assert stats["held"] == 1 and stats["published"] == 1, bad
        assert list(json.loads((out / "index.json").read_text())["reports"]) == ["at-b"]
    assert publish.public_trail(TRAIL[:2])[1] == []


CARDS = [
    {"key": "card-kusa", "title": "Dark-web check", "day": "2026-12-12", "hidden": False, "alt": "x",
     "rows": [{"n": 1, "label": "Mentions", "value": "4"}, {"n": 2, "label": "Sources", "value": "2 forums"},
              {"n": 3, "label": "First seen", "value": "2026-12-01"}],
     "captions": [{"n": 1, "text": "Times the indicators appeared in collected posts"},
                  {"n": 2, "text": "Separate places they appeared, by kind; names are left out on purpose"},
                  {"n": 3, "text": "The earliest post that mentioned them"}]},
    {"key": "card-shikoro", "title": "Malware analysis", "day": "2026-12-13", "hidden": True, "alt": "y",
     "rows": [{"n": 1, "label": "Family", "value": "Lumma"}], "captions": [{"n": 1, "text": "The family"}]},
]


def with_cards(atari, cards):
    (atari / "campaigns" / "feeds" / "evidence.json").write_text(json.dumps(cards))


def test_evidence_pictures_are_drawn_checked_and_captioned(tmp_path):
    from PIL import Image

    atari = make_atari(tmp_path, [finding("at-a")], "at-a: {verdict: confirmed, blog: true}\n")
    with_trails(atari, {"at-a": TRAIL})
    with_cards(atari, {"at-a": CARDS})
    out = tmp_path / "cti"
    out.mkdir()
    assert publish.publish(atari, out, NOW)["published"] == 1
    entry = json.loads((out / "index.json").read_text())["reports"]["at-a"]
    assert [p["file"] for p in entry["evidence"]] == [entry["path"][:-3] + ".evidence/card-kusa.png"]
    png = out / entry["evidence"][0]["file"]
    img = Image.open(png)
    assert img.size[0] == 1200 and img.format == "PNG" and not img.info.get("exif") and not getattr(img, "text", {})
    assert png.stat().st_size < 200_000
    md = (out / entry["path"]).read_text()
    assert f"![Dark-web check: Mentions 4; Sources 2 forums; First seen 2026-12-01.](https://raw.githubusercontent.com/R0N1N9/cti/main/{entry['evidence'][0]['file']})" in md
    assert "2. Separate places they appeared, by kind; names are left out on purpose" in md
    assert "card-kusa.png" in (out / entry["post"]).read_text()
    assert json.loads((out / "feed.json").read_text())["reports"][0]["evidence"][0]["url"].endswith("card-kusa.png")
    assert "Lumma" not in md  # the hidden card stays out
    # Leaving the card out later removes the picture file too.
    with_cards(atari, {"at-a": [dict(CARDS[0], hidden=True)]})
    assert publish.publish(atari, out, LATER)["updated"] == 1
    assert not png.exists() and "evidence" not in json.loads((out / "index.json").read_text())["reports"]["at-a"]


def test_a_card_with_anything_identifying_holds_the_report(tmp_path):
    bad_rows = [{"n": 1, "label": "Seller", "value": "xX_seller_Xx"}, {"n": 1, "label": "Forum", "value": "exploit.in"},
                {"n": 1, "label": "Address", "value": "203.0.113.7"}, {"n": 1, "label": "Mentions", "value": "4 <b>"}]
    for i, row in enumerate(bad_rows):
        root = tmp_path / str(i)
        root.mkdir()
        atari = make_atari(root, [finding("at-a")], "at-a: {verdict: confirmed}\n")
        with_trails(atari, {"at-a": TRAIL})
        with_cards(atari, {"at-a": [dict(CARDS[0], rows=[row], captions=[{"n": 1, "text": "Caption"}])]})
        out = root / "cti"
        out.mkdir()
        assert publish.publish(atari, out, NOW)["held"] == 1, row


def _screen(lines):
    """A dark tool screen with these lines of text, as PNG bytes."""
    import io as _io

    from PIL import Image, ImageDraw
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    import evidence as ev

    img = Image.new("RGB", (900, 60 + 50 * len(lines)), (13, 17, 23))
    d = ImageDraw.Draw(img)
    for n, line in enumerate(lines):
        d.text((30, 30 + 50 * n), line, font=ev._font(28), fill=(230, 237, 243))
    buf = _io.BytesIO()
    img.save(buf, format="PNG", pnginfo=None)
    return buf.getvalue()


def with_shot(atari, lines, hidden=False):
    rel = "evidence/shots/shikoro.rj-0123456789.1.png"
    (atari / "campaigns" / "evidence" / "shots").mkdir(parents=True, exist_ok=True)
    (atari / "campaigns" / rel).write_bytes(_screen(lines))
    return {"key": "shot-shikoro-1", "kind": "shot", "title": "Extracted configuration", "day": "2026-12-14", "hidden": hidden,
            "file": rel, "width": 900, "height": 60 + 50 * len(lines), "rows": [], "alt": "x",
            "boxes": [{"n": 1, "x": 20, "y": 20, "w": 400, "h": 46}], "captions": [{"n": 1, "text": "Server address in the configuration"}]}


def test_screenshots_are_read_back_and_only_the_reports_indicators_may_show(tmp_path):
    import shutil

    import pytest
    if not shutil.which("tesseract"):
        pytest.skip("Tesseract is not installed")
    from PIL import Image

    atari = make_atari(tmp_path, [finding("at-a")], "at-a: {verdict: confirmed}\n")
    with_trails(atari, {"at-a": TRAIL})
    with_cards(atari, {"at-a": [CARDS[0], with_shot(atari, ["Family Lumma", "C2 evil.example port 443", "Mutex Global AT-1234"])]})
    out = tmp_path / "cti"
    out.mkdir()
    assert publish.publish(atari, out, NOW)["published"] == 1
    entry = json.loads((out / "index.json").read_text())["reports"]["at-a"]
    files = [p["file"] for p in entry["evidence"]]
    assert files[1].endswith(".evidence/shot-shikoro-1.png")
    shot = Image.open(out / files[1])
    assert shot.size == (900, 210) and not getattr(shot, "text", {})
    assert shot.getpixel((21, 40)) == (63, 210, 139)  # the box is drawn in
    assert "1. Server address in the configuration" in (out / entry["path"]).read_text()

    for lines, why in ((["C2 other-host.example port 443"], "other-host.example"), (["Contact seller@example.org"], "an email address"),
                       (["Callback 203.0.113.50"], "203.0.113.50"), (["Admin panel at 192.168.1.20"], "private")):
        root = tmp_path / why.replace(" ", "")[:12]
        root.mkdir()
        atari = make_atari(root, [finding("at-a")], "at-a: {verdict: confirmed}\n")
        with_trails(atari, {"at-a": TRAIL})
        with_cards(atari, {"at-a": [with_shot(atari, lines)]})
        out = root / "cti"
        out.mkdir()
        assert publish.publish(atari, out, NOW)["held"] == 1, lines
        # Leaving the screenshot out releases the report.
        with_cards(atari, {"at-a": [with_shot(atari, lines, hidden=True)]})
        assert publish.publish(atari, out, LATER)["published"] == 1, lines


def test_screenshots_are_held_when_they_cannot_be_read(tmp_path):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    import evidence as ev

    atari = make_atari(tmp_path, [finding("at-a")], "at-a: {verdict: confirmed}\n")
    shots, problems = ev.public_shots([with_shot(atari, ["Family Lumma"])], atari, [], reader=lambda png: None)
    assert shots == [] and "could not be read back" in problems[0]
    bad = dict(with_shot(atari, ["x"]), file="../../etc/passwd")
    assert "malformed" in ev.public_shots([bad], atari, [], reader=lambda png: "")[1][0]


def test_iocs_csv_quotes_commas_and_quotes():
    import csv as _csv
    rows = [{"type": "url", "defanged": 'hxxp://a[.]example/x,y"z', "first_seen": None, "last_seen": "2026-12-01"}]
    text = publish.iocs_csv(rows)
    assert list(_csv.reader(text.splitlines()))[1] == ["url", 'hxxp://a[.]example/x,y"z', "", "2026-12-01"]


WRITEUP = """---
finding: "at-a"
handle: "AT-I-12345"
tier: full
status: {status}
---

# Test cluster

**TLP:CLEAR** · Full report · Finding AT-I-12345

## Bottom line

<!-- analyst:bottom-line -->
{bottom}

## Infection chain

Layers: PowerShell -EncodedCommand > Base64 > AES.

## Detection

- ATT&CK T1027.010
"""


def write_writeup(atari, status="approved", bottom="A small operator targets dating-app users."):
    d = atari / "campaigns" / "writeups"
    d.mkdir(exist_ok=True)
    (d / "at-a.md").write_text(WRITEUP.format(status=status, bottom=bottom))


def test_flash_grows_into_full_under_the_same_id(tmp_path):
    atari = make_atari(tmp_path, [finding("at-a")], "at-a: {verdict: confirmed}\n")
    out = tmp_path / "cti"
    out.mkdir()
    publish.publish(atari, out, NOW)
    entry = json.loads((out / "index.json").read_text())["reports"]["at-a"]
    assert "tier" not in entry

    # A draft, or an approved write-up with a section still to write, leaves the Flash report alone.
    write_writeup(atari, status="draft")
    assert publish.publish(atari, out, LATER)["unchanged"] == 1
    write_writeup(atari, bottom="_To write: two or three sentences._")
    assert publish.publish(atari, out, LATER)["unchanged"] == 1

    write_writeup(atari)
    assert publish.publish(atari, out, LATER)["updated"] == 1
    entry = json.loads((out / "index.json").read_text())["reports"]["at-a"]
    assert entry["id"] == "CTI-2026-0001" and entry["tier"] == "full" and entry["full_since"] == "2026-12-14"
    text = (out / entry["path"]).read_text()
    assert "tier: full" in text and "Full report" in text
    assert "A small operator targets dating-app users." in text and "analyst:" not in text
    assert text.count("# CTI-2026-0001") == 1 and "\n# Test cluster" not in text
    flash = (out / entry["flash"]).read_text()
    assert "## Key judgments" in flash and "tier: full" not in flash
    assert (out / entry["path"].replace(".md", ".iocs.csv")).is_file()
    feed = json.loads((out / "feed.json").read_text())["reports"][0]
    assert feed["tier"] == "full" and feed["flash"].endswith(".flash.md")
    assert "(full report)" in (out / "README.md").read_text()
    assert publish.publish(atari, out, LATER)["unchanged"] == 1

    # Reopening the write-up puts the Flash report back.
    write_writeup(atari, status="review")
    publish.publish(atari, out, LATER)
    entry = json.loads((out / "index.json").read_text())["reports"]["at-a"]
    assert "tier" not in entry and not (out / entry["path"].replace(".md", ".flash.md")).exists()
    assert "tier: full" not in (out / entry["path"]).read_text()


def test_a_write_up_carrying_a_secret_is_held(tmp_path):
    atari = make_atari(tmp_path, [finding("at-a")], "at-a: {verdict: confirmed}\n")
    out = tmp_path / "cti"
    out.mkdir()
    publish.publish(atari, out, NOW)
    write_writeup(atari, bottom="The bot token is 1234567890:AAH" + "x" * 32 + ".")
    assert publish.publish(atari, out, LATER)["held"] == 1
    entry = json.loads((out / "index.json").read_text())["reports"]["at-a"]
    assert "tier" not in entry and "1234567890" not in (out / entry["path"]).read_text()


def test_a_finished_write_up_publishes_full_straight_away(tmp_path):
    atari = make_atari(tmp_path, [finding("at-a")], "at-a: {verdict: confirmed}\n")
    write_writeup(atari)
    out = tmp_path / "cti"
    out.mkdir()
    publish.publish(atari, out, NOW)
    entry = json.loads((out / "index.json").read_text())["reports"]["at-a"]
    assert entry["tier"] == "full" and entry["published"] == entry["full_since"]
