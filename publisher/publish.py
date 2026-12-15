"""Publish analyst-confirmed Atari findings as finished intelligence.

Reads a checkout of R0N1N9/atari (findings, STIX bundles, rule metadata and the
analyst verdicts in campaigns/review.yml) and writes reports into this repo:

    reports/<year>/<CTI-id>-<slug>.md         the finished (FINTEL) report
    reports/<year>/<CTI-id>-<slug>.stix.json  the STIX 2.1 bundle behind it
    reports/<year>/<CTI-id>-<slug>.iocs.csv   the indicators, defanged
    reports/<year>/<CTI-id>-<slug>.iocs.json  the indicators, defanged and plain
    reports/<year>/<CTI-id>-<slug>.yar        the YARA rules that are safe to share (see below)
    index.json                            the catalogue of published products
    feed.json                             the same catalogue for a website: summary,
                                          absolute links to every file, a ready post for X
    README.md                             the table between the INDEX markers
    misp/                                 the active reports as a MISP feed (publisher/misp.py)

Signatures: only YARA rules built on what is unique to the finding are shared, and only when
false positives are unlikely. That means a rule an analyst saved for the finding, or the one
generated rule that passed every gate in Atari (low false-positive risk, strings absent from
clean software and from unrelated findings, unit tests pass, no match on unrelated samples).
Rules that only list the finding's own hashes, domains or addresses are never shared as
signatures: those values are in the indicator files.

Only findings with `verdict: confirmed` are published. A confirmed finding can be
held back with `publish: false`. A published report is never deleted: if the
finding is later dismissed, or `publish: false` is set after it went out, it is kept
and marked withdrawn, and if Atari archives it the last version stays as it is.
A finding marked anything other than TLP:CLEAR (`tlp` in review.yml) is treated the same
way as `publish: false`, and `confidence` there replaces the automated score in the report.
A report or post edited by hand in this repository is not overwritten, and `order`
in review.yml places a report in the public list (1 is the top).

Tiers: every report starts as a short **Flash** report. When the analyst finishes a full write-up
in Atari (campaigns/writeups/<finding>.md: `tier: full`, status approved, no section left with
`_To write:`), the same CTI ID grows into a **Full** report: the write-up becomes the report, the
Flash text stays beside it as <CTI-id>-<slug>.flash.md, and the files (IOCs, STIX, YARA) are kept.
A write-up that carries a key, token or private address, or a protected identifier, is held.

Usage: python publisher/publish.py --atari <path to atari checkout> [--out .]
           [--site-url https://example.org/cti] [--repo owner/name] [--branch main]
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evidence as evidence_cards  # noqa: E402
import misp  # noqa: E402
import persona_guard  # noqa: E402

ATARI_REPO = "https://github.com/R0N1N9/atari"
ATARI_BLOB = f"{ATARI_REPO}/blob/main"
INDEX_START = "<!-- INDEX:START -->"
INDEX_END = "<!-- INDEX:END -->"
MAX_INDICATORS = 50
# Rule files earlier versions wrote next to a report. Indicator-list rules are no longer shared.
RETIRED_RULE_FILES = ("sigma.yml", "suricata.rules")
CTI_REPO = "R0N1N9/cti"
# Bump to re-render every published report after a change to what the publisher writes.
PACKAGE_VERSION = "8"
# Sources whose data is first-party (the honeynet, the sandbox) and must never be published; the same
# names as Atari's backend/connectors/intake.py.
PRIVATE_PROVIDERS = frozenset({"wana", "shikoro", "vivi"})  # vivi: Shikoro's earlier name
PRIVATE_KEYS = frozenset({"honeynet", "sandbox"})
BUNDLE_PATH = "stix/all.stix.json"
TWEET_LIMIT = 280
TWEET_URL_LEN = 23  # X counts every link as 23 characters

KIND_LABEL = {
    "actor": "Threat actor",
    "exploitation": "Vulnerability exploitation",
    "infrastructure": "Malicious infrastructure",
    "malware": "Malware",
}
REPORTING = {
    "UNREPORTED": "No public reporting found at detection",
    "PARTIALLY_REPORTED": "Partially covered by public reporting",
    "REPORTED": "Already covered by public reporting",
}


# --------------------------------------------------------------------------- inputs

def load_reviews(path: Path) -> Dict[str, Dict[str, Any]]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return {}
    out: Dict[str, Dict[str, Any]] = {}
    if not isinstance(data, dict):
        return out
    for fid, row in data.items():
        if not isinstance(row, dict):
            continue
        # Only TLP:CLEAR is ever published. Any other marking counts as "do not publish", which
        # also withdraws a report that is already public.
        tlp = str(row.get("tlp") or "CLEAR").strip().upper()
        out[str(fid)] = {
            "verdict": str(row.get("verdict") or "").strip().lower(),
            "tlp": tlp,
            # The analyst's own confidence, 0 to 100, replaces the automated score in what is published.
            "confidence": row["confidence"] if type(row.get("confidence")) is int and 0 <= row["confidence"] <= 100 else None,
            "note": str(row.get("note") or "").strip(),
            "by": str(row.get("by") or "").strip(),
            "publish": row.get("publish", True) is not False and tlp == "CLEAR",
            "blog": row.get("blog") is True,
            # Where the analyst placed the report in the public list: 1 is the top.
            "order": row["order"] if type(row.get("order")) is int and row["order"] > 0 else None,
        }
    return out


def load_finding(atari: Path, fid: str) -> Optional[Dict[str, Any]]:
    for sub in ("findings", "archive"):
        p = atari / "campaigns" / sub / f"{fid}.json"
        if p.is_file():
            return json.loads(p.read_text(encoding="utf-8"))
    return None


# --------------------------------------------------------------------------- full reports

WRITEUP_OPEN = "_To write:"
ANALYST_MARKER = re.compile(r"[ \t]*<!--\s*analyst:[a-z-]+\s*-->[ \t]*\n?")
# What a full write-up must never carry to the public, whatever the analyst typed: attacker secrets stay
# private by default (the analyst publishes one only by masking it), and nothing from inside a network.
WRITEUP_LEAKS = (
    ("a key or token", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
                                  r"AKIA[0-9A-Z]{16}|xox[abpr]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,})")),
    ("a Telegram bot token", re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b")),
    ("a private or loopback address", re.compile(r"\b(?:10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|"
                                                r"172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|127\.\d+\.\d+\.\d+)\b")),
    ("a private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
)


def load_writeup(atari: Path, fid: str) -> Optional[Tuple[Dict[str, Any], str]]:
    """The analyst's full write-up for a finding, as (front matter, body), or None."""
    p = atari / "campaigns" / "writeups" / f"{fid}.md"
    try:
        text = p.read_text(encoding="utf-8")
    except OSError:
        return None
    m = re.match(r"^---\n(.*?)\n---\n?(.*)$", text, flags=re.S)
    if not m:
        return None
    try:
        meta = yaml.safe_load(m.group(1)) or {}
    except yaml.YAMLError:
        return None
    return (meta, m.group(2)) if isinstance(meta, dict) else None


def writeup_ready(meta: Dict[str, Any], body: str) -> bool:
    """Approved, marked as the full tier, and no section left for the analyst to write."""
    return (str(meta.get("tier", "")).lower() == "full"
            and str(meta.get("status", "")).lower() in ("approved", "published")
            and WRITEUP_OPEN not in body and bool(body.strip()))


def writeup_body(body: str) -> str:
    """The write-up as readers see it: analyst markers gone, its own title and banner left to the report."""
    text = ANALYST_MARKER.sub("", body).strip()
    lines = text.splitlines()
    if lines and lines[0].startswith("# "):
        lines = lines[1:]
    while lines and (not lines[0].strip() or lines[0].startswith("**TLP:")):
        lines = lines[1:]
    return "\n".join(lines).strip()


def writeup_problems(body: str) -> List[str]:
    return [f"the full write-up carries {what}" for what, rx in WRITEUP_LEAKS if rx.search(body)]


def render_full(flash: str, f: Dict[str, Any], review: Dict[str, Any], entry: Dict[str, Any], body: str) -> str:
    """The Full report: the Flash report's front matter (plus `tier: full`), then the analyst's write-up."""
    m = re.match(r"^---\n(.*?)\n---\n", flash, flags=re.S)
    front = yaml.safe_load(m.group(1)) if m else {}
    front["tier"] = "full"
    front["full_since"] = entry.get("full_since", entry["updated"])
    front["flash"] = Path(entry["path"][:-3] + ".flash.md").name
    conf = front.get("confidence", "")
    L = ["---", yaml.safe_dump(front, sort_keys=False, allow_unicode=True).strip(), "---", "",
         f"# {entry['id']}: {f['title']}", "",
         f"**TLP:CLEAR** · Full report · {front.get('type', '')} · Confidence: {conf} · Published {entry['published']}"
         + (f" · Updated {entry['updated']}" if entry["updated"] != entry["published"] else ""), "",
         f"> Updated to a full report on {front['full_since']}. The first, short report is kept as "
         f"[{front['flash']}]({front['flash']}); the indicator, STIX and YARA files are the same.", "",
         body, ""]
    files: Dict[str, str] = entry.get("files", {})
    if files and "## Detection" not in body:
        blob = entry.get("blob_base", "")
        L += ["## Files", ""] + [f"- {FILE_LABEL.get(k, k)}: [{Path(v).name}]({blob + v if blob else Path(v).name})"
                                 for k, v in files.items()] + [""]
    L += ["## Handling and provenance", "",
          "- **TLP:CLEAR:** may be shared without restriction.",
          f"- Written up from Atari finding {f.get('handle') or f['finding_id']}: the suite drafted the factual "
          "sections from its own data and the analyst wrote and approved the judgements"
          + (f" ({review['by']})." if review.get("by") else "."),
          "- Attacker secrets are masked; indicators are leads for investigation, validate them before blocking.", ""]
    return "\n".join(L)


def load_rules(atari: Path) -> Dict[str, List[Dict[str, Any]]]:
    p = atari / "campaigns" / "feeds" / "rules.json"
    try:
        rows = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    out: Dict[str, List[Dict[str, Any]]] = {}
    for r in rows if isinstance(rows, list) else []:
        out.setdefault(r.get("finding_id", ""), []).append(r)
    return out


# --------------------------------------------------------------------------- helpers

def confidence_word(score: int) -> str:
    return "high" if score >= 70 else "moderate" if score >= 40 else "low"


def slugify(text: str, limit: int = 40) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    if len(s) > limit:
        s = s[:limit].rsplit("-", 1)[0]
    return s.strip("-") or "report"


def clean_title(title: str) -> str:
    """Atari sometimes repeats the CVE prefix ('CVE-1: CVE-1: ...')."""
    m = re.match(r"^([^:]+): \1: ", title)
    return title[len(m.group(1)) + 2:] if m else title


def day(ts: Optional[str]) -> str:
    return (ts or "")[:10] or "unknown"


def md_cell(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def top(counter: Dict[str, int], n: int = 3) -> str:
    items = sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))[:n]
    return ", ".join(k for k, _ in items)


def refang(value: str) -> str:
    return (value.replace("[.]", ".").replace("[:]", ":").replace("[@]", "@")
            .replace("hxxps://", "https://").replace("hxxp://", "http://"))


def defang_text(text: str) -> str:
    """Stop a host name in free text from turning into a live link when posted."""
    return re.sub(r"(?<=[A-Za-z0-9-])\.(?=[A-Za-z]{2,}\b)", "[.]", re.sub(r"\bhttp(s?)://", r"hxxp\1://", text))


def ioc_rows(f: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows = []
    for i in f.get("indicators", []):
        d = i.get("defanged_value", "")
        if not d:
            continue
        rows.append({"type": i.get("indicator_type", ""), "value": refang(d), "defanged": d,
                     "first_seen": i.get("first_seen"), "last_seen": i.get("last_seen"),
                     "category": i.get("category") or "", "labels": i.get("labels") or [],
                     "asn": i.get("asn"), "country": i.get("country"), "port": i.get("port"),
                     "sources": i.get("providers") or []})
    return rows


def load_ready_rules(atari: Path) -> Dict[str, Dict[str, Any]]:
    """Per finding, the generated YARA rule that passed every gate in Atari (feeds/autonomy.json),
    with its text from feeds/signature_drafts.json."""
    feeds = atari / "campaigns" / "feeds"
    try:
        autonomy = json.loads((feeds / "autonomy.json").read_text(encoding="utf-8"))
        ready = autonomy.get("ready_rules") or {}
        tested = str(autonomy.get("generated_at") or "")[:10]
        drafts = json.loads((feeds / "signature_drafts.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, AttributeError):
        return {}
    by_id = {d.get("id"): d for d in drafts if isinstance(d, dict)}
    out: Dict[str, Dict[str, Any]] = {}
    for fid, r in ready.items() if isinstance(ready, dict) else []:
        d = by_id.get((r or {}).get("id"))
        if d and d.get("fmt") == "yara" and str((d.get("fp_risk") or {}).get("level")) == "low" and d.get("body"):
            out[fid] = {**d, "tested_at": tested}
    return out


def ioc_only(body: str) -> bool:
    """True for a YARA rule that matches on nothing but listed values: no strings section, or a
    condition that never uses its strings, so it is the indicator list again in another format."""
    text = re.sub(r"/\*.*?\*/", "", body, flags=re.S)
    text = re.sub(r"^\s*//.*$", "", text, flags=re.M)
    if not re.search(r"^\s*strings\s*:", text, flags=re.M):
        return True
    cond = text.split("condition:", 1)[-1]
    return not re.search(r"\$|\bthem\b", cond)


def test_record(d: Dict[str, Any]) -> List[str]:
    """What a generated rule was checked against before it was allowed out, in plain lines. Every
    number comes from Atari's draft; nothing is claimed that was not measured there."""
    cov = d.get("coverage") or {}
    lines = []
    when = f" on {d['tested_at']}" if d.get("tested_at") else ""
    known = f" ({cov['total']} known)" if cov.get("total") else ""
    lines.append(f"Tested{when}: matches {cov.get('matched', '?')} of {cov.get('parsed', '?')} parsed samples "
                 f"of this finding{known} and no parsed sample of any unrelated finding.")
    unique = sum(1 for x in d.get("strings") or [] if isinstance(x, dict) and x.get("tier") == "unique")
    clean = re.search(r"([\d,]{4,}) (?:clean-software )?strings", " ".join((d.get("fp_risk") or {}).get("reasons") or []))
    if unique:
        lines.append(f"{unique} of its strings occur in no other finding"
                     + (f" and are absent from {clean.group(1)} strings taken from clean software." if clean else "."))
    tests = [t for t in d.get("tests") or [] if isinstance(t, dict)]
    if tests:
        must = sum(1 for t in tests if t.get("expect"))
        lines.append(f"Unit tests: {must} case(s) that must match and {len(tests) - must} that must not; all pass.")
    lines.append("False-positive risk rated low. These are automated checks on public data, not a guarantee.")
    return lines


def shareable_yara(fid: str, rules: List[Dict[str, Any]], ready: Dict[str, Dict[str, Any]]) -> List[Dict[str, str]]:
    """The YARA rules of a finding that may be published, each with why it qualifies."""
    out: List[Dict[str, str]] = []
    for r in rules:
        body = (r.get("body") or "").strip()
        if (r.get("fmt") == "yara" and r.get("basis") == "custom" and body and not r.get("withheld")
                and r.get("validated", True) is not False and not ioc_only(body)):
            out.append({"body": body, "title": r.get("title") or "Analyst rule",
                        "why": "written and saved by the analyst for this finding",
                        "record": ["Written by the analyst for this finding. No automated test record."]})
    d = ready.get(fid)
    if d and not ioc_only(d["body"]):
        cov = d.get("coverage") or {}
        body = d["body"].strip().replace("(generated draft: review before use)",
                                         "(generated; passed automated false-positive gates)")
        out.append({"body": body, "title": d.get("title") or "Generated rule",
                    "why": f"built on strings found in this finding's samples and in no unrelated finding or clean "
                           f"software; matches {cov.get('matched', '?')} of {cov.get('parsed', '?')} parsed samples "
                           f"and none from unrelated findings",
                    "record": test_record(d)})
    return out


def yara_file(rules: List[Dict[str, str]]) -> str:
    if not rules:
        return ""
    bodies = "\n\n".join("\n".join(["// Test record"] + [f"//   {line}" for line in r.get("record", [])] + [r["body"]])
                         for r in rules)
    imports = [f'import "{m}"' for m in ("pe", "elf", "hash", "math")
               if re.search(rf"\b{m}\.", bodies) and not re.search(rf'^\s*import\s+"{m}"', bodies, flags=re.M)]
    head = ["// Published by RoninSec from an analyst-confirmed finding. TLP:CLEAR.",
            "// Test against your own clean files before alerting or blocking on a match."]
    return "\n".join(head + imports) + "\n\n" + bodies + "\n"


def tweet_len(text: str) -> int:
    """Length as X counts it: a link is 23, wide characters and emoji are 2."""
    n = 0
    for word in re.split(r"(\s+)", text):
        if re.match(r"https?://", word):
            n += TWEET_URL_LEN
            continue
        for ch in word:
            o = ord(ch)
            n += 1 if (o <= 0x10FF or 0x2000 <= o <= 0x200D or 0x2010 <= o <= 0x201F or 0x2032 <= o <= 0x2037) else 2
    return n


def _fit(text: str, room: int) -> str:
    if tweet_len(text) <= room:
        return text
    while text and tweet_len(text + "…") > room:
        text = text[:-1]
    return text.rstrip(" ,;:(") + "…"


def compose_tweet(f: Dict[str, Any], entry: Dict[str, Any], rule_files: List[str]) -> str:
    """A post for X about the report, within the length limit. Never posted by this code."""
    kind = f.get("kind")
    iocs = ioc_rows(f)
    facts: List[str] = [f"{entry['confidence'].capitalize()} confidence"]
    if iocs:
        facts.append(f"{len(iocs)} IOC{'' if len(iocs) == 1 else 's'}")
    if f.get("novelty", {}).get("reporting_state") == "UNREPORTED":
        facts.append("no public reporting found")
    if f.get("mitre_techniques"):
        facts.append("ATT&CK " + ", ".join(f["mitre_techniques"][:3]))
    has = ["STIX 2.1"] + (["IOCs"] if iocs else []) + (["YARA"] if any(x.endswith(".yar") for x in rule_files) else [])
    tags = ["#CTI", "#threatintel"]
    tags += {"actor": ["#ransomware"], "exploitation": ["#vulnerability"], "malware": ["#malware"],
             "infrastructure": ["#infosec"]}.get(kind or "", [])
    if any(x.endswith(".yar") for x in rule_files):
        tags.append("#YARA")
    tail = [". ".join(x[0].upper() + x[1:] for x in facts) + ".", f"{' + '.join(has)}: {entry['url']}", " ".join(tags)]
    sample = [r["defanged"] for r in iocs if r["type"] in ("domain", "ipv4", "ipv6")][:2] or \
             [r["defanged"] for r in iocs if r["type"] == "url"][:1]
    ioc_line = "IOCs: " + ", ".join(sample) if sample else ""
    head_prefix = f"{entry['id']}: "
    title = defang_text(f["title"])
    for extra in ([ioc_line] if ioc_line else []) + [""]:
        body = [x for x in [extra] + tail if x]
        room = TWEET_LIMIT - tweet_len("\n\n" + "\n".join(body)) - tweet_len(head_prefix)
        if room >= min(40, tweet_len(title)):
            return head_prefix + _fit(title, room) + "\n\n" + "\n".join(body)
    return head_prefix + _fit(title, 120) + "\n\n" + tail[1]


def key_judgments(f: Dict[str, Any]) -> List[str]:
    conf = confidence_word(int(f.get("confidence", 0)))
    a = f.get("attributes", {})
    kind = f.get("kind")
    label = ", ".join(f.get("labels", [])[:3])
    out: List[str] = []
    if kind == "actor":
        sectors = top(a.get("sectors", {}))
        out.append(f"We assess with {conf} confidence that “{label or f['title']}” is a newly active extortion "
                   f"operation, with {a.get('postings', 0)} leak-site posting(s) in the recent window"
                   + (f", most often affecting {sectors}." if sectors else "."))
    elif kind == "exploitation":
        cve = ", ".join(f.get("cves", [])) or label
        kev = "is listed" if a.get("in_kev") else "is not yet listed"
        out.append(f"We assess with {conf} confidence that {cve} is being exploited in the wild; it {kev} in CISA KEV.")
        if a.get("epss") is not None:
            prev = a.get("epss_7d_ago")
            trend = f" (from {prev:.1%} a week earlier)" if isinstance(prev, (int, float)) else ""
            out.append(f"EPSS puts the 30-day exploitation probability at {a['epss']:.1%}{trend}.")
    elif kind == "infrastructure":
        n = a.get("asset_count", f.get("indicator_count", 0))
        out.append(f"We assess with {conf} confidence that these {n} assets are operated together as one "
                   f"malicious infrastructure cluster.")
    elif kind == "malware":
        n = a.get("asset_count", f.get("indicator_count", 0))
        out.append(f"We assess with {conf} confidence that these {n} samples belong to one malware family "
                   f"or build cluster.")
    attribution = f.get("attribution", {})
    cands = attribution.get("candidates") or []
    if cands:
        c = cands[0]
        out.append(f"Attribution: {c.get('assessment', 'possible')} link to {c.get('name')}.")
    elif kind in ("infrastructure", "malware"):
        out.append("We have not attributed this activity to a named actor or family.")
    nov = f.get("novelty", {})
    state = REPORTING.get(nov.get("reporting_state", ""), "")
    if nov.get("first_reported_at") and nov.get("lead_hours"):
        out.append(f"Atari flagged this {round(nov['lead_hours'])} hours before the first public report "
                   f"({day(nov['first_reported_at'])}).")
    elif state:
        out.append(f"{state} ({nov.get('corpus_size', 0)} tracked publications searched).")
    lc = f.get("lifecycle")
    if lc:
        out.append(f"Activity trend at last update: {lc.lower()}.")
    return out


# --------------------------------------------------------------------------- render

FILE_LABEL = {"stix": "STIX 2.1 bundle", "iocs_csv": "Indicators (CSV, defanged)", "iocs_json": "Indicators (JSON)",
              "yara": "YARA rules"}
YARA_INLINE_LIMIT = 6000


def render(f: Dict[str, Any], review: Dict[str, Any], entry: Dict[str, Any],
           rules: List[Dict[str, Any]], status: str, rule_files: Optional[List[str]] = None,
           yara: str = "") -> str:
    files: Dict[str, str] = entry.get("files", {})
    blob = entry.get("blob_base", "")

    def link(path: str) -> str:
        return (blob + path) if blob else Path(path).name
    fid = f["finding_id"]
    conf = confidence_word(int(f.get("confidence", 0)))
    front = {
        "id": entry["id"],
        "title": f["title"],
        "type": KIND_LABEL.get(f.get("kind", ""), f.get("kind", "")),
        "tlp": "CLEAR",
        "status": status,
        "confidence": conf,
        "published": entry["published"],
        "updated": entry["updated"],
        "source_finding": fid,
        "atari_handle": f.get("handle"),
        "first_seen": day(f.get("first_seen")),
        "last_seen": day(f.get("last_seen")),
        "tags": sorted(set(f.get("categories", []) + f.get("labels", [])))[:12],
        "cves": f.get("cves", []),
        "attack": f.get("mitre_techniques", []),
        "summary": f.get("summary", ""),
        "indicator_count": len(f.get("indicators", [])),
    }
    if entry.get("url"):
        front["url"] = entry["url"]
    if entry.get("raw_base") and files:
        front["files"] = {k: entry["raw_base"] + v for k, v in files.items()}
    if review.get("by"):
        front["analyst"] = review["by"]
    L: List[str] = ["---", yaml.safe_dump(front, sort_keys=False, allow_unicode=True).strip(), "---", ""]
    L.append(f"# {entry['id']}: {f['title']}")
    L.append("")
    L.append(f"**TLP:CLEAR** · {front['type']} · Confidence: {conf} · Published {entry['published']}"
             + (f" · Updated {entry['updated']}" if entry["updated"] != entry["published"] else ""))
    L.append("")
    if status == "withdrawn":
        if review.get("verdict") == "dismissed":
            L += ["> **Withdrawn.** On later review the analyst dismissed the underlying finding"
                  + (f": {review['note'].rstrip('.')}." if review.get("note") else ".")
                  + " Kept for the record; do not act on it.", ""]
        else:
            L += ["> **Withdrawn.** The analyst took this report back after it was published."
                  " Kept for the record; do not act on it.", ""]
    L += ["## Bottom line", "", f.get("summary", ""), ""]
    if review.get("note") and status != "withdrawn":
        L += ["## Analyst comment", "", review["note"], ""]
    L += ["## Key judgments", ""] + [f"- {k}" for k in key_judgments(f)] + [""]

    L += ["## Details", ""]
    if f.get("automated_confidence") is not None:
        L.append(f"- **Confidence:** {conf}, as assessed by the analyst ({f['confidence']}/100). "
                 f"The automated score was {f['automated_confidence']}/100.")
    L.append(f"- **First evidence:** {day(f.get('first_seen'))} · **Last evidence:** {day(f.get('last_seen'))}")
    a = f.get("attributes", {})
    if f.get("kind") == "actor":
        if a.get("sectors"):
            L.append(f"- **Sectors:** {top(a['sectors'], 6)}")
        if a.get("countries"):
            L.append(f"- **Countries:** {top(a['countries'], 6)}")
    if f.get("kind") == "exploitation" and isinstance(a.get("cve"), dict):
        cve = a["cve"]
        prod = " ".join(x for x in (cve.get("vendor"), cve.get("product")) if x)
        if prod:
            L.append(f"- **Affected product:** {prod}")
        if cve.get("description"):
            L.append(f"- **Vulnerability:** {cve['description']}")
        if a.get("ransomware_use"):
            L.append("- **Ransomware use:** reported")
    traits = list(dict.fromkeys(p.get("description", "") for p in f.get("pivots", []) if p.get("description")))
    for t in traits[:6]:
        L.append(f"- **Shared trait:** {t}")
    if f.get("providers"):
        L.append(f"- **Collection sources:** {', '.join(f['providers'])}")
    L.append("")

    if f.get("timeline"):
        L += ["## Timeline", "", "| Date (UTC) | Event |", "| :--- | :--- |"]
        for t in sorted(f["timeline"], key=lambda t: t.get("timestamp", "")):
            L.append(f"| {day(t.get('timestamp'))} | {md_cell(t.get('title', ''))} |")
        L.append("")

    inds = f.get("indicators", [])
    if inds:
        L += ["## Indicators", "",
              "Defanged. Verify before blocking. The full set is in the indicator files and the STIX bundle "
              "listed under Detection and hunting.", "",
              "| Type | Indicator | Context | First seen |", "| :--- | :--- | :--- | :--- |"]
        for i in inds[:MAX_INDICATORS]:
            ctx = ", ".join(x for x in [i.get("category", ""), ", ".join(i.get("labels", [])),
                                         i.get("asn", ""), i.get("country", "")] if x)
            L.append(f"| {i.get('indicator_type', '')} | `{md_cell(i.get('defanged_value', ''))}` | "
                     f"{md_cell(ctx)} | {day(i.get('first_seen'))} |")
        if len(inds) > MAX_INDICATORS:
            L.append(f"\n{len(inds) - MAX_INDICATORS} more in the STIX bundle.")
        L.append("")

    L += ["## Detection and hunting", ""]
    for t in f.get("mitre_techniques", []):
        L.append(f"- ATT&CK [{t}](https://attack.mitre.org/techniques/{t.replace('.', '/')}/)")
    if status != "withdrawn":
        for r in rules:
            L.append(f"- YARA rule: {r['title']} ({r['why']})")
    if files:
        for kind, path in files.items():
            L.append(f"- {FILE_LABEL.get(kind, kind)}: [{Path(path).name}]({link(path)})")
    else:
        for name in rule_files or []:
            L.append(f"- Rule file: [{name}]({name})")
        L.append(f"- STIX 2.1 bundle: [{Path(entry['stix']).name}]({Path(entry['stix']).name})")
    L.append("")
    if yara.strip() and status != "withdrawn" and len(yara) <= YARA_INLINE_LIMIT:
        L += ["### YARA", "",
              "Only rules built on what is unique to this activity are shared; rules that just list its indicators "
              "are not. Test against your own clean files before alerting on a match.", "",
              "```yara", yara.strip(), "```", ""]

    if f.get("recommended_actions"):
        L += ["## Recommended actions", ""]
        L += [f"{n}. {x.replace(' below', ' in this report')}" for n, x in enumerate(f["recommended_actions"], 1)] + [""]

    srcs: Dict[str, str] = {}
    for e in f.get("evidence", []):
        if e.get("url"):
            srcs.setdefault(e["url"], e.get("source") or e["url"])
    if srcs:
        L += ["## Sources", ""] + [f"- [{name}]({url})" for url, name in srcs.items()] + [""]

    gates = f.get("verification", {}).get("gates", [])
    passed = sum(1 for g in gates if g.get("passed"))
    if entry.get("trail") and status == "active":
        L += ["## How we found this", "",
              "The steps that led to this report, in order. Names of people, forums and accounts are left out on purpose.", ""]
        L += trail_lines(entry["trail"]) + [""]
        if entry.get("evidence") and entry.get("raw_base"):
            L += evidence_cards.markdown(entry["evidence"], entry["raw_base"])

    L += ["## Handling and provenance", "",
          "- **TLP:CLEAR:** may be shared without restriction.",
          f"- Produced from Atari finding [{f.get('handle') or fid}]({ATARI_BLOB}/campaigns/reports/{fid}.md), "
          f"collected automatically from public data and confirmed by an analyst"
          + (f" ({review['by']})." if review.get("by") else "."),
          f"- Automated quality gates passed: {passed} of {len(gates)}.",
          "- Indicators are leads for investigation; validate them in your own environment before blocking.", ""]
    return "\n".join(L)


# --------------------------------------------------------------------------- release check

# What must never appear in a published research trail, whatever wrote it. Atari builds the public
# sentences from fixed templates, so a hit here means something upstream went wrong: the report is held.
TRAIL_LEAKS = (
    ("an email address", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z]{2,}")),
    ("an onion address", re.compile(r"\b[a-z2-7]{16,56}\.onion\b|\.onion\b", re.I)),
    ("a link", re.compile(r"\b(?:https?|hxxps?|ftp)://", re.I)),
    ("a handle", re.compile(r"(?<![\w.])@[A-Za-z0-9_]{2,}")),
    ("a private or loopback address", re.compile(r"\b(?:10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|127\.\d+\.\d+\.\d+)\b")),
    ("a wallet address", re.compile(r"\b(?:bc1[a-z0-9]{20,}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|0x[a-fA-F0-9]{40})\b")),
    ("a key or token", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[abpr]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{20,})")),
    ("a network address", re.compile(r"\b\d{1,3}(?:\.|\[\.\])\d{1,3}(?:\.|\[\.\])\d{1,3}(?:\.|\[\.\])\d{1,3}\b")),
    ("a host name", re.compile(r"\b[A-Za-z0-9-]+(?:\.|\[\.\])[A-Za-z]{2,}\b")),
    ("a long hash or secret", re.compile(r"\b[A-Fa-f0-9]{32,}\b")),
)
TRAIL_MAX_STEPS = 12
TRAIL_MAX_TEXT = 300
_DAY = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def load_trails(atari: Path) -> Dict[str, Any]:
    """campaigns/feeds/trails.json from Atari: {finding id: [steps]}. Missing or unreadable means no trails."""
    try:
        data = json.loads((atari / "campaigns" / "feeds" / "trails.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def public_trail(steps: Any) -> Tuple[List[Dict[str, str]], List[str]]:
    """(steps to print, problems). Only a step's day, title and `public` sentence are read; its private
    wording and anything else on it are never looked at. Hidden steps are left out."""
    rows: List[Dict[str, str]] = []
    problems: List[str] = []
    for step in steps if isinstance(steps, list) else []:
        if not isinstance(step, dict) or step.get("hidden") or not isinstance(step.get("public"), str):
            continue
        text = " ".join(step["public"].split())
        title = " ".join(str(step.get("title") or "").split())[:60]
        day_ = str(step.get("day") or "")[:10]
        if not text or len(text) > TRAIL_MAX_TEXT or not _DAY.match(day_):
            problems.append(f"research trail step '{str(step.get('key'))[:40]}' is malformed")
            continue
        for what, pattern in TRAIL_LEAKS:
            if pattern.search(text) or pattern.search(title):
                problems.append(f"research trail step '{str(step.get('key'))[:40]}' contains {what}")
        rows.append({"day": day_, "title": title, "text": text})
    if len(rows) < 2:  # one step is not a trail
        return [], problems
    return rows[:TRAIL_MAX_STEPS], problems


def trail_lines(trail: List[Dict[str, str]]) -> List[str]:
    return [f"{n}. **{row['day']}** {md_cell(row['text'])}" for n, row in enumerate(trail, 1)]


def _has_private_key(node: Any) -> bool:
    if isinstance(node, dict):
        return any(str(k).lower() in PRIVATE_KEYS or str(k).lower().endswith(tuple("_" + p for p in PRIVATE_KEYS))
                   or _has_private_key(v) for k, v in node.items())
    if isinstance(node, list):
        return any(_has_private_key(v) for v in node)
    return False


def release_problems(f: Dict[str, Any], iocs: List[Dict[str, Any]], stix_text: str) -> List[str]:
    """Reasons this finding must not go public as it stands. Empty means it may.

    - Every indicator of the finding must be in the listing: one that cannot be written out would
      make the published list silently incomplete.
    - Nothing first-party (honeynet, sandbox) may appear as an indicator's source or in the STIX bundle.
    """
    problems = []
    total = len(f.get("indicators") or [])
    if len(iocs) != total:
        problems.append(f"{total - len(iocs)} of {total} indicator(s) have no publishable value, so the list would be incomplete")
    leaked = sorted({s for r in iocs for s in r["sources"] if str(s).lower() in PRIVATE_PROVIDERS})
    if leaked:
        problems.append(f"indicator(s) name a private source ({', '.join(leaked)})")
    if stix_text:
        try:
            if _has_private_key(json.loads(stix_text)):
                problems.append("the STIX bundle carries honeynet or sandbox detail")
        except ValueError:
            problems.append("the STIX bundle is not valid JSON")
    return problems


def iocs_csv(iocs: List[Dict[str, Any]]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["type", "indicator_defanged", "first_seen", "last_seen"])
    w.writerows([r["type"], r["defanged"], r["first_seen"] or "", r["last_seen"] or ""] for r in iocs)
    return buf.getvalue()


def csv_rows(text: str) -> int:
    return max(0, len([ln for ln in text.splitlines() if ln.strip()]) - 1)


def write_bundle(out: Path, index: Dict[str, Any]) -> None:
    """One STIX bundle holding every active report's objects, for anyone who imports the whole library."""
    objects: Dict[str, Any] = {}
    for e in index["reports"].values():
        if e.get("status") != "active":
            continue
        try:
            data = json.loads((out / e["stix"]).read_text(encoding="utf-8"))
        except (OSError, ValueError, KeyError):
            continue
        for o in data.get("objects") or []:
            if isinstance(o, dict) and o.get("id"):
                objects.setdefault(o["id"], o)
    dst = out / BUNDLE_PATH
    if not objects:
        if dst.exists():
            dst.unlink()
        index.pop("bundle", None)
        return
    ids = sorted(objects)
    bundle = {"type": "bundle", "id": "bundle--" + str(uuid.uuid5(uuid.NAMESPACE_URL, "|".join(ids))),
              "objects": [objects[i] for i in ids]}
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(json.dumps(bundle, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    index["bundle"] = BUNDLE_PATH


# --------------------------------------------------------------------------- blog post

WHY_IT_MATTERS = {
    "malware": "A cluster of related samples usually means one builder or one operator. A signature built on what "
               "the samples share keeps working when the file hashes change.",
    "infrastructure": "Servers that are set up the same way are usually run by the same hands. Blocking the pattern, "
                      "not just today's addresses, covers the ones that come online next.",
    "exploitation": "Exploitation in the wild moves a vulnerability from the patch queue to the top of it, whether or "
                    "not it has reached the official lists yet.",
    "actor": "A new extortion operation tends to reuse tooling and infrastructure across its first victims, which is "
             "when it is easiest to recognise.",
}


def render_post(f: Dict[str, Any], review: Dict[str, Any], entry: Dict[str, Any], iocs: List[Dict[str, Any]],
                rules: List[Dict[str, Any]], raw_base: str) -> str:
    """A blog post for the website, written from a fixed template and the case's own facts. No
    generated prose: every sentence is either fixed text or a field of the finding."""
    files = entry.get("files", {})
    L = [f"# {defang_text(f['title'])}", "",
         f"*{entry['published']} · RoninSec threat intelligence · {entry['type']} · {entry['confidence']} confidence*", "",
         defang_text(f.get("summary", "")), "",
         "## What we found", ""] + [f"- {defang_text(k)}" for k in key_judgments(f)] + [""]
    if review.get("note"):
        L += [f"> {defang_text(review['note'])}", ""]
    if entry.get("trail"):
        L += ["## How we found this", ""] + trail_lines(entry["trail"]) + [""]
        if entry.get("evidence"):
            L += evidence_cards.markdown(entry["evidence"], raw_base)
    L += ["## Why it matters", "", WHY_IT_MATTERS.get(f.get("kind", ""), WHY_IT_MATTERS["infrastructure"])]
    L += ["", "## How to detect it", ""]
    if iocs:
        kinds: Dict[str, int] = {}
        for r in iocs:
            kinds[r["type"] or "other"] = kinds.get(r["type"] or "other", 0) + 1
        L.append(f"- **Indicators:** {len(iocs)} in the full list ("
                 + ", ".join(f"{n} {k}" for k, n in sorted(kinds.items(), key=lambda kv: -kv[1])) + ").")
    for r in rules:
        L.append(f"- **YARA:** {r['title']}. " + " ".join(r.get("record", [])))
    if not rules:
        L.append("- **YARA:** none published for this case. We only share a rule built on strings unique to the "
                 "activity that passed its tests, and none met that bar.")
    for t in f.get("mitre_techniques", []):
        L.append(f"- **ATT&CK:** [{t}](https://attack.mitre.org/techniques/{t.replace('.', '/')}/)")
    L += ["", "## Get the data", "", f"- [Full report]({entry['url']})"]
    L += [f"- [{FILE_LABEL.get(k, k)}]({raw_base + p})" for k, p in files.items()]
    L += ["", "Indicators are leads for investigation. Validate them in your own environment before blocking. TLP:CLEAR.", ""]
    return "\n".join(L)


# --------------------------------------------------------------------------- index

def list_order(e: Dict[str, Any]) -> Tuple[int, int, int]:
    """Reports the analyst placed come first, in that order; the rest follow, newest first."""
    year, num = (int(x) for x in e["id"].split("-")[1:3])
    return (0, e["order"], 0) if type(e.get("order")) is int else (1, -year, -num)


def hand_edited(path: Path, last_written: Optional[str]) -> bool:
    if not last_written or not path.is_file():
        return False
    return hashlib.sha256(path.read_bytes()).hexdigest() != last_written


def write_text(path: Path, text: str) -> str:
    path.write_text(text, encoding="utf-8")
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def next_id(index: Dict[str, Any], year: str) -> str:
    nums = [int(e["id"].split("-")[-1]) for e in index["reports"].values() if e["id"].startswith(f"CTI-{year}-")]
    return f"CTI-{year}-{(max(nums) + 1) if nums else 1:04d}"


def write_readme(out: Path, index: Dict[str, Any]) -> None:
    readme = out / "README.md"
    text = readme.read_text(encoding="utf-8") if readme.exists() else "# CTI\n"
    rows = sorted(index["reports"].values(), key=list_order)
    table = ["| ID | Title | Type | Confidence | Status | Updated |", "| :--- | :--- | :--- | :--- | :--- | :--- |"]
    table += [f"| [{e['id']}]({e['path']}) | {md_cell(e['title'])}{' (full report)' if e.get('tier') == 'full' else ''} | "
              f"{e['type']} | {e['confidence']} | "
              f"{e['status']} | {e['updated']} |" for e in rows]
    if not rows:
        table = ["No reports published yet."]
    block = "\n".join([INDEX_START, *table, INDEX_END])
    if INDEX_START in text and INDEX_END in text:
        text = re.sub(re.escape(INDEX_START) + r".*?" + re.escape(INDEX_END), lambda _: block, text, flags=re.S)
    else:
        text = text.rstrip() + "\n\n## Reports\n\n" + block + "\n"
    readme.write_text(text, encoding="utf-8")


def write_feed(out: Path, index: Dict[str, Any], raw_base: str) -> None:
    """feed.json: what a website needs to list and show the reports without reading anything else."""
    rows = []
    for e in sorted(index["reports"].values(), key=list_order):
        rows.append({"id": e["id"], "title": e["title"], "type": e["type"], "confidence": e["confidence"],
                     "status": e["status"], "published": e["published"], "updated": e["updated"],
                     "summary": e.get("summary", ""), "tags": e.get("tags", []), "tlp": "CLEAR",
                     "indicator_count": e.get("indicator_count", 0), "url": e.get("url", ""),
                     "report": raw_base + e["path"],
                     "files": {k: raw_base + v for k, v in e.get("files", {}).items()},
                     "blog": bool(e.get("blog")) and e["status"] == "active",
                     "post": raw_base + e["post"] if e.get("post") and e["status"] == "active" else "",
                     "trail": e.get("trail", []) if e["status"] == "active" else [],
                     "evidence": [{"url": raw_base + p["file"], "alt": p["alt"], "captions": p["captions"]}
                                  for p in e.get("evidence", [])] if e["status"] == "active" else [],
                     "tweet": e.get("tweet", "") if e["status"] == "active" else "",
                     "tier": e.get("tier", "flash"),
                     "flash": raw_base + e["flash"] if e.get("flash") else ""})
    feed = {"schema_version": 1, "generated_at": index.get("generated_at"),
            "bundle": raw_base + index["bundle"] if index.get("bundle") else "", "reports": rows}
    (out / "feed.json").write_text(json.dumps(feed, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def publish(atari: Path, out: Path, now: datetime, site_url: str = "", repo: str = CTI_REPO,
            branch: str = "main") -> Dict[str, int]:
    raw_base = f"https://raw.githubusercontent.com/{repo}/{branch}/"
    blob_base = f"https://github.com/{repo}/blob/{branch}/"
    site_url = site_url.strip().rstrip("/")
    index_path = out / "index.json"
    index = (json.loads(index_path.read_text(encoding="utf-8")) if index_path.exists()
             else {"schema_version": 1, "reports": {}})
    reviews = load_reviews(atari / "campaigns" / "review.yml")
    rules = load_rules(atari)
    ready = load_ready_rules(atari)
    trails = load_trails(atari)
    cards = evidence_cards.load_evidence(atari)
    # The publisher's real identifiers (PROTECTED_IDENTIFIERS secret): none of them may go out in a report.
    protected = persona_guard.Matcher(persona_guard.load_terms())
    today = now.strftime("%Y-%m-%d")
    stats = {"published": 0, "updated": 0, "withdrawn": 0, "unchanged": 0, "held": 0}

    reordered = False
    targets = {fid for fid, r in reviews.items() if r["verdict"] == "confirmed" and r["publish"]}
    targets |= set(index["reports"])  # keep tracking what we already published
    for fid in sorted(targets):
        review = reviews.get(fid, {})
        entry = index["reports"].get(fid)
        f = load_finding(atari, fid)
        if f is not None:
            f = {**f, "title": clean_title(f.get("title", fid))}
            if review.get("confidence") is not None:
                f = {**f, "confidence": review["confidence"], "automated_confidence": f.get("confidence")}
        if f is None:
            if entry:
                stats["unchanged"] += 1
            continue
        # Withdrawn: the finding was dismissed, or the analyst took the published report back
        # (`publish: false` on something already public).
        status = "withdrawn" if review.get("verdict") == "dismissed" or (
            entry is not None and review.get("publish") is False) else "active"
        if entry is not None and entry.get("order") != review.get("order"):
            # The place in the list is not part of the report's text: no re-render, no new date.
            if review.get("order") is None:
                entry.pop("order", None)
            else:
                entry["order"] = review["order"]
            reordered = True
        if entry is None:
            year = now.strftime("%Y")
            cid = next_id(index, year)
            base = f"reports/{year}/{cid}-{slugify(f.get('labels', [''])[0] if f.get('kind') == 'actor' else f['title'])}"
            entry = {"id": cid, "published": today, "updated": today,
                     "path": base + ".md", "stix": base + ".stix.json"}
            if review.get("order") is not None:
                entry["order"] = review["order"]
            is_new = True
        else:
            is_new = False
        # Only re-render when the source or the review changed, so dates stay stable.
        csv_src = atari / "campaigns" / "exports" / f"{fid}.csv"
        exports = csv_src.read_text(encoding="utf-8") if csv_src.is_file() else ""
        yara_rules = shareable_yara(fid, rules.get(fid, []), ready)
        # Full tier: only for a live report whose write-up is approved and complete.
        writeup = load_writeup(atari, fid) if status == "active" else None
        full = writeup_body(writeup[1]) if writeup and writeup_ready(*writeup) else ""
        fingerprint = hashlib.sha256("|".join([f.get("content_hash", ""), status, str(review.get("confidence")), review.get("note", ""),
                                               review.get("by", ""), "blog" if review.get("blog") else "", exports, PACKAGE_VERSION, site_url, repo, branch,
                                               json.dumps(yara_rules, sort_keys=True),
                                               json.dumps(trails.get(fid) or [], sort_keys=True),
                                               json.dumps(cards.get(fid) or [], sort_keys=True),
                                               evidence_cards.shot_digest(atari, cards.get(fid)),
                                               hashlib.sha256(full.encode()).hexdigest() if full else "",
                                               ]).encode()).hexdigest()[:16]
        if not is_new and entry.get("fingerprint") == fingerprint:
            stats["unchanged"] += 1
            continue
        iocs = ioc_rows(f)
        stix = atari / "campaigns" / "stix" / f"{fid}.json"
        trail: List[Dict[str, str]] = []
        pictures: List[Dict[str, Any]] = []
        if status == "active":
            # Nothing is written for a finding that fails the release check; what is already public stays as it is.
            problems = release_problems(f, iocs, stix.read_text(encoding="utf-8") if stix.is_file() else "")
            trail, trail_problems = public_trail(trails.get(fid))
            problems += trail_problems
            pictures, picture_problems = evidence_cards.public_cards(cards.get(fid), TRAIL_LEAKS)
            problems += picture_problems
            stix_text = stix.read_text(encoding="utf-8") if stix.is_file() else ""
            problems += persona_guard.problems([json.dumps(f, ensure_ascii=False), json.dumps(review, ensure_ascii=False, default=str),
                                                json.dumps(trail, ensure_ascii=False), json.dumps([c for c in cards.get(fid) or [] if isinstance(c, dict) and not c.get("hidden")], ensure_ascii=False),
                                                stix_text, json.dumps(yara_rules, ensure_ascii=False), exports], protected)
            if full:
                problems += writeup_problems(full)
                problems += persona_guard.problems([full], protected)
            if trail and not problems:  # screenshots are read back only for a report that will carry them
                shots, shot_problems = evidence_cards.public_shots(cards.get(fid), atari, iocs, protected=protected)
                problems += shot_problems
                pictures = sorted(pictures + shots, key=lambda p: p["order"])[:evidence_cards.MAX_CARDS]
            if problems:
                print(f"::error::{fid} was not published: {'; '.join(problems)}.")
                stats["held"] += 1
                continue
        if not is_new:
            entry["updated"] = today
        entry.update({"title": f["title"], "type": KIND_LABEL.get(f.get("kind", ""), f.get("kind", "")),
                      "confidence": confidence_word(int(f.get("confidence", 0))), "status": status,
                      "handle": f.get("handle"), "fingerprint": fingerprint})
        md = out / entry["path"]
        md.parent.mkdir(parents=True, exist_ok=True)
        rule_files: List[str] = []
        base = entry["path"][:-3]
        files: Dict[str, str] = {}
        yara = yara_file(yara_rules)
        yar_dst = out / f"{base}.yar"
        if yara and status != "withdrawn":
            yar_dst.write_text(yara, encoding="utf-8")
            rule_files.append(yar_dst.name)
            files["yara"] = f"{base}.yar"
        elif yar_dst.exists():
            yar_dst.unlink()
        for ext in RETIRED_RULE_FILES:
            if (out / f"{base}.{ext}").exists():
                (out / f"{base}.{ext}").unlink()
        # A withdrawn report keeps its text, but its indicator and rule files are removed.
        csv_dst, json_dst = out / f"{base}.iocs.csv", out / f"{base}.iocs.json"
        if iocs and status != "withdrawn":
            # Atari's own export is used only when it lists every indicator; otherwise the list is written here.
            if csv_src.is_file() and csv_rows(exports) == len(iocs):
                csv_dst.write_text(exports, encoding="utf-8")
            else:
                csv_dst.write_text(iocs_csv(iocs), encoding="utf-8")
            json_dst.write_text(json.dumps({"report": entry["id"], "title": f["title"], "tlp": "CLEAR",
                                            "updated": entry["updated"], "indicators": iocs},
                                           indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            files["iocs_csv"], files["iocs_json"] = f"{base}.iocs.csv", f"{base}.iocs.json"
        else:
            for dst in (csv_dst, json_dst):
                if dst.exists():
                    dst.unlink()
        if stix.is_file():
            (out / entry["stix"]).write_text(stix.read_text(encoding="utf-8"), encoding="utf-8")
        if (out / entry["stix"]).exists():
            files["stix"] = entry["stix"]
        order = ["stix", "iocs_csv", "iocs_json", "yara"]
        entry["files"] = {k: files[k] for k in order if k in files}
        entry["url"] = f"{site_url}/?r={entry['id']}" if site_url else blob_base + entry["path"]
        entry["summary"] = f.get("summary", "")
        entry["tags"] = sorted(set(f.get("categories", []) + f.get("labels", [])))[:12]
        entry["indicator_count"] = len(iocs)
        # Chosen by the analyst (`blog: true` in review.yml): the website shows this report as a journal entry.
        entry["blog"] = bool(review.get("blog")) and status == "active"
        entry["tweet"] = compose_tweet(f, entry, rule_files) if status == "active" else ""
        # "How we found this": the public sentences of Atari's research trail, already checked above.
        if trail:
            entry["trail"] = trail
        else:
            entry.pop("trail", None)
        # Evidence pictures: drawn here from cards already checked above, one PNG each beside the report.
        folder = out / f"{base}.evidence"
        drawn: List[Dict[str, Any]] = []
        if trail:
            for pic in pictures:
                rel = f"{base}.evidence/{pic['key']}.png"
                (out / rel).parent.mkdir(parents=True, exist_ok=True)
                data = pic["png"] if pic["kind"] == "shot" else evidence_cards.draw(pic)
                if not (out / rel).is_file() or (out / rel).read_bytes() != data:
                    (out / rel).write_bytes(data)
                drawn.append({"file": rel, "alt": pic["alt"], "captions": pic["captions"]})
        if folder.is_dir():
            for old_png in folder.glob("*.png"):
                if f"{base}.evidence/{old_png.name}" not in {d["file"] for d in drawn}:
                    old_png.unlink()
            if not any(folder.iterdir()):
                folder.rmdir()
        if drawn:
            entry["evidence"] = drawn
        else:
            entry.pop("evidence", None)
        # The report and the post can be edited by hand in this repository. A file that no longer
        # matches what was last written here is the analyst's text and is left alone; deleting the
        # file brings the generated text back. A withdrawal always rewrites the report.
        written: Dict[str, str] = dict(entry.get("written") or {})
        kept: List[str] = []
        post_dst = out / f"{base}.post.md"
        if entry["blog"]:
            if hand_edited(post_dst, written.get("post")):
                kept.append("post")
            else:
                written["post"] = write_text(post_dst, render_post(f, review, entry, iocs, yara_rules, raw_base))
            entry["post"] = f"{base}.post.md"
        else:
            entry.pop("post", None)
            written.pop("post", None)
            if post_dst.exists():
                post_dst.unlink()
        flash_dst = out / f"{base}.flash.md"
        flash = render(f, review, {**entry, "raw_base": raw_base, "blob_base": blob_base},
                       yara_rules, status, rule_files, yara)
        if full:
            entry["tier"] = "full"
            entry.setdefault("full_since", today)
            entry["flash"] = f"{base}.flash.md"
            flash_dst.write_text(flash, encoding="utf-8")
            text = render_full(flash, f, review, {**entry, "blob_base": blob_base}, full)
        else:
            # Back to Flash (the write-up was reopened, or the report withdrawn): the short report is the report.
            for key in ("tier", "full_since", "flash"):
                entry.pop(key, None)
            if flash_dst.exists():
                flash_dst.unlink()
            text = flash
        if status == "active" and hand_edited(md, written.get("report")):
            kept.append("report")
        else:
            written["report"] = write_text(md, text)
        entry["written"] = written
        if kept:
            entry["edited"] = kept
            print(f"{entry['id']}: kept the hand-edited {' and '.join(kept)}.")
        else:
            entry.pop("edited", None)
        index["reports"][fid] = entry
        stats["published" if is_new else "withdrawn" if status == "withdrawn" else "updated"] += 1

    index["generated_at"] = now.strftime("%Y-%m-%dT%H:%M:%SZ") if reordered or any(
        stats[k] for k in ("published", "updated", "withdrawn")) else index.get("generated_at")
    write_bundle(out, index)
    index_path.write_text(json.dumps(index, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    write_readme(out, index)
    write_feed(out, index, raw_base)
    # The MISP feed is built from the files just written, so it can never carry more than the reports.
    misp.write_feed(out, index, now)
    return stats


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--atari", required=True, type=Path, help="path to a checkout of R0N1N9/atari")
    ap.add_argument("--out", default=Path("."), type=Path, help="root of this repo")
    ap.add_argument("--site-url", default="", help="where the website shows reports, such as https://example.org/cti; "
                    "report links then read <site-url>/?r=<CTI id> instead of pointing at GitHub")
    ap.add_argument("--repo", default=CTI_REPO, help="owner/name of this repo, for absolute links")
    ap.add_argument("--branch", default="main")
    args = ap.parse_args(argv)
    if not (args.atari / "campaigns").is_dir():
        print(f"{args.atari} does not look like an Atari checkout", file=sys.stderr)
        return 2
    stats = publish(args.atari, args.out, datetime.now(timezone.utc), args.site_url, args.repo, args.branch)
    print(", ".join(f"{k}: {v}" for k, v in stats.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
