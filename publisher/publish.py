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

Signatures: only YARA rules built on what is unique to the finding are shared, and only when
false positives are unlikely. That means a rule an analyst saved for the finding, or the one
generated rule that passed every gate in Atari (low false-positive risk, strings absent from
clean software and from unrelated findings, unit tests pass, no match on unrelated samples).
Rules that only list the finding's own hashes, domains or addresses are never shared as
signatures: those values are in the indicator files.

Only findings with `verdict: confirmed` are published. A confirmed finding can be
held back with `publish: false`. A published report is never deleted: if the
finding is later dismissed it is kept and marked withdrawn, and if Atari archives
it the last version stays as it is.

Usage: python publisher/publish.py --atari <path to atari checkout> [--out .]
           [--site-url https://example.org/cti] [--repo owner/name] [--branch main]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

ATARI_REPO = "https://github.com/R0N1N9/atari"
ATARI_BLOB = f"{ATARI_REPO}/blob/main"
INDEX_START = "<!-- INDEX:START -->"
INDEX_END = "<!-- INDEX:END -->"
MAX_INDICATORS = 50
# Atari per-finding rule exports -> suffix used next to the report.
# Rule files earlier versions wrote next to a report. Indicator-list rules are no longer shared.
RETIRED_RULE_FILES = ("sigma.yml", "suricata.rules")
CTI_REPO = "R0N1N9/cti"
# Bump to re-render every published report after a change to what the publisher writes.
PACKAGE_VERSION = "3"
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
        out[str(fid)] = {
            "verdict": str(row.get("verdict") or "").strip().lower(),
            "note": str(row.get("note") or "").strip(),
            "by": str(row.get("by") or "").strip(),
            "publish": row.get("publish", True) is not False,
            "blog": row.get("blog") is True,
        }
    return out


def load_finding(atari: Path, fid: str) -> Optional[Dict[str, Any]]:
    for sub in ("findings", "archive"):
        p = atari / "campaigns" / sub / f"{fid}.json"
        if p.is_file():
            return json.loads(p.read_text(encoding="utf-8"))
    return None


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
        ready = json.loads((feeds / "autonomy.json").read_text(encoding="utf-8")).get("ready_rules") or {}
        drafts = json.loads((feeds / "signature_drafts.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, AttributeError):
        return {}
    by_id = {d.get("id"): d for d in drafts if isinstance(d, dict)}
    out: Dict[str, Dict[str, Any]] = {}
    for fid, r in ready.items() if isinstance(ready, dict) else []:
        d = by_id.get((r or {}).get("id"))
        if d and d.get("fmt") == "yara" and str((d.get("fp_risk") or {}).get("level")) == "low" and d.get("body"):
            out[fid] = d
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


def shareable_yara(fid: str, rules: List[Dict[str, Any]], ready: Dict[str, Dict[str, Any]]) -> List[Dict[str, str]]:
    """The YARA rules of a finding that may be published, each with why it qualifies."""
    out: List[Dict[str, str]] = []
    for r in rules:
        body = (r.get("body") or "").strip()
        if (r.get("fmt") == "yara" and r.get("basis") == "custom" and body and not r.get("withheld")
                and r.get("validated", True) is not False and not ioc_only(body)):
            out.append({"body": body, "title": r.get("title") or "Analyst rule",
                        "why": "written and saved by the analyst for this finding"})
    d = ready.get(fid)
    if d and not ioc_only(d["body"]):
        cov = d.get("coverage") or {}
        body = d["body"].strip().replace("(generated draft: review before use)",
                                         "(generated; passed automated false-positive gates)")
        out.append({"body": body, "title": d.get("title") or "Generated rule",
                    "why": f"built on strings found in this finding's samples and in no unrelated finding or clean "
                           f"software; matches {cov.get('matched', '?')} of {cov.get('parsed', '?')} parsed samples "
                           f"and none from unrelated findings"})
    return out


def yara_file(rules: List[Dict[str, str]]) -> str:
    if not rules:
        return ""
    bodies = "\n\n".join(r["body"] for r in rules)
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
        L += ["> **Withdrawn.** On later review the analyst dismissed the underlying finding"
              + (f": {review['note'].rstrip('.')}." if review.get("note") else ".")
              + " Kept for the record; do not act on it.", ""]
    L += ["## Bottom line", "", f.get("summary", ""), ""]
    if review.get("note") and status != "withdrawn":
        L += ["## Analyst comment", "", review["note"], ""]
    L += ["## Key judgments", ""] + [f"- {k}" for k in key_judgments(f)] + [""]

    L += ["## Details", ""]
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
    L += ["## Handling and provenance", "",
          "- **TLP:CLEAR:** may be shared without restriction.",
          f"- Produced from Atari finding [{f.get('handle') or fid}]({ATARI_BLOB}/campaigns/reports/{fid}.md), "
          f"collected automatically from public data and confirmed by an analyst"
          + (f" ({review['by']})." if review.get("by") else "."),
          f"- Automated quality gates passed: {passed} of {len(gates)}.",
          "- Indicators are leads for investigation; validate them in your own environment before blocking.", ""]
    return "\n".join(L)


# --------------------------------------------------------------------------- index

def next_id(index: Dict[str, Any], year: str) -> str:
    nums = [int(e["id"].split("-")[-1]) for e in index["reports"].values() if e["id"].startswith(f"CTI-{year}-")]
    return f"CTI-{year}-{(max(nums) + 1) if nums else 1:04d}"


def write_readme(out: Path, index: Dict[str, Any]) -> None:
    readme = out / "README.md"
    text = readme.read_text(encoding="utf-8") if readme.exists() else "# CTI\n"
    rows = sorted(index["reports"].values(), key=lambda e: e["id"], reverse=True)
    table = ["| ID | Title | Type | Confidence | Status | Updated |", "| :--- | :--- | :--- | :--- | :--- | :--- |"]
    table += [f"| [{e['id']}]({e['path']}) | {md_cell(e['title'])} | {e['type']} | {e['confidence']} | "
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
    for fid, e in index["reports"].items():
        rows.append({"id": e["id"], "title": e["title"], "type": e["type"], "confidence": e["confidence"],
                     "status": e["status"], "published": e["published"], "updated": e["updated"],
                     "summary": e.get("summary", ""), "tags": e.get("tags", []), "tlp": "CLEAR",
                     "indicator_count": e.get("indicator_count", 0), "url": e.get("url", ""),
                     "report": raw_base + e["path"],
                     "files": {k: raw_base + v for k, v in e.get("files", {}).items()},
                     "blog": bool(e.get("blog")) and e["status"] == "active",
                     "tweet": e.get("tweet", "") if e["status"] == "active" else ""})
    rows.sort(key=lambda r: r["id"], reverse=True)
    feed = {"schema_version": 1, "generated_at": index.get("generated_at"), "reports": rows}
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
    today = now.strftime("%Y-%m-%d")
    stats = {"published": 0, "updated": 0, "withdrawn": 0, "unchanged": 0}

    targets = {fid for fid, r in reviews.items() if r["verdict"] == "confirmed" and r["publish"]}
    targets |= set(index["reports"])  # keep tracking what we already published
    for fid in sorted(targets):
        review = reviews.get(fid, {})
        entry = index["reports"].get(fid)
        if entry is None and fid not in reviews:
            continue
        f = load_finding(atari, fid)
        if f is not None:
            f = {**f, "title": clean_title(f.get("title", fid))}
        if f is None:
            if entry:
                stats["unchanged"] += 1
            continue
        status = "withdrawn" if review.get("verdict") == "dismissed" else "active"
        if entry is None:
            year = now.strftime("%Y")
            cid = next_id(index, year)
            base = f"reports/{year}/{cid}-{slugify(f.get('labels', [''])[0] if f.get('kind') == 'actor' else f['title'])}"
            entry = {"id": cid, "published": today, "updated": today,
                     "path": base + ".md", "stix": base + ".stix.json"}
            is_new = True
        else:
            is_new = False
        # Only re-render when the source or the review changed, so dates stay stable.
        csv_src = atari / "campaigns" / "exports" / f"{fid}.csv"
        exports = csv_src.read_text(encoding="utf-8") if csv_src.is_file() else ""
        yara_rules = shareable_yara(fid, rules.get(fid, []), ready)
        fingerprint = hashlib.sha256("|".join([f.get("content_hash", ""), status, review.get("note", ""),
                                               review.get("by", ""), "blog" if review.get("blog") else "", exports, PACKAGE_VERSION, site_url, repo, branch,
                                               json.dumps(yara_rules, sort_keys=True),
                                               ]).encode()).hexdigest()[:16]
        if not is_new and entry.get("fingerprint") == fingerprint:
            stats["unchanged"] += 1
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
        iocs = ioc_rows(f)
        csv_dst, json_dst = out / f"{base}.iocs.csv", out / f"{base}.iocs.json"
        if iocs and status != "withdrawn":
            if csv_src.is_file():
                csv_dst.write_text(csv_src.read_text(encoding="utf-8"), encoding="utf-8")
            else:
                csv_dst.write_text("type,indicator_defanged,first_seen,last_seen\n" + "".join(
                    f"{r['type']},{json.dumps(r['defanged']) if ',' in r['defanged'] else r['defanged']},"
                    f"{r['first_seen'] or ''},{r['last_seen'] or ''}\n" for r in iocs), encoding="utf-8")
            json_dst.write_text(json.dumps({"report": entry["id"], "title": f["title"], "tlp": "CLEAR",
                                            "updated": entry["updated"], "indicators": iocs},
                                           indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            files["iocs_csv"], files["iocs_json"] = f"{base}.iocs.csv", f"{base}.iocs.json"
        else:
            for dst in (csv_dst, json_dst):
                if dst.exists():
                    dst.unlink()
        stix = atari / "campaigns" / "stix" / f"{fid}.json"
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
        md.write_text(render(f, review, {**entry, "raw_base": raw_base, "blob_base": blob_base},
                             yara_rules, status, rule_files, yara), encoding="utf-8")
        index["reports"][fid] = entry
        stats["published" if is_new else "withdrawn" if status == "withdrawn" else "updated"] += 1

    index["generated_at"] = now.strftime("%Y-%m-%dT%H:%M:%SZ") if any(
        stats[k] for k in ("published", "updated", "withdrawn")) else index.get("generated_at")
    index_path.write_text(json.dumps(index, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    write_readme(out, index)
    write_feed(out, index, raw_base)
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
