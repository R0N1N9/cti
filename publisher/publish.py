"""Publish analyst-confirmed Atari findings as finished intelligence.

Reads a checkout of R0N1N9/atari (findings, STIX bundles, rule metadata and the
analyst verdicts in campaigns/review.yml) and writes reports into this repo:

    reports/<year>/<CTI-id>-<slug>.md     the finished report
    reports/<year>/<CTI-id>-<slug>.stix.json  the STIX 2.1 bundle behind it
    index.json                            the catalogue of published products
    README.md                             the table between the INDEX markers

Only findings with `verdict: confirmed` are published. A confirmed finding can be
held back with `publish: false`. A published report is never deleted: if the
finding is later dismissed it is kept and marked withdrawn, and if Atari archives
it the last version stays as it is.

Usage: python publisher/publish.py --atari <path to atari checkout> [--out .]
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
RULE_EXPORTS = {"sigma.yml": "sigma.yml", "rules": "suricata.rules", "yar": "yar"}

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

def render(f: Dict[str, Any], review: Dict[str, Any], entry: Dict[str, Any],
           rules: List[Dict[str, Any]], status: str, rule_files: Optional[List[str]] = None) -> str:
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
    }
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
              "Defanged. Verify before blocking. The full set is in the STIX bundle next to this report.", "",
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
            if not r.get("withheld"):
                L.append(f"- {r.get('fmt', '').capitalize()} rule: {r.get('title')} (matches on {r.get('matches_on')})")
        for name in rule_files or []:
            L.append(f"- Rule file: [{name}]({name})")
    L.append(f"- STIX 2.1 bundle: [{Path(entry['stix']).name}]({Path(entry['stix']).name})")
    L.append("")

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


def publish(atari: Path, out: Path, now: datetime) -> Dict[str, int]:
    index_path = out / "index.json"
    index = (json.loads(index_path.read_text(encoding="utf-8")) if index_path.exists()
             else {"schema_version": 1, "reports": {}})
    reviews = load_reviews(atari / "campaigns" / "review.yml")
    rules = load_rules(atari)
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
        exports = "".join(p.read_text(encoding="utf-8") for p in sorted(
            (atari / "campaigns" / "exports").glob(f"{fid}.*")))
        fingerprint = hashlib.sha256("|".join([f.get("content_hash", ""), status, review.get("note", ""),
                                               review.get("by", ""), exports]).encode()).hexdigest()[:16]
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
        for src_ext, dst_ext in RULE_EXPORTS.items():
            src, dst = atari / "campaigns" / "exports" / f"{fid}.{src_ext}", out / f"{base}.{dst_ext}"
            if src.is_file() and status != "withdrawn":
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
                rule_files.append(dst.name)
            elif dst.exists():
                dst.unlink()
        md.write_text(render(f, review, entry, rules.get(fid, []), status, rule_files), encoding="utf-8")
        stix = atari / "campaigns" / "stix" / f"{fid}.json"
        if stix.is_file():
            (out / entry["stix"]).write_text(stix.read_text(encoding="utf-8"), encoding="utf-8")
        index["reports"][fid] = entry
        stats["published" if is_new else "withdrawn" if status == "withdrawn" else "updated"] += 1

    index["generated_at"] = now.strftime("%Y-%m-%dT%H:%M:%SZ") if any(
        stats[k] for k in ("published", "updated", "withdrawn")) else index.get("generated_at")
    index_path.write_text(json.dumps(index, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    write_readme(out, index)
    return stats


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--atari", required=True, type=Path, help="path to a checkout of R0N1N9/atari")
    ap.add_argument("--out", default=Path("."), type=Path, help="root of this repo")
    args = ap.parse_args(argv)
    if not (args.atari / "campaigns").is_dir():
        print(f"{args.atari} does not look like an Atari checkout", file=sys.stderr)
        return 2
    stats = publish(args.atari, args.out, datetime.now(timezone.utc))
    print(", ".join(f"{k}: {v}" for k, v in stats.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
