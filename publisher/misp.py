"""Write the published reports as a MISP feed.

MISP (and anything else that reads the MISP feed format, such as OpenCTI's MISP feed connector)
can subscribe to the `misp/` folder of this repo:

    misp/manifest.json      one row per event: uuid, info, date, timestamp, tags
    misp/hashes.csv         md5 of every attribute value, then the event uuid (MISP's fast lookup)
    misp/<uuid>.json        one event per active report
    misp/withdrawn.json     uuids of events that left the feed, so a subscriber can delete its copy

The feed is built only from what this repo already published: index.json and the indicator and YARA
files beside each active report. Those passed the release check in publish.py, so nothing here can
carry more than the reports do. A withdrawn report (dismissed, taken back, or marked anything other
than TLP:CLEAR) leaves the feed with its event file.

UUIDs come from the report id, so an event keeps its uuid for life. An event's timestamp only moves
when its content changes, which is what tells a subscribed MISP to pull it again.

Usage: python publisher/misp.py [--out .]   (publish.py also calls write_feed at the end of each run)
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

FEED_DIR = "misp"
NS = uuid.UUID("6d1f3a8e-5b2c-4e7a-9c1d-2f0b7a4e8c31")  # fixed namespace for this feed's uuids
ORG = {"name": "RoninSec", "uuid": str(uuid.uuid5(NS, "org:RoninSec"))}

# indicator type in the report files -> (MISP type, MISP category)
TYPES = {
    "ipv4": ("ip-dst", "Network activity"),
    "ipv6": ("ip-dst", "Network activity"),
    "domain": ("domain", "Network activity"),
    "hostname": ("hostname", "Network activity"),
    "url": ("url", "Network activity"),
    "sha256": ("sha256", "Payload delivery"),
    "sha1": ("sha1", "Payload delivery"),
    "md5": ("md5", "Payload delivery"),
}
# MISP threat level: 1 high, 2 medium, 3 low, 4 undefined. A report's confidence is how sure the
# call is, not how severe the threat is, so it is not mapped; every event is "medium".
THREAT_LEVEL = "2"
ANALYSIS_COMPLETE = "2"
DIST_ALL = "3"  # all communities: the reports are TLP:CLEAR


def _uuid(*parts: str) -> str:
    return str(uuid.uuid5(NS, "|".join(parts)))


def _tag(name: str) -> Dict[str, str]:
    return {"name": name, "colour": "#ffffff" if name == "tlp:clear" else "#ffb547"}


def _epoch(day: str) -> int:
    return int(datetime.strptime(day, "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp())


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def attributes(out: Path, e: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The event's attributes, from the files already published beside the report."""
    rid, files = e["id"], e.get("files") or {}
    attrs: List[Dict[str, Any]] = []

    def add(kind: str, category: str, value: str, to_ids: bool, comment: str = "",
            first: Optional[str] = None, last: Optional[str] = None) -> None:
        if not value:
            return
        a = {"uuid": _uuid(rid, kind, value), "type": kind, "category": category, "value": value,
             "to_ids": to_ids, "distribution": "5", "comment": comment, "disable_correlation": False}
        if first:
            a["first_seen"] = first
        if last:
            a["last_seen"] = last
        attrs.append(a)

    iocs = _read_json(out / files["iocs_json"]) if files.get("iocs_json") else None
    for i in (iocs or {}).get("indicators") or []:
        kind, category = TYPES.get(str(i.get("type", "")).lower(), ("text", "Other"))
        sources = ", ".join(i.get("sources") or [])
        add(kind, category, str(i.get("value", "")), kind != "text",
            f"Seen by {sources}" if sources else "", i.get("first_seen"), i.get("last_seen"))
    handle = str(e.get("handle") or "")
    if handle.upper().startswith("CVE-"):
        add("vulnerability", "External analysis", handle.upper(), False)
    if files.get("yara"):
        try:
            rule = (out / files["yara"]).read_text(encoding="utf-8")
        except OSError:
            rule = ""
        add("yara", "Payload installation", rule.strip(), True, "Shared YARA rule, with its test record")
    if e.get("url"):
        add("link", "External analysis", e["url"], False, "The finished report")
    if e.get("summary"):
        add("text", "Other", e["summary"], False, "Summary")
    return attrs


def event(out: Path, e: Dict[str, Any]) -> Dict[str, Any]:
    tags = ["tlp:clear", f'roninsec:report="{e["id"]}"']
    if e.get("type"):
        tags.append(f'roninsec:type="{e["type"]}"')
    if e.get("confidence"):
        tags.append(f'roninsec:confidence="{e["confidence"]}"')
    return {"uuid": _uuid("event", e["id"]), "info": f"{e['id']}: {e['title']}", "date": e["published"],
            "threat_level_id": THREAT_LEVEL, "analysis": ANALYSIS_COMPLETE, "distribution": DIST_ALL,
            "published": True, "Orgc": ORG, "Tag": [_tag(t) for t in tags], "Attribute": attributes(out, e)}


def _stamp(ev: Dict[str, Any], ts: int) -> Dict[str, Any]:
    ev = {**ev, "timestamp": str(ts), "publish_timestamp": str(ts),
          "Attribute": [{**a, "timestamp": str(ts)} for a in ev["Attribute"]]}
    return ev


def _unstamped(ev: Dict[str, Any]) -> Dict[str, Any]:
    ev = {k: v for k, v in ev.items() if k not in ("timestamp", "publish_timestamp")}
    ev["Attribute"] = [{k: v for k, v in a.items() if k != "timestamp"} for a in ev.get("Attribute", [])]
    return ev


def write_feed(out: Path, index: Dict[str, Any], now: datetime) -> Dict[str, int]:
    folder = out / FEED_DIR
    folder.mkdir(parents=True, exist_ok=True)
    manifest: Dict[str, Any] = {}
    hashes: List[List[str]] = []
    keep = set()
    old_withdrawn = _read_json(folder / "withdrawn.json") or {}
    withdrawn: Dict[str, Any] = dict(old_withdrawn.get("events") or {})
    stats = {"events": 0, "changed": 0, "removed": 0}
    for e in sorted(index.get("reports", {}).values(), key=lambda r: r["id"]):
        ev_uuid = _uuid("event", e["id"])
        if e.get("status") != "active":
            if (folder / f"{ev_uuid}.json").exists() or ev_uuid in withdrawn:
                withdrawn.setdefault(ev_uuid, {"report": e["id"], "withdrawn": e.get("updated", "")})
            continue
        withdrawn.pop(ev_uuid, None)  # approved again
        ev = event(out, e)
        path = folder / f"{ev_uuid}.json"
        prev = (_read_json(path) or {}).get("Event")
        if prev and _unstamped(prev) == ev:
            ev = prev
        else:
            # Never earlier than the report's own day, and always later than the copy subscribers hold.
            ts = max(_epoch(e["updated"]), int(now.timestamp()))
            if prev and ts <= int(prev.get("timestamp") or 0):
                ts = int(prev["timestamp"]) + 1
            ev = _stamp(ev, ts)
            path.write_text(json.dumps({"Event": ev}, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
            stats["changed"] += 1
        keep.add(path.name)
        stats["events"] += 1
        manifest[ev_uuid] = {k: ev[k] for k in ("info", "date", "analysis", "threat_level_id", "timestamp",
                                                "publish_timestamp", "published", "Orgc", "Tag")}
        hashes += [[hashlib.md5(a["value"].encode("utf-8")).hexdigest(), ev_uuid] for a in ev["Attribute"]]
    for old in folder.glob("*.json"):
        if old.name not in keep and old.name not in ("manifest.json", "withdrawn.json"):
            old.unlink()
            stats["removed"] += 1
    (folder / "manifest.json").write_text(json.dumps(manifest, indent=1, sort_keys=True, ensure_ascii=False) + "\n",
                                          encoding="utf-8")
    buf = io.StringIO()
    csv.writer(buf, lineterminator="\n").writerows(sorted(hashes))
    (folder / "hashes.csv").write_text(buf.getvalue(), encoding="utf-8")
    if withdrawn:
        (folder / "withdrawn.json").write_text(json.dumps(
            {"note": "Events that left this feed. Delete your copies of these uuids.",
             "events": dict(sorted(withdrawn.items()))}, indent=1) + "\n", encoding="utf-8")
    elif (folder / "withdrawn.json").exists():
        (folder / "withdrawn.json").unlink()
    return stats


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=Path("."), type=Path, help="root of this repo")
    args = ap.parse_args(argv)
    index = _read_json(args.out / "index.json")
    if not isinstance(index, dict):
        print(f"no index.json in {args.out}", file=sys.stderr)
        return 2
    stats = write_feed(args.out, index, datetime.now(timezone.utc))
    print("misp " + ", ".join(f"{k}: {v}" for k, v in stats.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
