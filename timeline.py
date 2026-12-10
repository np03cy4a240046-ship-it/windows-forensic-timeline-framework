"""timeline.py - build the forensic timeline and the measurements for ONE run.

Input : a run folder with ground_truth.json, evtx/*.evtx (or *.xml), profile_state/.
Output (written into the same run folder):
  timeline.csv       mandatory output: every event in the window, oldest first,
                     with the evidence item it supports (if any)
  timeline.html      the same timeline as a simple web page (secondary output)
  evidence.csv       the four evidence items: found or not
  auditpol_check.csv profile policy check (were the right settings active?)
  measurements.json  evidence coverage, event count, log size (the three measures)

Run:  python timeline.py --run-dir results/R001
"""
import argparse
import csv
import html
from pathlib import Path

import parser as log_parser            # our parser.py (not the old stdlib module)
from common import EXPECTED_ITEMS, PROFILES, SCENARIOS, iso_utc, write_json
from profiles import check_profile, write_check_csv
from rules import Context, evaluate

TIMELINE_COLUMNS = ["time_utc", "seconds_from_start", "channel", "event_id", "provider",
                    "record_id", "summary", "evidence"]


def summarise(ev):
    """One short human-readable line for an event (no AI, just the useful fields)."""
    f = ev["fields"]
    parts = []
    if ev["process"]:
        parts.append(f"process={ev['process']}")
    if ev["command_line"]:
        parts.append(f"cmd={ev['command_line'][:120]}")
    if ev["parent_process"]:
        parts.append(f"parent={ev['parent_process']}")
    if ev["script_text"]:
        parts.append("script=" + " ".join(ev["script_text"].split())[:120])
    if ev["target_file"]:
        parts.append(f"file={ev['target_file']}")
    for key in ("TaskName", "ServiceName", "ServiceFileName", "ImagePath", "MemberSid"):
        if f.get(key):
            parts.append(f"{key}={f[key]}")
    if ev["target_user"]:
        parts.append(f"target={ev['target_user']}")
    if ev["subject_user"]:
        parts.append(f"by={ev['subject_user']}")
    return "; ".join(parts)


def evidence_labels(results, scenario):
    """Map (channel, record_id) of an event -> ['S3-E1', ...] for every item it proves."""
    labels = {}
    for item in results:
        if item["found"]:
            ev = item["event"]
            labels.setdefault((ev["channel"], ev["record_id"]), []).append(f"{scenario}-{item['item']}")
    return labels


def build_rows(events, results, truth):
    """Timeline rows, oldest first."""
    start = log_parser.parse_utc(truth["start_utc"])
    labels = evidence_labels(results, truth["scenario"])
    rows = []
    for ev in events:
        rows.append({
            "time_utc": iso_utc(ev["time"]),
            "seconds_from_start": f"{(ev['time'] - start).total_seconds():.3f}",
            "channel": ev["channel"],
            "event_id": ev["event_id"],
            "provider": ev["provider"],
            "record_id": ev["record_id"],
            "summary": summarise(ev),
            "evidence": " ".join(labels.get((ev["channel"], ev["record_id"]), [])),
        })
    return rows


def write_timeline_csv(rows, path):
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=TIMELINE_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)


def write_evidence_csv(results, path):
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["item", "description", "found", "event_channel", "event_id", "event_time_utc"])
        for item in results:
            ev = item["event"]
            writer.writerow([item["item"], item["description"], "yes" if item["found"] else "no",
                             ev["channel"] if ev else "", ev["event_id"] if ev else "",
                             iso_utc(ev["time"]) if ev else ""])


def write_timeline_html(rows, results, truth, measures, path):
    """A simple static page: summary, evidence table, timeline table."""
    e = html.escape
    out = ["<!DOCTYPE html><html><head><meta charset='utf-8'>",
           f"<title>Timeline {e(truth['run_id'])}</title>",
           "<style>body{font-family:Arial,sans-serif;margin:24px}table{border-collapse:collapse;width:100%}"
           "td,th{border:1px solid #ccc;padding:4px 8px;font-size:13px;text-align:left;vertical-align:top}"
           "th{background:#eee}.hit{background:#e3f5e1}.miss{background:#fbe3e3}"
           ".synthetic{background:#fff3cd;padding:8px;border:1px solid #e0c36a}</style></head><body>"]
    if truth.get("synthetic"):
        out.append("<p class='synthetic'><b>SYNTHETIC TEST DATA.</b> Made up to test the code. "
                   "It says nothing about real Windows logging.</p>")
    out.append(f"<h1>Timeline: run {e(truth['run_id'])}</h1>")
    out.append(f"<p>Scenario {e(truth['scenario'])} ({e(SCENARIOS[truth['scenario']])}), "
               f"profile {e(truth['profile'])} ({e(PROFILES[truth['profile']])}).<br>"
               f"Ground truth: {e(truth['start_utc'])} to {e(truth['end_utc'])} (UTC). "
               f"Window includes a {truth.get('wait_seconds', 10)} s wait after the end.</p>")
    out.append(f"<p><b>Evidence coverage: {measures['evidence_found']} of {EXPECTED_ITEMS} "
               f"= {measures['coverage_pct']:.0f}%</b> &middot; events in window: {measures['event_count']} "
               f"&middot; exported log size: {measures['log_size_bytes']} bytes</p>")
    out.append("<h2>Evidence items</h2><table><tr><th>Item</th><th>What</th><th>Found</th></tr>")
    for item in results:
        css = "hit" if item["found"] else "miss"
        out.append(f"<tr class='{css}'><td>{e(item['item'])}</td><td>{e(item['description'])}</td>"
                   f"<td>{'yes' if item['found'] else 'no'}</td></tr>")
    out.append("</table><h2>Chronological timeline</h2><table><tr>"
               + "".join(f"<th>{e(c)}</th>" for c in TIMELINE_COLUMNS) + "</tr>")
    for row in rows:
        css = " class='hit'" if row["evidence"] else ""
        out.append(f"<tr{css}>" + "".join(f"<td>{e(str(row[c]))}</td>" for c in TIMELINE_COLUMNS) + "</tr>")
    out.append("</table></body></html>")
    Path(path).write_text("\n".join(out), encoding="utf-8")


def log_size_bytes(run_dir):
    """Total size of the exported logs of the run (the 'log size' measure), per channel and total."""
    sizes = {}
    evtx_dir = Path(run_dir) / "evtx"
    if evtx_dir.exists():
        for path in evtx_dir.iterdir():
            if path.suffix.lower() in (".evtx", ".xml"):
                sizes[path.stem] = path.stat().st_size
    return sizes, sum(sizes.values())


def analyse_run(run_dir):
    """Do everything for one run folder and return the measurements dict."""
    run_dir = Path(run_dir)
    truth, windows, events, info = log_parser.load_run(run_dir)
    ctx = Context(run_id=truth["run_id"], marker=truth["marker"],
                  action_window=windows["action"], script_window=windows["script"])
    results = evaluate(truth["scenario"], events, ctx)
    rows = build_rows(events, results, truth)

    checks = check_profile(run_dir, truth["profile"])
    sizes, total_size = log_size_bytes(run_dir)
    found = sum(1 for item in results if item["found"])
    measures = {
        "run_id": truth["run_id"],
        "profile": truth["profile"],
        "scenario": truth["scenario"],
        "synthetic": bool(truth.get("synthetic", False)),
        "evidence_found": found,
        "evidence_expected": EXPECTED_ITEMS,
        "coverage_pct": found / EXPECTED_ITEMS * 100,
        "items": {item["item"]: item["found"] for item in results},
        "event_count": len(events),                       # events inside the time window, all 4 logs
        "event_count_by_log": {c: sum(1 for e in events if e["channel"] == c) for c in info["methods"]},
        "total_events_exported": sum(info["total_events"].values()),
        "log_size_bytes": total_size,
        "log_size_by_log": sizes,
        "read_methods": info["methods"],
        "policy_check_ok": all(row["ok"] for row in checks),
        "policy_check_failures": [row["setting"] for row in checks if not row["ok"]],
        "ground_truth_source": truth.get("ground_truth_source", "script"),
        "config_sha256": truth.get("config_sha256", ""),
    }

    write_timeline_csv(rows, run_dir / "timeline.csv")
    write_timeline_html(rows, results, truth, measures, run_dir / "timeline.html")
    write_evidence_csv(results, run_dir / "evidence.csv")
    write_check_csv(checks, run_dir / "auditpol_check.csv")
    write_json(run_dir / "measurements.json", measures)
    return measures


def main():
    argp = argparse.ArgumentParser(description="Build timeline and measurements for one run folder.")
    argp.add_argument("--run-dir", required=True)
    args = argp.parse_args()
    m = analyse_run(args.run_dir)
    print(f"{m['run_id']} {m['scenario']} profile {m['profile']}: coverage {m['evidence_found']}/4 "
          f"({m['coverage_pct']:.0f}%), events {m['event_count']}, log size {m['log_size_bytes']} bytes, "
          f"policy check {'OK' if m['policy_check_ok'] else 'FAILED: ' + ', '.join(m['policy_check_failures'])}")


if __name__ == "__main__":
    main()
