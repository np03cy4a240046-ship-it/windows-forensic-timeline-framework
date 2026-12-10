"""rules.py - the evidence checker. The rules themselves live in evidence_rules.json.

An "evidence item" is something an investigator should be able to find in the logs
afterwards. Each item is a small yes/no rule: "is there an event in the time window
that looks like this?" No AI and no scoring, just plain checks.

    coverage = items found / 4 x 100

Why JSON: when the supervisor or the pilot run says "that field name is wrong" or
"change this item", you edit evidence_rules.json (and write the reason in
docs/CHANGE_LOG.md). The code here does not change.

One item in the JSON looks like:
  {"id": "E2", "description": "...", "window": "action",
   "any_of": [ {"events": [["Security", 4720]],
                "where": [ {"field": "target_user", "op": "equals", "value": "fyp_s3_{run_id}"} ]} ]}
It is FOUND if some event in the window matches ANY entry of any_of; an entry matches when the
event is one of its "events" and ALL its "where" conditions are true.
"""
import base64
import json
import os
from dataclasses import dataclass

from common import HERE

# Normalised keys made by parser.py. Any other field name is looked up in the raw event fields.
NORMALISED = ("process", "parent_process", "command_line", "subject_user",
              "target_user", "script_text", "target_file")


@dataclass
class Context:
    """Facts about one run that the rules need."""
    run_id: str
    marker: str
    action_window: tuple      # (start, end) datetimes
    script_window: tuple


def load_rules(path=None):
    path = path or os.environ.get("FYP_RULES", HERE / "evidence_rules.json")
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def basename(path):
    """'C:\\Windows\\System32\\cmd.exe' -> 'cmd.exe' (lower case)."""
    return path.replace("/", "\\").rsplit("\\", 1)[-1].lower()


def field_value(ev, name):
    """Value of a normalised key or a raw field. '-' (Windows' 'nothing') counts as empty."""
    value = ev[name] if name in NORMALISED else ev["fields"].get(name, "")
    return "" if value == "-" else value


def fill(text, ctx):
    """Replace {run_id}, {marker}, {encoded_marker} in a rule value."""
    encoded = base64.b64encode(f"Write-Output '{ctx.marker}'".encode("utf-16-le")).decode()
    return text.replace("{run_id}", ctx.run_id).replace("{marker}", ctx.marker).replace("{encoded_marker}", encoded)


def condition_true(ev, cond, ctx):
    """One 'where' condition: {"field": ..., "op": ..., "value": ...}."""
    actual = field_value(ev, cond["field"])
    op = cond["op"]
    if op == "nonempty":
        return actual != ""
    values = cond["value"] if isinstance(cond["value"], list) else [cond["value"]]
    values = [fill(v, ctx) for v in values]
    if op == "contains_cs":
        return all(v in actual for v in values)
    actual = actual.lower()
    values = [v.lower() for v in values]
    if op == "equals":
        return actual == values[0]
    if op == "contains":
        return all(v in actual for v in values)          # a list means ALL of them
    if op == "endswith":
        return actual.endswith(values[0])
    if op == "basename_is":
        return basename(actual) == values[0]
    raise ValueError(f"unknown rule operator {op!r}")


def entry_matches(ev, entry, aliases, ctx):
    events = aliases[entry["events"]] if isinstance(entry["events"], str) else entry["events"]
    if [ev["channel"], ev["event_id"]] not in [list(e) for e in events]:
        return False
    return all(condition_true(ev, cond, ctx) for cond in entry.get("where", []))


def evaluate(scenario, events, ctx, rules=None):
    """Check the scenario's evidence items. Returns a list of dicts, one per item.

    Each dict: item, description, found (bool), event (the first matching event or None).
    """
    rules = rules or load_rules()
    aliases = rules.get("event_aliases", {})
    results = []
    for item in rules["scenarios"][scenario]:
        window = ctx.action_window if item.get("window", "action") == "action" else ctx.script_window
        hit = None
        for ev in events:                                   # oldest first
            if window[0] <= ev["time"] <= window[1] and any(
                    entry_matches(ev, entry, aliases, ctx) for entry in item["any_of"]):
                hit = ev
                break
        results.append({"item": item["id"], "description": item["description"],
                        "found": hit is not None, "event": hit})
    return results
