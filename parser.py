"""parser.py - read exported Windows event logs and turn them into simple Python dicts.

Reads four logs (Security, System, PowerShell Operational, Sysmon Operational).
Two ways to read an .evtx file:
  1. python-evtx (pure Python, works on any computer),
  2. fallback: PowerShell Get-WinEvent XML (only on Windows), or an XML file
     already exported with profiles/Export-EventsXml.ps1.

Every event becomes one dict with the same keys, no matter which log it came from:
  channel, event_id, provider, record_id, time (UTC datetime), computer,
  fields (all raw EventData/UserData values), and normalised keys:
  process, parent_process, command_line, subject_user, target_user,
  script_text, target_file.
Then events are filtered to the time window taken from ground_truth.json.
"""
import argparse
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from datetime import timedelta
from pathlib import Path

from common import (CHANNEL_BY_LOGNAME, CHANNELS, EVTX_FILES, WINDOW_PAD_SECONDS, parse_utc, read_json)

EVENT_RE = re.compile(r"<Event[ >].*?</Event>", re.DOTALL)


def _local(tag):
    """Drop the XML namespace: '{http://...}Data' -> 'Data'."""
    return tag.rsplit("}", 1)[-1]


def _first(fields, *names):
    """First non-empty value among several field names ('-' means empty in Windows logs)."""
    for name in names:
        value = fields.get(name)
        if value not in (None, "", "-"):
            return value
    return ""


def event_from_xml(xml_text):
    """Convert one <Event> XML string to our dict. Returns None if it cannot be read."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None

    system = event_data = None
    for child in root:
        if _local(child.tag) == "System":
            system = child
        elif _local(child.tag) in ("EventData", "UserData"):
            event_data = child
    if system is None:
        return None

    info = {"provider": "", "event_id": 0, "time": None, "record_id": 0,
            "channel_name": "", "computer": ""}
    for item in system:
        name = _local(item.tag)
        if name == "Provider":
            info["provider"] = item.get("Name", "")
        elif name == "EventID":
            info["event_id"] = int((item.text or "0").strip() or 0)
        elif name == "TimeCreated":
            info["time"] = parse_utc(item.get("SystemTime"))
        elif name == "EventRecordID":
            info["record_id"] = int((item.text or "0").strip() or 0)
        elif name == "Channel":
            info["channel_name"] = (item.text or "").strip()
        elif name == "Computer":
            info["computer"] = (item.text or "").strip()
    if info["time"] is None:
        return None

    # EventData: <Data Name="X">value</Data>.  UserData (e.g. event 1102): <Child><X>value</X></Child>.
    fields = {}
    if event_data is not None:
        if _local(event_data.tag) == "EventData":
            for index, data in enumerate(event_data):
                fields[data.get("Name") or f"Data{index}"] = (data.text or "").strip()
        else:
            for wrapper in event_data:
                for item in wrapper:
                    fields[_local(item.tag)] = (item.text or "").strip()

    channel = CHANNEL_BY_LOGNAME.get(info["channel_name"].lower(), info["channel_name"])
    return {
        "channel": channel,
        "event_id": info["event_id"],
        "provider": info["provider"],
        "record_id": info["record_id"],
        "time": info["time"],
        "computer": info["computer"],
        "fields": fields,
        # Normalised names so rules do not care whether it was Security 4688 or Sysmon 1.
        "process": _first(fields, "NewProcessName", "Image"),
        "parent_process": _first(fields, "ParentProcessName", "ParentImage"),
        "command_line": _first(fields, "CommandLine"),
        "subject_user": _first(fields, "SubjectUserName"),
        "target_user": _first(fields, "TargetUserName"),
        "script_text": _first(fields, "ScriptBlockText"),
        "target_file": _first(fields, "TargetFilename"),
    }


def events_from_xml_text(text):
    """Parse a block of text holding one or many <Event> elements."""
    events = []
    for match in EVENT_RE.finditer(text):
        event = event_from_xml(match.group(0))
        if event:
            events.append(event)
    return events


def read_evtx_python(path):
    """Method 1: python-evtx. Raises ImportError/other errors if it cannot read the file."""
    from Evtx.Evtx import Evtx          # imported here so the XML path works without it
    events = []
    with Evtx(str(path)) as log:
        for record in log.records():
            event = event_from_xml(record.xml())
            if event:
                events.append(event)
    return events


def read_evtx_powershell(path):
    """Method 2 (fallback, Windows only): let PowerShell's Get-WinEvent produce the XML."""
    powershell = shutil.which("powershell") or shutil.which("pwsh")
    if not powershell:
        raise RuntimeError("fallback needs PowerShell (Windows)")
    script = f"Get-WinEvent -Path '{path}' -Oldest | ForEach-Object {{ $_.ToXml() }}"
    done = subprocess.run([powershell, "-NoProfile", "-Command", script],
                          capture_output=True, text=True, errors="replace", timeout=600)
    return events_from_xml_text(done.stdout)


def read_log_file(path):
    """Read one exported log (.evtx or .xml). Returns (events, method_used)."""
    path = Path(path)
    if path.suffix.lower() == ".xml":
        return events_from_xml_text(path.read_text(encoding="utf-8", errors="replace")), "xml-export"
    try:
        return read_evtx_python(path), "python-evtx"
    except Exception as error:           # any problem: try the fallback once
        try:
            return read_evtx_powershell(path), "get-winevent-fallback"
        except Exception as fallback_error:
            raise RuntimeError(f"could not read {path}: python-evtx said {error!r}; "
                               f"fallback said {fallback_error!r}") from fallback_error


def load_run_events(run_dir):
    """Read all four logs of a run. Returns (events, info).

    A run folder holds evtx/Security.evtx etc. (or Security.xml as a fallback export).
    A missing or empty file is normal (Sysmon does not exist in profiles A and B).
    info = {"methods": {channel: method}, "total_events": {channel: count}}.
    """
    evtx_dir = Path(run_dir) / "evtx"
    events, methods, totals = [], {}, {}
    for channel in CHANNELS:
        evtx_path = evtx_dir / EVTX_FILES[channel]
        xml_path = evtx_dir / f"{channel}.xml"
        path = evtx_path if evtx_path.exists() else xml_path
        if not path.exists() or path.stat().st_size == 0:
            methods[channel], totals[channel] = "missing", 0
            continue
        channel_events, method = read_log_file(path)
        events.extend(channel_events)
        methods[channel], totals[channel] = method, len(channel_events)
    return events, {"methods": methods, "total_events": totals}


def window_from_ground_truth(truth, pad_seconds=WINDOW_PAD_SECONDS):
    """Return the time windows (all UTC datetimes) used for this run.

    action : script START - pad ... script END + wait   (used by most evidence items)
    script : runner start ... script END + wait         (used for PowerShell 4104 items,
             because PowerShell logs the whole script text when the script LOADS,
             which is just before the START stamp)
    """
    wait = timedelta(seconds=truth.get("wait_seconds", 10))
    start, end = parse_utc(truth["start_utc"]), parse_utc(truth["end_utc"])
    script_start = parse_utc(truth.get("runner_start_utc", truth["start_utc"]))
    return {
        "action": (start - timedelta(seconds=pad_seconds), end + wait),
        "script": (min(script_start, start) - timedelta(seconds=pad_seconds), end + wait),
    }


def filter_to_window(events, window):
    """Keep only events whose UTC time is inside (start, end), oldest first."""
    start, end = window
    kept = [e for e in events if start <= e["time"] <= end]
    return sorted(kept, key=lambda e: (e["time"], e["channel"], e["record_id"]))


def load_run(run_dir):
    """Convenience: ground truth + windows + events filtered to the script window."""
    truth = read_json(Path(run_dir) / "ground_truth.json")
    windows = window_from_ground_truth(truth)
    all_events, info = load_run_events(run_dir)
    return truth, windows, filter_to_window(all_events, windows["script"]), info


def main():
    argp = argparse.ArgumentParser(description="Show the events of one run that fall in its time window.")
    argp.add_argument("--run-dir", required=True)
    args = argp.parse_args()
    truth, windows, events, info = load_run(args.run_dir)
    print(f"Run {truth['run_id']} scenario {truth['scenario']} profile {truth['profile']}")
    print(f"Read with: {info['methods']}  total events per log: {info['total_events']}")
    print(f"{len(events)} events in the window")
    for e in events:
        print(e["time"].isoformat(), e["channel"], e["event_id"], e["process"] or e["target_user"])


if __name__ == "__main__":
    main()
