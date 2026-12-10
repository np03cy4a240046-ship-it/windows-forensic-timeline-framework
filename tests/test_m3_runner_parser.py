"""Milestone 3 (Week 6) tests: scenario runner, ground truth, EVTX parser. SYNTHETIC events, no VM.
Run: python -m pytest tests/test_m3_runner_parser.py -v
"""
import csv
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import aggregate            # noqa: E402,F401
import batch                # noqa: E402,F401
import parser as log_parser  # noqa: E402,F401
import profiles             # noqa: E402,F401
import rules                # noqa: E402,F401
import runner               # noqa: E402,F401
import synthetic            # noqa: E402,F401
import timeline             # noqa: E402,F401
from common import iso_utc, parse_utc, read_json, write_json  # noqa: E402,F401

# ---------- common ----------
def test_parse_utc_cuts_seven_digit_fraction():
    moment = parse_utc("2026-12-04T08:39:48.1234567Z")
    assert moment.microsecond == 123456 and moment.tzinfo is not None
    assert iso_utc(moment) == "2026-12-04T08:39:48.123Z"


def test_parse_utc_rejects_garbage():
    with pytest.raises(ValueError):
        parse_utc("yesterday")


# ---------- parser ----------
def test_event_from_xml_eventdata_and_normalising():
    xml = synthetic.event_xml("Security", "Microsoft-Windows-Security-Auditing", 4688,
                              parse_utc("2026-12-04T08:00:00.5Z"), 7,
                              {"NewProcessName": r"C:\Windows\System32\cmd.exe", "CommandLine": "cmd.exe /c whoami",
                               "ParentProcessName": r"C:\x\powershell.exe", "SubjectUserName": "lab"})
    ev = log_parser.event_from_xml(xml)
    assert ev["channel"] == "Security" and ev["event_id"] == 4688 and ev["record_id"] == 7
    assert ev["process"].endswith("cmd.exe") and ev["parent_process"].endswith("powershell.exe")
    assert ev["command_line"] == "cmd.exe /c whoami" and ev["subject_user"] == "lab"


def test_event_from_xml_userdata_1102():
    xml = synthetic.event_xml("Security", "Microsoft-Windows-Eventlog", 1102, parse_utc("2026-12-04T08:00:00Z"), 1,
                              userdata={"SubjectUserName": "labadmin"})
    assert log_parser.event_from_xml(xml)["subject_user"] == "labadmin"


def test_event_from_xml_dash_is_empty_and_bad_xml_is_none():
    xml = synthetic.event_xml("Security", "p", 4732, parse_utc("2026-12-04T08:00:00Z"), 1, {"MemberName": "-"})
    assert log_parser.event_from_xml(xml)["fields"]["MemberName"] == "-"
    assert log_parser.event_from_xml("<Event><broken") is None


def test_filter_to_window_sorts_and_drops_outside(tmp_path):
    run = synthetic.make_run(tmp_path / "R001", "R001", "B", "S3")
    truth, windows, events, _info = log_parser.load_run(run)
    times = [e["time"] for e in events]
    assert times == sorted(times)
    lo, hi = windows["script"]
    assert all(lo <= t <= hi for t in times)
    assert not any(e["fields"].get("TargetUserName") in ("old", "late") for e in events)


def test_missing_sysmon_log_is_not_an_error(tmp_path):
    run = synthetic.make_run(tmp_path / "R001", "R001", "A", "S3")
    _events, info = log_parser.load_run_events(run)
    assert info["methods"]["Sysmon"] == "missing"


# ---------- runner (no VM: only the pure parts) ----------
def test_runner_reads_ground_truth_lines():
    out = "x\nGROUND_TRUTH_START_UTC=2026-12-04T08:00:00.100Z\nstuff\nGROUND_TRUTH_END_UTC=2026-12-04T08:00:01.200Z\n"
    assert runner.read_ground_truth_lines(out) == ("2026-12-04T08:00:00.100Z", "2026-12-04T08:00:01.200Z")
    assert runner.read_ground_truth_lines("nothing here") == (None, None)


def test_runner_command_and_s7_switch():
    script = runner.find_script("S7", runner.SCRIPT_DIR / "scenarios")
    assert script.name.startswith("S7_")
    assert "-ConfirmLabVm" in runner.build_command(script, "R007", "S7")
    assert "-ConfirmLabVm" not in runner.build_command(script, "R003", "S3")


def test_runner_rejects_bad_run_id(tmp_path):
    with pytest.raises(ValueError):
        runner.run_one("bad id!", "A", "S1", tmp_path)
