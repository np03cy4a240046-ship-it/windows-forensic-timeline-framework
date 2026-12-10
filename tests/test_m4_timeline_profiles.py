"""Milestone 4 (Week 8) tests: evidence rules, timeline CSV/HTML, measurements, profile policy check. SYNTHETIC events, no VM.
Run: python -m pytest tests/test_m4_timeline_profiles.py -v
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

# ---------- rules: expected coverage for the SYNTHETIC design ----------
# (profile, scenario) -> items found. This tests the CODE, not real Windows behaviour.
SYNTHETIC_EXPECTED = {
    ("C", "S1"): 4, ("C", "S2"): 4, ("C", "S3"): 4, ("C", "S4"): 4,
    ("C", "S5"): 4, ("C", "S6"): 4, ("C", "S7"): 4, ("C", "S8"): 4,
    ("B", "S1"): 4, ("B", "S7"): 3, ("B", "S8"): 1, ("B", "S6"): 4,
    ("A", "S1"): 0, ("A", "S2"): 0, ("A", "S3"): 3, ("A", "S4"): 3,
    ("A", "S5"): 0, ("A", "S6"): 2, ("A", "S7"): 2, ("A", "S8"): 0,
}


@pytest.mark.parametrize("profile,scenario", sorted(SYNTHETIC_EXPECTED))
def test_coverage_matches_synthetic_design(tmp_path, profile, scenario):
    run = synthetic.make_run(tmp_path / "R001", "R001", profile, scenario)
    measures = timeline.analyse_run(run)
    assert measures["evidence_found"] == SYNTHETIC_EXPECTED[(profile, scenario)]
    assert measures["coverage_pct"] == SYNTHETIC_EXPECTED[(profile, scenario)] * 25


def test_every_scenario_has_exactly_four_items():
    loaded = rules.load_rules()["scenarios"]
    assert sorted(loaded) == [f"S{i}" for i in range(1, 9)]
    assert all(len(items) == 4 for items in loaded.values())


def test_rule_does_not_match_another_runs_marker(tmp_path):
    # Events were made for R001 but the ground truth claims run R002: user name must not match.
    run = synthetic.make_run(tmp_path / "R001", "R001", "C", "S3")
    truth = read_json(run / "ground_truth.json")
    truth.update({"run_id": "R002", "marker": "FYP-S3-R002"})
    write_json(run / "ground_truth.json", truth)
    measures = timeline.analyse_run(run)
    assert measures["items"]["E2"] is False and measures["items"]["E1"] is True


# ---------- timeline outputs ----------
def test_timeline_files_and_content(tmp_path):
    run = synthetic.make_run(tmp_path / "R001", "R001", "C", "S1")
    timeline.analyse_run(run)
    for name in ("timeline.csv", "timeline.html", "evidence.csv", "auditpol_check.csv", "measurements.json"):
        assert (run / name).exists()
    rows = list(csv.DictReader(open(run / "timeline.csv", encoding="utf-8")))
    stamps = [r["time_utc"] for r in rows]
    assert stamps == sorted(stamps)
    assert any("S1-E1" in r["evidence"] for r in rows)
    assert "SYNTHETIC TEST DATA" in (run / "timeline.html").read_text(encoding="utf-8")


def test_event_count_and_log_size_measured(tmp_path):
    run = synthetic.make_run(tmp_path / "R001", "R001", "B", "S3")
    m = timeline.analyse_run(run)
    assert m["event_count"] > 0 and m["log_size_bytes"] > 0
    assert m["total_events_exported"] >= m["event_count"]


# ---------- policy check ----------
@pytest.mark.parametrize("profile", ["A", "B", "C"])
def test_policy_check_passes_for_matching_profile(tmp_path, profile):
    run = synthetic.make_run(tmp_path / "R001", "R001", profile, "S3")
    assert all(row["ok"] for row in profiles.check_profile(run, profile))


def test_policy_check_flags_wrong_profile(tmp_path):
    run = synthetic.make_run(tmp_path / "R001", "R001", "A", "S3")     # default settings...
    rows = profiles.check_profile(run, "B")                              # ...checked as hardened
    assert not all(row["ok"] for row in rows)
    assert any("Process Creation" in row["setting"] and not row["ok"] for row in rows)


def test_auditpol_and_registry_parsing():
    text = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting\nVM,System,Process Creation,{x},Success and Failure,\n"
    assert profiles.read_auditpol_csv(text) == {"Process Creation": "Success and Failure"}
    assert profiles.audit_ok("Success and Failure", "Success")
    assert not profiles.audit_ok("Success", "Success and Failure")
    assert profiles.read_reg_dword("    EnableScriptBlockLogging    REG_DWORD    0x1") == 1
    assert profiles.read_reg_dword("ERROR: not found") is None
