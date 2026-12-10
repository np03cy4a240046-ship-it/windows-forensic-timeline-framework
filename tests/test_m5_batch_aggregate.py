"""Milestone 5 (Week 10) tests: 72-run matrix, VBoxManage commands, aggregation, charts, repeatability. SYNTHETIC events, no VM.
Run: python -m pytest tests/test_m5_batch_aggregate.py -v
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

# ---------- batch ----------
def test_matrix_has_72_unique_runs_and_is_reproducible():
    runs = batch.build_matrix(seed=42)
    assert len(runs) == 72 and len({r["run_id"] for r in runs}) == 72
    assert runs == batch.build_matrix(seed=42)
    by_cell = {}
    for r in runs:
        by_cell.setdefault((r["profile"], r["scenario"]), []).append(r["repetition"])
    assert len(by_cell) == 24 and all(sorted(v) == [1, 2, 3] for v in by_cell.values())
    assert batch.build_matrix(order="sequential")[0]["run_id"] == "R001"


def test_vbox_commands_order_and_snapshot():
    run = {"run_id": "R010", "profile": "C", "scenario": "S2", "repetition": 1}
    cmds = batch.vbox_commands(run, "VM", batch.DEFAULT_SNAPSHOTS, "py.exe", ["--username", "u", "--password", "p"], "res")
    flat = [" ".join(c) for c in cmds]
    assert "snapshot VM restore profile-C-clean" in flat[1]
    assert "startvm" in flat[2] and "copyto" in flat[3] and "runner.py" in flat[4] and "copyfrom" in flat[5]
    assert "config.json" in flat[3]
    assert "--run-id R010" in flat[4] and flat[-1].endswith("poweroff")


# ---------- aggregate (whole pipeline on synthetic data) ----------
def test_aggregate_over_72_synthetic_runs(tmp_path):
    synthetic.make_demo(tmp_path)
    for run_dir in sorted(tmp_path.glob("R*")):
        timeline.analyse_run(run_dir)
    out = aggregate.aggregate(tmp_path)
    for name in ("all_runs.csv", "summary_by_profile.csv", "summary_by_scenario_profile.csv",
                 "evidence_item_by_profile.csv", "repeatability.csv", "chart_coverage_by_profile.png",
                 "chart_coverage_by_scenario.png", "chart_event_count_by_profile.png", "chart_log_size_by_profile.png"):
        assert (out / name).exists(), name
    summary = {r["profile"]: r for r in csv.DictReader(open(out / "summary_by_profile.csv"))}
    assert set(summary) == {"A", "B", "C"} and all(r["runs"] == "24" for r in summary.values())
    assert float(summary["C"]["coverage_pct_mean"]) == 100.0       # by synthetic design only
    assert len(list(csv.DictReader(open(out / "all_runs.csv")))) == 72
    rep = list(csv.DictReader(open(out / "repeatability.csv")))
    assert len(rep) == 24 and all(r["same_items_found"] == "True" for r in rep)   # synthetic reps are identical by design
