"""Tests that weekly supervisor feedback can be applied by editing config files only. SYNTHETIC events.

Run: python -m pytest tests/test_config_feedback.py -v
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import common            # noqa: E402
import rules             # noqa: E402
import synthetic         # noqa: E402
import timeline          # noqa: E402


def test_config_values_are_loaded():
    assert common.WAIT_SECONDS == 10 and common.REPETITIONS == 3 and common.EXPECTED_ITEMS == 4
    assert len(common.SCENARIOS) == 8 and sorted(common.PROFILES) == ["A", "B", "C"]
    assert common.SCENARIO_ARGS["S7"] == ["-ConfirmLabVm"]
    assert len(common.CONFIG_SHA256) == 64


def test_changing_a_rule_in_json_changes_the_result_without_code_change(tmp_path, monkeypatch):
    run = synthetic.make_run(tmp_path / "R001", "R001", "C", "S3")
    assert timeline.analyse_run(run)["items"]["E2"] is True
    changed = rules.load_rules()
    changed["scenarios"]["S3"][1]["any_of"][0]["where"][0]["value"] = "some_other_user"   # simulate feedback
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(changed))
    monkeypatch.setenv("FYP_RULES", str(path))
    assert timeline.analyse_run(run)["items"]["E2"] is False


def test_config_hash_is_recorded_in_measurements(tmp_path):
    run = synthetic.make_run(tmp_path / "R001", "R001", "B", "S3")
    from common import read_json, write_json
    truth = read_json(run / "ground_truth.json")
    truth["config_sha256"] = common.CONFIG_SHA256
    write_json(run / "ground_truth.json", truth)
    assert timeline.analyse_run(run)["config_sha256"] == common.CONFIG_SHA256


def test_unknown_operator_is_reported():
    import pytest
    ctx = rules.Context("R001", "FYP-S1-R001", (None, None), (None, None))
    ev = {"fields": {}, "process": "x"}
    with pytest.raises(ValueError):
        rules.condition_true(ev, {"field": "process", "op": "banana", "value": "x"}, ctx)
