"""profiles.py - what each logging profile is SUPPOSED to look like, and the policy check.

The runner saves the real settings of the VM (auditpol output, registry values,
Sysmon service) in <run>/profile_state/. This module compares them with the
expectation for the profile of the run, so a run done with the wrong settings is
noticed instead of silently counted. The check only reports; it never edits a run.

The audit list for profile B (config.json, audit_sets) is the subset of auditing this study uses.
Whether it matches "Microsoft-recommended" wording is still to be confirmed with
the supervisor (open question), so keep the name neutral until then.
"""
import csv
import io
import re
from pathlib import Path

from common import CONFIG

def _expected(profile):
    """Expected settings for a profile, from config.json ('audit_set' names a shared list)."""
    wanted = dict(CONFIG["profiles"][profile]["expect"])
    if "audit_set" in wanted:
        wanted["audit"] = CONFIG["audit_sets"][wanted.pop("audit_set")]
    return wanted


def read_auditpol_csv(text):
    """Parse 'auditpol /get /category:* /r' output into {subcategory: inclusion setting}."""
    settings = {}
    for row in csv.DictReader(io.StringIO(text.strip())):
        name = (row.get("Subcategory") or "").strip()
        if name:
            settings[name] = (row.get("Inclusion Setting") or "").strip()
    return settings


def read_reg_dword(text):
    """Value of a 'reg query' answer such as 'EnableScriptBlockLogging REG_DWORD 0x1'. None if absent."""
    match = re.search(r"REG_DWORD\s+0x([0-9a-fA-F]+)", text)
    return int(match.group(1), 16) if match else None


def audit_ok(actual, required):
    """True if the actual auditpol setting includes what is required."""
    if required == "No Auditing":
        return actual == "No Auditing"
    if required == "Success and Failure":
        return actual == "Success and Failure"
    return required in actual           # "Success" is met by Success and by Success and Failure


def _read(state_dir, name):
    path = Path(state_dir) / name
    return path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""


def check_profile(run_dir, profile):
    """Compare saved settings with the expectation. Returns a list of row dicts."""
    state_dir = Path(run_dir) / "profile_state"
    wanted = _expected(profile)
    rows = []

    if not (state_dir / "auditpol.csv").exists():
        return [{"setting": "profile_state", "expected": "saved by runner.py", "actual": "missing", "ok": False}]

    actual_audit = read_auditpol_csv(_read(state_dir, "auditpol.csv"))
    for subcategory, required in wanted["audit"].items():
        actual = actual_audit.get(subcategory, "(not found)")
        rows.append({"setting": f"auditpol: {subcategory}", "expected": required,
                     "actual": actual, "ok": audit_ok(actual, required)})

    for key, file_name, label in (("cmdline", "reg_cmdline.txt", "command line in 4688"),
                                  ("scriptblock", "reg_scriptblock.txt", "PowerShell script block logging")):
        value = read_reg_dword(_read(state_dir, file_name))
        value_or_zero = value or 0           # missing registry value means "off"
        rows.append({"setting": label, "expected": str(wanted[key]), "actual": "absent" if value is None else str(value),
                     "ok": value_or_zero == wanted[key]})

    running = "RUNNING" in _read(state_dir, "sysmon_service.txt")
    rows.append({"setting": "Sysmon service running", "expected": str(wanted["sysmon"]),
                 "actual": str(running), "ok": running == wanted["sysmon"]})
    return rows


def write_check_csv(rows, path):
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["setting", "expected", "actual", "ok"])
        writer.writeheader()
        writer.writerows(rows)
