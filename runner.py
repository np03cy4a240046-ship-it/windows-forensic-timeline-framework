"""runner.py - runs ONE scenario inside the lab Windows VM and records ground truth.

Runs INSIDE the VM (needs Python 3 and an Administrator prompt). Standard
library only, so nothing extra has to be installed in the VM.

What one run does:
  1. start the scenario PowerShell script (S1..S8) with the run id,
  2. read the GROUND_TRUTH_START_UTC / GROUND_TRUTH_END_UTC lines it prints,
  3. wait 10 seconds (same fixed wait for every run),
  4. save ground_truth.json (run id, profile, scenario, UTC start and end),
  5. save the profile state (auditpol, registry, Sysmon service) for the policy check,
  6. export the event logs to .evtx files with wevtutil.

Example (inside the VM, as Administrator):
  python runner.py --run-id R001 --profile B --scenario S3

Not tested on a real Windows VM yet: the pilot run decides whether it works.
"""
import argparse
import platform
import re
import subprocess
import time
from pathlib import Path

from common import (CHANNELS, CONFIG_SHA256, EVTX_FILES, PROFILES, SCENARIO_ARGS, SCENARIOS,
                    WAIT_SECONDS, iso_utc, utc_now, write_json)

SCRIPT_DIR = Path(__file__).resolve().parent
START_RE = re.compile(r"GROUND_TRUTH_START_UTC=(\S+)")
END_RE = re.compile(r"GROUND_TRUTH_END_UTC=(\S+)")


def find_script(scenario, scripts_dir):
    """Find e.g. S3_LocalUserCreation.ps1 for scenario S3."""
    matches = sorted(Path(scripts_dir).glob(f"{scenario}_*.ps1"))
    if not matches:
        raise FileNotFoundError(f"no script for {scenario} in {scripts_dir}")
    return matches[0]


def build_command(script, run_id, scenario):
    """The PowerShell command line that runs the scenario script."""
    command = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
               "-File", str(script), "-RunId", run_id]
    # Extra switches come from config.json (S7 needs -ConfirmLabVm or it refuses to run).
    return command + list(SCENARIO_ARGS.get(scenario, []))


def read_ground_truth_lines(stdout):
    """Pull the start and end stamps out of the script's printed output.

    Returns (start_text, end_text); either can be None if the script failed
    before printing it.
    """
    start = START_RE.search(stdout)
    end = END_RE.search(stdout)
    return (start.group(1) if start else None, end.group(1) if end else None)


def run_text(command, timeout=120):
    """Run a command and return its text output (never raises on failure)."""
    try:
        done = subprocess.run(command, capture_output=True, text=True,
                              timeout=timeout, errors="replace")
        return done.returncode, (done.stdout or "") + (done.stderr or "")
    except (OSError, subprocess.SubprocessError) as error:
        return -1, f"could not run {command[0]}: {error}"


def collect_profile_state(out_dir):
    """Save the settings that define the logging profile, for the policy check."""
    state_dir = Path(out_dir) / "profile_state"
    state_dir.mkdir(parents=True, exist_ok=True)
    commands = {
        "auditpol.csv": ["auditpol", "/get", "/category:*", "/r"],
        "reg_cmdline.txt": ["reg", "query",
                            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit",
                            "/v", "ProcessCreationIncludeCmdLine_Enabled"],
        "reg_scriptblock.txt": ["reg", "query",
                                r"HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
                                "/v", "EnableScriptBlockLogging"],
        "sysmon_service.txt": ["sc.exe", "query", "Sysmon64"],
        "os_version.txt": ["cmd.exe", "/c", "ver"],
    }
    for file_name, command in commands.items():
        _code, text = run_text(command)
        (state_dir / file_name).write_text(text, encoding="utf-8")
    return state_dir


def export_logs(out_dir):
    """Export each log with wevtutil. Returns {channel: size in bytes (0 = missing)}."""
    evtx_dir = Path(out_dir) / "evtx"
    evtx_dir.mkdir(parents=True, exist_ok=True)
    sizes = {}
    for channel, log_name in CHANNELS.items():
        target = evtx_dir / EVTX_FILES[channel]
        # /ow:true overwrites an old file. Sysmon does not exist in profiles A and B,
        # so wevtutil fails there and the size stays 0 (this is expected).
        run_text(["wevtutil.exe", "epl", log_name, str(target), "/ow:true"])
        sizes[channel] = target.stat().st_size if target.exists() else 0
    return sizes


def run_one(run_id, profile, scenario, out_dir, scripts_dir=None, wait=WAIT_SECONDS):
    """Run one scenario and write ground_truth.json + log exports into out_dir."""
    if not re.fullmatch(r"[A-Za-z0-9]{1,8}", run_id):
        raise ValueError("run id must be 1-8 letters/digits (it is used inside user and service names)")
    if profile not in PROFILES or scenario not in SCENARIOS:
        raise ValueError(f"unknown profile {profile!r} or scenario {scenario!r}")

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    script = find_script(scenario, scripts_dir or SCRIPT_DIR / "scenarios")

    runner_start = utc_now()
    done = subprocess.run(build_command(script, run_id, scenario),
                          capture_output=True, text=True, errors="replace", timeout=600)
    runner_end = utc_now()
    start_text, end_text = read_ground_truth_lines(done.stdout)

    # If the script never printed its stamps, fall back to the runner's own clock
    # and say so, so the problem is visible later instead of silently hidden.
    source = "script"
    if start_text is None or end_text is None:
        start_text, end_text, source = iso_utc(runner_start), iso_utc(runner_end), "runner_fallback"

    time.sleep(wait)                      # fixed wait so late events are written

    ground_truth = {
        "run_id": run_id,
        "profile": profile,
        "scenario": scenario,
        "scenario_name": SCENARIOS[scenario],
        "marker": f"FYP-{scenario}-{run_id}",
        "start_utc": start_text,          # action start (from the script)
        "end_utc": end_text,              # action end (from the script)
        "runner_start_utc": iso_utc(runner_start),   # just before the script was launched
        "runner_end_utc": iso_utc(runner_end),       # after the script process exited
        "wait_seconds": wait,
        "ground_truth_source": source,
        "script_exit_code": done.returncode,
        "script_stdout": done.stdout,
        "script_stderr": done.stderr,
        "config_sha256": CONFIG_SHA256,    # which config.json this run used
        "hostname": platform.node(),
        "synthetic": False,
    }
    write_json(out_dir / "ground_truth.json", ground_truth)
    collect_profile_state(out_dir)
    sizes = export_logs(out_dir)
    write_json(out_dir / "collection.json", {"exported_sizes_bytes": sizes})
    return ground_truth


def main():
    parser = argparse.ArgumentParser(description="Run one scenario in the lab VM and record ground truth.")
    parser.add_argument("--run-id", required=True, help="e.g. R001 (or PILOT)")
    parser.add_argument("--profile", required=True, choices=sorted(PROFILES))
    parser.add_argument("--scenario", required=True, choices=sorted(SCENARIOS))
    parser.add_argument("--out-dir", help=r"default C:\FYP\runs\<run-id>")
    parser.add_argument("--scripts-dir", help="folder with the S1..S8 scripts")
    parser.add_argument("--wait", type=int, default=WAIT_SECONDS)
    args = parser.parse_args()
    out_dir = args.out_dir or rf"C:\FYP\runs\{args.run_id}"
    result = run_one(args.run_id, args.profile, args.scenario, out_dir, args.scripts_dir, args.wait)
    print(f"{result['run_id']} {result['scenario']} profile {result['profile']}: "
          f"{result['start_utc']} -> {result['end_utc']} (source: {result['ground_truth_source']})")
    print(f"Saved to {out_dir}")


if __name__ == "__main__":
    main()
