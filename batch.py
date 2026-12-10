"""batch.py - the batch driver for the 72-run matrix. Runs on the HOST (not in the VM).

For every run it:
  1. powers off the VM and restores the clean snapshot of the run's profile,
  2. starts the VM headless and waits until the guest answers,
  3. copies runner.py, common.py and the scenario scripts into the VM,
  4. runs runner.py in the VM through VBoxManage guestcontrol,
  5. copies the run folder (ground truth, .evtx files, profile state) back to the host,
  6. runs timeline.py on it (parser + evidence + measurements).

Run ids are fixed: R001..R072, in the order profile A/B/C, scenario S1..S8, repetition 1..3.
The ORDER in which they are executed is shuffled with a fixed seed (saved in matrix.csv),
so profile is not confused with time of day. Use --order sequential to turn that off.

Guest login comes from environment variables (never written in a file):
  FYP_GUEST_USER, FYP_GUEST_PASS

Examples:
  python batch.py --dry-run --vm "FYP-Win11"            # print every command, run nothing
  python batch.py --vm "FYP-Win11" --only R001           # one run (do the pilot first!)
  python batch.py --vm "FYP-Win11"                       # all 72 (skips runs already done)

The VBoxManage commands are NOT tested against a real VirtualBox yet. Always try --dry-run
and one single run by hand first.
"""
import argparse
import csv
import os
import random
import subprocess
import sys
import time
from pathlib import Path

import timeline
from common import EXPERIMENT, PROFILES, REPETITIONS, SCENARIOS, SNAPSHOTS, VM

HERE = Path(__file__).resolve().parent
TOTAL_RUNS = len(PROFILES) * len(SCENARIOS) * REPETITIONS
GUEST_ROOT, GUEST_RUNS, GUEST_PYTHON = VM["guest_root"], VM["guest_runs"], VM["guest_python"]   # config.json
DEFAULT_SNAPSHOTS = SNAPSHOTS                                                                    # config.json


def build_matrix(seed=EXPERIMENT["random_seed"], order=EXPERIMENT["run_order"]):
    """Return the 72 runs as a list of dicts, in EXECUTION order."""
    runs, number = [], 1
    for profile in sorted(PROFILES):
        for scenario in sorted(SCENARIOS):
            for rep in range(1, REPETITIONS + 1):
                runs.append({"run_id": f"R{number:03d}", "profile": profile,
                             "scenario": scenario, "repetition": rep})
                number += 1
    if order == "random":
        random.Random(seed).shuffle(runs)
    for position, run in enumerate(runs, start=1):
        run["order"] = position
    return runs


def write_matrix(runs, path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["order", "run_id", "profile", "scenario", "repetition"])
        writer.writeheader()
        writer.writerows(runs)


def _guest_auth():
    user, password = os.environ.get("FYP_GUEST_USER"), os.environ.get("FYP_GUEST_PASS")
    if not user or not password:
        sys.exit("Set FYP_GUEST_USER and FYP_GUEST_PASS (the Windows admin account inside the VM).")
    return ["--username", user, "--password", password]


def vbox_commands(run, vm, snapshots, guest_python, auth, results_dir):
    """The ordered VBoxManage commands for one run (a list of argv lists).

    Kept as a plain function so it can be printed (--dry-run) and unit-tested.
    """
    guest_out = rf"{GUEST_RUNS}\{run['run_id']}"
    host_out = str(Path(results_dir) / run["run_id"])
    gc = ["VBoxManage", "guestcontrol", vm]
    return [
        ["VBoxManage", "controlvm", vm, "poweroff"],                       # may fail if already off: fine
        ["VBoxManage", "snapshot", vm, "restore", snapshots[run["profile"]]],
        ["VBoxManage", "startvm", vm, "--type", "headless"],
        # (the driver now waits until the guest answers)
        gc + ["copyto", *auth, "--recursive", "--target-directory", GUEST_ROOT,
              str(HERE / "scenarios"), str(HERE / "runner.py"), str(HERE / "common.py"), str(HERE / "config.json")],
        gc + ["run", *auth, "--exe", guest_python, "--wait-stdout", "--wait-stderr", "--timeout", "900000", "--",
              "python.exe", rf"{GUEST_ROOT}\runner.py", "--run-id", run["run_id"], "--profile", run["profile"],
              "--scenario", run["scenario"], "--out-dir", guest_out,
              "--scripts-dir", rf"{GUEST_ROOT}\scenarios"],
        gc + ["copyfrom", *auth, "--recursive", "--target-directory", host_out, guest_out],
        ["VBoxManage", "controlvm", vm, "poweroff"],
    ]


def wait_for_guest(vm, auth, timeout=300):
    """Poll the guest until a trivial command works (Guest Additions are up)."""
    deadline = time.time() + timeout
    probe = ["VBoxManage", "guestcontrol", vm, "run", *auth, "--exe", r"C:\Windows\System32\cmd.exe",
             "--", "cmd.exe", "/c", "echo", "ready"]
    while time.time() < deadline:
        if subprocess.run(probe, capture_output=True).returncode == 0:
            return
        time.sleep(5)
    raise RuntimeError("the VM did not become ready in time")


def is_done(results_dir, run_id):
    return (Path(results_dir) / run_id / "measurements.json").exists()


def execute_run(run, args, auth):
    commands = vbox_commands(run, args.vm, DEFAULT_SNAPSHOTS, args.guest_python, auth, args.results_dir)
    for index, command in enumerate(commands):
        if index == 0:                                   # power-off: ignore errors
            subprocess.run(command, capture_output=True)
            continue
        done = subprocess.run(command, capture_output=True, text=True)
        if done.returncode != 0 and index != len(commands) - 1:
            raise RuntimeError(f"{run['run_id']}: command failed: {' '.join(command[:5])} ...\n{done.stderr}")
        if index == 2:                                   # after startvm
            wait_for_guest(args.vm, auth)
    timeline.analyse_run(Path(args.results_dir) / run["run_id"])


def main():
    argp = argparse.ArgumentParser(description="Run the 72-run matrix through VirtualBox.")
    argp.add_argument("--vm", default=VM["name"], help="VirtualBox VM name")
    argp.add_argument("--results-dir", default=str(HERE / "results"))
    argp.add_argument("--guest-python", default=GUEST_PYTHON)
    argp.add_argument("--seed", type=int, default=EXPERIMENT["random_seed"])
    argp.add_argument("--order", choices=["random", "sequential"], default=EXPERIMENT["run_order"])
    argp.add_argument("--only", nargs="*", help="run only these run ids, e.g. R001 R002")
    argp.add_argument("--force", action="store_true", help="redo runs that already have results")
    argp.add_argument("--dry-run", action="store_true", help="print the commands, run nothing")
    args = argp.parse_args()

    runs = build_matrix(args.seed, args.order)
    write_matrix(runs, Path(args.results_dir) / "matrix.csv")
    if args.only:
        runs = [r for r in runs if r["run_id"] in args.only]

    auth = ["--username", "<user>", "--password", "<password>"] if args.dry_run else _guest_auth()
    for run in runs:
        if not args.force and not args.dry_run and is_done(args.results_dir, run["run_id"]):
            print(f"{run['run_id']}: already done, skipping")
            continue
        print(f"[{run['order']}/{TOTAL_RUNS}] {run['run_id']} profile {run['profile']} scenario {run['scenario']} rep {run['repetition']}")
        if args.dry_run:
            for command in vbox_commands(run, args.vm, DEFAULT_SNAPSHOTS, args.guest_python, auth, args.results_dir):
                print("   ", " ".join(command))
            continue
        execute_run(run, args, auth)
    print("Finished. Next: python aggregate.py")


if __name__ == "__main__":
    main()
