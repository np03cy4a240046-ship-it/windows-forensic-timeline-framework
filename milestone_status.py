"""milestone_status.py - show, per proposal milestone, which framework files exist and (optionally) run its tests.

Handy for a supervisor meeting: "this is what Milestone 3 contains, and here it passes its tests".
Run:  python milestone_status.py                 (list files)
      python milestone_status.py --run-tests     (also run each milestone's unit tests, synthetic data)
The file-to-WBS mapping is explained in MILESTONES.md.
"""
import argparse
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent

# milestone -> (title, week, WBS tasks, files, test file or None)
MILESTONES = {
    "M1": ("Proposal approved, repo ready, Windows 11 VM + clean snapshot", 2, "1.1 1.2 1.3",
           ["README.md", "requirements.txt", ".gitignore", "config.json", "vm_profiles/Set-ProfileA.ps1"], None),
    "M2": ("Research done, all eight scenarios prepared", 4, "2.1 2.2 2.3 3.1 (start 3.2)",
           ["config.json", "evidence_rules.json", "docs/DATA_SCHEMA.md", "common.py"]
           + [f"scenarios/{n}" for n in ("S1_ProcessExecution.ps1", "S2_EncodedPowerShell.ps1", "S3_LocalUserCreation.ps1",
                                         "S4_LocalAdminGroupChange.ps1", "S5_ScheduledTask.ps1", "S6_ServiceCreation.ps1",
                                         "S7_SecurityLogClearing.ps1", "S8_DirectoryStaging.ps1", "Cleanup.ps1")],
           "tests/test_config_feedback.py"),
    "M3": ("Scenario execution, ground-truth recording, first EVTX parser ready for tests", 6, "3.2 3.3 3.4",
           ["runner.py", "parser.py", "vm_profiles/Export-EventsXml.ps1", "tests/synthetic.py"],
           "tests/test_m3_runner_parser.py"),
    "M4": ("Timeline working, CSV and HTML correct, three profile snapshots ready", 8, "3.5 3.6 4.1",
           ["rules.py", "timeline.py", "profiles.py", "vm_profiles/Set-ProfileB.ps1", "vm_profiles/Set-ProfileC.ps1"],
           "tests/test_m4_timeline_profiles.py"),
    "M5": ("All 72 runs done, coverage / event count / telemetry compared", 10, "4.2 4.3 4.4",
           ["batch.py", "aggregate.py"], "tests/test_m5_batch_aggregate.py"),
    "M6": ("Final report, artefact fully tested, user notes, viva demo ready", 12, "4.4 5.1 5.2",
           ["README.md", "MILESTONES.md", "docs/CHANGE_LOG.md", "milestone_status.py"], None),
}


def main():
    argp = argparse.ArgumentParser(description="Show framework files per proposal milestone.")
    argp.add_argument("--run-tests", action="store_true", help="run each milestone's unit tests")
    args = argp.parse_args()
    for key, (title, week, wbs, files, test) in MILESTONES.items():
        print(f"\n{key} (Week {week}): {title}\n  WBS: {wbs}")
        for name in files:
            print(f"  [{'x' if (HERE / name).exists() else ' '}] {name}")
        if args.run_tests and test:
            code = subprocess.run([sys.executable, "-m", "pytest", "-q", str(HERE / test)], cwd=HERE).returncode
            print(f"  tests: {'PASS' if code == 0 else 'FAIL'} ({test}, synthetic data)")
        elif test:
            print(f"  tests: {test}")


if __name__ == "__main__":
    main()
