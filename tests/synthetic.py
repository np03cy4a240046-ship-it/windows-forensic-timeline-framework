"""synthetic.py - SYNTHETIC (made-up) event logs, used ONLY to test the code without a VM.

!!! IMPORTANT !!!
Everything here is invented by the code author. Which events "appear" in which profile
below is a simple assumption chosen to exercise the pipeline (coverage differs between
profiles so the aggregator has something to compare). It is NOT a finding and NOT a
prediction about real Windows logging. Real results come only from real runs in the VM.
Every run folder made here has "synthetic": true in ground_truth.json, and the HTML,
CSV summaries and charts are marked accordingly.

Make a demo set of 72 synthetic runs:
    python tests/synthetic.py --out demo_synthetic
    python timeline.py --run-dir demo_synthetic/R001        (or loop over all)
    python aggregate.py --results-dir demo_synthetic
"""
import argparse
import base64
import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from xml.sax.saxutils import escape

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from common import CHANNELS, iso_utc, write_json  # noqa: E402

LEVEL = {"A": 0, "B": 1, "C": 2}       # B includes everything A has, C everything B has
NS = "http://schemas.microsoft.com/win/2004/08/events/event"


def event_xml(channel, provider, event_id, when, record_id, data=None, userdata=None):
    """Build one <Event> XML string shaped like the output of Get-WinEvent .ToXml()."""
    stamp = when.strftime("%Y-%m-%dT%H:%M:%S.") + f"{when.microsecond:06d}0Z"
    body = ""
    if data:
        body = "<EventData>" + "".join(f"<Data Name='{k}'>{escape(str(v))}</Data>" for k, v in data.items()) + "</EventData>"
    if userdata:
        inner = "".join(f"<{k}>{escape(str(v))}</{k}>" for k, v in userdata.items())
        body = f"<UserData><LogFileCleared xmlns='http://schemas.microsoft.com/win/2004/08/windows/eventlog'>{inner}</LogFileCleared></UserData>"
    return (f"<Event xmlns='{NS}'><System><Provider Name='{provider}'/><EventID>{event_id}</EventID>"
            f"<TimeCreated SystemTime='{stamp}'/><EventRecordID>{record_id}</EventRecordID>"
            f"<Channel>{CHANNELS[channel]}</Channel><Computer>SYNTHETIC-VM</Computer></System>{body}</Event>")


def scenario_events(scenario, run_id, start):
    """Return [(min_profile, channel, provider, id, seconds_from_start, data, userdata)] for a scenario.

    min_profile is the lowest profile in which this synthetic event exists.
    """
    marker = f"FYP-{scenario}-{run_id}"
    who = {"SubjectUserName": "labadmin"}
    e = []

    def add(level, channel, provider, event_id, offset, data=None, userdata=None):
        e.append((LEVEL[level], channel, provider, event_id, offset, data, userdata))

    if scenario == "S1":
        for ch, prov, eid, lvl in (("Security", "Microsoft-Windows-Security-Auditing", 4688, "B"),
                                   ("Sysmon", "Microsoft-Windows-Sysmon", 1, "C")):
            keys = ("NewProcessName", "ParentProcessName") if ch == "Security" else ("Image", "ParentImage")
            add(lvl, ch, prov, eid, 0.30, {keys[0]: r"C:\Windows\System32\cmd.exe", keys[1]: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "CommandLine": "cmd.exe /c whoami"})
            add(lvl, ch, prov, eid, 0.45, {keys[0]: r"C:\Windows\System32\whoami.exe", keys[1]: r"C:\Windows\System32\cmd.exe", "CommandLine": "whoami"})
    elif scenario == "S2":
        text = base64.b64encode(f"Write-Output '{marker}'".encode("utf-16-le")).decode()
        cmd = f"powershell.exe -NoProfile -EncodedCommand {text}"
        parent = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        add("B", "Security", "Microsoft-Windows-Security-Auditing", 4688, 0.5,
            {"NewProcessName": parent, "ParentProcessName": parent, "CommandLine": cmd})
        add("C", "Sysmon", "Microsoft-Windows-Sysmon", 1, 0.5, {"Image": parent, "ParentImage": parent, "CommandLine": cmd})
        add("B", "PowerShell", "Microsoft-Windows-PowerShell", 4104, 1.0, {"ScriptBlockText": f"Write-Output '{marker}'"})
        add("B", "PowerShell", "Microsoft-Windows-PowerShell", 4104, -1.0, {"ScriptBlockText": "$Command = \"Write-Output '$Marker'\"  # whole script"})
    elif scenario == "S3":
        add("A", "Security", "Microsoft-Windows-Security-Auditing", 4720, 0.4, {"TargetUserName": f"fyp_s3_{run_id}", **who})
        add("B", "PowerShell", "Microsoft-Windows-PowerShell", 4104, -1.0, {"ScriptBlockText": "New-LocalUser -Name $UserName -Password $Password | Out-Null"})
    elif scenario == "S4":
        add("A", "Security", "Microsoft-Windows-Security-Auditing", 4720, -2.0, {"TargetUserName": f"fyp_s4_{run_id}", **who})   # setup, before START
        add("A", "Security", "Microsoft-Windows-Security-Auditing", 4732, 0.4,
            {"TargetUserName": "Administrators", "MemberSid": "S-1-5-21-1-2-3-1001", "MemberName": "-", **who})
        add("B", "PowerShell", "Microsoft-Windows-PowerShell", 4104, -1.0, {"ScriptBlockText": "Add-LocalGroupMember -Group 'Administrators' -Member $UserName"})
    elif scenario == "S5":
        task = (r"<Task><Actions><Exec><Command>cmd.exe</Command><Arguments>/c echo FYP</Arguments></Exec></Actions></Task>")
        add("B", "Security", "Microsoft-Windows-Security-Auditing", 4698, 0.6,
            {"TaskName": f"\\FYP-S5-{run_id}", "TaskContent": task, **who})
        add("B", "PowerShell", "Microsoft-Windows-PowerShell", 4104, -1.0, {"ScriptBlockText": "Register-ScheduledTask -TaskName $TaskName -Action $Action"})
    elif scenario == "S6":
        name = f"FYPS6{run_id}"
        add("A", "System", "Service Control Manager", 7045, 0.5, {"ServiceName": name, "ImagePath": r"C:\Windows\System32\notepad.exe"})
        add("B", "Security", "Microsoft-Windows-Security-Auditing", 4697, 0.5,
            {"ServiceName": name, "ServiceFileName": r"C:\Windows\System32\notepad.exe", **who})
        add("B", "PowerShell", "Microsoft-Windows-PowerShell", 4104, -1.0, {"ScriptBlockText": "New-Service -Name $ServiceName -BinaryPathName 'notepad.exe'"})
    elif scenario == "S7":
        add("A", "Security", "Microsoft-Windows-Eventlog", 1102, 0.5, userdata={"SubjectUserName": "labadmin", "SubjectDomainName": "LAB"})
        add("B", "PowerShell", "Microsoft-Windows-PowerShell", 4104, -1.0, {"ScriptBlockText": "wevtutil.exe cl Security"})
        # Profile B: the 4688 for wevtutil would be wiped by the clearing, so none exists. Sysmon survives.
        add("C", "Sysmon", "Microsoft-Windows-Sysmon", 1, 0.4,
            {"Image": r"C:\Windows\System32\wevtutil.exe", "ParentImage": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
             "CommandLine": r'"C:\Windows\system32\wevtutil.exe" cl Security'})
    elif scenario == "S8":
        add("B", "PowerShell", "Microsoft-Windows-PowerShell", 4104, -1.0, {"ScriptBlockText": "Copy-Item -Path $x -Destination $y; Compress-Archive -Path $z -DestinationPath $zip"})
        ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        for i, offset in enumerate((0.3, 0.35, 0.4), start=1):
            add("C", "Sysmon", "Microsoft-Windows-Sysmon", 11, offset, {"Image": ps, "TargetFilename": rf"C:\Users\Public\fyp_s8_{run_id}\dummy{i}.txt"})
        add("C", "Sysmon", "Microsoft-Windows-Sysmon", 11, 0.9, {"Image": ps, "TargetFilename": rf"C:\Users\Public\fyp_s8_{run_id}\staged.zip"})
    return e


AUDIT_ROWS = ["Process Creation", "User Account Management", "Security Group Management",
              "Other Object Access Events", "Security System Extension", "Audit Policy Change"]


def write_profile_state(run_dir, profile):
    """Fake the auditpol / registry / Sysmon files so the policy check can be tested."""
    state = Path(run_dir) / "profile_state"
    state.mkdir(parents=True, exist_ok=True)
    hardened = LEVEL[profile] >= 1
    settings = {"Process Creation": "Success" if hardened else "No Auditing",
                "User Account Management": "Success and Failure" if hardened else "Success",
                "Security Group Management": "Success and Failure" if hardened else "Success",
                "Other Object Access Events": "Success" if hardened else "No Auditing",
                "Security System Extension": "Success" if hardened else "No Auditing",
                "Audit Policy Change": "Success"}
    lines = ["Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting"]
    lines += [f"SYNTHETIC-VM,System,{name},{{0000}},{settings[name]}," for name in AUDIT_ROWS]
    (state / "auditpol.csv").write_text("\n".join(lines) + "\n")
    value = "0x1" if hardened else None
    for file_name, key in (("reg_cmdline.txt", "ProcessCreationIncludeCmdLine_Enabled"),
                           ("reg_scriptblock.txt", "EnableScriptBlockLogging")):
        (state / file_name).write_text(f"    {key}    REG_DWORD    {value}\n" if value else "ERROR: not found\n")
    (state / "sysmon_service.txt").write_text("STATE : 4  RUNNING\n" if profile == "C" else "FAILED 1060: not installed\n")


def make_run(run_dir, run_id, profile, scenario, seed=1, noise=5):
    """Create one synthetic run folder (ground_truth.json + evtx/*.xml + profile_state/)."""
    rng = random.Random(f"{seed}-{run_id}")
    start = datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc) + timedelta(minutes=rng.randint(0, 600))
    end = start + timedelta(seconds=2)
    run_dir = Path(run_dir)
    (run_dir / "evtx").mkdir(parents=True, exist_ok=True)

    per_channel = {name: [] for name in CHANNELS}
    record = 100
    for level, channel, provider, eid, offset, data, userdata in scenario_events(scenario, run_id, start):
        if level <= LEVEL[profile]:
            record += 1
            per_channel[channel].append(event_xml(channel, provider, eid, start + timedelta(seconds=offset), record, data, userdata))

    # Unrelated "noise" events: some inside the window (logons), two clearly outside it.
    for _ in range(noise + (LEVEL[profile] * rng.randint(0, 6))):
        record += 1
        per_channel["Security"].append(event_xml("Security", "Microsoft-Windows-Security-Auditing", 4624,
                                                 start + timedelta(seconds=rng.uniform(0, 5)), record, {"TargetUserName": "SYSTEM"}))
    per_channel["Security"].append(event_xml("Security", "Microsoft-Windows-Security-Auditing", 4624, start - timedelta(seconds=120), 1, {"TargetUserName": "old"}))
    per_channel["Security"].append(event_xml("Security", "Microsoft-Windows-Security-Auditing", 4624, end + timedelta(seconds=60), 9999, {"TargetUserName": "late"}))

    for channel, items in per_channel.items():
        if items:                          # an empty log (e.g. no Sysmon in A and B) means no file
            (run_dir / "evtx" / f"{channel}.xml").write_text("<Events>\n" + "\n".join(items) + "\n</Events>\n", encoding="utf-8")

    write_profile_state(run_dir, profile)
    write_json(run_dir / "ground_truth.json", {
        "run_id": run_id, "profile": profile, "scenario": scenario, "marker": f"FYP-{scenario}-{run_id}",
        "start_utc": iso_utc(start), "end_utc": iso_utc(end),
        "runner_start_utc": iso_utc(start - timedelta(seconds=3)), "runner_end_utc": iso_utc(end + timedelta(seconds=1)),
        "wait_seconds": 10, "ground_truth_source": "script", "synthetic": True,
        "note": "SYNTHETIC TEST DATA, made up to test the code. Not a real run."})
    return run_dir


def make_demo(out_dir):
    """All 72 synthetic runs, with the same run ids as batch.build_matrix."""
    import batch
    for run in batch.build_matrix(order="sequential"):
        make_run(Path(out_dir) / run["run_id"], run["run_id"], run["profile"], run["scenario"])


if __name__ == "__main__":
    argp = argparse.ArgumentParser(description="Make 72 SYNTHETIC test runs (not real data).")
    argp.add_argument("--out", default="demo_synthetic")
    make_demo(argp.parse_args().out)
    print("Made 72 synthetic runs. Remember: SYNTHETIC, for testing the code only.")
