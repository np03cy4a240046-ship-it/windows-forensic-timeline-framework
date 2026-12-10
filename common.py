"""common.py - loads config.json and holds small helpers used by every module.

Keeping the fixed parts of the experiment in ONE file (config.json: scenarios, profiles,
log channels, wait time) means the runner, parser, timeline and aggregator can never
disagree about them, and weekly feedback is a config change.
"""
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent

def _load_config():
    """Read config.json (or the file named in FYP_CONFIG). Returns (dict, sha256 of the file)."""
    path = Path(os.environ.get("FYP_CONFIG", HERE / "config.json"))
    raw = path.read_bytes()
    return json.loads(raw.decode("utf-8")), hashlib.sha256(raw).hexdigest()


CONFIG, CONFIG_SHA256 = _load_config()

# Everything below comes from config.json, so supervisor feedback means editing JSON, not code.
EXPERIMENT = CONFIG["experiment"]
SCENARIOS = {sid: s["name"] for sid, s in CONFIG["scenarios"].items()}
SCENARIO_ARGS = {sid: s.get("extra_args", []) for sid, s in CONFIG["scenarios"].items()}
PROFILES = {pid: p["name"] for pid, p in CONFIG["profiles"].items()}
SNAPSHOTS = {pid: p["snapshot"] for pid, p in CONFIG["profiles"].items()}
REPETITIONS = EXPERIMENT["repetitions"]          # 8 scenarios x 3 profiles x 3 repetitions = 72 runs
WAIT_SECONDS = EXPERIMENT["wait_seconds"]        # fixed wait after each scenario before collecting logs
EXPECTED_ITEMS = EXPERIMENT["expected_items"]    # four fixed evidence items per scenario
WINDOW_PAD_SECONDS = EXPERIMENT["window_pad_seconds"]
VM = CONFIG["vm"]

# Short channel name -> real Windows event log name, and the file each is exported to.
CHANNELS = CONFIG["channels"]
EVTX_FILES = {name: f"{name}.evtx" for name in CHANNELS}
# Reverse lookup, used when the XML <Channel> text is read back.
CHANNEL_BY_LOGNAME = {v.lower(): k for k, v in CHANNELS.items()}


def parse_utc(text):
    """Parse a UTC timestamp such as 2026-12-04T08:39:48.1234567Z.

    Windows gives 7 fractional digits (100 ns); Python only keeps 6, so extra
    digits are cut off. Returns a timezone-aware datetime in UTC.
    """
    m = re.match(r"^(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:[.,](\d+))?Z?$", text.strip())
    if not m:
        raise ValueError(f"not a UTC timestamp: {text!r}")
    year, month, day, hour, minute, second = (int(x) for x in m.groups()[:6])
    micro = int((m.group(7) or "0")[:6].ljust(6, "0"))
    return datetime(year, month, day, hour, minute, second, micro, tzinfo=timezone.utc)


def iso_utc(moment):
    """Format a datetime as ISO 8601 UTC with milliseconds (matches the scripts)."""
    moment = moment.astimezone(timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def utc_now():
    return datetime.now(timezone.utc)


def read_json(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def write_json(path, data):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)
        handle.write("\n")
