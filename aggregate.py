"""aggregate.py - combine the measurements of all runs and compare the profiles.

Reads  <results>/R*/measurements.json  (made by timeline.py)
Writes <results>/aggregate/
  all_runs.csv                    one row per run
  summary_by_profile.csv          mean / sd / min / max per profile for the three measures
  summary_by_scenario_profile.csv mean coverage per scenario and profile
  evidence_item_by_profile.csv    how often each evidence item was found, per profile
  repeatability.csv               do the repetitions of a scenario/profile agree? (WBS 4.4)
  chart_*.png                     simple bar charts (matplotlib)

Only describes the numbers. It does not claim any profile is "best".
If any run is synthetic test data, the CSVs say so and every chart is stamped SYNTHETIC.

Run:  python aggregate.py --results-dir results
"""
import argparse
import csv
import statistics
from collections import defaultdict
from pathlib import Path

from common import PROFILES, SCENARIOS, read_json

COLOURS = {"A": "#4C72B0", "B": "#DD8452", "C": "#55A868"}


def load_measurements(results_dir):
    runs = []
    for path in sorted(Path(results_dir).glob("*/measurements.json")):
        runs.append(read_json(path))
    return runs


def _stats(values):
    """mean, sample sd (0 for one value), min, max."""
    sd = statistics.stdev(values) if len(values) > 1 else 0.0
    return statistics.mean(values), sd, min(values), max(values)


def write_all_runs(runs, path):
    columns = ["run_id", "profile", "scenario", "coverage_pct", "evidence_found",
               "E1", "E2", "E3", "E4", "event_count", "log_size_bytes",
               "policy_check_ok", "ground_truth_source", "synthetic"]
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(columns)
        for r in runs:
            writer.writerow([r["run_id"], r["profile"], r["scenario"], f"{r['coverage_pct']:.1f}",
                             r["evidence_found"]] + [int(r["items"].get(i, False)) for i in ("E1", "E2", "E3", "E4")]
                            + [r["event_count"], r["log_size_bytes"], r["policy_check_ok"],
                               r.get("ground_truth_source", ""), r["synthetic"]])


def summary_by_profile(runs):
    rows = []
    for profile in sorted(PROFILES):
        group = [r for r in runs if r["profile"] == profile]
        if not group:
            continue
        row = {"profile": profile, "runs": len(group)}
        for key, label in (("coverage_pct", "coverage_pct"), ("event_count", "event_count"),
                           ("log_size_bytes", "log_size_bytes")):
            mean, sd, low, high = _stats([r[key] for r in group])
            row.update({f"{label}_mean": round(mean, 2), f"{label}_sd": round(sd, 2),
                        f"{label}_min": low, f"{label}_max": high})
        rows.append(row)
    return rows


def coverage_by_scenario_profile(runs):
    table = {}
    for scenario in sorted(SCENARIOS):
        for profile in sorted(PROFILES):
            values = [r["coverage_pct"] for r in runs if r["scenario"] == scenario and r["profile"] == profile]
            table[(scenario, profile)] = statistics.mean(values) if values else None
    return table


def item_found_rates(runs):
    """For every scenario item and profile: found / runs."""
    counts = defaultdict(lambda: [0, 0])
    for r in runs:
        for item, found in r["items"].items():
            cell = counts[(r["scenario"], item, r["profile"])]
            cell[0] += int(found)
            cell[1] += 1
    return counts


def repeatability_rows(runs):
    """WBS 4.4: for each scenario and profile, did the repetitions agree?

    consistent = every repetition found the same evidence items (same E1..E4 pattern).
    Also gives the spread of event count and log size between repetitions.
    """
    rows = []
    for scenario in sorted(SCENARIOS):
        for profile in sorted(PROFILES):
            group = [r for r in runs if r["scenario"] == scenario and r["profile"] == profile]
            if not group:
                continue
            patterns = {tuple(sorted(r["items"].items())) for r in group}
            counts = [r["event_count"] for r in group]
            sizes = [r["log_size_bytes"] for r in group]
            rows.append({"scenario": scenario, "profile": profile, "runs": len(group),
                         "coverage_values": " ".join(f"{r['coverage_pct']:.0f}" for r in group),
                         "same_items_found": len(patterns) == 1,
                         "event_count_min": min(counts), "event_count_max": max(counts),
                         "log_size_min": min(sizes), "log_size_max": max(sizes)})
    return rows


def write_csv(path, rows, columns):
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


def make_charts(runs, out_dir, synthetic):
    import matplotlib
    matplotlib.use("Agg")                    # no window needed, just write PNG files
    import matplotlib.pyplot as plt

    note = "SYNTHETIC TEST DATA - not real results" if synthetic else ""
    profiles = [p for p in sorted(PROFILES) if any(r["profile"] == p for r in runs)]

    def finish(fig, ax, title, ylabel, name):
        ax.set_title(title + (f"\n{note}" if note else ""))
        ax.set_ylabel(ylabel)
        ax.spines[["top", "right"]].set_visible(False)
        if note:
            fig.text(0.5, 0.5, "SYNTHETIC", fontsize=48, color="red", alpha=0.12,
                     ha="center", va="center", rotation=25)
        fig.tight_layout()
        fig.savefig(out_dir / name, dpi=150)
        plt.close(fig)

    # 1. coverage per profile, with min-max whiskers over the runs
    stats = {p: _stats([r["coverage_pct"] for r in runs if r["profile"] == p]) for p in profiles}
    fig, ax = plt.subplots(figsize=(6, 4))
    ax.bar(profiles, [stats[p][0] for p in profiles], color=[COLOURS[p] for p in profiles],
           yerr=[[stats[p][0] - stats[p][2] for p in profiles], [stats[p][3] - stats[p][0] for p in profiles]],
           capsize=4)
    ax.set_ylim(0, 105)
    ax.set_xlabel("Logging profile")
    finish(fig, ax, "Evidence coverage by profile (mean, bars = min to max)", "Evidence coverage (%)",
           "chart_coverage_by_profile.png")

    # 2. coverage per scenario, grouped by profile
    table = coverage_by_scenario_profile(runs)
    scenarios = sorted(SCENARIOS)
    width = 0.8 / max(len(profiles), 1)
    fig, ax = plt.subplots(figsize=(9, 4.5))
    for index, profile in enumerate(profiles):
        xs = [i + index * width for i in range(len(scenarios))]
        ax.bar(xs, [table[(s, profile)] or 0 for s in scenarios], width, label=f"Profile {profile}",
               color=COLOURS[profile])
    ax.set_xticks([i + width * (len(profiles) - 1) / 2 for i in range(len(scenarios))])
    ax.set_xticklabels(scenarios)
    ax.set_ylim(0, 120)
    ax.set_yticks(range(0, 101, 20))
    ax.set_xlabel("Scenario")
    ax.legend(frameon=False, ncol=3, loc="upper left")
    finish(fig, ax, "Mean evidence coverage by scenario and profile", "Evidence coverage (%)",
           "chart_coverage_by_scenario.png")

    # 3 and 4. event count and log size per profile
    for key, ylabel, name in (("event_count", "Events in the run window", "chart_event_count_by_profile.png"),
                              ("log_size_bytes", "Exported log size (bytes)", "chart_log_size_by_profile.png")):
        means = [statistics.mean([r[key] for r in runs if r["profile"] == p]) for p in profiles]
        fig, ax = plt.subplots(figsize=(6, 4))
        ax.bar(profiles, means, color=[COLOURS[p] for p in profiles])
        ax.set_xlabel("Logging profile")
        finish(fig, ax, f"{ylabel} by profile (mean)", ylabel, name)


def aggregate(results_dir):
    runs = load_measurements(results_dir)
    if not runs:
        raise SystemExit(f"No measurements.json found under {results_dir}")
    out_dir = Path(results_dir) / "aggregate"
    out_dir.mkdir(parents=True, exist_ok=True)

    write_all_runs(runs, out_dir / "all_runs.csv")
    profile_rows = summary_by_profile(runs)
    columns = ["profile", "runs"] + [f"{m}_{s}" for m in ("coverage_pct", "event_count", "log_size_bytes")
                                      for s in ("mean", "sd", "min", "max")]
    write_csv(out_dir / "summary_by_profile.csv", profile_rows, columns)

    table = coverage_by_scenario_profile(runs)
    rows = [{"scenario": s, **{f"profile_{p}": ("" if table[(s, p)] is None else round(table[(s, p)], 1))
                               for p in sorted(PROFILES)}} for s in sorted(SCENARIOS)]
    write_csv(out_dir / "summary_by_scenario_profile.csv", rows,
              ["scenario"] + [f"profile_{p}" for p in sorted(PROFILES)])

    rates = item_found_rates(runs)
    item_rows = []
    for (scenario, item, profile), (found, total) in sorted(rates.items()):
        item_rows.append({"scenario": scenario, "item": item, "profile": profile,
                          "found": found, "runs": total, "rate_pct": round(found / total * 100, 1)})
    write_csv(out_dir / "evidence_item_by_profile.csv", item_rows,
              ["scenario", "item", "profile", "found", "runs", "rate_pct"])

    write_csv(out_dir / "repeatability.csv", repeatability_rows(runs),
              ["scenario", "profile", "runs", "coverage_values", "same_items_found",
               "event_count_min", "event_count_max", "log_size_min", "log_size_max"])

    synthetic = any(r["synthetic"] for r in runs)
    make_charts(runs, out_dir, synthetic)
    wrong_policy = [r["run_id"] for r in runs if not r["policy_check_ok"]]
    print(f"Aggregated {len(runs)} runs into {out_dir}" + (" (SYNTHETIC DATA)" if synthetic else ""))
    if wrong_policy:
        print(f"WARNING: policy check failed for {len(wrong_policy)} runs: {', '.join(wrong_policy)}")
    return out_dir


def main():
    argp = argparse.ArgumentParser(description="Compare the logging profiles across all runs.")
    argp.add_argument("--results-dir", default=str(Path(__file__).resolve().parent / "results"))
    aggregate(argp.parse_args().results_dir)


if __name__ == "__main__":
    main()
