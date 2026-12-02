"""Write the dashboard's offline snapshot (shown only when the Flask API is not reachable).

Uses the same loader as the API, so verdicts are re-scored with the current gate
and coverage follows coverage/coverage.csv. Run after new results or a coverage rebuild:

    python tools/export_dashboard_snapshot.py
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from dashboard.data_loader import load_overview, load_runs, load_techniques, load_technique_detail

DATA_DIR = os.path.join(ROOT, "dashboard", "frontend", "src", "data")
TECH_KEYS = ("id", "title", "tactics", "tactic_ids", "sets", "best_verdict", "ref_status", "configs", "events")


def main():
    techniques = []
    for tid in sorted(load_techniques()):
        detail = load_technique_detail(tid)
        techniques.append({k: detail.get(k) for k in TECH_KEYS})
    runs = [{k: v for k, v in run.items() if k != "results"} for run in load_runs()]

    with open(os.path.join(DATA_DIR, "all_techniques.json"), "w", encoding="utf-8") as f:
        json.dump(techniques, f, indent=2)
    with open(os.path.join(DATA_DIR, "all_runs.json"), "w", encoding="utf-8") as f:
        json.dump(runs, f, indent=2)
    overview = load_overview()
    print(f"Wrote {len(techniques)} techniques and {len(runs)} runs.")
    print(f"Overview: {overview['covered']}/{overview['total_techniques']} covered "
          f"({overview['coverage_pct']}%), {overview['total_rules_tested']} rules tested.")


if __name__ == "__main__":
    main()
