"""Re-score saved model rules under gate v2 (FYP-II). No model is called.

Reads every run folder in results/runs whose set is 1, 2 or 3, takes the
model's first draft of each rule (rules_first), scores it with
validator/gate_v2.py, and writes:
  results/gate_v2/rescore_rules.csv   one row per rule
  results/gate_v2/rescore_summary.md  one row per run and model

Usage:  python tools/rescore_gate_v2.py [--out results/gate_v2]
"""
import argparse
import csv
import json
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import date

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(REPO, "validator"))
from gate_v2 import score_rule_v2  # noqa: E402

RULE_NAME = re.compile(r"^(T\d{4}(?:\.\d{3})?)(?:_repeat(\d+))?\.yml$")
COLUMNS = ["run", "set", "prompt", "model", "technique", "repeat", "verdict_v1", "verdict_v2",
           "fires_shown", "fires_variant", "fires_benign", "extra_benign_fired",
           "ev_path_form", "ev_extra_spaces", "ev_renamed_binary", "evasions_caught", "robust", "error"]


def iter_saved_rules(runs_dir):
    """Yield (run, settings, model_folder, technique, repeat, rule_text)."""
    for run in sorted(os.listdir(runs_dir)):
        folder = os.path.join(runs_dir, run)
        settings_path = os.path.join(folder, "settings.json")
        first = os.path.join(folder, "rules_first")
        if not (os.path.isfile(settings_path) and os.path.isdir(first)):
            continue
        settings = json.load(open(settings_path, encoding="utf-8"))
        if str(settings.get("set")) not in ("1", "2", "3"):
            continue
        for model_dir in sorted(os.listdir(first)):
            mpath = os.path.join(first, model_dir)
            if not os.path.isdir(mpath):
                continue
            for name in sorted(os.listdir(mpath)):
                m = RULE_NAME.match(name)
                if not m:
                    continue
                text = open(os.path.join(mpath, name), encoding="utf-8").read()
                yield run, settings, model_dir, m.group(1), int(m.group(2) or 1), text


def model_name(settings, folder):
    for m in settings.get("models", []):
        if m.replace(":", "_").replace("/", "_") == folder:
            return m
    return folder


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(REPO, "results", "gate_v2"))
    ap.add_argument("--runs", default=os.path.join(REPO, "results", "runs"))
    args = ap.parse_args(argv)
    os.makedirs(args.out, exist_ok=True)

    rows = []
    for run, settings, mdir, tech, rep, text in iter_saved_rules(args.runs):
        r = score_rule_v2(settings["set"], tech, text)
        rows.append({"run": run, "set": settings["set"], "prompt": settings.get("prompt", ""),
                     "model": model_name(settings, mdir), "technique": tech, "repeat": rep,
                     **{k: r[k] for k in COLUMNS if k in r}})

    with open(os.path.join(args.out, "rescore_rules.csv"), "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        w.writerows(rows)

    groups = defaultdict(list)
    for r in rows:
        groups[(r["run"], r["set"], r["prompt"], r["model"])].append(r)

    lines = [
        "# Gate v2 re-score of saved rules",
        "",
        f"Date: {date.today().isoformat()}. No model was run: these are the first drafts saved by the FYP-I runs,",
        "scored again with validator/gate_v2.py. Gate v2 = FYP-I strict gate with case-insensitive matching,",
        "plus 2 extra harmless lines per technique (NOISY_EXTRA). Evasions are counted separately.",
        "Set 3 rows re-score the locked FYP-I outputs; they are not a new clean test.",
        "",
        "| Run | Set | Prompt | Model | Rules | v1 PASS | v2 PASS | NOISY_EXTRA | path_form | extra_spaces | renamed_binary | Robust |",
        "|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    total = Counter()
    for (run, s, prompt, model), rs in sorted(groups.items()):
        n = len(rs)
        c = Counter(r["verdict_v2"] for r in rs)
        v1 = sum(r["verdict_v1"] == "PASS" for r in rs)
        passed = [r for r in rs if r["verdict_v2"] == "PASS"]
        ev = {k: sum(r["ev_" + k] for r in passed) for k in ("path_form", "extra_spaces", "renamed_binary")}
        robust = sum(r["robust"] for r in rs)
        lines.append(f"| {run} | {s} | {prompt} | {model} | {n} | {v1} | {c['PASS']} | {c['NOISY_EXTRA']} | "
                     f"{ev['path_form']}/{c['PASS']} | {ev['extra_spaces']}/{c['PASS']} | "
                     f"{ev['renamed_binary']}/{c['PASS']} | {robust} |")
        total.update({"rules": n, "v1": v1, "v2": c["PASS"], "noisy_extra": c["NOISY_EXTRA"], "robust": robust})
    lines += [
        "",
        f"All rows: {total['rules']} rules, v1 PASS {total['v1']}, v2 PASS {total['v2']}, "
        f"NOISY_EXTRA {total['noisy_extra']}, robust {total['robust']}.",
        "",
        "Evasion columns count, among v2 PASS rules, how many still fire on that evasion.",
        "v1 PASS can differ from the FYP-I reports for runs whose results.csv used rules_final (after repair).",
    ]
    with open(os.path.join(args.out, "rescore_summary.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))
    return rows


if __name__ == "__main__":
    main()
