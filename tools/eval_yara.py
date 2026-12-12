"""Check YARA rules made from Sigma rules (export/yara_gen.py). No model is called.

For the 44 SigmaHQ reference rules and the saved first drafts of the two frozen
configurations, each Sigma rule is turned into YARA and scanned against the
technique's lines written as batch scripts: shown attack, hidden variant,
harmless line and the 2 extra harmless lines from gate v2.

Writes <out>/yara_eval.md and <out>/yara_eval.csv.
Usage: python tools/eval_yara.py [--out results/yara_eval]
"""
import argparse
import csv
import json
import os
import sys
from collections import Counter, defaultdict
from datetime import date

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO)
for sub in ("validator", "generator", "tools"):
    sys.path.insert(0, os.path.join(REPO, sub))

from export.yara_gen import sigma_to_yara, yara_matches, as_script  # noqa: E402
from hard_cases import hard_events  # noqa: E402
from runner import rule_to_sql  # noqa: E402
from rescore_gate_v2 import iter_saved_rules, model_name  # noqa: E402

FROZEN = {("qwen2.5-coder:14b", "v3b"), ("qwen2.5-coder:7b", "v3a")}
REF = [(1, "sigmahq_rules", "techniques.csv"), (2, "sigmahq_rules_set2", "techniques_set2.csv"),
       (3, "sigmahq_rules_set3", "techniques_set3.csv")]


def check(set_id, technique, rule_text):
    row = {"yara_ok": False, "shown": False, "variant": False, "benign": False, "extra_benign": 0,
           "dropped": "", "error": ""}
    try:
        text, dropped = sigma_to_yara(rule_text, name=technique)
    except Exception as e:
        row["error"] = str(e).splitlines()[0][:120]
        return row
    ev = hard_events(set_id, technique)
    row.update(yara_ok=True, dropped=";".join(dropped),
               shown=yara_matches(text, as_script(ev["shown"]["CommandLine"])),
               variant=yara_matches(text, as_script(ev["variant"]["CommandLine"])),
               benign=yara_matches(text, as_script(ev["benign"]["CommandLine"])),
               extra_benign=sum(yara_matches(text, as_script(e["CommandLine"])) for e in ev["extra_benign"]))
    return row


def verdict(r):
    if not r["yara_ok"]:
        return "NO_YARA"
    if not r["shown"]:
        return "MISSED_SHOWN"
    if r["benign"] or r["extra_benign"]:
        return "NOISY"
    if not r["variant"]:
        return "TOO_NARROW"
    return "PASS"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(REPO, "results", "yara_eval"))
    args = ap.parse_args(argv)
    rows = []
    for s, folder, csv_name in REF:
        for ref in csv.DictReader(open(os.path.join(REPO, "results", csv_name), encoding="utf-8")):
            text = open(os.path.join(REPO, "data", folder, ref["rule_file"]), encoding="utf-8").read()
            rows.append({"group": "SigmaHQ reference", "set": s, "technique": ref["technique"], "rule": ref["rule_file"],
                         **check(s, ref["technique"], text)})
    for run, settings, mdir, tech, rep, text in iter_saved_rules(os.path.join(REPO, "results", "runs")):
        model = model_name(settings, mdir)
        if (model, settings.get("prompt")) not in FROZEN or str(settings["set"]) not in ("1", "3"):
            continue
        try:
            rule_to_sql(text)
        except Exception:
            continue  # the Sigma rule itself is broken; nothing to turn into YARA
        rows.append({"group": f"{model} {settings['prompt']} set {settings['set']}", "set": settings["set"],
                     "technique": tech, "rule": f"{run}/{tech}_repeat{rep}", **check(settings["set"], tech, text)})
    for r in rows:
        r["verdict"] = verdict(r)

    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "yara_eval.csv"), "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    groups = defaultdict(list)
    for r in rows:
        groups[r["group"]].append(r)
    lines = ["# YARA rules made from Sigma rules", "",
             f"Date: {date.today().isoformat()}. Each Sigma rule was turned into YARA (export/yara_gen.py), compiled",
             "with yara-x, and scanned against the technique's lines written as batch scripts. No model was run.",
             "PASS: fires on the shown attack and the hidden variant, quiet on all 3 harmless lines.", "",
             "| Rules | Count | YARA compiled | PASS | TOO_NARROW | NOISY | MISSED_SHOWN | Rules with dropped fields |",
             "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for g, rs in groups.items():
        c = Counter(r["verdict"] for r in rs)
        lines.append(f"| {g} | {len(rs)} | {sum(r['yara_ok'] for r in rs)} | {c['PASS']} | {c['TOO_NARROW']} | "
                     f"{c['NOISY']} | {c['MISSED_SHOWN']} | {sum(bool(r['dropped']) for r in rs)} |")
    lines += ["", "Rules that did not PASS (SigmaHQ reference only):", ""]
    for r in groups["SigmaHQ reference"]:
        if r["verdict"] != "PASS":
            lines.append(f"- {r['technique']} {r['rule']}: {r['verdict']}" + (f" ({r['error']})" if r["error"] else "")
                         + (f", dropped {r['dropped']}" if r["dropped"] else ""))
    with open(os.path.join(args.out, "yara_eval.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))
    return rows


if __name__ == "__main__":
    main()
