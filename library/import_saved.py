"""Fill the rule library from files already in the repo. No model is called.

Imports:
  - the 44 SigmaHQ reference rules (source 'sigmahq')
  - the first drafts of the two frozen configurations from saved runs
    (qwen2.5-coder:14b with v3b, qwen2.5-coder:7b with v3a), Sets 1 and 3

Usage:  python library/import_saved.py [--db PATH]
"""
import argparse
import csv
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from library.rule_library import RuleLibrary, REPO  # noqa: E402

FROZEN = {("qwen2.5-coder:14b", "v3b"), ("qwen2.5-coder:7b", "v3a")}
REF = [("sigmahq_rules", "techniques.csv"), ("sigmahq_rules_set2", "techniques_set2.csv"),
       ("sigmahq_rules_set3", "techniques_set3.csv")]
RULE_NAME = re.compile(r"^(T\d{4}(?:\.\d{3})?)(?:_repeat(\d+))?\.yml$")


def import_reference(lib):
    added = 0
    for folder, csv_name in REF:
        for row in csv.DictReader(open(os.path.join(REPO, "results", csv_name), encoding="utf-8")):
            text = open(os.path.join(REPO, "data", folder, row["rule_file"]), encoding="utf-8").read()
            _, created = lib.add_rule(row["technique"], text, source="sigmahq", origin=row["rule_file"])
            added += created
    return added


def import_frozen_runs(lib, runs_dir=None):
    runs_dir = runs_dir or os.path.join(REPO, "results", "runs")
    added = 0
    for run in sorted(os.listdir(runs_dir)):
        sp = os.path.join(runs_dir, run, "settings.json")
        if not os.path.isfile(sp):
            continue
        s = json.load(open(sp, encoding="utf-8"))
        if str(s.get("set")) not in ("1", "3"):
            continue
        for model in s.get("models", []):
            if (model, s.get("prompt")) not in FROZEN:
                continue
            mdir = os.path.join(runs_dir, run, "rules_first", model.replace(":", "_").replace("/", "_"))
            if not os.path.isdir(mdir):
                continue
            for name in sorted(os.listdir(mdir)):
                m = RULE_NAME.match(name)
                if not m:
                    continue
                text = open(os.path.join(mdir, name), encoding="utf-8").read()
                _, created = lib.add_rule(m.group(1), text, source="model", model=model, prompt=s["prompt"],
                                          origin=f"{run}/{name}")
                added += created
    return added


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=None)
    args = ap.parse_args(argv)
    lib = RuleLibrary(args.db)
    a = import_reference(lib)
    b = import_frozen_runs(lib)
    s = lib.summary()
    lib.close()
    print(f"added {a} reference rules and {b} model rules")
    print(json.dumps(s, indent=1))
    return s


if __name__ == "__main__":
    main()
