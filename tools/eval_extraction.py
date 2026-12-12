"""Score report extraction against an answer key (test TC-101). No model is called.

For each report in the key folder, reports/report_parser.extract_all() is run
and compared with answers.json:
  technique hit   : the expected technique was found
  command hit     : the found command contains the expected text
  false positive  : a technique was found that the key does not list

Writes <out>/extraction_eval.md and <out>/extraction_eval.csv.

Usage: python tools/eval_extraction.py [--key data/report_answer_key] [--out results/extraction_eval]
"""
import argparse
import csv
import json
import os
import sys
from datetime import date

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO)
from reports.report_parser import extract_all  # noqa: E402


def evaluate(key_dir):
    key = json.load(open(os.path.join(key_dir, "answers.json"), encoding="utf-8"))["reports"]
    rows = []
    for name, expected in sorted(key.items()):
        raw = open(os.path.join(key_dir, name), encoding="utf-8").read()
        found = {f["technique"]: f for f in extract_all(raw)}
        want = {t: needle for t, needle in expected}
        for t, needle in want.items():
            f = found.get(t)
            cmd = f["command"] if f else ""
            if needle is None:
                cmd_ok = None
            else:
                cmd_ok = bool(f) and needle.lower() in cmd.lower()
            rows.append({"report": name, "technique": t, "expected": "yes", "found": bool(f),
                         "method": f["method"] if f else "", "command": cmd,
                         "command_hit": "" if cmd_ok is None else cmd_ok})
        for t, f in found.items():
            if t not in want:
                rows.append({"report": name, "technique": t, "expected": "no", "found": True,
                             "method": f["method"], "command": f["command"], "command_hit": ""})
    return rows


def metrics(rows):
    exp = [r for r in rows if r["expected"] == "yes"]
    tp = sum(r["found"] for r in exp)
    fp = sum(1 for r in rows if r["expected"] == "no")
    cmd_rows = [r for r in exp if r["command_hit"] != ""]
    cmd_hit = sum(bool(r["command_hit"]) for r in cmd_rows)
    return {"expected": len(exp), "found": tp, "false_positives": fp,
            "recall": tp / len(exp) if exp else 0.0,
            "precision": tp / (tp + fp) if tp + fp else 0.0,
            "command_expected": len(cmd_rows), "command_hits": cmd_hit}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--key", default=os.path.join(REPO, "data", "report_answer_key"))
    ap.add_argument("--out", default=os.path.join(REPO, "results", "extraction_eval"))
    args = ap.parse_args(argv)
    rows = evaluate(args.key)
    m = metrics(rows)
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "extraction_eval.csv"), "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    lines = [
        "# Report extraction against the answer key",
        "",
        f"Date: {date.today().isoformat()}. Key: {os.path.relpath(args.key, REPO)} (written by the team, development use).",
        "Extractor: reports/report_parser.extract_all (program name matching from FYP-I, per passage, plus ATT&CK ids).",
        "",
        f"- Techniques: {m['found']} of {m['expected']} found (recall {m['recall']:.0%}), "
        f"{m['false_positives']} false positives (precision {m['precision']:.0%}).",
        f"- Command lines: {m['command_hits']} of {m['command_expected']} contain the expected text.",
        "",
        "| Report | Technique | Expected | Found | Method | Command hit | Command |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        cmd = r["command"].replace("|", "\\|")[:90]
        lines.append(f"| {r['report']} | {r['technique']} | {r['expected']} | {r['found']} | {r['method']} | "
                     f"{r['command_hit']} | `{cmd}` |")
    with open(os.path.join(args.out, "extraction_eval.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))
    return m, rows


if __name__ == "__main__":
    main()
