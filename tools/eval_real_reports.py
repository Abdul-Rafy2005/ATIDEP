"""Score the report extractor on real public threat reports (PDF).

Key: data/report_real/answers.json (written before the first run; see its note).
For each PDF: read with reports/pdf_text.py, extract with reports/report_parser.extract_all,
then compare with the key:
  hit       found and expected
  missed    expected but not found
  ok_extra  found and acceptable (the report says the actor used it, no command shown)
  false_pos found but neither expected, acceptable nor ignored
Totals: recall = hits / expected; precision = (hits + ok_extra) / (found - ignored).

Writes results/real_report_eval/<stamp>/eval.md and eval.json.
Usage: python tools/eval_real_reports.py [--key DIR]
"""
import argparse
import datetime
import hashlib
import json
import os
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from reports.pdf_text import pdf_to_text  # noqa: E402
from reports.report_parser import extract_all  # noqa: E402


def score(found, key):
    exp, acc, ign = set(key["expected"]), set(key["acceptable"]), set(key["ignore"])
    f = {x["technique"]: x for x in found}
    return {
        "hits": sorted(set(f) & exp), "missed": sorted(exp - set(f)),
        "ok_extra": sorted((set(f) & acc) - exp), "ignored": sorted(set(f) & ign - exp - acc),
        "false_pos": sorted(set(f) - exp - acc - ign),
        "found": [{"technique": t, "method": x["method"], "command": x["command"][:160]} for t, x in sorted(f.items())],
    }


def evaluate(key_dir):
    key_dir = Path(key_dir)
    key = json.loads((key_dir / "answers.json").read_text(encoding="utf-8"))
    per = {}
    for name, k in key["reports"].items():
        path = key_dir / name
        want = key.get("sources", {}).get(name, {}).get("sha256")
        got = hashlib.sha256(path.read_bytes()).hexdigest()
        if want and want != got:
            raise ValueError(f"{name} changed since the key was written")
        per[name] = score(extract_all(pdf_to_text(path)), k)
    hits = sum(len(r["hits"]) for r in per.values())
    expected = sum(len(k["expected"]) for k in key["reports"].values())
    found = sum(len(r["found"]) - len(r["ignored"]) for r in per.values())
    correct = sum(len(r["hits"]) + len(r["ok_extra"]) for r in per.values())
    return {"reports": per, "expected": expected, "hits": hits, "found_counted": found, "correct": correct,
            "recall": round(hits / expected, 3) if expected else None,
            "precision": round(correct / found, 3) if found else None,
            "false_pos": sum(len(r["false_pos"]) for r in per.values()),
            "date": datetime.datetime.now().isoformat(timespec="seconds")}


def to_md(r):
    lines = [f"# Extractor on real CISA advisory PDFs, {r['date'][:10]}", "",
             f"Recall {r['hits']}/{r['expected']} = {r['recall']}. Precision {r['correct']}/{r['found_counted']} = "
             f"{r['precision']}. False positives: {r['false_pos']}.", "",
             "| Report | Hits | Missed | Acceptable found | False positives |", "|---|---|---|---|---|"]
    for n, x in r["reports"].items():
        lines.append(f"| {n} | {' '.join(x['hits']) or '-'} | {' '.join(x['missed']) or '-'} | "
                     f"{' '.join(x['ok_extra']) or '-'} | {' '.join(x['false_pos']) or '-'} |")
    lines += ["", "## What the extractor found", ""]
    for n, x in r["reports"].items():
        lines += [f"### {n}", ""] + [f"- {f['technique']} ({f['method']}): `{f['command']}`" for f in x["found"]] + [""]
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--key", default=str(REPO / "data" / "report_real"))
    ap.add_argument("--out", default=str(REPO / "results" / "real_report_eval"))
    a = ap.parse_args(argv)
    r = evaluate(a.key)
    out = Path(a.out) / datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    out.mkdir(parents=True, exist_ok=True)
    (out / "eval.json").write_text(json.dumps(r, indent=2), encoding="utf-8")
    (out / "eval.md").write_text(to_md(r), encoding="utf-8")
    print(to_md(r))
    print(f"Written to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
