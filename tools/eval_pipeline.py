"""Run the FYP-II pipeline on the report answer keys and score it end to end.

For every expected technique in data/report_answer_key*/answers.json:
  found    the extractor found the technique
  ready    the model's rule passed gate v2 (status ready in the library)
  fires    the rule fires on the command line the report gives
Also the RQ2 counts (rules that would ship with no gate, and how many of those fail gate v2)
and the techniques found that the key does not expect (false positives).

  python tools/eval_pipeline.py --model fake:reference --out <folder>
  python tools/eval_pipeline.py --model qwen2.5-coder:14b --prompt v4      (lab PC)
Writes <out>/<date>_<model>_<prompt>/pipeline_eval.md and .json. The rule library for the
evaluation is kept in that folder, so data/rule_library.db is never changed.
"""
import argparse
import datetime
import json
import os
import sys

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO)

from pipeline.run_report import process_report, read_report, rq2_counts  # noqa: E402
from pipeline.models import get_model  # noqa: E402
from library.rule_library import RuleLibrary  # noqa: E402

KEYS = {"development": "data/report_answer_key", "held-out": "data/report_answer_key_holdout"}


def evaluate(model, prompt, library):
    out = {}
    for key_name, folder in KEYS.items():
        answers = json.load(open(os.path.join(REPO, folder, "answers.json"), encoding="utf-8"))["reports"]
        rows, items_all = [], []
        for report, expected in answers.items():
            res = process_report(read_report(os.path.join(REPO, folder, report)), model, prompt, library, report)
            by_tech = {i["technique"]: i for i in res["items"]}
            items_all += res["items"]
            exp_ids = {t for t, _ in expected}
            for tech, _ in expected:
                i = by_tech.get(tech)
                rows.append({"report": report, "technique": tech, "found": i is not None,
                             "ready": bool(i and i["status"] == "ready"),
                             "fires_on_report_line": bool(i and i["fires_on_report_line"]),
                             "verdict_v2": i["verdict_v2"] if i else "", "context": i["context"] if i else ""})
            for tech, i in by_tech.items():
                if tech not in exp_ids:
                    rows.append({"report": report, "technique": tech, "found": True, "unexpected": True,
                                 "ready": i["status"] == "ready", "fires_on_report_line": i["fires_on_report_line"],
                                 "verdict_v2": i["verdict_v2"], "context": i["context"]})
        exp = [r for r in rows if not r.get("unexpected")]
        out[key_name] = {"rows": rows, "rq2": rq2_counts(items_all),
                         "expected": len(exp), "found": sum(r["found"] for r in exp),
                         "ready": sum(r["ready"] for r in exp),
                         "fires_on_report_line": sum(r["fires_on_report_line"] for r in exp),
                         "unexpected": sum(1 for r in rows if r.get("unexpected"))}
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="fake:reference")
    ap.add_argument("--prompt", default="v4", choices=("v3a", "v3b", "v4"))
    ap.add_argument("--url", default=os.environ.get("ATIDEP_OLLAMA_URL", "http://localhost:11434"))
    ap.add_argument("--out", default=os.path.join(REPO, "results", "pipeline_eval"))
    args = ap.parse_args(argv)
    model = get_model(args.model, args.url)
    if not model.available():
        print(f"Model {args.model} is not available at {args.url}. Nothing was run.")
        return 2
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    folder = os.path.join(args.out, f"{stamp}_{args.model.replace(':', '_')}_{args.prompt}")
    os.makedirs(folder, exist_ok=True)
    library = RuleLibrary(os.path.join(folder, "library.db"))
    try:
        res = evaluate(model, args.prompt, library)
    finally:
        library.close()
    lines = ["# Pipeline evaluation on the report answer keys", "",
             f"Date {stamp}. Model {model.name}, prompt {args.prompt}, gate v2. The answer keys were written by the "
             "team (data/report_answer_key*/answers.json); the held-out key was also used once to fix extractor "
             "bugs (docs/FYP2_PROGRESS.md), so it is not a clean test of extraction.", "",
             "| Key | Expected techniques | Found | Rule ready (gate v2 PASS) | Rule fires on report line | "
             "Unexpected techniques | Rules readable | Would ship with no gate but fail gate v2 |",
             "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for k, r in res.items():
        lines.append(f"| {k} | {r['expected']} | {r['found']} | {r['ready']} | {r['fires_on_report_line']} | "
                     f"{r['unexpected']} | {r['rq2']['syntax_ok']} | {r['rq2']['broken_shipped_without_gate']} |")
    json.dump({"model": model.name, "prompt": args.prompt, "date": stamp, "keys": res},
              open(os.path.join(folder, "pipeline_eval.json"), "w", encoding="utf-8"), indent=2)
    open(os.path.join(folder, "pipeline_eval.md"), "w", encoding="utf-8").write("\n".join(lines) + "\n")
    print("\n".join(lines))
    print(f"RUN_FOLDER {folder}")
    return res


if __name__ == "__main__":
    r = main()
    raise SystemExit(r if isinstance(r, int) else 0)
