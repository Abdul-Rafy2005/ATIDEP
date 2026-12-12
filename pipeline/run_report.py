"""
FYP-II end-to-end pipeline (proposal Modules 1, 2, 3 and 7 joined up).

  threat report (text, HTML or PDF)
    -> reports/report_parser.extract_all: techniques and command lines
    -> the model writes a Sigma rule for each (prompt v3b or v4, one repair try on a syntax error)
    -> gate v2 tests it on our synthetic logs; it is also run on the report's own command line
    -> the rule library stores it: ready (gate v2 PASS) or quarantined (anything else)

Only techniques with synthetic logs (Sets 1 to 3) can be tested, so only those are used.
Set 4 stays out of the pipeline until after its final run.
When a report names a technique id but gives no command line, the shown line from our
synthetic template is used as context, and the result says so (context = template).

RQ2 numbers for every run: how many rules would reach production with no gate (every rule
pySigma can read) and how many of those the gate stops.

Usage:
  python -m pipeline.run_report REPORT [REPORT ...] --model fake:reference
  python -m pipeline.run_report REPORT --model qwen2.5-coder:14b --prompt v4
Output: results/pipeline_runs/<date>_<time>/ with result.json and summary.md.
With a fake model the rule library is kept in the run folder, so test runs never touch
data/rule_library.db. Use --library to choose another file.
"""
import argparse
import datetime
import json
import os
import sys
import time

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for sub in ("", "llm", "validator", "generator"):
    p = os.path.join(REPO, sub)
    if p not in sys.path:
        sys.path.insert(0, p)

from compare_models import extract_yaml  # noqa: E402
from run_experiment import build_repair_prompt  # noqa: E402
from runner import rule_to_sql  # noqa: E402
from generate import build_event  # noqa: E402
from gate_v2 import matches_nocase  # noqa: E402
from prompts import v3a, v3b, v4  # noqa: E402
from reports.report_parser import extract_all  # noqa: E402
from reports import report_parser  # noqa: E402
from dashboard.pipeline_service import get_all_supported_techniques  # noqa: E402
from library.rule_library import RuleLibrary  # noqa: E402
from pipeline.models import get_model  # noqa: E402

PROMPTS = {"v3a": v3a, "v3b": v3b, "v4": v4}


def read_report(path):
    """Text of a report file. PDF needs reports/pdf_text.py (pypdf)."""
    if path.lower().endswith(".pdf"):
        from reports.pdf_text import pdf_to_text
        return pdf_to_text(path)
    return open(path, encoding="utf-8", errors="replace").read()


def _fires_on_report_line(rule_text, image, command):
    try:
        return matches_nocase(rule_to_sql(rule_text), build_event(image, command))
    except Exception:  # noqa: BLE001
        return False


def process_report(raw, model, prompt_version, library, report_name="report"):
    """Run one report through the pipeline. Returns a dict with one item per technique."""
    supported = get_all_supported_techniques()
    prompt_mod = PROMPTS[prompt_version]
    items = []
    for f in extract_all(raw, supported):
        tech = f["technique"]
        info = supported[tech]
        command, context = (f["command"], "report") if f["command"] else (info["malicious"], "template")
        prompt = prompt_mod.build_prompt(tech, {tech: {"image": info["image"], "malicious": command}},
                                         {tech: info["description"]})
        started = time.time()
        raw_answer = model.write(prompt, tech, command)
        rule = extract_yaml(raw_answer)
        repaired = False
        try:
            rule_to_sql(rule)
        except Exception as e:  # noqa: BLE001
            rule = extract_yaml(model.write(build_repair_prompt(prompt, rule, str(e)[:150]), tech, command,
                                            repair=True))
            repaired = True
        try:
            rule_to_sql(rule)
            syntax_ok = True
        except Exception:  # noqa: BLE001
            syntax_ok = False
        stored, created = library.add_rule(tech, rule if rule.strip() else "# empty answer\n", source="pipeline",
                                           model=model.name, prompt=prompt_version, origin=report_name,
                                           note=f"from {report_name}, context {context}")
        items.append({
            "technique": tech, "command": command, "context": context, "method": f["method"],
            "evidence": f["evidence"][:200], "rule": rule, "repaired": repaired, "syntax_ok": syntax_ok,
            "verdict_v2": stored["verdict"], "verdict_v1": stored["verdict_v1"], "status": stored["status"],
            "robust": bool(stored["robust"]), "evasions_caught": stored["evasions_caught"],
            "fires_on_report_line": _fires_on_report_line(rule, info["image"], command) if syntax_ok else False,
            "library_id": stored["id"], "library_version": stored["version"], "new_in_library": created,
            "seconds": round(time.time() - started, 2),
        })
    return {"report": report_name, "items": items}


def rq2_counts(items):
    """No gate: every rule pySigma reads would ship. With gate v2: only PASS ships."""
    shipped_no_gate = [i for i in items if i["syntax_ok"]]
    bad_no_gate = [i for i in shipped_no_gate if i["verdict_v2"] != "PASS"]
    return {"rules": len(items), "syntax_ok": len(shipped_no_gate), "ready": sum(i["status"] == "ready" for i in items),
            "would_ship_without_gate": len(shipped_no_gate), "broken_shipped_without_gate": len(bad_no_gate),
            "broken_stopped_by_gate": len(bad_no_gate),
            "broken_rate_without_gate": round(len(bad_no_gate) / len(shipped_no_gate), 3) if shipped_no_gate else None}


def write_outputs(folder, results, settings):
    os.makedirs(folder, exist_ok=True)
    items = [dict(i, report=r["report"]) for r in results for i in r["items"]]
    counts = rq2_counts(items)
    json.dump({"settings": settings, "rq2": counts, "reports": results},
              open(os.path.join(folder, "result.json"), "w", encoding="utf-8"), indent=2)
    lines = [f"# Pipeline run {settings['date']}", "",
             f"Model {settings['model']}, prompt {settings['prompt']}, gate v2, {len(results)} report(s).", "",
             "| Report | Technique | Context | Command | Gate v2 | Status | Fires on report line | Robust |",
             "|---|---|---|---|---|---|---|---|"]
    for i in items:
        lines.append(f"| {i['report']} | {i['technique']} | {i['context']} | `{i['command'][:60]}` | "
                     f"{i['verdict_v2']} | {i['status']} | {i['fires_on_report_line']} | {i['robust']} |")
    lines += ["", "RQ2 view (would these rules reach production?):", "",
              f"- Rules written: {counts['rules']}, readable by pySigma: {counts['syntax_ok']}",
              f"- With no gate, {counts['would_ship_without_gate']} would ship; "
              f"{counts['broken_shipped_without_gate']} of them fail gate v2 "
              f"(rate {counts['broken_rate_without_gate']}).",
              f"- With gate v2, {counts['ready']} are marked ready and the rest are quarantined."]
    open(os.path.join(folder, "summary.md"), "w", encoding="utf-8").write("\n".join(lines) + "\n")
    return counts, lines


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("reports", nargs="+")
    ap.add_argument("--model", default="fake:reference")
    ap.add_argument("--prompt", choices=sorted(PROMPTS), default="v4")
    ap.add_argument("--url", default=os.environ.get("ATIDEP_OLLAMA_URL", "http://localhost:11434"))
    ap.add_argument("--library")
    ap.add_argument("--out", default=os.path.join(REPO, "results", "pipeline_runs"))
    args = ap.parse_args(argv)
    model = get_model(args.model, args.url)
    if not model.available():
        print(f"Model {args.model} is not available at {args.url}. Nothing was run.")
        return 2
    folder = os.path.join(args.out, datetime.datetime.now().strftime("%Y%m%d_%H%M%S"))
    os.makedirs(folder, exist_ok=True)
    lib_path = args.library or (os.path.join(folder, "library.db") if args.model.startswith("fake:") else None)
    library = RuleLibrary(lib_path)
    settings = {"model": model.name, "prompt": args.prompt, "library": lib_path or "default",
                "date": datetime.datetime.now().isoformat(timespec="seconds"), "reports": args.reports}
    try:
        results = [process_report(read_report(p), model, args.prompt, library, os.path.basename(p))
                   for p in args.reports]
    finally:
        library.close()
    counts, lines = write_outputs(folder, results, settings)
    print("\n".join(lines))
    print(f"RUN_FOLDER {folder}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
