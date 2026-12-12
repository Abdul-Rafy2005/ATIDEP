"""
Turn a sandbox report into techniques and rules (FYP-II, proposal Module 5).

analyse(report, library) returns:
  library_hits     ready Sigma rules from the rule library that fire on the
                   report's process creation events (a measured match)
  command_findings techniques the report parser finds in the executed commands
  api_hints        techniques suggested by API calls (a fixed table below).
                   These are hints only: one API call does not prove a technique,
                   and the table has not been measured against labelled data.
  techniques       the union, with the source of each
  yara             a YARA rule for the network indicators and mutexes, or ''
  family           the LSTM family guess, if a trained model folder is given
  cape_family      the closest of the 10 Avast-CTU families (ml/cape_family_model.py), if that
                   model folder is given and the raw report has behavior.summary
  pipeline         if a rule model is given: the executed commands go through
                   the report-to-rules pipeline (pipeline/run_report.py), so the
                   model writes a Sigma rule per technique and gate v2 checks it

Usage:
  python -m sandbox.behaviour REPORT.json [--library DB] [--model-dir DIR] [--rule-model fake:reference|qwen2.5-coder:14b] [--prompt v4] [--out DIR]
"""
import argparse
import datetime
import ipaddress
import json
import os
import sys
from pathlib import Path

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for sub in ("", "validator", "generator"):
    p = os.path.join(REPO, sub)
    if p not in sys.path:
        sys.path.insert(0, p)

from runner import rule_to_sql  # noqa: E402
from gate_v2 import matches_nocase  # noqa: E402
from export.ioc_extract import extract_iocs  # noqa: E402
from export.yara_gen import _identifier, _yara_text  # noqa: E402
from reports.report_parser import extract_all  # noqa: E402
from sandbox.report_reader import read_sandbox_report, to_events  # noqa: E402

import yara_x  # noqa: E402

# (technique, name, all of these API groups must appear; each group is "any of")
API_HINTS = [
    ("T1055", "Process Injection",
     [{"writeprocessmemory", "ntwritevirtualmemory"},
      {"createremotethread", "createremotethreadex", "ntcreatethreadex", "queueuserapc", "ntqueueapcthread",
       "setthreadcontext", "ntsetcontextthread"}]),
    ("T1056.001", "Keylogging", [{"setwindowshookexa", "setwindowshookexw", "getasynckeystate"}]),
    ("T1622", "Debugger Evasion", [{"isdebuggerpresent", "checkremotedebuggerpresent"}]),
    ("T1105", "Ingress Tool Transfer", [{"urldownloadtofilea", "urldownloadtofilew"}]),
    ("T1057", "Process Discovery", [{"createtoolhelp32snapshot"}, {"process32firstw", "process32first",
                                                                  "process32nextw", "process32next"}]),
    ("T1082", "System Information Discovery", [{"getsysteminfo", "getnativesysteminfo"}]),
    ("T1083", "File and Directory Discovery", [{"findfirstfileexw", "findfirstfileexa", "findfirstfilew",
                                                 "findfirstfilea"}]),
    ("T1012", "Query Registry", [{"regqueryvalueexw", "regqueryvalueexa", "ntqueryvaluekey"}]),
    ("T1112", "Modify Registry", [{"regsetvalueexw", "regsetvalueexa", "ntsetvaluekey"}]),
]
RUN_KEY = "\\currentversion\\run"


def api_hints(report):
    """API-based technique hints. basis 'calls' when the report has API calls, else
    'resolved' (the program only looked the APIs up, which is weaker evidence)."""
    calls = set(report["api_calls"])
    basis = "calls"
    if not calls and report.get("resolved_apis"):
        calls, basis = set(report["resolved_apis"]), "resolved"
    out = []
    for tid, name, groups in API_HINTS:
        if all(calls & g for g in groups):
            out.append({"technique": tid, "name": name, "basis": basis,
                        "evidence": sorted(set().union(*[calls & g for g in groups]))})
    keys = [k for k in report["registry_written"] if RUN_KEY in k.lower()]
    if keys:
        out.append({"technique": "T1547.001", "name": "Registry Run Keys", "basis": "registry", "evidence": keys[:3]})
    return out


def library_hits(report, library):
    """Ready library rules that fire on any process creation event in the report."""
    events = to_events(report)
    hits = []
    for r in library.list_rules(status="ready"):
        try:
            sql = rule_to_sql(r["rule_text"])
        except Exception:
            continue
        fired = [e["CommandLine"] for e in events if matches_nocase(sql, e)]
        if fired:
            hits.append({"technique": r["technique"], "rule_id": r["id"], "title": r.get("title", ""),
                         "commands": fired})
    return hits


def _public_ip(v):
    try:
        ip = ipaddress.ip_address(v)
    except ValueError:
        return False
    return ip.is_global


def behaviour_yara(report, name):
    """YARA rule for domains, public IPs, URLs in commands, and mutex names. '' if there are none."""
    iocs = extract_iocs("\n".join(report["commands"]))
    values = []
    for v in iocs.get("urls", []) + report["domains"] + iocs.get("domains", []) + \
            [h for h in report["hosts"] + iocs.get("ipv4", []) if _public_ip(h)] + report["mutexes"]:
        if v and v not in values:
            values.append(v)
    if not values:
        return ""
    body = "\n".join(f'        $s{i + 1} = "{_yara_text(v)}" nocase ascii wide' for i, v in enumerate(values))
    text = (f"rule {_identifier(name)}\n{{\n    meta:\n        source = \"sandbox report\"\n"
            f"    strings:\n{body}\n    condition:\n        any of them\n}}\n")
    yara_x.compile(text)
    return text


def _raw_json(source):
    """Path or JSON text to a dict, the same way read_sandbox_report reads it."""
    s = str(source)
    if s.lower().endswith(".json") and Path(s).exists():
        s = Path(s).read_text(encoding="utf-8-sig")
    return json.loads(s.lstrip("﻿"))


def analyse(report, library=None, model_dir=None, name="sandbox_report", rule_model=None, prompt="v4",
            cape_model_dir=None, raw=None):
    """raw: the report as the sandbox wrote it (dict), needed for cape_family when report is
    already read."""
    if not isinstance(report, dict) or "processes" not in report:
        if raw is None:
            raw = report if isinstance(report, dict) else _raw_json(report)
        report = read_sandbox_report(raw)
    hits = library_hits(report, library) if library is not None else []
    cmd = extract_all("\n".join(report["commands"])) if report["commands"] else []
    hints = api_hints(report)
    techniques = {}
    for h in hits:
        techniques.setdefault(h["technique"], set()).add("library_rule")
    for f in cmd:
        techniques.setdefault(f["technique"], set()).add("command")
    for h in hints:
        techniques.setdefault(h["technique"], set()).add("api_hint")
    family = None
    if model_dir and report["api_calls"]:
        from ml.lstm_family import load_model, predict
        family = predict(load_model(model_dir), report["api_calls"])
    cape_family = None
    if cape_model_dir and isinstance(raw, dict):
        from ml import cape_family_model as cfm
        cape_family = cfm.predict(cfm.load_model(cape_model_dir), raw)
    pipeline = None
    if rule_model is not None and report["commands"] and library is not None:
        from pipeline.run_report import process_report
        pipeline = process_report("\n".join(report["commands"]), rule_model, prompt, library, f"sandbox:{name}")
    return {
        "name": name, "sandbox": report["sandbox"], "target": report["target"],
        "processes": len(report["processes"]), "api_calls": len(report["api_calls"]),
        "library_hits": hits,
        "command_findings": [{"technique": f["technique"], "command": f["command"]} for f in cmd],
        "api_hints": hints,
        "techniques": [{"technique": t, "sources": sorted(s)} for t, s in sorted(techniques.items())],
        "yara": behaviour_yara(report, name),
        "family": family,
        "cape_family": cape_family,
        "pipeline": pipeline,
    }


def write_summary(result, out_dir):
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "sandbox_result.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    lines = [f"# Sandbox report: {result['name']}", "",
             f"Sandbox: {result['sandbox']}. Processes: {result['processes']}. API calls: {result['api_calls']}.", ""]
    if result["family"]:
        f = result["family"]
        lines += [f"LSTM family guess: {f['family']} (score {f['score']:.2f}). This is a model guess, not a verdict.", ""]
    if result.get("cape_family"):
        c = result["cape_family"]
        lines += [f"Closest Avast-CTU family: {c['family']} (score {c['score']:.2f}, {c['known_tokens']} known "
                  "behaviour tokens). The model knows only 10 families, so this is a guess, not a verdict.", ""]
    lines += ["| Technique | Sources |", "|---|---|"]
    lines += [f"| {t['technique']} | {', '.join(t['sources'])} |" for t in result["techniques"]]
    lines += ["", "Sources: library_rule = a ready library rule fired on a process event; command = the report "
              "parser found it in a command; api_hint = API calls suggest it (not validated).", ""]
    if result.get("pipeline"):
        lines += ["## Rules written from the sandbox commands (gate v2)", "",
                  "| Technique | Gate v2 | Status | Fires on sandbox command |", "|---|---|---|---|"]
        lines += [f"| {i['technique']} | {i['verdict_v2']} | {i['status']} | {'yes' if i['fires_on_report_line'] else 'no'} |"
                  for i in result["pipeline"]["items"]]
        lines += [""]
    if result["yara"]:
        lines += ["## YARA (network indicators and mutexes)", "", "```", result["yara"].rstrip(), "```"]
    (out_dir / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("report")
    ap.add_argument("--library", default=None, help="rule library db (default: data/rule_library.db)")
    ap.add_argument("--model-dir", default=None, help="trained LSTM folder from ml/lstm_family.py")
    ap.add_argument("--cape-model-dir", default=None, help="saved model from ml/cape_family_model.py")
    ap.add_argument("--rule-model", default=None, help="write rules for the commands with this model")
    ap.add_argument("--prompt", default="v4", choices=["v3a", "v3b", "v4"])
    ap.add_argument("--out", default=os.path.join(REPO, "results", "sandbox_runs"))
    a = ap.parse_args(argv)
    from library.rule_library import RuleLibrary
    lib = RuleLibrary(a.library)
    name = Path(a.report).stem
    model = None
    if a.rule_model:
        from pipeline.models import get_model
        model = get_model(a.rule_model)
        if not model.available():
            print(f"Rule model {a.rule_model} is not available.")
            return 2
    result = analyse(a.report, lib, a.model_dir, name, model, a.prompt, a.cape_model_dir)
    out = Path(a.out) / f"{datetime.datetime.now():%Y%m%d_%H%M%S}_{name}"
    write_summary(result, out)
    print((out / "summary.md").read_text(encoding="utf-8"))
    print(f"Written to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
