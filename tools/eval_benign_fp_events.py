"""
Benign false-positive test, run 3: registry, file and network rules on real benign Sysmon events.

Plan (frozen before the run): data/benign_fp/PLAN_run3.md. Events: Sysmon ids 3, 11, 12, 13, 14
from NextronSystems/evtx-baseline (win10-client, win11-client-2023), made by
tools/convert_evtx_baseline_events.py; each file must have the SHA-256 in data/benign_fp/events_e.json.
Process starts (id 1) come from the run 1 file, in case a model rule names process_creation.

Each rule runs on the events its logsource category names (as a SIEM would route it):
  process_creation -> id 1        network_connection -> id 3       file_event -> id 11
  registry_add -> id 12 CreateKey registry_delete -> id 12 DeleteKey / DeleteValue
  registry_set -> id 13           registry_rename -> id 14         registry_event -> ids 12, 13, 14
A rule with another category (or none) is "category not covered" and left out of the rates.

Model rules: rules_final of the four 2026-11-26 event-type runs; verdicts computed again with
llm/scoring.py score_rule(<set>, technique, rule), the code behind those runs. Reference rules:
data/sigmahq_rules_events (the E1 SigmaHQ rules). No model is run.

Usage: python tools/eval_benign_fp_events.py --out results/benign_fp/run3
"""
import argparse
import csv
import hashlib
import json
import sqlite3
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
for sub in ("", "validator", "generator", "llm"):
    p = str(REPO / sub) if sub else str(REPO)
    if p not in sys.path:
        sys.path.insert(0, p)

from runner import rule_to_sql  # noqa: E402
from tools import eval_benign_fp as B  # noqa: E402

BASE = REPO / "data" / "external" / "evtx_baseline"
INFO = REPO / "data" / "benign_fp" / "events_e.json"
RUNS = ["20261126_1153_registry_v1", "20261126_1159_registry_registry_v2",
        "20261126_1206_file_file_v1", "20261126_1208_network_network_v1"]
REFERENCE_DIR = REPO / "data" / "sigmahq_rules_events"
CATEGORIES = {
    "process_creation": ("process", lambda e: True),
    "network_connection": ("network", lambda e: e["EventID"] == 3),
    "file_event": ("file", lambda e: e["EventID"] == 11),
    "registry_add": ("registry", lambda e: e["EventID"] == 12 and e.get("EventType") == "CreateKey"),
    "registry_delete": ("registry", lambda e: e["EventID"] == 12 and e.get("EventType") in ("DeleteKey", "DeleteValue")),
    "registry_set": ("registry", lambda e: e["EventID"] == 13),
    "registry_rename": ("registry", lambda e: e["EventID"] == 14),
    "registry_event": ("registry", lambda e: e["EventID"] in (12, 13, 14)),
}
# what to show as the "target" of a matched event, per file
TARGET = {"process": "CommandLine", "registry": "TargetObject", "file": "TargetFilename",
          "network": "DestinationHostname"}


def load_kind(kind, info=INFO, base=BASE, check=True):
    """Events of one kind (registry, file, network) with the frozen hash checked; process = run 1 file."""
    if kind == "process":
        evs = B.load_events()
        for e in evs:
            e.setdefault("EventID", 1)
        return evs
    meta = json.loads(Path(info).read_text(encoding="utf-8"))["files"][kind]
    data = (Path(base) / f"{kind}.jsonl").read_bytes()
    if check and hashlib.sha256(data).hexdigest() != meta["sha256"]:
        raise ValueError(f"{kind}.jsonl does not have the frozen SHA-256")
    return [json.loads(x) for x in data.decode("utf-8").splitlines() if x.strip()]


def category(rule_text):
    try:
        doc = yaml.safe_load(rule_text) or {}
    except yaml.YAMLError:
        return None
    ls = doc.get("logsource") if isinstance(doc, dict) else None
    if not isinstance(ls, dict) or str(ls.get("product", "")).lower() != "windows":
        return None
    cat = str(ls.get("category", "")).lower()
    return cat if cat in CATEGORIES else None


class Tables:
    """One SQLite table per (category, count), built on first use."""

    def __init__(self, events_by_kind):
        self.events, self.cache = events_by_kind, {}

    def get(self, cat, count):
        key = (cat, count)
        if key not in self.cache:
            kind, keep = CATEGORIES[cat]
            evs = [e for e in self.events[kind] if keep(e)]
            if evs:
                con = B.build_table(evs, nocase=(count == "nocase"))
            else:  # no events of this category: same columns, no rows, so rules still run
                cols = {k for e in self.events[kind] for k in e} or {"Image", "host"}
                con = B.build_table([{c: "" for c in cols}], nocase=(count == "nocase"))
                con.execute("DELETE FROM logs")
            self.cache[key] = (con, kind, len(evs))
        return self.cache[key]

    def count(self, cat):
        kind, keep = CATEGORIES[cat]
        return sum(1 for e in self.events[kind] if keep(e))


def run_rule(rule_text, tables):
    try:
        sql = rule_to_sql(rule_text)
    except Exception as e:
        return {"status": "syntax_error", "error": str(e)[:150]}
    cat = category(rule_text)
    if cat is None:
        return {"status": "category_not_covered"}
    out = {"status": "ok", "category": cat}
    for count in ("main", "nocase"):
        con, kind, n_events = tables.get(cat, count)
        try:
            rows = con.execute(sql).fetchall()
        except sqlite3.Error as e:
            return {"status": "cannot_run", "category": cat, "error": str(e)[:150]}
        field = TARGET[kind]
        pairs = {}
        for r in rows:
            k = (r["Image"], r[field] if field in r.keys() else "")
            pairs[k] = pairs.get(k, 0) + 1
        top = sorted(pairs.items(), key=lambda kv: (-kv[1], kv[0]))[:B.EXAMPLES]
        out["events_in_category"] = n_events
        out[count] = {"events": len(rows), "distinct": len(pairs),
                      "examples": [{"image": k[0], "target": str(k[1])[:300], "count": v} for k, v in top]}
    return out


def model_rules(runs=RUNS, base=REPO / "results" / "runs"):
    """[(run, set, model, prompt, technique, path)]."""
    out = []
    for run in runs:
        folder = Path(base) / run
        s = json.loads((folder / "settings.json").read_text(encoding="utf-8"))
        if s["set"] not in ("registry", "file", "network"):
            raise ValueError(f"{run} is not an event-type run")
        for model in s["models"]:
            mdir = folder / "rules_final" / model.replace(":", "_").replace("/", "_")
            for f in sorted(mdir.glob("*.yml")):
                out.append((run, s["set"], model, s["prompt"], f.stem, f))
    return out


def reference_rules(folder=REFERENCE_DIR):
    return [(f"{folder.name}/{f.name}", f.read_text(encoding="utf-8")) for f in sorted(folder.glob("*.yml"))]


def evaluate(tables, models, refs, verdict_fn):
    mrows = []
    for run, set_id, model, prompt, tech, path in models:
        text = Path(path).read_text(encoding="utf-8")
        try:
            verdict = verdict_fn(set_id, tech, text)
        except Exception as e:
            verdict = f"GATE_ERROR: {str(e)[:60]}"
        row = {"run": run, "set": set_id, "model": model, "prompt": prompt, "technique": tech,
               "file": str(Path(path).relative_to(REPO)) if Path(path).is_relative_to(REPO) else str(path),
               "verdict": verdict}
        row.update(run_rule(text, tables))
        mrows.append(row)
    rrows = []
    for name, text in refs:
        row = {"file": name}
        row.update(run_rule(text, tables))
        rrows.append(row)
    res = {"model_rules": mrows, "reference_rules": rrows, "groups": {}}
    for count in ("main", "nocase"):
        pas = [r for r in mrows if r["verdict"] == "PASS"]
        rej = [r for r in mrows if r["verdict"] in B.REJECTED]
        noisy = [r for r in mrows if r["verdict"] == "NOISY"]
        other = [r for r in mrows if r["verdict"] != "NOISY"]
        g = {"all_model": B.group(mrows, count), "pass": B.group(pas, count), "rejected": B.group(rej, count),
             "q2_pass_vs_rejected": B.compare(pas, rej, count), "q3_noisy_vs_other": B.compare(noisy, other, count),
             "reference": B.group(rrows, count), "per_set": {}, "per_run": {}}
        for set_id in ("registry", "file", "network"):
            sel = [r for r in mrows if r["set"] == set_id]
            g["per_set"][set_id] = {"all": B.group(sel, count),
                                    "pass": B.group([r for r in sel if r["verdict"] == "PASS"], count),
                                    "rejected": B.group([r for r in sel if r["verdict"] in B.REJECTED], count)}
        for run in sorted({r["run"] for r in mrows}):
            for model in sorted({r["model"] for r in mrows if r["run"] == run}):
                sel = [r for r in mrows if r["run"] == run and r["model"] == model]
                g["per_run"][f"{run} {model} {sel[0]['prompt']}"] = {
                    "all": B.group(sel, count), "pass": B.group([r for r in sel if r["verdict"] == "PASS"], count)}
        res["groups"][count] = g
    return res


def _row(name, g):
    lo, hi = g["wilson95"]
    ci = f"{lo:.3f} to {hi:.3f}" if lo is not None else "-"
    share = f"{g['share']:.3f}" if g["share"] is not None else "-"
    return f"| {name} | {g['ran']} | {g['fires']} | {share} | {ci} | {g['median_events']} | {g['max_events']} |"


def summary_md(res):
    L = ["# Benign false-positive test, run 3 (registry, file, network)", "",
         "Plan: data/benign_fp/PLAN_run3.md (frozen before the run). Events per category: "
         + ", ".join(f"{k} {v}" for k, v in res["events_per_category"].items()) + ".", ""]
    for count, title in (("main", "Main count (comparisons as in the gate)"), ("nocase", "Second count (COLLATE NOCASE)")):
        g = res["groups"][count]
        L += [f"## {title}", "", "| Group | Rules run | Fire on baseline | Share | Wilson 95% | Median events | Max events |",
              "|---|---|---|---|---|---|---|",
              _row("Model rules, all", g["all_model"]), _row("Model rules, gate PASS", g["pass"]),
              _row("Model rules, gate rejected (not syntax)", g["rejected"]),
              _row("SigmaHQ reference (tuned on this data)", g["reference"])]
        for set_id, v in g["per_set"].items():
            L += [_row(f"{set_id}: all", v["all"]), _row(f"{set_id}: PASS", v["pass"]),
                  _row(f"{set_id}: rejected", v["rejected"])]
        q2, q3 = g["q2_pass_vs_rejected"], g["q3_noisy_vs_other"]
        am = g["all_model"]
        L += ["", f"Q2 PASS vs rejected: table {q2['table']} (fires, quiet), Fisher p = {q2['fisher_p']}",
              f"Q3 NOISY vs other model rules: table {q3['table']}, Fisher p = {q3['fisher_p']}", "",
              f"Model rules not run: {sum(r['status'] == 'category_not_covered' for r in res['model_rules'])} "
              f"category not covered, {am['syntax_error']} syntax error, {am['cannot_run']} cannot run.", "",
              "| Run | Model | Prompt | All: run / fire | PASS: run / fire |", "|---|---|---|---|---|"]
        for key, v in g["per_run"].items():
            run, model, prompt = key.split(" ")
            L.append(f"| {run} | {model} | {prompt} | {v['all']['ran']} / {v['all']['fires']} | "
                     f"{v['pass']['ran']} / {v['pass']['fires']} |")
        L.append("")
    for title, rows in (("Model rules that fire (main count)", res["model_rules"]),
                        ("Reference rules that fire (main count)", res["reference_rules"])):
        L += [f"## {title}", ""]
        for r in rows:
            if r["status"] == "ok" and r["main"]["events"]:
                ex = r["main"]["examples"][0]
                who = f"{r['technique']} {r['model']} {r['prompt']} [{r['verdict']}]" if "verdict" in r else r["file"]
                L.append(f"- {who} ({r['category']}): {r['main']['events']} of {r['events_in_category']} events, "
                         f"{r['main']['distinct']} distinct; top: `{ex['image']}` -> `{ex['target'][:150]}` ({ex['count']})")
        L.append("")
    return "\n".join(L) + "\n"


def write(res, out):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=False)
    (out / "results.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
    with open(out / "rules.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["group", "file", "run", "set", "model", "prompt", "technique", "verdict", "status", "category",
                     "events_main", "distinct_main", "events_nocase", "top_image", "top_target"])
        for kind, rows in (("model", res["model_rules"]), ("reference", res["reference_rules"])):
            for r in rows:
                m, n = r.get("main") or {}, r.get("nocase") or {}
                ex = (m.get("examples") or [{}])[0]
                w.writerow([kind, r["file"], r.get("run", ""), r.get("set", ""), r.get("model", ""), r.get("prompt", ""),
                            r.get("technique", ""), r.get("verdict", ""), r["status"], r.get("category", ""),
                            m.get("events", ""), m.get("distinct", ""), n.get("events", ""),
                            ex.get("image", ""), ex.get("target", "")])
    (out / "summary.md").write_text(summary_md(res), encoding="utf-8")


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    from scoring import score_rule
    events = {k: load_kind(k) for k in ("process", "registry", "file", "network")}
    tables = Tables(events)
    res = evaluate(tables, model_rules(), reference_rules(), lambda s, t, x: score_rule(s, t, x).verdict)
    res["events_per_category"] = {c: tables.count(c) for c in CATEGORIES}
    write(res, args.out)
    for count in ("main", "nocase"):
        g = res["groups"][count]
        print(count, "all", g["all_model"]["ran"], g["all_model"]["fires"], "| pass", g["pass"]["ran"], g["pass"]["fires"],
              "| rejected", g["rejected"]["ran"], g["rejected"]["fires"], "| reference", g["reference"]["ran"],
              g["reference"]["fires"], "| q2 p", g["q2_pass_vs_rejected"]["fisher_p"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
