"""
Benign false-positive test: run saved Sigma rules on real benign Windows process starts.

Plan (frozen before the run): data/benign_fp/PLAN.md. Events: Sysmon event id 1 from
NextronSystems/evtx-baseline (win10-client, win11-client-2023), made by
tools/convert_evtx_baseline.py; the file must have the SHA-256 written in data/benign_fp/events.json.

Rules: rules_final of the five Set 3 runs (verdicts recomputed with llm/scoring.py score_rule, the
code behind the Set 3 numbers) and the SigmaHQ process_creation reference rules. No model is run.

Each rule becomes SQL with validator/runner.py rule_to_sql and runs on one SQLite table "logs"
holding every event (main count: SQLite default comparisons as in the gate's table; second count:
COLLATE NOCASE). Output: results/benign_fp/<run>/results.json, rules.csv, summary.md.

Usage: python tools/eval_benign_fp.py --out results/benign_fp/run1
       python tools/eval_benign_fp.py --out results/benign_fp/run2 --set 1 \
           --runs 20261111_1403_set1_v3a 20261111_1413_set1_v3b      (plan: data/benign_fp/PLAN_run2.md)
"""
import argparse
import csv
import hashlib
import json
import math
import os
import sqlite3
import statistics
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
for sub in ("", "validator", "generator", "llm"):
    p = str(REPO / sub) if sub else str(REPO)
    if p not in sys.path:
        sys.path.insert(0, p)

from runner import rule_to_sql  # noqa: E402
from event_match import _regexp  # noqa: E402

EVENTS = REPO / "data" / "external" / "evtx_baseline" / "process_creation.jsonl"
INFO = REPO / "data" / "benign_fp" / "events.json"
MODEL_RUNS = ["20261111_1449_set3_v1", "20261111_1500_set3_v3b", "20261111_1507_set3_v3a",
              "20261111_1512_set3_v3a", "20261111_1518_set3_v3b"]
REFERENCE_DIRS = ["sigmahq_rules", "sigmahq_rules_set2", "sigmahq_rules_set3", "sigmahq_rules_set4"]
REJECTED = ("MISSED_SHOWN", "NOISY", "TOO_NARROW")
EXAMPLES = 5


# ---------- events ----------

def load_events(path=EVENTS, info=INFO, check=True):
    data = Path(path).read_bytes()
    if check:
        want = json.loads(Path(info).read_text(encoding="utf-8"))["sha256"]
        got = hashlib.sha256(data).hexdigest()
        if got != want:
            raise ValueError(f"{path}: SHA-256 {got} is not the frozen {want}")
    return [json.loads(line) for line in data.decode("utf-8").splitlines() if line.strip()]


def build_table(events, nocase):
    cols = sorted({k for e in events for k in e})
    con = sqlite3.connect(":memory:")
    con.create_function("REGEXP", 2, _regexp, deterministic=True)
    coll = " COLLATE NOCASE" if nocase else ""
    con.execute("CREATE TABLE logs (" + ", ".join(f'"{c}" TEXT{coll}' for c in cols) + ")")
    con.executemany("INSERT INTO logs VALUES (" + ",".join("?" * len(cols)) + ")",
                    [["" if e.get(c) is None else str(e.get(c, "")) for c in cols] for e in events])
    con.row_factory = sqlite3.Row
    return con


# ---------- rules ----------

def is_process_creation(rule_text):
    try:
        doc = yaml.safe_load(rule_text) or {}
    except yaml.YAMLError:
        return False
    ls = doc.get("logsource") if isinstance(doc, dict) else None
    if not isinstance(ls, dict):
        return False
    return str(ls.get("product", "")).lower() == "windows" and str(ls.get("category", "")).lower() == "process_creation"


def run_rule(rule_text, tables):
    """{"status": ok | syntax_error | not_process_creation | cannot_run, ...} for one rule.
    tables: {"main": con, "nocase": con}."""
    try:
        sql = rule_to_sql(rule_text)
    except Exception as e:
        return {"status": "syntax_error", "error": str(e)[:150]}
    if not is_process_creation(rule_text):
        return {"status": "not_process_creation"}
    out = {"status": "ok"}
    for name, con in tables.items():
        try:
            rows = con.execute(sql).fetchall()
        except sqlite3.Error as e:
            return {"status": "cannot_run", "error": str(e)[:150]}
        pairs = {}
        for r in rows:
            key = (r["Image"], r["CommandLine"])
            pairs[key] = pairs.get(key, 0) + 1
        top = sorted(pairs.items(), key=lambda kv: (-kv[1], kv[0]))[:EXAMPLES]
        out[name] = {"events": len(rows), "distinct": len(pairs),
                     "hosts": sorted({r["host"] for r in rows}),
                     "examples": [{"image": k[0], "command_line": k[1][:300], "count": v} for k, v in top]}
    return out


def model_rules(runs=MODEL_RUNS, base=REPO / "results" / "runs", set_id=3):
    """[(run, model, prompt, technique, repeat, path)] for the rules_final files of each run."""
    out = []
    for run in runs:
        folder = Path(base) / run
        settings = json.loads((folder / "settings.json").read_text(encoding="utf-8"))
        if int(settings["set"]) != set_id:
            raise ValueError(f"{run} is not a Set {set_id} run")
        for model in settings["models"]:
            mdir = folder / "rules_final" / model.replace(":", "_").replace("/", "_")
            for f in sorted(mdir.glob("*.yml")):
                tech, _, rep = f.stem.partition("_repeat")
                out.append((run, model, settings["prompt"], tech, int(rep or 1), f))
    return out


def reference_rules(dirs=REFERENCE_DIRS, base=REPO / "data"):
    """[(name, text)] for SigmaHQ process_creation rules, one copy per rule id."""
    seen, out = set(), []
    for d in dirs:
        for f in sorted((Path(base) / d).glob("*.yml")):
            text = f.read_text(encoding="utf-8")
            if not is_process_creation(text):
                continue
            rid = (yaml.safe_load(text) or {}).get("id") or f.name
            if rid in seen:
                continue
            seen.add(rid)
            out.append((f"{d}/{f.name}", text))
    return out


def program(image):
    return str(image).lower().replace("/", "\\").rsplit("\\", 1)[-1]


def exposure(events, tech_images, model_rows, count="main"):
    """Per technique: baseline events whose program (file name of Image) is the one in the gate's
    shown event, and how many of the technique's runnable rules fire."""
    progs = {}
    for e in events:
        progs[program(e.get("Image", ""))] = progs.get(program(e.get("Image", "")), 0) + 1
    out = {}
    for tech, image in sorted(tech_images.items()):
        rows = [r for r in model_rows if r["technique"] == tech and r["status"] == "ok"]
        out[tech] = {"program": program(image), "baseline_events": progs.get(program(image), 0),
                     "rules": len(rows), "fire": sum(r[count]["events"] > 0 for r in rows),
                     "pass_rules": sum(r["verdict"] == "PASS" for r in rows),
                     "pass_fire": sum(r["verdict"] == "PASS" and r[count]["events"] > 0 for r in rows)}
    return out


def shown_images(set_id):
    """{technique: Image of the gate's shown event} for Set 1 or Set 3."""
    if set_id == 1:
        from generate import make_pair, TECHNIQUES
        return {t: make_pair(t)[0]["Image"] for t in TECHNIQUES}
    if set_id == 3:
        from techniques_set3 import make_triple3, TECHNIQUES3
        return {t: make_triple3(t)[0]["Image"] for t in TECHNIQUES3}
    raise ValueError(set_id)


# ---------- statistics ----------

def wilson(k, n, z=1.959964):
    if n == 0:
        return [None, None]
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]


def fisher_two_sided(a, b, c, d):
    """Two-sided Fisher exact p for [[a, b], [c, d]] (sum of tables no more likely than this one)."""
    r1, c1, n = a + b, a + c, a + b + c + d

    def prob(x):
        return math.comb(c1, x) * math.comb(n - c1, r1 - x) / math.comb(n, r1)

    p0 = prob(a)
    lo, hi = max(0, r1 + c1 - n), min(r1, c1)
    return min(1.0, sum(prob(x) for x in range(lo, hi + 1) if prob(x) <= p0 * (1 + 1e-9)))


def group(rows, count="main"):
    ran = [r for r in rows if r["status"] == "ok"]
    fire = [r for r in ran if r[count]["events"] > 0]
    ev = [r[count]["events"] for r in ran]
    return {"rules": len(rows), "ran": len(ran), "fires": len(fire),
            "share": round(len(fire) / len(ran), 4) if ran else None,
            "wilson95": wilson(len(fire), len(ran)),
            "median_events": statistics.median(ev) if ev else None, "max_events": max(ev) if ev else None,
            "not_process_creation": sum(r["status"] == "not_process_creation" for r in rows),
            "syntax_error": sum(r["status"] == "syntax_error" for r in rows),
            "cannot_run": sum(r["status"] == "cannot_run" for r in rows)}


def compare(rows_a, rows_b, count="main"):
    """2x2 fires / quiet for two rule groups, with Fisher p."""
    ga, gb = group(rows_a, count), group(rows_b, count)
    a, b = ga["fires"], ga["ran"] - ga["fires"]
    c, d = gb["fires"], gb["ran"] - gb["fires"]
    return {"a": ga, "b": gb, "table": [[a, b], [c, d]],
            "fisher_p": round(fisher_two_sided(a, b, c, d), 4) if ga["ran"] and gb["ran"] else None}


# ---------- run ----------

def evaluate(events, models, refs, verdict_fn, log=print):
    tables = {"main": build_table(events, nocase=False), "nocase": build_table(events, nocase=True)}
    mrows = []
    for run, model, prompt, tech, rep, path in models:
        text = Path(path).read_text(encoding="utf-8")
        try:
            verdict = verdict_fn(tech, text)
        except Exception as e:  # the gate could not score it; keep it visible
            verdict = f"GATE_ERROR: {str(e)[:60]}"
        row = {"run": run, "model": model, "prompt": prompt, "technique": tech, "repeat": rep,
               "file": str(Path(path).relative_to(REPO)) if Path(path).is_relative_to(REPO) else str(path),
               "verdict": verdict}
        row.update(run_rule(text, tables))
        mrows.append(row)
    rrows = []
    for name, text in refs:
        row = {"file": name}
        row.update(run_rule(text, tables))
        rrows.append(row)
    log(f"model rules {len(mrows)}, reference rules {len(rrows)}, events {len(events)}")
    res = {"events": len(events), "model_rules": mrows, "reference_rules": rrows, "groups": {}}
    for count in ("main", "nocase"):
        pas = [r for r in mrows if r["verdict"] == "PASS"]
        rej = [r for r in mrows if r["verdict"] in REJECTED]
        noisy = [r for r in mrows if r["verdict"] == "NOISY"]
        other = [r for r in mrows if r["verdict"] != "NOISY"]
        g = {"all_model": group(mrows, count), "pass": group(pas, count), "rejected": group(rej, count),
             "q2_pass_vs_rejected": compare(pas, rej, count), "q3_noisy_vs_other": compare(noisy, other, count),
             "reference": group(rrows, count), "per_run": {}}
        for run in sorted({r["run"] for r in mrows}):
            for model in sorted({r["model"] for r in mrows if r["run"] == run}):
                sel = [r for r in mrows if r["run"] == run and r["model"] == model]
                key = f"{run} {model} {sel[0]['prompt']}"
                g["per_run"][key] = {"all": group(sel, count),
                                     "pass": group([r for r in sel if r["verdict"] == "PASS"], count)}
        res["groups"][count] = g
    return res


def write(res, out):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=False)
    (out / "results.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
    with open(out / "rules.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["group", "file", "run", "model", "prompt", "technique", "repeat", "verdict", "status",
                    "events_main", "distinct_main", "events_nocase", "distinct_nocase", "top_command_line"])
        for kind, rows in (("model", res["model_rules"]), ("reference", res["reference_rules"])):
            for r in rows:
                m, n = r.get("main") or {}, r.get("nocase") or {}
                top = (m.get("examples") or n.get("examples") or [{}])[0].get("command_line", "")
                w.writerow([kind, r["file"], r.get("run", ""), r.get("model", ""), r.get("prompt", ""),
                            r.get("technique", ""), r.get("repeat", ""), r.get("verdict", ""), r["status"],
                            m.get("events", ""), m.get("distinct", ""), n.get("events", ""), n.get("distinct", ""), top])
    (out / "summary.md").write_text(summary_md(res), encoding="utf-8")


def _g(g):
    lo, hi = g["wilson95"]
    ci = f"{lo:.3f} to {hi:.3f}" if lo is not None else "-"
    share = f"{g['share']:.3f}" if g["share"] is not None else "-"
    return f"{g['ran']} | {g['fires']} | {share} | {ci} | {g['median_events']} | {g['max_events']}"


def summary_md(res):
    L = ["# Benign false-positive test (evtx-baseline)", "",
         "Plan: data/benign_fp/PLAN.md (frozen before the run). "
         f"Events: {res['events']} Sysmon process starts (win10-client, win11-client-2023), all treated as benign.", ""]
    for count, title in (("main", "Main count (comparisons as in the gate)"), ("nocase", "Second count (COLLATE NOCASE)")):
        g = res["groups"][count]
        L += [f"## {title}", "",
              "| Group | Rules run | Fire on baseline | Share | Wilson 95% | Median events | Max events |",
              "|---|---|---|---|---|---|---|"]
        for name, key in (("Model rules, all", "all_model"), ("Model rules, gate PASS", "pass"),
                          ("Model rules, gate rejected (not syntax)", "rejected"),
                          ("SigmaHQ reference (tuned on this data)", "reference")):
            L.append(f"| {name} | {_g(g[key])} |")
        q2, q3 = g["q2_pass_vs_rejected"], g["q3_noisy_vs_other"]
        L += ["", f"Q2 PASS vs rejected: table {q2['table']} (fires, quiet), Fisher p = {q2['fisher_p']}",
              f"Q3 NOISY vs other model rules: table {q3['table']}, Fisher p = {q3['fisher_p']}", "",
              "| Run | Model | Prompt | All: run / fire | PASS: run / fire |", "|---|---|---|---|---|"]
        for key, v in g["per_run"].items():
            run, model, prompt = key.split(" ")
            L.append(f"| {run} | {model} | {prompt} | {v['all']['ran']} / {v['all']['fires']} | "
                     f"{v['pass']['ran']} / {v['pass']['fires']} |")
        am = g["all_model"]
        L += ["", f"Model rules not run: {am['not_process_creation']} not process_creation, "
              f"{am['syntax_error']} syntax error, {am['cannot_run']} cannot run.", ""]
    if res.get("exposure"):
        L += ["## Exposure: does the technique's program run in the baseline? (main count)", "",
              "| Technique | Program | Baseline events | Rules run | Fire | PASS rules | PASS fire |",
              "|---|---|---|---|---|---|---|"]
        for t, v in res["exposure"].items():
            L.append(f"| {t} | {v['program']} | {v['baseline_events']} | {v['rules']} | {v['fire']} | "
                     f"{v['pass_rules']} | {v['pass_fire']} |")
        ex = [v for v in res["exposure"].values() if v["baseline_events"]]
        L += ["", f"Techniques whose program runs in the baseline: {len(ex)} of {len(res['exposure'])}; "
              f"their gate-PASS rules: {sum(v['pass_rules'] for v in ex)}, of which fire: "
              f"{sum(v['pass_fire'] for v in ex)}.", ""]
    L += ["## Gate-PASS model rules that fire (main count)", ""]
    for r in res["model_rules"]:
        if r["verdict"] == "PASS" and r["status"] == "ok" and r["main"]["events"]:
            ex = r["main"]["examples"][0]
            L.append(f"- {r['technique']} {r['model']} {r['prompt']} repeat {r['repeat']}: "
                     f"{r['main']['events']} events, {r['main']['distinct']} distinct; top: "
                     f"`{ex['command_line'][:160]}` ({ex['count']})")
    L += ["", "## Reference rules that fire (main count)", ""]
    for r in res["reference_rules"]:
        if r["status"] == "ok" and r["main"]["events"]:
            ex = r["main"]["examples"][0]
            L.append(f"- {r['file']}: {r['main']['events']} events; top: `{ex['command_line'][:160]}`")
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--set", type=int, default=3, choices=[1, 3])
    ap.add_argument("--runs", nargs="+", default=MODEL_RUNS)
    args = ap.parse_args(argv)
    from scoring import score_rule
    events = load_events()
    res = evaluate(events, model_rules(args.runs, set_id=args.set), reference_rules(),
                   lambda t, x: score_rule(args.set, t, x).verdict)
    res["set"], res["runs"] = args.set, args.runs
    res["exposure"] = exposure(events, shown_images(args.set), res["model_rules"])
    write(res, args.out)
    for count in ("main", "nocase"):
        g = res["groups"][count]
        print(count, "all", g["all_model"]["ran"], g["all_model"]["fires"], "| pass", g["pass"]["ran"], g["pass"]["fires"],
              "| rejected", g["rejected"]["ran"], g["rejected"]["fires"], "| reference", g["reference"]["ran"],
              g["reference"]["fires"], "| q2 p", g["q2_pass_vs_rejected"]["fisher_p"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
