"""
FYP-II lab run: prompt v4 against the frozen prompts, scored by the FYP-I strict gate and gate v2.

Two stages, each one command on the lab PC:
  python llm/run_v4.py dev
      Set 1 (development set). 4 configurations: qwen2.5-coder:14b with v3b (frozen) and v4,
      qwen2.5-coder:7b with v3a (frozen) and v4. 12 techniques x 3 repeats each = 144 rules.
  python llm/run_v4.py final --reason "why this run is the final one"
      Set 4 (clean final test, locked). The same 4 configurations, 20 x 3 = 240 rules.
      Refuses unless SET4_LOCK.md and FROZEN.md both verify and Set 4 was never run before.

Settings are the round 3 settings: temperature 0.2, 3 repeats, seeds 100, 101, 102,
num_ctx 4096, max 800 tokens, one repair try on a syntax error.
Nothing is chosen between stages: the final stage runs all 4 configurations, so Set 1
results cannot leak into Set 4 through a choice.

Every run folder (results/runs/<date>_<stage>_fyp2/) has settings.json, results.csv,
summary.md and the rules (rules_first, rules_final, rules_raw).

Testing without a model: --fake reference | copy | broken uses a stand-in model
(reference = the SigmaHQ rule, copy = the shown line copied, broken = invalid YAML first,
then the SigmaHQ rule on the repair try). Use it with --results-dir.
"""
import argparse
import csv
import datetime
import json
import os
import platform
import subprocess
import sys
import time
from collections import Counter

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for sub in ("llm", "validator", "generator", "tools"):
    p = os.path.join(REPO, sub)
    if p not in sys.path:
        sys.path.insert(0, p)

from run_experiment import ask, build_repair_prompt, command_output, model_record, tags  # noqa: E402
from compare_models import extract_yaml, safe, DESCRIPTIONS  # noqa: E402
from generate import TECHNIQUES  # noqa: E402
from techniques_set4 import TECHNIQUES4, DESCRIPTIONS4, make_triple4  # noqa: E402
from hard_cases import hard_events, EVASION_TYPES  # noqa: E402
from gate_v2 import score_rule_v2  # noqa: E402
from prompts import v3a, v3b, v4  # noqa: E402
import lock_set4  # noqa: E402

CONFIGS = [("qwen2.5-coder:14b", "v3b"), ("qwen2.5-coder:14b", "v4"),
           ("qwen2.5-coder:7b", "v3a"), ("qwen2.5-coder:7b", "v4")]
PROMPTS = {"v3a": v3a, "v3b": v3b, "v4": v4}
STAGES = {"dev": 1, "final": 4}
SETTINGS = {"temperature": 0.2, "repeats": 3, "seed": 100, "num_ctx": 4096, "max_tokens": 800}
REFERENCE = {1: ("sigmahq_rules", "techniques.csv"), 4: ("sigmahq_rules_set4", "techniques_set4.csv")}


def set_tables(set_id):
    return (TECHNIQUES, DESCRIPTIONS) if set_id == 1 else (TECHNIQUES4, DESCRIPTIONS4)


def reference_rule(set_id, tech):
    folder, csv_name = REFERENCE[set_id]
    for row in csv.DictReader(open(os.path.join(REPO, "results", csv_name), encoding="utf-8")):
        if row["technique"] == tech:
            return open(os.path.join(REPO, "data", folder, row["rule_file"]), encoding="utf-8").read()
    raise KeyError(tech)


def copy_rule(set_id, tech):
    """The shown line copied into a rule, written the same way as the FYP-I sanity tests."""
    shown = hard_events(set_id, tech)["shown"]
    program = "\\" + shown["Image"].split("\\")[-1]
    command = shown["CommandLine"].replace("\\", "\\\\")
    q = lambda s: "'" + s.replace("'", "''") + "'"  # noqa: E731
    return ("title: copy\nstatus: test\nlogsource:\n  category: process_creation\n  product: windows\n"
            f"detection:\n  selection:\n    Image|endswith: {q(program)}\n    CommandLine|contains: {q(command)}\n"
            "  condition: selection\nlevel: low\ntags: []\n")


def fake_ask(kind, set_id, tech, repair):
    if kind == "copy":
        text = copy_rule(set_id, tech)
    elif kind == "broken" and not repair:
        text = "title: broken\ndetection:\n  selection:\n    CommandLine: [unterminated\n"
    else:
        text = reference_rule(set_id, tech)
    return "```yaml\n" + text + "```\n", 0.0, 0.0, "stop", 0


def preflight(args, stage_set):
    """Return a list of reasons not to run. Empty means go."""
    problems = []
    lock_file = os.path.join(args.results_dir, "RUN_IN_PROGRESS.txt")
    if os.path.exists(lock_file):
        problems.append(f"{lock_file} exists: another run is going or one crashed. Check it, then delete it by hand.")
    if stage_set == 4:
        if not args.reason:
            problems.append("The final stage needs --reason.")
        problems += ["SET4_LOCK: " + p for p in lock_set4.verify()]
        frozen = subprocess.run([sys.executable, os.path.join(REPO, "tools", "check_frozen.py")],
                                capture_output=True, text=True, cwd=REPO)
        if frozen.returncode != 0:
            problems.append("tools/check_frozen.py failed: " + frozen.stdout.strip()[-200:])
        use_log = os.path.join(args.results_dir, "set4_use_log.csv")
        if os.path.exists(use_log) and len(open(use_log, encoding="utf-8").read().strip().splitlines()) > 1:
            problems.append(f"Set 4 was already run ({use_log}). It is run once only.")
    if not args.fake:
        try:
            available = tags(args.url)
        except Exception as e:  # noqa: BLE001
            return problems + [f"Ollama is not reachable at {args.url}: {e}"]
        missing = sorted({m for m, _ in CONFIGS if not model_record(available, m)})
        if missing:
            problems.append("Missing in ollama list: " + ", ".join(missing))
    return problems


def score_row(set_id, tech, rule_text):
    s = score_rule_v2(set_id, tech, rule_text)
    return {"verdict_v1": s["verdict_v1"], "verdict_v2": s["verdict_v2"],
            "strict_pass_v1": s["verdict_v1"] == "PASS", "pass_v2": s["verdict_v2"] == "PASS",
            "robust": s["robust"], "extra_benign_fired": s["extra_benign_fired"],
            **{"ev_" + k: s["ev_" + k] for k in EVASION_TYPES}, "error": s["error"]}


def write_summary(path, rows, settings):
    lines = [f"# FYP-II run: {settings['stage']} (Set {settings['set']})", "",
             f"Date {settings['date']}. Temperature {settings['temperature']}, {settings['repeats']} repeats, "
             f"seeds {settings['seed']} to {settings['seed'] + settings['repeats'] - 1}, num_ctx {settings['num_ctx']}. "
             f"Model: {settings['model_note']}. First-try rules are scored; "
             "'after repair' adds rules whose first try was a syntax error and whose repair passed.", "",
             "| Model | Prompt | Rules | Syntax errors | FYP-I strict PASS | Gate v2 PASS | NOISY_EXTRA | "
             "Gate v2 PASS after repair | Robust (all 3 evasions) | Caught renamed | Caught extra spaces | "
             "Caught path form | Seconds/rule |",
             "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for model, prompt in dict.fromkeys((r["model"], r["prompt"]) for r in rows):
        rs = [r for r in rows if r["model"] == model and r["prompt"] == prompt]
        v2 = Counter(r["verdict_v2"] for r in rs)
        repaired_pass = sum(r["final_pass_v2"] and r["verdict_v2"] == "SYNTAX_ERROR" for r in rs)
        lines.append(
            f"| {model} | {prompt} | {len(rs)} | {v2['SYNTAX_ERROR']} | {sum(r['strict_pass_v1'] for r in rs)} | "
            f"{v2['PASS']} | {v2['NOISY_EXTRA']} | {v2['PASS'] + repaired_pass} | {sum(r['robust'] for r in rs)} | "
            f"{sum(r['ev_renamed_binary'] for r in rs)} | {sum(r['ev_extra_spaces'] for r in rs)} | "
            f"{sum(r['ev_path_form'] for r in rs)} | {sum(r['seconds'] for r in rs) / len(rs):.1f} |")
    lines += ["", "Gate v2 verdicts per configuration:", ""]
    for model, prompt in dict.fromkeys((r["model"], r["prompt"]) for r in rows):
        c = Counter(r["verdict_v2"] for r in rows if r["model"] == model and r["prompt"] == prompt)
        lines.append(f"- {model} {prompt}: " + ", ".join(f"{k}={v}" for k, v in sorted(c.items())))
    open(path, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    return lines


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("stage", choices=sorted(STAGES))
    ap.add_argument("--reason")
    ap.add_argument("--url", default=os.environ.get("ATIDEP_OLLAMA_URL", "http://localhost:11434"))
    ap.add_argument("--results-dir", default=os.path.join(REPO, "results"))
    ap.add_argument("--fake", choices=("reference", "copy", "broken"))
    ap.add_argument("--techniques", nargs="+", help="Only these techniques (testing only, not allowed for final)")
    args = ap.parse_args(argv)
    set_id = STAGES[args.stage]
    if args.techniques and set_id == 4 and not args.fake:
        print("The final stage always runs every Set 4 technique.")
        return 2

    problems = preflight(args, set_id)
    if problems:
        print("NOT STARTED:")
        for p in problems:
            print("  - " + p)
        return 2

    techniques, descriptions = set_tables(set_id)
    techs = args.techniques or list(techniques)
    os.makedirs(args.results_dir, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    folder = os.path.join(args.results_dir, "runs", f"{stamp}_{args.stage}_set{set_id}_fyp2")
    for d in ("rules_first", "rules_final", "rules_raw"):
        for model, prompt in CONFIGS:
            os.makedirs(os.path.join(folder, d, f"{safe(model)}_{prompt}"), exist_ok=True)
    available = [] if args.fake else tags(args.url)
    settings = {"stage": args.stage, "set": set_id, "configs": CONFIGS, **SETTINGS, "techniques": techs,
                "fake": args.fake, "reason": args.reason,
                "model_note": ("fake model: " + args.fake) if args.fake else "Ollama, quantisation as in model_info",
                "model_info": {m: model_record(available, m) for m, _ in CONFIGS} if not args.fake else {},
                "ollama_version": "" if args.fake else command_output(["ollama", "--version"]),
                "ollama_ps": "" if args.fake else command_output(["ollama", "ps"]),
                "gpu": command_output(["nvidia-smi", "--query-gpu=name", "--format=csv,noheader"]),
                "python": platform.python_version(),
                "date": datetime.datetime.now().isoformat(timespec="seconds")}
    json.dump(settings, open(os.path.join(folder, "settings.json"), "w", encoding="utf-8"), indent=2)
    run_lock = os.path.join(args.results_dir, "RUN_IN_PROGRESS.txt")
    open(run_lock, "w", encoding="utf-8").write(f"{folder}\nstarted {settings['date']}\n")

    rows = []
    try:
        for model, prompt_name in CONFIGS:
            sub = f"{safe(model)}_{prompt_name}"
            for tech in techs:
                prompt = PROMPTS[prompt_name].build_prompt(tech, techniques, descriptions)
                for repeat in range(1, SETTINGS["repeats"] + 1):
                    seed = SETTINGS["seed"] + repeat - 1
                    started = time.time()
                    if args.fake:
                        raw, _, tps, done, count = fake_ask(args.fake, set_id, tech, repair=False)
                    else:
                        raw, _, tps, done, count = ask(args.url, model, prompt, SETTINGS["max_tokens"],
                                                       SETTINGS["temperature"], seed)
                    first = extract_yaml(raw)
                    sc = score_row(set_id, tech, first)
                    final, final_pass = first, sc["pass_v2"]
                    if sc["verdict_v2"] == "SYNTAX_ERROR":
                        repair = build_repair_prompt(prompt, first, sc["error"] or "invalid rule")
                        if args.fake:
                            raw2 = fake_ask(args.fake, set_id, tech, repair=True)[0]
                        else:
                            raw2 = ask(args.url, model, repair, SETTINGS["max_tokens"], SETTINGS["temperature"], seed)[0]
                        final = extract_yaml(raw2)
                        final_pass = score_row(set_id, tech, final)["pass_v2"]
                    seconds = time.time() - started
                    name = f"{tech}_repeat{repeat}"
                    for d, text, ext in (("rules_first", first, ".yml"), ("rules_final", final, ".yml"),
                                         ("rules_raw", raw, ".txt")):
                        open(os.path.join(folder, d, sub, name + ext), "w", encoding="utf-8").write(text)
                    row = {"model": model, "prompt": prompt_name, "technique": tech, "repeat": repeat, "seed": seed,
                           **sc, "final_pass_v2": final_pass, "seconds": round(seconds, 2),
                           "tokens_per_second": round(tps, 2), "done_reason": done, "eval_count": count}
                    rows.append(row)
                    print(f"{model:18} {prompt_name:4} {tech:10} r{repeat} v1={sc['verdict_v1']:12} "
                          f"v2={sc['verdict_v2']:12} robust={sc['robust']!s:5} {row['seconds']}s", flush=True)
    except BaseException:
        # Keep RUN_IN_PROGRESS.txt: after a crash nobody starts a new run until a person has looked.
        open(os.path.join(folder, "INVALID_PARTIAL.txt"), "w", encoding="utf-8").write(
            "This run stopped before the end. Do not use its numbers. Ask before running again.\n")
        raise
    os.remove(run_lock)

    with open(os.path.join(folder, "results.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    lines = write_summary(os.path.join(folder, "summary.md"), rows, settings)
    with open(os.path.join(args.results_dir, "run_log.csv"), "a", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if f.tell() == 0:
            w.writerow(["run_id", "date", "set", "prompt", "models"])
        w.writerow([os.path.basename(folder), settings["date"], set_id, "v3a;v3b;v4",
                    ";".join(dict.fromkeys(m for m, _ in CONFIGS))])
    if set_id == 4:
        with open(os.path.join(args.results_dir, "set4_use_log.csv"), "a", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            if f.tell() == 0:
                w.writerow(["date", "run_folder", "fake", "reason"])
            w.writerow([settings["date"], os.path.basename(folder), args.fake or "", args.reason])
    print("\n".join(lines))
    print(f"RUN_FOLDER {folder}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
