"""Data loader for the ATIDEP dashboard.

Reads results/, coverage/, generator/ and builds JSON-friendly data
for the Flask API endpoints.
"""
import csv
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import yaml

RUNS_DIR = os.path.join(ROOT, "results", "runs")
ARCHIVE_DIR = os.path.join(ROOT, "results", "archive", "prompt_v1", "model_outputs")
COVERAGE_CSV = os.path.join(ROOT, "coverage", "coverage.csv")

# ATT&CK tactic ID to name mapping
TACTIC_NAMES = {
    "TA0001": "Initial Access",
    "TA0002": "Execution",
    "TA0003": "Persistence",
    "TA0004": "Privilege Escalation",
    "TA0005": "Defense Evasion",
    "TA0006": "Credential Access",
    "TA0007": "Discovery",
    "TA0008": "Lateral Movement",
    "TA0009": "Collection",
    "TA0010": "Exfiltration",
    "TA0011": "Command and Control",
    "TA0040": "Impact",
    "TA0042": "Resource Development",
    "TA0043": "Reconnaissance",
}

# Tactic names to IDs (reverse)
TACTIC_NAME_TO_ID = {v: k for k, v in TACTIC_NAMES.items()}

# Technique tactic mapping (from Sigma tags and ATT&CK)
TECHNIQUE_TACTIC_MAP = {
    # Set 1
    "T1059.001": ["Execution"],
    "T1218.011": ["Defense Evasion"],
    "T1218.005": ["Defense Evasion"],
    "T1218.010": ["Defense Evasion"],
    "T1105": ["Defense Evasion", "Command and Control"],
    "T1053.005": ["Privilege Escalation", "Execution", "Persistence"],
    "T1547.001": ["Privilege Escalation", "Persistence"],
    "T1136.001": ["Persistence"],
    "T1003.001": ["Defense Evasion", "Credential Access"],
    "T1197": ["Persistence", "Execution", "Defense Evasion", "Command and Control"],
    "T1047": ["Execution"],
    "T1033": ["Privilege Escalation", "Discovery"],
    # Set 2
    "T1218.001": ["Defense Evasion"],
    "T1021.002": ["Lateral Movement"],
    "T1560.001": ["Collection"],
    "T1222.001": ["Defense Evasion"],
    "T1489": ["Impact"],
    "T1482": ["Discovery"],
    "T1218.008": ["Defense Evasion"],
    "T1546.007": ["Privilege Escalation", "Persistence"],
    "T1090": ["Lateral Movement", "Command and Control"],
    "T1485": ["Impact"],
    "T1490": ["Impact"],
    "T1059": ["Execution"],
    # Set 3
    "T1003.002": ["Credential Access"],
    "T1021.006": ["Lateral Movement"],
    "T1040": ["Credential Access", "Discovery"],
    "T1053.002": ["Persistence", "Execution", "Privilege Escalation"],
    "T1082": ["Discovery"],
    "T1112": ["Persistence", "Defense Evasion"],
    "T1113": ["Collection"],
    "T1123": ["Collection"],
    "T1176.001": ["Persistence"],
    "T1185": ["Credential Access", "Collection"],
    "T1202": ["Execution", "Defense Evasion"],
    "T1218": ["Defense Evasion"],
    "T1219.002": ["Command and Control", "Persistence"],
    "T1220": ["Defense Evasion"],
    "T1529": ["Impact"],
    "T1563.002": ["Lateral Movement"],
    "T1564.004": ["Command and Control", "Defense Evasion"],
    "T1572": ["Command and Control", "Lateral Movement"],
    "T1574": ["Privilege Escalation", "Persistence", "Execution", "Defense Evasion"],
    "T1615": ["Discovery"],
}


def _technique_set(tid):
    """Return which set(s) a technique belongs to."""
    from generator.generate import TECHNIQUES as T1
    from generator.techniques_set2 import TECHNIQUES2 as T2
    from generator.techniques_set3 import TECHNIQUES3 as T3
    sets = []
    if tid in T1:
        sets.append(1)
    if tid in T2:
        sets.append(2)
    if tid in T3:
        sets.append(3)
    return sets


_rescore_cache = {}


def _rescore_results(folder, set_num, results):
    """Re-score each saved first-try rule with the current gate (llm/scoring.py).

    Set 1 runs saved before the 2026-11-10 strict-gate fix stored PASS for
    rules that miss the hidden variant, so stored verdicts are not trusted.
    The stored value is kept as stored_verdict. Rows whose rule file is
    missing keep their stored values. Results are cached per folder.
    """
    results_path = os.path.join(RUNS_DIR, folder, "results.csv")
    key = (folder, os.path.getmtime(results_path))
    if key in _rescore_cache:
        return _rescore_cache[key]
    from llm.scoring import score_rule
    rescored = []
    for row in results:
        row = dict(row)
        row["stored_verdict"] = row.get("verdict", "")
        model_dir = row.get("model", "").replace(":", "_").replace("/", "_")
        tech, rep = row.get("technique", ""), row.get("repeat", "1")
        base = os.path.join(RUNS_DIR, folder, "rules_first", model_dir)
        path = os.path.join(base, f"{tech}_repeat{rep}.yml")
        if not os.path.isfile(path):
            path = os.path.join(base, f"{tech}.yml")
        if os.path.isfile(path):
            try:
                with open(path, encoding="utf-8") as f:
                    res = score_rule(set_num, tech, f.read())
                row["verdict"] = res.verdict
                row["strict_pass"] = str(res.strict_pass)
                row["single_pass"] = str(res.single_pass)
            except Exception:
                pass
        rescored.append(row)
    _rescore_cache[key] = rescored
    return rescored


def official_covered():
    """Technique IDs the ATT&CK coverage template (coverage/coverage.csv) marks as covered."""
    from export.prioritisation import _covered_techniques
    return _covered_techniques(COVERAGE_CSV)


def load_runs():
    """Load all experiment runs from results/runs/, with verdicts re-scored by the current gate."""
    runs = []
    if not os.path.isdir(RUNS_DIR):
        return runs
    for folder in sorted(os.listdir(RUNS_DIR)):
        run_dir = os.path.join(RUNS_DIR, folder)
        settings_path = os.path.join(run_dir, "settings.json")
        results_path = os.path.join(run_dir, "results.csv")
        invalid_path = os.path.join(run_dir, "INVALID_PARTIAL.txt")
        if os.path.isfile(invalid_path):
            continue
        if not os.path.isfile(settings_path) or not os.path.isfile(results_path):
            continue
        with open(settings_path, "r", encoding="utf-8") as f:
            settings = json.load(f)
        results = []
        with open(results_path, "r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                results.append(row)
        results = _rescore_results(folder, settings.get("set", 0), results)
        # Compute summary stats
        total = len(results)
        strict_pass = sum(1 for r in results if r.get("strict_pass") == "True")
        single_pass = sum(1 for r in results if r.get("single_pass") == "True")
        syntax_errors = sum(1 for r in results if r.get("verdict") == "SYNTAX_ERROR")
        too_narrow = sum(1 for r in results if r.get("verdict") == "TOO_NARROW")
        missed = sum(1 for r in results if r.get("verdict") == "MISSED_SHOWN")
        noisy = sum(1 for r in results if r.get("verdict") == "NOISY")

        # Determine label (primary/exploratory/baseline)
        label = "development"
        set_num = settings.get("set", 0)
        prompt = settings.get("prompt", "")
        models = settings.get("models", [])
        if set_num == 3:
            if prompt == "v1":
                label = "baseline"
            elif len(models) == 1:
                model = models[0]
                if (model == "qwen2.5-coder:14b" and prompt == "v3b") or \
                   (model == "qwen2.5-coder:7b" and prompt == "v3a"):
                    label = "primary"
                else:
                    label = "exploratory"

        runs.append({
            "folder": folder,
            "date": settings.get("date", ""),
            "set": set_num,
            "prompt": prompt,
            "models": models,
            "temperature": settings.get("temperature", 0),
            "repeats": settings.get("repeats", 1),
            "seed": settings.get("seed", 0),
            "total": total,
            "strict_pass": strict_pass,
            "single_pass": single_pass,
            "syntax_errors": syntax_errors,
            "too_narrow": too_narrow,
            "missed": missed,
            "noisy": noisy,
            "label": label,
            "results": results,
        })
    return runs


def load_techniques():
    """Build a unified technique list with metadata and best verdicts."""
    techniques = {}

    # Read coverage.csv for technique metadata
    if os.path.isfile(COVERAGE_CSV):
        with open(COVERAGE_CSV, "r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                tid = row["technique_id"]
                tactics_raw = row.get("tactic", "")
                tactics = [t.strip() for t in tactics_raw.split(";") if t.strip()]
                attack_name = row.get("attack_name", "")
                display_title = attack_name if attack_name else row.get("reference_rule_title", "")
                techniques[tid] = {
                    "id": tid,
                    "tactics": tactics,
                    "tactic_ids": [TACTIC_NAME_TO_ID.get(t, "") for t in tactics],
                    "title": display_title,
                    "attack_name": attack_name,
                    "sets": _technique_set(tid),
                    "ref_status": row.get("reference_rule_status", ""),
                    "best_verdict": "NOT_TESTED",
                    "configs": {},
                }

    # Also pull from the tactic map for any missing
    for tid, tacs in TECHNIQUE_TACTIC_MAP.items():
        if tid not in techniques:
            techniques[tid] = {
                "id": tid,
                "tactics": tacs,
                "tactic_ids": [TACTIC_NAME_TO_ID.get(t, "") for t in tacs],
                "title": "",
                "sets": _technique_set(tid),
                "ref_status": "",
                "best_verdict": "NOT_TESTED",
                "configs": {},
            }

    # Walk runs and collect per-technique verdicts
    runs = load_runs()
    for run in runs:
        for row in run["results"]:
            tid = row.get("technique", "")
            if tid not in techniques:
                continue
            model = row.get("model", "")
            prompt = run["prompt"]
            repeat = row.get("repeat", "1")
            config_key = f"{model}|{prompt}|r{repeat}|set{run['set']}"
            verdict = row.get("verdict", "NOT_TESTED")
            techniques[tid]["configs"][config_key] = {
                "model": model,
                "prompt": prompt,
                "repeat": int(repeat),
                "set": run["set"],
                "run_folder": run["folder"],
                "verdict": verdict,
                "strict_pass": row.get("strict_pass") == "True",
                "single_pass": row.get("single_pass") == "True",
            }

    # Best verdict per technique. PASS means covered in the official coverage
    # template: one configuration passed the strict gate in every repeat.
    # Otherwise it is the best non-PASS verdict seen in any run.
    covered = official_covered()
    verdict_priority = {"TOO_NARROW": 1, "NOISY": 2, "MISSED_SHOWN": 3, "SYNTAX_ERROR": 4, "NOT_TESTED": 5}
    for tid, tech in techniques.items():
        tech["partial_pass"] = any(c["verdict"] == "PASS" for c in tech["configs"].values()) and tid not in covered
        if tid in covered:
            tech["best_verdict"] = "PASS"
            continue
        best = "NOT_TESTED"
        for cfg in tech["configs"].values():
            v = cfg["verdict"]
            if v in verdict_priority and verdict_priority[v] < verdict_priority[best]:
                best = v
        tech["best_verdict"] = best

    return techniques


def load_tactic_coverage():
    """Compute coverage percentage per tactic for the radar chart."""
    techniques = load_techniques()
    tactic_stats = {}
    for tid, tech in techniques.items():
        for tactic in tech["tactics"]:
            if tactic not in tactic_stats:
                tactic_stats[tactic] = {"total": 0, "covered": 0, "techniques": []}
            tactic_stats[tactic]["total"] += 1
            tactic_stats[tactic]["techniques"].append(tid)
            if tech["best_verdict"] == "PASS":
                tactic_stats[tactic]["covered"] += 1

    # Threat usage: how many MITRE groups use the techniques we track, from the saved group data
    # (data/groups_cache.json). No network call. None when the file is missing.
    groups, groups_saved = None, None
    try:
        from export.prioritisation import _load_group_cache
        groups, groups_saved = _load_group_cache()
    except Exception:
        groups = None
    users = {}
    if groups:
        for g, tids in groups.items():
            for t in tids:
                users[t] = users.get(t, 0) + 1

    result = []
    for tactic_name, stats in sorted(tactic_stats.items(),
                                      key=lambda x: TACTIC_NAME_TO_ID.get(x[0], "")):
        tactic_id = TACTIC_NAME_TO_ID.get(tactic_name, "")
        pct = round(100 * stats["covered"] / stats["total"], 1) if stats["total"] > 0 else 0
        result.append({
            "tactic_id": tactic_id,
            "tactic_name": tactic_name,
            "total": stats["total"],
            "covered": stats["covered"],
            "coverage_pct": pct,
            "techniques": sorted(stats["techniques"]),
            "threat_avg_pct": (round(100 * sum(users.get(t, 0) for t in stats["techniques"])
                                     / len(stats["techniques"]) / len(groups), 1) if groups and stats["techniques"] else None),
            "threat_groups_saved": groups_saved,
        })
    peak = max((r["threat_avg_pct"] or 0 for r in result), default=0)
    for r in result:
        # Relative to the tactic with the most group usage, so the second shape fits the same 0 to 100 axis.
        r["threat_pct"] = round(100 * r["threat_avg_pct"] / peak, 1) if peak and r["threat_avg_pct"] is not None else None
    return result


def load_overview():
    """Compute headline numbers for the overview page."""
    techniques = load_techniques()
    runs = load_runs()
    total_techniques = len(techniques)
    covered = sum(1 for t in techniques.values() if t["best_verdict"] == "PASS")
    coverage_pct = round(100 * covered / total_techniques, 1) if total_techniques > 0 else 0
    total_rules = sum(r["total"] for r in runs)

    # Find latest run
    latest = runs[-1] if runs else None

    return {
        "total_techniques": total_techniques,
        "covered": covered,
        "coverage_pct": coverage_pct,
        "total_rules_tested": total_rules,
        "total_runs": len(runs),
        "latest_run": {
            "folder": latest["folder"],
            "set": latest["set"],
            "prompt": latest["prompt"],
            "models": latest["models"],
            "strict_pass": latest["strict_pass"],
            "total": latest["total"],
            "label": latest["label"],
        } if latest else None,
    }


def load_run_detail(folder):
    """Load detailed results for a single run."""
    runs = load_runs()
    for run in runs:
        if run["folder"] == folder:
            return run
    return None


def load_technique_detail(technique_id):
    """Load all run results for a single technique, plus test events."""
    techniques = load_techniques()
    tech = techniques.get(technique_id)
    if not tech:
        return None

    # Load test events from generator
    events = {}
    for set_num in tech["sets"]:
        try:
            from llm.scoring import score_rule
            if set_num == 1:
                from generator.generate import make_triple as mt
            elif set_num == 2:
                from generator.techniques_set2 import make_triple as mt
            elif set_num == 3:
                from generator.techniques_set3 import make_triple3 as mt
            shown, variant, benign = mt(technique_id)
            events[str(set_num)] = {
                "shown": shown.get("CommandLine", ""),
                "variant": variant.get("CommandLine", ""),
                "benign": benign.get("CommandLine", ""),
                "shown_image": shown.get("Image", ""),
            }
        except Exception:
            pass

    tech["events"] = events
    tech["best_rule"] = _best_rule(technique_id, tech)
    return tech


FROZEN_CONFIGS = {("qwen2.5-coder:14b", "v3b"), ("qwen2.5-coder:7b", "v3a")}
REFERENCE_DIRS = {1: "sigmahq_rules", 2: "sigmahq_rules_set2", 3: "sigmahq_rules_set3"}


def _best_rule(technique_id, tech):
    """The rule to show for a technique: a saved model rule (strict PASS first,
    frozen configurations first, then the latest run), or the SigmaHQ reference rule."""
    order = {"PASS": 0, "TOO_NARROW": 1, "NOISY": 2, "MISSED_SHOWN": 3, "SYNTAX_ERROR": 4}
    configs = sorted(tech["configs"].values(), key=lambda c: c["run_folder"], reverse=True)
    configs.sort(key=lambda c: (order.get(c["verdict"], 5), (c["model"], c["prompt"]) not in FROZEN_CONFIGS))
    for cfg in configs:
        text = load_rule_text(cfg["run_folder"], cfg["model"], technique_id, cfg["repeat"])
        if text:
            return {"source": "model", "rule_text": text, "verdict": cfg["verdict"], "model": cfg["model"],
                    "prompt": cfg["prompt"], "set": cfg["set"], "run_folder": cfg["run_folder"],
                    "repeat": cfg["repeat"]}
    ref_file = ""
    if os.path.isfile(COVERAGE_CSV):
        with open(COVERAGE_CSV, encoding="utf-8") as f:
            for row in csv.DictReader(f):
                if row["technique_id"] == technique_id:
                    ref_file = row.get("reference_rule_file", "")
                    break
    for set_num in tech.get("sets", []):
        path = os.path.join(ROOT, "data", REFERENCE_DIRS.get(set_num, ""), ref_file)
        if ref_file and os.path.isfile(path):
            with open(path, encoding="utf-8") as f:
                return {"source": "sigmahq_reference", "rule_text": f.read(), "verdict": tech.get("ref_status", ""),
                        "model": "", "prompt": "", "set": set_num, "run_folder": "", "repeat": 0}
    return None


def load_prompt_comparison():
    """Build prompt comparison data for the grouped bar chart."""
    runs = load_runs()
    comparison = []
    for run in runs:
        if run["total"] == 0:
            continue
        for model in run["models"]:
            model_results = [r for r in run["results"] if r.get("model") == model]
            total = len(model_results)
            strict = sum(1 for r in model_results if r.get("strict_pass") == "True")
            comparison.append({
                "folder": run["folder"],
                "set": run["set"],
                "prompt": run["prompt"],
                "model": model,
                "label": run["label"],
                "total": total,
                "strict_pass": strict,
                "strict_pct": round(100 * strict / total, 1) if total > 0 else 0,
            })
    return comparison


def load_rule_text(run_folder, model, technique, repeat):
    """Load a saved rule YAML from a run folder."""
    # Normalize model name for folder path (: and / replaced with _)
    model_folder = model.replace(":", "_").replace("/", "_")
    rule_path = os.path.join(
        RUNS_DIR, run_folder, "rules_first",
        model_folder, f"{technique}_repeat{repeat}.yml"
    )
    if os.path.isfile(rule_path):
        with open(rule_path, "r", encoding="utf-8") as f:
            return f.read()
    return None

