"""
Run a model on event set E1 (registry and file events) and score with gate_events.

Prompts: the frozen registry_v2 (registry_set) and file_v1 (file_event) prompts,
given the shown event of each E1 technique. One repair try when the first answer
is not valid Sigma, as in the other runners. Scored on the first try and the final
answer. Fake models for testing without Ollama:
  fake:reference  the SigmaHQ reference rule (should be 14/14 PASS)
  fake:copy       copies the shown event (should be 0 PASS, all TOO_NARROW)

Writes results/runs/<stamp>_events_<model>/ with results.csv, summary.md and the
rules; RUN_IN_PROGRESS.txt while running, INVALID_PARTIAL.txt if it crashes.
Usage (lab PC): python llm/run_events.py --model qwen2.5-coder:14b
"""
import argparse
import csv
import datetime
import os
import sys
import time
import traceback

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for sub in ("", "llm", "validator", "generator"):
    p = os.path.join(REPO, sub)
    if p not in sys.path:
        sys.path.insert(0, p)

from compare_models import extract_yaml, safe  # noqa: E402
from run_experiment import build_repair_prompt  # noqa: E402
from runner import rule_to_sql  # noqa: E402
from prompts import registry_v2, file_v1  # noqa: E402
from techniques_events import EVENTS, event  # noqa: E402
import gate_events  # noqa: E402
from pipeline.models import OllamaModel, DEFAULT_URL  # noqa: E402

PROMPTS = {"registry_set": ("registry_v2", registry_v2), "file_event": ("file_v1", file_v1)}


class _Fake:
    def __init__(self, kind):
        self.kind, self.name = kind, f"fake:{kind}"

    def available(self):
        return True

    def write(self, prompt, category, technique, repair=False):
        rule = (gate_events.reference_rule if self.kind == "reference" else gate_events.copy_rule)(category, technique)
        return "```yaml\n" + rule + "```\n"


def build_prompt(category, technique):
    _, mod = PROMPTS[category]
    t = EVENTS[category][technique]
    key = f"{technique}-{'reg' if category == 'registry_set' else 'file'}"
    return mod.build_prompt(key, {key: {"shown": event(category, t["shown"])}}, {key: t["description"]})


def _valid(rule):
    try:
        rule_to_sql(rule)
        return True
    except Exception as e:
        return str(e)[:300]


def run(model, out_dir, log=print):
    os.makedirs(os.path.join(out_dir, "rules"), exist_ok=True)
    marker = os.path.join(out_dir, "RUN_IN_PROGRESS.txt")
    with open(marker, "w", encoding="utf-8") as f:
        f.write(f"started {datetime.datetime.now().isoformat(timespec='seconds')}\n")
    rows = []
    try:
        for cat, techs in EVENTS.items():
            pname, _ = PROMPTS[cat]
            for tid in techs:
                prompt = build_prompt(cat, tid)
                t0 = time.time()
                first = extract_yaml(_call(model, prompt, cat, tid))
                s1 = gate_events.score(cat, tid, first)
                final, s2, repaired = first, s1, False
                err = _valid(first)
                if err is not True:
                    final = extract_yaml(_call(model, build_repair_prompt(prompt, first, err), cat, tid, True))
                    s2, repaired = gate_events.score(cat, tid, final), True
                name = f"{cat}_{tid}"
                for label, text in (("first", first), ("final", final)):
                    with open(os.path.join(out_dir, "rules", f"{name}_{label}.yml"), "w", encoding="utf-8") as f:
                        f.write(text)
                rows.append({"category": cat, "technique": tid, "prompt": pname, "verdict_first": s1["verdict"],
                             "robust_first": s1["robust"], "verdict_final": s2["verdict"], "robust_final": s2["robust"],
                             "repaired": repaired, "missing_fields": " ".join(s2["missing_fields"]),
                             "seconds": round(time.time() - t0, 1)})
                log(f"{cat:13} {tid:10} first={s1['verdict']:15} final={s2['verdict']:15} robust={s2['robust']}")
    except Exception:
        with open(os.path.join(out_dir, "INVALID_PARTIAL.txt"), "w", encoding="utf-8") as f:
            f.write(traceback.format_exc())
        raise
    with open(os.path.join(out_dir, "results.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    write_summary(rows, model, out_dir)
    os.remove(marker)
    return rows


def _call(model, prompt, cat, tid, repair=False):
    if isinstance(model, _Fake):
        return model.write(prompt, cat, tid, repair)
    return model.write(prompt, tid, "", repair)


def write_summary(rows, model, out_dir):
    n = len(rows)
    first = sum(r["verdict_first"] == "PASS" for r in rows)
    final = sum(r["verdict_final"] == "PASS" for r in rows)
    robust = sum(bool(r["robust_final"]) for r in rows)
    lines = [f"# Event set E1 run, {datetime.date.today()}", "",
             f"Model {model.name}, temperature {getattr(model, 'temperature', '-')}, seed {getattr(model, 'seed', '-')}, "
             f"prompts registry_v2 / file_v1, gate_events, one try plus one repair.", "",
             f"PASS first try {first}/{n}, final {final}/{n}, robust (final) {robust}/{n}.", "",
             "| Category | Technique | First | Final | Robust | Repaired |", "|---|---|---|---|---|---|"]
    lines += [f"| {r['category']} | {r['technique']} | {r['verdict_first']} | {r['verdict_final']} | "
              f"{r['robust_final']} | {r['repaired']} |" for r in rows]
    with open(os.path.join(out_dir, "summary.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--url", default=DEFAULT_URL)
    ap.add_argument("--out", default=os.path.join(REPO, "results", "runs"))
    a = ap.parse_args(argv)
    model = _Fake(a.model.split(":", 1)[1]) if a.model.startswith("fake:") else OllamaModel(a.model, a.url)
    if not model.available():
        print(f"Model {a.model} is not available.")
        return 2
    out = os.path.join(a.out, f"{datetime.datetime.now():%Y%m%d_%H%M}_events_{safe(a.model)}")
    run(model, out)
    print(open(os.path.join(out, "summary.md"), encoding="utf-8").read())
    return 0


if __name__ == "__main__":
    sys.exit(main())
