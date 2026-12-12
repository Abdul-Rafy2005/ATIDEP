"""
Run the implicit TTP test (data/report_implicit/PLAN.md) for one model, once.

For each of the 8 CISA advisories and each condition (A: ids removed, B: ids and multi-word
technique names removed), the model reads the masked text (reports/implicit_ttp.py, prompt
implicit_v1) and the kept techniques are scored against CISA's own ids (key.json).
Baseline: our command-line extractor (reports/report_parser.extract_all) on the same text.

Scores: micro precision and recall over (report, technique) pairs, at the exact id and at
the parent technique (T1059.001 counts as T1059). Also the share of model answers dropped
for an unknown id or a quote not in the text.

Fake models for tests: fake:none (answers NONE), fake:key (answers every key technique with
the first words of the chunk as the quote; a scoring check, not a result).
Usage (lab PC): python tools/eval_implicit.py --model qwen2.5-coder:14b
Writes results/runs/<stamp>_implicit_<model>/ (results.json, summary.md, answers/).
"""
import argparse
import datetime
import hashlib
import json
import os
import sys
import time
import traceback
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
for sub in ("", "llm", "validator", "generator"):
    p = str(REPO / sub)
    if p not in sys.path:
        sys.path.insert(0, p)

from reports import implicit_ttp as it  # noqa: E402

DATA = REPO / "data" / "report_implicit"
CONDITIONS = ("A", "B")


class FakeModel:
    def __init__(self, kind, key=None):
        self.kind, self.name, self.key = kind, f"fake:{kind}", key or []

    def available(self):
        return True

    def write(self, prompt, technique, command, repair=False):
        if self.kind == "none":
            return "NONE"
        text = prompt.split("\nNow this text:\n", 1)[1].rsplit("\nAnswer:\n", 1)[0]
        quote = " ".join(text.split()[:8])
        return "\n".join(f"{t} | {quote}" for t in self.key)


def parent(tid):
    return tid.split(".")[0]


def score(found, key):
    """found, key: {report: set(ids)}. Exact and parent-level micro counts."""
    out = {}
    for level, f in (("exact", lambda s: set(s)), ("parent", lambda s: {parent(t) for t in s})):
        tp = fp = fn = 0
        for rep, k in key.items():
            got, want = f(found.get(rep, set())), f(k)
            tp, fp, fn = tp + len(got & want), fp + len(got - want), fn + len(want - got)
        out[level] = {"tp": tp, "fp": fp, "fn": fn,
                      "precision": round(tp / (tp + fp), 4) if tp + fp else None,
                      "recall": round(tp / (tp + fn), 4) if tp + fn else None}
    return out


def check_texts(key):
    problems = []
    for rep, k in key["reports"].items():
        for c in CONDITIONS:
            p = DATA / f"{rep}.{c}.txt"
            if not p.exists() or hashlib.sha256(p.read_text(encoding="utf-8").encode()).hexdigest() != k[f"sha256_{c}"]:
                problems.append(f"{p.name}: missing or changed")
    return problems


def baseline(text):
    from reports.report_parser import extract_all
    return {f["technique"] for f in extract_all(text)}


def run(model, out_dir, log=print, reports=None):
    key = json.loads((DATA / "key.json").read_text(encoding="utf-8"))
    problems = check_texts(key)
    if problems:
        raise RuntimeError("; ".join(problems))
    reps = reports or list(key["reports"])
    truth = {r: set(key["reports"][r]["techniques"]) for r in reps}
    ids = it.load_ids()
    out_dir = Path(out_dir)
    (out_dir / "answers").mkdir(parents=True, exist_ok=True)
    marker = out_dir / "RUN_IN_PROGRESS.txt"
    marker.write_text(f"started {datetime.datetime.now().isoformat(timespec='seconds')}\n", encoding="utf-8")
    res = {"model": model.name, "temperature": getattr(model, "temperature", None),
           "seed": getattr(model, "seed", None), "prompt": "implicit_v1", "attack_version": key["attack_version"],
           "date": datetime.datetime.now().isoformat(timespec="seconds"), "conditions": {}}
    try:
        for c in CONDITIONS:
            found, base, per, drops, answers, t0 = {}, {}, {}, {}, 0, time.time()
            for rep in reps:
                text = (DATA / f"{rep}.{c}.txt").read_text(encoding="utf-8")
                log(f"{c} {rep}")
                r = it.infer(model, text, ids, log=log)
                (out_dir / "answers" / f"{rep}.{c}.json").write_text(json.dumps(r, indent=1), encoding="utf-8")
                found[rep] = set(r["techniques"])
                base[rep] = baseline(text)
                answers += r["answers"]
                for k, v in r["dropped"].items():
                    drops[k] = drops.get(k, 0) + v
                per[rep] = {"key": len(truth[rep]), "model": score({rep: found[rep]}, {rep: truth[rep]})["exact"],
                            "baseline": score({rep: base[rep]}, {rep: truth[rep]})["exact"]}
            union = {r: found[r] | base[r] for r in reps}
            res["conditions"][c] = {
                "model": score(found, truth), "baseline": score(base, truth), "union": score(union, truth),
                "answers": answers, "dropped": drops,
                "dropped_share": round(sum(drops.values()) / answers, 4) if answers else None,
                "per_report": per, "seconds": round(time.time() - t0, 1)}
    except Exception:
        (out_dir / "INVALID_PARTIAL.txt").write_text(traceback.format_exc(), encoding="utf-8")
        raise
    (out_dir / "results.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
    (out_dir / "summary.md").write_text(to_md(res, sum(len(v) for v in truth.values())), encoding="utf-8")
    marker.unlink()
    return res


def _pr(s):
    f = lambda v: "-" if v is None else f"{v:.3f}"  # noqa: E731
    return f"{f(s['precision'])} / {f(s['recall'])} ({s['tp']} TP, {s['fp']} FP, {s['fn']} FN)"


def to_md(res, n_pairs):
    lines = [f"# Implicit TTP test, {res['date'][:10]}", "",
             f"Model {res['model']}, temperature {res['temperature']}, seed {res['seed']}, prompt {res['prompt']}, "
             f"ATT&CK {res['attack_version']}. 8 CISA advisories, {n_pairs} (report, technique) pairs in the key "
             "(CISA's own ids). One run.", "",
             "| Condition | Source | Exact id: precision / recall | Parent technique: precision / recall |",
             "|---|---|---|---|"]
    for c, r in res["conditions"].items():
        for src in ("model", "baseline", "union"):
            lines.append(f"| {c} | {src} | {_pr(r[src]['exact'])} | {_pr(r[src]['parent'])} |")
    lines += ["", "A: ids removed. B: ids and multi-word technique names removed. baseline: our command-line "
              "extractor (44 techniques only). union: model or baseline.", ""]
    for c, r in res["conditions"].items():
        lines.append(f"Condition {c}: {r['answers']} model answers, dropped {r['dropped']} "
                     f"(share {r['dropped_share']}), {r['seconds']} s.")
    return "\n".join(lines) + "\n"


def main(argv=None):
    from pipeline.models import OllamaModel, DEFAULT_URL
    from compare_models import safe
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--url", default=DEFAULT_URL)
    ap.add_argument("--out", default=str(REPO / "results" / "runs"))
    a = ap.parse_args(argv)
    if a.model.startswith("fake:"):
        model = FakeModel(a.model.split(":", 1)[1])
    else:
        model = OllamaModel(a.model, a.url, temperature=0.0, seed=100, max_tokens=800)
    if not model.available():
        print(f"Model {a.model} is not available.")
        return 2
    out = Path(a.out) / f"{datetime.datetime.now():%Y%m%d_%H%M}_implicit_{safe(a.model)}"
    run(model, out)
    print((out / "summary.md").read_text(encoding="utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
