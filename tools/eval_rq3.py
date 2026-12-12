"""
RQ3 development round: behaviour profiles -> YARA rules, scored on test-period (unseen) variants.

Follows data/rq3/PLAN.md (frozen 2026-12-12, commit 5f85602). Needs the Avast-CTU CAPE data
(tools/download_avast_cape.py) and builds data/external/avast_cape/artifacts_v1.jsonl.gz once.
Writes results/rq3/<stamp>/: rq3.md, rq3.json, rules_<generator>.yar, log.txt.

Usage: python tools/eval_rq3.py [--limit N] [--out DIR] [--no-lstm]
"""
import argparse
import collections
import datetime
import json
import os
import sys
import time

import numpy as np

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO)

from ml import yara_profile as Y  # noqa: E402

POOL = 1000          # reports per family kept raw for occlusion
OCC_CANDIDATES = 200 # candidates per family scored by occlusion
SEED = 100


class Log:
    def __init__(self, path):
        self.f, self.t0 = open(path, "w", encoding="utf-8"), time.time()

    def __call__(self, *a):
        msg = f"[{time.time() - self.t0:7.0f}s] " + " ".join(str(x) for x in a)
        print(msg, flush=True)
        self.f.write(msg + "\n")
        self.f.flush()


def rates(fires, fam_mask):
    """(recall, false-positive share) for one family's rule set."""
    rec = float(fires[fam_mask].mean()) if fam_mask.any() else float("nan")
    fp = float(fires[~fam_mask].mean()) if (~fam_mask).any() else float("nan")
    return rec, fp


def fire(parsed, docs):
    return np.array([bool(Y.matches(parsed, d)) for d in docs], dtype=bool)


def load(limit, log, want_lstm):
    from ml import yara_lstm as L
    if not Y.CACHE.exists():
        log("building artifact cache")
        Y.build_cache(log)
    log("pass 1: candidates and token counts")
    rows_meta, token_df = [], {"fit": collections.Counter(), "train": collections.Counter()}

    def gen():
        for i, r in enumerate(Y.stream()):
            if limit and i >= limit:
                return
            if want_lstm and r["date"] < Y.SPLIT_DATE:
                toks = set(L.token_strings(r["a"]))
                token_df["train"].update(toks)
                if r["date"] < Y.VAL_DATE:
                    token_df["fit"].update(toks)
            rows_meta.append(None)
            yield r

    corpus = Y.Corpus(gen())
    log(f"  {len(corpus)} reports, {len(corpus.strings)} candidate strings")
    d = corpus.date
    split = {"train": np.flatnonzero(d < Y.SPLIT_DATE), "fit": np.flatnonzero(d < Y.VAL_DATE),
             "val": np.flatnonzero((d >= Y.VAL_DATE) & (d < Y.SPLIT_DATE)), "test": np.flatnonzero(d >= Y.SPLIT_DATE)}
    rng = np.random.default_rng(SEED)
    pools = {"fit": {}, "train": {}}
    for f in sorted(set(corpus.family)):
        for part in pools:
            idx = split[part][corpus.family[split[part]] == f]
            pools[part][f] = set(rng.permutation(idx)[:POOL].tolist())
    vocabs = {}
    if want_lstm:
        for part in ("fit", "train"):
            v = L.Vocab([])
            v.index = {t: i + 2 for i, t in enumerate(sorted(t for t, n in token_df[part].items() if n >= L.MIN_DF))}
            vocabs[part] = v
        log(f"  vocab fit {len(vocabs['fit'])}, train {len(vocabs['train'])}")
    log("pass 2: documents, sequences, occlusion pools")
    val_set, test_set = set(split["val"].tolist()), set(split["test"].tolist())
    docs, enc = {}, {"fit": {}, "train": {}}
    raw_pool = {"fit": collections.defaultdict(list), "train": collections.defaultdict(list)}
    for i, r in enumerate(Y.stream()):
        if i >= len(corpus):
            break
        if i in val_set or i in test_set:
            docs[i] = Y.document(r["a"])
        if want_lstm and r["date"] < Y.SPLIT_DATE:
            toks = L.token_strings(r["a"])
            for part in ("fit", "train"):
                if part == "train" or r["date"] < Y.VAL_DATE:
                    enc[part][i] = vocabs[part].encode(toks).astype(np.int32)
                    if i in pools[part][r["family"]]:
                        raw_pool[part][r["family"]].append(L.kept_artifacts(r["a"]))
    log("  done")
    return corpus, split, docs, enc, vocabs, raw_pool


def lstm_scores(corpus, part, reports, enc, vocab, raw_pool, log):
    """{family: {candidate id: occlusion score}} from an LSTM trained on `reports`."""
    from ml import yara_lstm as L
    fams = sorted(set(corpus.family))
    cls = {f: k for k, f in enumerate(fams)}
    seqs = [enc[part][i].astype(np.int64) for i in reports]
    model = L.train(seqs, [cls[f] for f in corpus.family[reports]], len(fams), log=log)
    out = {}
    for f in fams:
        fam = reports[corpus.family[reports] == f]
        oth = reports[corpus.family[reports] != f]
        cand = Y.eligible(corpus, fam, oth, max(Y.TAUS))
        cov = corpus.doc_freq(fam)[cand]
        top = cand[np.lexsort((cand, -cov))][:OCC_CANDIDATES]
        s = L.occlusion_scores(model, vocab, raw_pool[part][f], cls[f], [corpus.strings[c] for c in top])
        out[f] = {int(c): s[corpus.strings[c]] for c in top if corpus.strings[c] in s}
        log(f"  occlusion {f}: {len(out[f])} candidates scored")
    return out


def build(gen, corpus, reports, tau, scores=None, fam=None):
    fr = reports[corpus.family[reports] == fam]
    ot = reports[corpus.family[reports] != fam]
    if gen == "contrast":
        return Y.contrast_rules(corpus, fr, ot, tau)
    if gen == "lstm":
        return Y.score_ranked_rules(corpus, fr, ot, tau, scores[fam])
    return Y.copy_rules(corpus, fr, ot)


def run(limit=None, out=None, with_lstm=True):
    out = out or os.path.join(REPO, "results", "rq3", datetime.datetime.now().strftime("%Y%m%d_%H%M%S"))
    os.makedirs(out, exist_ok=True)
    log = Log(os.path.join(out, "log.txt"))
    corpus, split, docs, enc, vocabs, raw_pool = load(limit, log, with_lstm)
    fams = sorted(set(corpus.family[split["train"]]))
    gens = ["contrast"] + (["lstm"] if with_lstm else [])
    val_docs = [docs[i] for i in split["val"]]
    test_docs = [docs[i] for i in split["test"]]
    res = {"plan": "data/rq3/PLAN.md", "date": datetime.datetime.now().isoformat(timespec="seconds"),
           "counts": {k: int(len(v)) for k, v in split.items()}, "families": {}, "tau": {}, "macro": {}}
    scores = {}
    if with_lstm:
        log("LSTM on fit period")
        scores["fit"] = lstm_scores(corpus, "fit", split["fit"], enc, vocabs["fit"], raw_pool, log)
    chosen = {}
    for g in gens:
        for f in fams:
            best = None
            for tau in Y.TAUS:
                rules = build(g, corpus, split["fit"], tau, scores.get("fit"), f)
                parsed = Y.parse_yara(Y.to_yara(rules, f, g)) if rules else []
                rec, fp = rates(fire(parsed, val_docs), corpus.family[split["val"]] == f)
                log(f"val {g} {f} tau={tau}: rules={len(rules)} recall={rec:.3f} fp={fp:.4f}")
                ok = fp <= Y.VAL_FP_MAX
                if ok and (best is None or not best[2] or rec > best[1]):
                    best = (tau, rec, ok)
            chosen[(g, f)] = best[0] if best else min(Y.TAUS)
    res["tau"] = {f"{g}/{f}": t for (g, f), t in chosen.items()}
    if with_lstm:
        log("LSTM on whole train period")
        scores["train"] = lstm_scores(corpus, "train", split["train"], enc, vocabs["train"], raw_pool, log)
    test_fam = corpus.family[split["test"]]
    for g in gens + ["copy"]:
        text, per = [], {}
        for f in fams:
            rules = build(g, corpus, split["train"], chosen.get((g, f)), scores.get("train"), f)
            src = Y.to_yara(rules, f, g) if rules else ""
            text.append(src)
            parsed = Y.parse_yara(src) if rules else []
            rec, fp = rates(fire(parsed, test_docs), test_fam == f)
            per[f] = {"recall": round(rec, 4), "fp": round(fp, 5), "rules": len(rules),
                      "strings": sum(len(s) for s, _ in rules), "test_reports": int((test_fam == f).sum())}
            log(f"test {g} {f}: {per[f]}")
        with open(os.path.join(out, f"rules_{g}.yar"), "w", encoding="utf-8") as fh:
            fh.write("// Generated by tools/eval_rq3.py; matched on behaviour report text, not files.\n\n")
            fh.write("\n".join(t for t in text if t))
        res["families"][g] = per
        ok = [v for v in per.values() if v["test_reports"] > 0]
        res["macro"][g] = {"recall": round(float(np.mean([v["recall"] for v in ok])), 4),
                           "fp": round(float(np.mean([v["fp"] for v in ok])), 5)}
    m = res["macro"]
    res["decision"] = {g: ("yes" if m[g]["recall"] >= 0.5 and m[g]["fp"] <= 0.01 and m["copy"]["recall"] < 0.2
                           else "no") for g in gens}
    if with_lstm:
        res["decision"]["lstm_better_than_contrast"] = (
            "yes" if m["lstm"]["recall"] > m["contrast"]["recall"] and m["lstm"]["fp"] <= m["contrast"]["fp"] + 0.001
            else "no")
    with open(os.path.join(out, "rq3.json"), "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=1)
    with open(os.path.join(out, "rq3.md"), "w", encoding="utf-8") as fh:
        fh.write(to_md(res))
    log(f"saved {out}")
    return res


def to_md(r):
    L = [f"# RQ3 development round (Avast-CTU CAPE), {r['date'][:10]}", "",
         f"Plan: {r['plan']} (frozen before the run). Reports: " +
         ", ".join(f"{k} {v}" for k, v in r["counts"].items()) + ".", "",
         "Decision (rule fixed in the plan): " + ", ".join(f"{k}: {v}" for k, v in r["decision"].items()), "",
         "| Generator | Macro recall (test) | Macro false-positive share (test) |", "|---|---|---|"]
    L += [f"| {g} | {v['recall']:.4f} | {v['fp']:.5f} |" for g, v in r["macro"].items()]
    for g, per in r["families"].items():
        L += ["", f"## {g}", "", "| Family | Test reports | Recall | FP share | Rules | Strings |", "|---|---|---|---|---|---|"]
        L += [f"| {f} | {v['test_reports']} | {v['recall']:.4f} | {v['fp']:.5f} | {v['rules']} | {v['strings']} |"
              for f, v in per.items()]
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int)
    ap.add_argument("--out")
    ap.add_argument("--no-lstm", action="store_true")
    a = ap.parse_args(argv)
    run(a.limit, a.out, not a.no_lstm)
    return 0


if __name__ == "__main__":
    sys.exit(main())
