"""
Save and use the CAPE family classifier (ml/cape_family.py) outside the experiment.

ml/cape_family.py measured the model (results/runs/20261212_2152_cape_family: test accuracy
0.9491, macro F1 0.9243) but kept no weights. This file trains the same chosen setting on the
same train period (seed 100), checks that the test accuracy is the measured one, and saves:
  model.npz   W (features x families), b, idf
  meta.json   vocabulary, families, setting, the test accuracy it reproduced

predict(model, raw_report) gives the closest of the 10 Avast-CTU families for a CAPE report
that has behavior.summary. It is a guess among those 10 only: a report from any other family
still gets one of them, so the page must show it as a guess.

Usage: python -m ml.cape_family_model [--out DIR]
"""
import argparse
import datetime
import json
import math
import sys
from pathlib import Path

import numpy as np

from ml import cape_family as cf

SOURCE_RUN = cf.REPO / "results" / "runs" / "20261212_2152_cape_family"
MIN_KNOWN = 5  # fewer known tokens than this: no guess


def build_vocab(rows, fit_idx, use_static, min_df=5):
    """Same vocabulary and idf as cf.vectorise (checked by a test)."""
    import collections
    df = collections.Counter()
    for i in fit_idx:
        df.update(rows[i]["b"] + (rows[i]["s"] if use_static else []))
    vocab = sorted(t for t, n in df.items() if n >= min_df)
    n_fit = len(fit_idx)
    idf = np.array([math.log((1 + n_fit) / (1 + df[t])) + 1 for t in vocab], dtype=np.float32)
    return vocab, idf


def train_and_save(out, rows=None, log=print):
    chosen = json.loads((SOURCE_RUN / "metrics.json").read_text(encoding="utf-8"))
    measured = chosen["test"]["accuracy"]
    setting = chosen["chosen"]
    rows = rows if rows is not None else cf.load()
    classes = sorted({r["family"] for r in rows})
    y = [classes.index(r["family"]) for r in rows]
    train = [i for i, r in enumerate(rows) if r["date"] < cf.SPLIT_DATE]
    test = [i for i, r in enumerate(rows) if r["date"] >= cf.SPLIT_DATE]
    use_static = setting["features"] == "all"
    X, nf = cf.vectorise(rows, train, use_static)
    pred = cf.train_lr(X, nf, y, train, len(classes), setting["weight_decay"])
    acc = cf.metrics([y[i] for i in test], pred(test), classes)["accuracy"]
    log(f"test accuracy {acc:.4f} (measured run: {measured:.4f})")
    vocab, idf = build_vocab(rows, train, use_static)
    W, b = (t.detach().numpy() for t in pred.weights)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(out / "model.npz", W=W.astype(np.float32), b=b.astype(np.float32), idf=idf)
    meta = {"date": datetime.datetime.now().isoformat(timespec="seconds"), "families": classes,
            "features": setting["features"], "weight_decay": setting["weight_decay"], "vocab": vocab,
            "trained_on": f"Avast-CTU reports first seen before {cf.SPLIT_DATE} ({len(train)})",
            "test_accuracy": acc, "measured_run": SOURCE_RUN.name, "measured_test_accuracy": measured}
    (out / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
    log(f"Saved to {out}")
    return acc, measured


def load_model(folder):
    folder = Path(folder)
    meta = json.loads((folder / "meta.json").read_text(encoding="utf-8"))
    z = np.load(folder / "model.npz")
    return {"meta": meta, "W": z["W"], "b": z["b"], "idf": z["idf"],
            "index": {t: k for k, t in enumerate(meta["vocab"])}}


def predict(model, raw_report):
    """{'family', 'score', 'top3', 'known_tokens'} or None when the report has too little
    the model knows (no behavior.summary, or fewer than MIN_KNOWN known tokens)."""
    beh, stat = cf.tokens(raw_report)
    toks = beh + (stat if model["meta"]["features"] == "all" else [])
    ids = sorted({model["index"][t] for t in toks if t in model["index"]})
    if len(ids) < MIN_KNOWN:
        return None
    w = model["idf"][ids]
    w = w / (float(np.linalg.norm(w)) or 1.0)
    z = w @ model["W"][ids] + model["b"]
    p = np.exp(z - z.max())
    p /= p.sum()
    fams = model["meta"]["families"]
    order = np.argsort(-p)
    return {"family": fams[order[0]], "score": round(float(p[order[0]]), 4),
            "top3": [[fams[k], round(float(p[k]), 4)] for k in order[:3]], "known_tokens": len(ids),
            "families_known": fams}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(cf.REPO / "results" / "runs" /
                                         f"{datetime.datetime.now():%Y%m%d_%H%M}_cape_family_model"))
    a = ap.parse_args(argv)
    acc, measured = train_and_save(a.out)
    return abs(acc - measured) < 1e-4


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
