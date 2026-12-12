"""
Malware family from real CAPE reports (Avast-CTU public CAPEv2 reduced reports).
Plan written before any run (2026-12-12):

  Data: 48,976 reduced reports (behavior.summary + static.pe), 10 families,
  data/external/avast_cape/ (not in git; tools/download_avast_cape.py).
  Split: the dataset paper's time split (Bosansky et al. 2022, arXiv 2209.03188):
  first seen before 2019-08-01 = train (paper: 37,512), later = test (paper: 11,464).
  The paper's HMIL model on reduced reports: test accuracy 94.5%.

  Model choice uses only the train period: validation = train samples first seen on
  or after 2019-06-01 (the newest part of the train period, to mimic the drift);
  fit = the older rest. Candidates, compared on validation macro F1:
    behaviour   tokens from behavior.summary only
    all         behaviour tokens + static.pe tokens (imports, sections)
  each with weight decay in {1e-6, 1e-5, 1e-4}.
  Model: TF-IDF (log term frequency, tokens seen in at least 5 fit reports, L2 norm)
  and multinomial logistic regression (PyTorch, sparse input, Adam, 12 epochs).
  The chosen setting is retrained on the whole train period and scored on the
  test period once.

Tokens (lowercase; GUIDs, long hex, digit runs and user names replaced):
  api:<dll.function> resolved APIs, key:/wkey:/dkey: registry keys (all/written/deleted),
  file:/wfile:/dfile: files and ext:<extension> of written files, mutex:, cmd:<command shape>,
  svc: started or created services; static: imp:<dll!function>, sec:<section name>.

Usage: python -m ml.cape_family [--out DIR] [--limit N]
"""
import argparse
import collections
import csv
import datetime
import gzip
import json
import math
import os
import re
import sys
import time
import zipfile
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parent.parent
DATA = REPO / "data" / "external" / "avast_cape"
CACHE = DATA / "tokens_v1.jsonl.gz"
SPLIT_DATE = "2019-08-01"
VAL_DATE = "2019-06-01"
SEED = 100
PAPER_TEST_ACCURACY = 0.945


def norm(s):
    s = s.lower().replace("\xa0", " ")
    s = re.sub(r"\{[0-9a-f-]{36}\}", "<guid>", s)
    s = re.sub(r"\\users\\[^\\]+", r"\\users\\<u>", s)
    s = re.sub(r"[0-9a-f]{12,}", "<hex>", s)
    s = re.sub(r"\d+", "#", s)
    return " ".join(s.split())[:200]


def tokens(report):
    summ = (report.get("behavior") or {}).get("summary") or {}
    pe = (report.get("static") or {}).get("pe") or {}
    beh, stat = set(), set()

    def add(prefix, values, f=norm):
        for v in values or []:
            if isinstance(v, str) and v:
                beh.add(prefix + f(v))

    add("api:", summ.get("resolved_apis"), str.lower)
    add("key:", summ.get("keys"))
    add("wkey:", summ.get("write_keys"))
    add("dkey:", summ.get("delete_keys"))
    add("file:", summ.get("files"))
    add("wfile:", summ.get("write_files"))
    add("dfile:", summ.get("delete_files"))
    add("mutex:", summ.get("mutexes"))
    add("cmd:", summ.get("executed_commands"))
    add("svc:", (summ.get("started_services") or []) + (summ.get("created_services") or []))
    for f in summ.get("write_files") or []:
        if isinstance(f, str) and "." in os.path.basename(f.replace("\\", "/")):
            beh.add("ext:" + f.rsplit(".", 1)[-1].lower()[:8])
    for imp in pe.get("imports") or []:
        dll = str(imp.get("dll", "")).lower()
        for fn in imp.get("imports") or []:
            if fn.get("name"):
                stat.add(f"imp:{dll}!{str(fn['name']).lower()}")
    for sec in pe.get("sections") or []:
        stat.add("sec:" + norm(str(sec.get("name", ""))))
    return sorted(beh), sorted(stat)


def build_cache(log=print):
    """Read every report once and keep only its tokens (gzip JSON lines)."""
    with open(DATA / "public_labels.csv", encoding="utf-8") as f:
        labels = {r["sha256"]: r for r in csv.DictReader(f)}
    z = zipfile.ZipFile(DATA / "public_small_reports.zip")
    names = sorted(n for n in z.namelist() if n.endswith(".json"))
    t0 = time.time()
    with gzip.open(CACHE, "wt", encoding="utf-8") as out:
        for i, n in enumerate(names):
            sha = os.path.basename(n)[:-5]
            lab = labels[sha]
            b, s = tokens(json.loads(z.read(n)))
            out.write(json.dumps({"sha256": sha, "family": lab["classification_family"], "date": lab["date"],
                                  "b": b, "s": s}) + "\n")
            if (i + 1) % 10000 == 0:
                log(f"tokens: {i + 1}/{len(names)} ({time.time() - t0:.0f}s)")


def load(limit=None):
    if not CACHE.exists():
        build_cache()
    rows = []
    with gzip.open(CACHE, "rt", encoding="utf-8") as f:
        for line in f:
            rows.append(json.loads(line))
            if limit and len(rows) >= limit:
                break
    return rows


def vectorise(rows, fit_idx, use_static, min_df=5):
    """CSR arrays (indptr, indices, data) for all rows, vocabulary from the fit rows only."""
    toks = [r["b"] + (r["s"] if use_static else []) for r in rows]
    df = collections.Counter()
    for i in fit_idx:
        df.update(toks[i])
    vocab = {t: k for k, t in enumerate(sorted(t for t, n in df.items() if n >= min_df))}
    n_fit = len(fit_idx)
    idf = np.array([math.log((1 + n_fit) / (1 + df[t])) + 1 for t in sorted(vocab, key=vocab.get)],
                   dtype=np.float32)
    indptr, indices, data = [0], [], []
    for t in toks:
        ids = sorted({vocab[x] for x in t if x in vocab})
        w = idf[ids] if ids else np.zeros(0, dtype=np.float32)
        nrm = float(np.linalg.norm(w)) or 1.0
        indices.extend(ids)
        data.extend((w / nrm).tolist())
        indptr.append(len(indices))
    return (np.array(indptr), np.array(indices, dtype=np.int64), np.array(data, dtype=np.float32)), len(vocab)


def _batch(torch, X, idx):
    indptr, indices, data = X
    rows, cols, vals = [], [], []
    for r, i in enumerate(idx):
        a, b = indptr[i], indptr[i + 1]
        rows.extend([r] * (b - a))
        cols.extend(indices[a:b].tolist())
        vals.extend(data[a:b].tolist())
    return rows, cols, vals


def train_lr(X, n_feat, y, fit_idx, n_class, wd, epochs=12, log=None):
    import torch
    torch.manual_seed(SEED)
    rng = np.random.default_rng(SEED)
    W = torch.zeros(n_feat, n_class, requires_grad=True)
    b = torch.zeros(n_class, requires_grad=True)
    opt = torch.optim.Adam([W, b], lr=0.05, weight_decay=wd)
    yt = torch.tensor(y)
    fit_idx = np.array(fit_idx)
    for ep in range(epochs):
        order = rng.permutation(fit_idx)
        for s in range(0, len(order), 512):
            idx = order[s:s + 512]
            r, c, v = _batch(torch, X, idx)
            xb = torch.sparse_coo_tensor([r, c], v, (len(idx), n_feat))
            loss = torch.nn.functional.cross_entropy(torch.sparse.mm(xb, W) + b, yt[idx])
            opt.zero_grad()
            loss.backward()
            opt.step()

    def predict(idx):
        out = []
        with torch.no_grad():
            for s in range(0, len(idx), 2048):
                part = idx[s:s + 2048]
                r, c, v = _batch(torch, X, part)
                xb = torch.sparse_coo_tensor([r, c], v, (len(part), n_feat))
                out.extend((torch.sparse.mm(xb, W) + b).argmax(1).tolist())
        return out
    predict.weights = (W, b)  # read by ml/cape_family_model.py to save the model
    return predict


def metrics(y_true, y_pred, classes):
    n = len(classes)
    cm = np.zeros((n, n), dtype=int)
    for t, p in zip(y_true, y_pred):
        cm[t, p] += 1
    per = {}
    f1s = []
    for k, c in enumerate(classes):
        tp = cm[k, k]
        prec = tp / cm[:, k].sum() if cm[:, k].sum() else 0.0
        rec = tp / cm[k].sum() if cm[k].sum() else 0.0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
        per[c] = {"recall": round(float(rec), 4), "precision": round(float(prec), 4), "f1": round(float(f1), 4),
                  "support": int(cm[k].sum())}
        if cm[k].sum():
            f1s.append(f1)
    return {"accuracy": round(float(np.trace(cm) / cm.sum()), 4), "macro_f1": round(float(np.mean(f1s)), 4),
            "per_family": per, "confusion": cm.tolist()}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    ap.add_argument("--limit", type=int)
    a = ap.parse_args(argv)
    log = lambda s: print(s, flush=True)  # noqa: E731
    t0 = time.time()
    rows = load(a.limit)
    classes = sorted({r["family"] for r in rows})
    y = [classes.index(r["family"]) for r in rows]
    train = [i for i, r in enumerate(rows) if r["date"] < SPLIT_DATE]
    test = [i for i, r in enumerate(rows) if r["date"] >= SPLIT_DATE]
    fit = [i for i in train if rows[i]["date"] < VAL_DATE]
    val = [i for i in train if rows[i]["date"] >= VAL_DATE]
    log(f"train {len(train)} (fit {len(fit)}, validation {len(val)}), test {len(test)}")
    cands = []
    for use_static in (False, True):
        X, nf = vectorise(rows, fit, use_static)
        for wd in (1e-6, 1e-5, 1e-4):
            pred = train_lr(X, nf, y, fit, len(classes), wd)
            m = metrics([y[i] for i in val], pred(val), classes)
            name = "all" if use_static else "behaviour"
            cands.append({"features": name, "weight_decay": wd, "n_features": nf,
                          "val_accuracy": m["accuracy"], "val_macro_f1": m["macro_f1"]})
            log(f"{name:9} wd {wd:g}: {nf} features, val acc {m['accuracy']:.4f} macro F1 {m['macro_f1']:.4f}")
    best = max(cands, key=lambda c: c["val_macro_f1"])
    X, nf = vectorise(rows, train, best["features"] == "all")
    pred = train_lr(X, nf, y, train, len(classes), best["weight_decay"])
    test_m = metrics([y[i] for i in test], pred(test), classes)
    train_m = metrics([y[i] for i in train], pred(train), classes)
    log(f"chosen {best['features']} wd {best['weight_decay']:g}: test accuracy {test_m['accuracy']:.4f}, "
        f"macro F1 {test_m['macro_f1']:.4f} (paper HMIL: accuracy {PAPER_TEST_ACCURACY})")
    result = {"date": datetime.datetime.now().isoformat(timespec="seconds"), "classes": classes,
              "split": {"train": len(train), "fit": len(fit), "validation": len(val), "test": len(test),
                        "split_date": SPLIT_DATE, "validation_from": VAL_DATE},
              "candidates": cands, "chosen": best, "train": {k: train_m[k] for k in ("accuracy", "macro_f1")},
              "test": test_m, "paper_test_accuracy": PAPER_TEST_ACCURACY, "seconds": round(time.time() - t0, 1)}
    if a.out or not a.limit:
        out = Path(a.out or REPO / "results" / "runs" / f"{datetime.datetime.now():%Y%m%d_%H%M}_cape_family")
        out.mkdir(parents=True, exist_ok=True)
        (out / "metrics.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
        (out / "metrics.md").write_text(to_md(result), encoding="utf-8")
        log(f"Saved to {out}")
    return result


def to_md(r):
    s = r["split"]
    lines = [f"# Family classifier on real CAPE reports (Avast-CTU), {r['date'][:10]}", "",
             f"Time split as in the dataset paper: before {s['split_date']} = train ({s['train']}), "
             f"later = test ({s['test']}). Choice made on validation = train samples from {s['validation_from']} "
             f"({s['validation']}), fitted on the older {s['fit']}. Test scored once.", "",
             "| Features | Weight decay | Features kept | Val accuracy | Val macro F1 |", "|---|---|---|---|---|"]
    lines += [f"| {c['features']} | {c['weight_decay']:g} | {c['n_features']} | {c['val_accuracy']:.4f} | "
              f"{c['val_macro_f1']:.4f} |" for c in r["candidates"]]
    t = r["test"]
    lines += ["", f"Chosen: {r['chosen']['features']}, weight decay {r['chosen']['weight_decay']:g}. "
              f"Train accuracy {r['train']['accuracy']:.4f}. **Test accuracy {t['accuracy']:.4f}, macro F1 "
              f"{t['macro_f1']:.4f}.** Paper's HMIL model on the same split: test accuracy {r['paper_test_accuracy']}.",
              "", "| Family | Test support | Recall | Precision | F1 |", "|---|---|---|---|---|"]
    lines += [f"| {c} | {v['support']} | {v['recall']:.4f} | {v['precision']:.4f} | {v['f1']:.4f} |"
              for c, v in t["per_family"].items()]
    lines += ["", "Confusion (rows true, columns predicted, order as above):", "", "```"]
    lines += [" ".join(f"{n:6d}" for n in row) for row in t["confusion"]]
    lines += ["```"]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
