"""
Family classifier, round 2 (FYP-II Module 5). Plan written before any round 2 run (2026-12-12):

  Same data and split as round 1 (ml/lstm_family.py: Mal-API-2019, stratified
  70/15/15, seed 100). Round 1 (LSTM, last state, first 400 calls) scored test
  accuracy 0.4592, macro F1 0.4536.

  Candidates, each trained on train only, compared on VALIDATION macro F1 only:
    A  bilstm_pool  embedding 64, forward and backward LSTM 128 (each reads real calls first), max-pool over time,
                    dropout 0.3, first 1000 calls after collapsing repeats
    B  cnn          embedding 64, 1D convolutions (kernel 3, 5, 7; 128 filters
                    each), max-pool over time, dropout 0.3, first 1000 calls
    C  tfidf_lr     TF-IDF of API 1-grams and 2-grams (seen at least 3 times in
                    train), L2-normalised, logistic regression (softmax) with
                    weight decay, all calls after collapsing repeats
  Neural models: Adam 1e-3, batch 64, up to 20 epochs, best epoch by validation
  macro F1. TF-IDF+LR: weight decay chosen from {1e-5, 1e-4, 1e-3} on validation.

  The single best candidate by validation macro F1 is then scored on the test
  split ONCE. Nothing else is changed after that.

Usage: python -m ml.family_round2 [--out DIR] [--limit N] [--epochs 20]
"""
import argparse
import datetime
import json
import math
import random
import sys
import time
from collections import Counter
from pathlib import Path

import numpy as np

from ml import lstm_family as L

REPO = Path(__file__).resolve().parent.parent
MAX_LEN = 1000


def _nets():
    import torch
    from torch import nn

    class BiLSTMPool(nn.Module):
        def __init__(self, n_vocab, n_class):
            super().__init__()
            self.emb = nn.Embedding(n_vocab, 64, padding_idx=0)
            # Two one-way LSTMs instead of bidirectional=True: with left padding, a
            # bidirectional LSTM's forward pass reads the padding first, so the result
            # would depend on how long the other sequences in the batch are.
            self.fwd = nn.LSTM(64, 128, batch_first=True)
            self.bwd = nn.LSTM(64, 128, batch_first=True)
            self.drop = nn.Dropout(0.3)
            self.out = nn.Linear(256, n_class)

        def forward(self, x):
            T = x.shape[1]
            mask = x != 0
            pad = T - mask.sum(dim=1, keepdim=True)
            # Left padding -> right padding (real calls first) for the forward LSTM.
            idx = (torch.arange(T).unsqueeze(0) + pad) % T
            xr = torch.gather(x, 1, idx)
            hf, _ = self.fwd(self.emb(xr))
            hf = hf.masked_fill(~torch.gather(mask, 1, idx).unsqueeze(-1), -1e4)
            # The backward LSTM reads the left-padded row reversed: real calls first, padding last.
            hb, _ = self.bwd(self.emb(x.flip(1)))
            hb = hb.masked_fill(~mask.flip(1).unsqueeze(-1), -1e4)
            return self.out(self.drop(torch.cat([hf.max(dim=1).values, hb.max(dim=1).values], dim=1)))

    class CNN(nn.Module):
        def __init__(self, n_vocab, n_class):
            super().__init__()
            self.emb = nn.Embedding(n_vocab, 64, padding_idx=0)
            self.convs = nn.ModuleList([nn.Conv1d(64, 128, k, padding=k // 2) for k in (3, 5, 7)])
            self.drop = nn.Dropout(0.3)
            self.out = nn.Linear(384, n_class)

        def forward(self, x):
            e = self.emb(x).transpose(1, 2)
            mask = (x != 0).unsqueeze(1)
            pooled = [torch.relu(c(e)).masked_fill(~mask, -1e4).max(dim=2).values for c in self.convs]
            return self.out(self.drop(torch.cat(pooled, dim=1)))

    return torch, nn, {"bilstm_pool": BiLSTMPool, "cnn": CNN}


def _batches(idx, ids, rng, size=64):
    order = idx[:]
    rng.shuffle(order)
    order.sort(key=lambda j: len(ids[j]))
    bs = [order[i:i + size] for i in range(0, len(order), size)]
    rng.shuffle(bs)
    return bs


def _predict(torch, net, ids, bs=128):
    net.eval()
    order = sorted(range(len(ids)), key=lambda j: len(ids[j]))
    probs = [None] * len(ids)
    with torch.no_grad():
        for i in range(0, len(order), bs):
            chunk = order[i:i + bs]
            x, _ = L._batch(torch, [ids[j] for j in chunk])
            for j, row in zip(chunk, torch.softmax(net(x), dim=1).numpy()):
                probs[j] = row
    return np.stack(probs)


def train_neural(kind, seqs, y, tr, va, classes, epochs, log):
    torch, nn, NETS = _nets()
    torch.manual_seed(L.SEED)
    rng = random.Random(L.SEED)
    vocab = L.build_vocab([seqs[i] for i in tr])
    ids = [L.encode(s, vocab, MAX_LEN) for s in seqs]
    net = NETS[kind](len(vocab), len(classes))
    opt = torch.optim.Adam(net.parameters(), lr=1e-3)
    lossf = nn.CrossEntropyLoss()
    best, best_state, best_ep, hist = -1.0, None, 0, []
    t0 = time.time()
    for ep in range(1, epochs + 1):
        net.train()
        for b in _batches(tr, ids, rng):
            x, _ = L._batch(torch, [ids[j] for j in b])
            opt.zero_grad()
            loss = lossf(net(x), torch.tensor([y[j] for j in b]))
            loss.backward()
            nn.utils.clip_grad_norm_(net.parameters(), 1.0)
            opt.step()
        vm = L.metrics([y[i] for i in va], _predict(torch, net, [ids[i] for i in va]).argmax(1).tolist(), classes)
        hist.append({"epoch": ep, "val_accuracy": vm["accuracy"], "val_macro_f1": vm["macro_f1"]})
        log(f"{kind} epoch {ep:2d} val acc {vm['accuracy']:.4f} macro F1 {vm['macro_f1']:.4f} ({time.time() - t0:.0f}s)")
        if vm["macro_f1"] > best:
            best, best_ep = vm["macro_f1"], ep
            best_state = {k: v.clone() for k, v in net.state_dict().items()}
    net.load_state_dict(best_state)

    def predict(idx):
        return _predict(torch, net, [ids[i] for i in idx]).argmax(1).tolist()
    return {"val_macro_f1": best, "best_epoch": best_ep, "history": hist, "predict": predict,
            "seconds": round(time.time() - t0, 1), "vocab": len(vocab)}


def _ngrams(seq):
    out = Counter(seq)
    out.update(a + " " + b for a, b in zip(seq, seq[1:]))
    return out


def train_tfidf(seqs, y, tr, va, classes, log):
    import torch
    torch.manual_seed(L.SEED)
    counts = [_ngrams(s) for s in seqs]
    df = Counter()
    for i in tr:
        df.update(set(counts[i]))
    feats = {g: k for k, g in enumerate(sorted(g for g, n in df.items() if n >= 3))}
    n_tr = len(tr)
    idf = np.zeros(len(feats), dtype=np.float32)
    for g, k in feats.items():
        idf[k] = math.log((1 + n_tr) / (1 + df[g])) + 1
    X = np.zeros((len(seqs), len(feats)), dtype=np.float32)
    for i, c in enumerate(counts):
        for g, n in c.items():
            k = feats.get(g)
            if k is not None:
                X[i, k] = (1 + math.log(n)) * idf[k]
    X /= np.linalg.norm(X, axis=1, keepdims=True) + 1e-9
    Xt = torch.tensor(X)
    yt = torch.tensor(y)
    best = None
    t0 = time.time()
    for wd in (1e-5, 1e-4, 1e-3):
        torch.manual_seed(L.SEED)
        W = torch.nn.Linear(X.shape[1], len(classes))
        opt = torch.optim.Adam(W.parameters(), lr=1e-2, weight_decay=wd)
        tri = torch.tensor(tr)
        for _ in range(300):
            opt.zero_grad()
            loss = torch.nn.functional.cross_entropy(W(Xt[tri]), yt[tri])
            loss.backward()
            opt.step()
        with torch.no_grad():
            pv = W(Xt[torch.tensor(va)]).argmax(1).tolist()
        vm = L.metrics([y[i] for i in va], pv, classes)
        log(f"tfidf_lr weight decay {wd:g}: val acc {vm['accuracy']:.4f} macro F1 {vm['macro_f1']:.4f}")
        if best is None or vm["macro_f1"] > best[0]:
            best = (vm["macro_f1"], wd, W)
    _, wd, W = best

    def predict(idx):
        with torch.no_grad():
            return W(Xt[torch.tensor(idx)]).argmax(1).tolist()
    return {"val_macro_f1": best[0], "weight_decay": wd, "features": len(feats), "predict": predict,
            "seconds": round(time.time() - t0, 1)}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=None)
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--epochs", type=int, default=20)
    a = ap.parse_args(argv)
    log = lambda s: print(s, flush=True)  # noqa: E731
    seqs, labels = L.load_dataset(a.limit)
    classes = sorted(set(labels))
    y = [classes.index(v) for v in labels]
    tr, va, te = L.split(labels)
    cands = {"tfidf_lr": train_tfidf(seqs, y, tr, va, classes, log)}
    for kind in ("cnn", "bilstm_pool"):
        cands[kind] = train_neural(kind, seqs, y, tr, va, classes, a.epochs, log)
    chosen = max(cands, key=lambda k: cands[k]["val_macro_f1"])
    test = L.metrics([y[i] for i in te], cands[chosen]["predict"](te), classes)
    log(f"chosen on validation: {chosen}; test accuracy {test['accuracy']:.4f} macro F1 {test['macro_f1']:.4f}")
    result = {
        "date": datetime.datetime.now().isoformat(timespec="seconds"),
        "split": {"train": len(tr), "validation": len(va), "test": len(te), "seed": L.SEED},
        "candidates": {k: {kk: vv for kk, vv in v.items() if kk != "predict"} for k, v in cands.items()},
        "chosen": chosen, "test": test, "classes": classes,
        "round1_test": {"accuracy": 0.4592, "macro_f1": 0.4536},
    }
    if a.out or not a.limit:
        out = Path(a.out or REPO / "results" / "runs" / f"{datetime.datetime.now():%Y%m%d_%H%M}_family_round2")
        out.mkdir(parents=True, exist_ok=True)
        (out / "metrics.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
        (out / "metrics.md").write_text(to_md(result), encoding="utf-8")
        log(f"Saved to {out}")
    return result


def to_md(r):
    lines = [f"# Family classifier round 2, {r['date'][:10]}", "",
             "Plan fixed before the run (ml/family_round2.py docstring). Same split as round 1. "
             "Candidates compared on validation macro F1; only the chosen one is scored on test.", "",
             "| Candidate | Validation macro F1 | Notes |", "|---|---|---|"]
    for k, v in r["candidates"].items():
        note = (f"weight decay {v['weight_decay']:g}, {v['features']} features" if k == "tfidf_lr"
                else f"best epoch {v['best_epoch']}")
        lines.append(f"| {k} | {v['val_macro_f1']:.4f} | {note}, {v['seconds']} s |")
    t = r["test"]
    lines += ["", f"Chosen: {r['chosen']}. Test accuracy {t['accuracy']:.4f}, macro F1 {t['macro_f1']:.4f} "
              f"(round 1 LSTM: {r['round1_test']['accuracy']:.4f}, {r['round1_test']['macro_f1']:.4f}).", "",
              "| Family | Test F1 |", "|---|---|"]
    lines += [f"| {c} | {t['per_family_f1'][c]:.4f} |" for c in r["classes"]]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
