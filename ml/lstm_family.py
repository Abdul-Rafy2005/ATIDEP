"""
LSTM malware family classifier on API-call sequences (FYP-II, proposal Module 5).

Data: Mal-API-2019 (tools/download_malapi.py), 7107 sequences, 8 families.
Text only: API names recorded by Cuckoo Sandbox. No malware is used here.

Method (fixed, written before the first run):
  - Split: stratified 70 / 15 / 15 (train / validation / test), seed 100.
    The test part is used once, by the model with the best validation macro F1.
  - Each sequence: repeats in a row collapsed to one call, then the first
    MAX_LEN calls kept. Vocabulary: APIs seen at least twice in train; others
    map to <unk>.
  - Model: embedding 64, one LSTM layer 128, last hidden state to 8 classes.
    Sequences are left-padded; batches hold sequences of similar length.
    Adam, learning rate 1e-3, batch 64, up to EPOCHS epochs. CPU only.
  - Baseline on the same split: nearest centroid on API count vectors
    (numpy only), so the LSTM number can be compared with something simple.
  - Reported: accuracy, macro F1, per-family F1 and the confusion matrix.

Usage:
  python -m ml.lstm_family train [--epochs 15] [--max-len 400] [--out DIR] [--limit N]
  python -m ml.lstm_family predict MODEL_DIR SANDBOX_REPORT.json
"""
import argparse
import datetime
import json
import os
import random
import sys
import time
from collections import Counter
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parent.parent
DATA = REPO / "data" / "external" / "mal_api_2019"
SEED = 100
MAX_LEN = 400
EPOCHS = 15


def collapse(calls):
    out = []
    for c in calls:
        if not out or out[-1] != c:
            out.append(c)
    return out


def load_dataset(limit=None):
    seqs_path, labels_path = DATA / "all_analysis_data.txt", DATA / "labels.csv"
    if not seqs_path.exists():
        raise FileNotFoundError("Dataset missing. Run: python tools/download_malapi.py")
    labels = [x.strip() for x in labels_path.read_text(encoding="utf-8").splitlines() if x.strip()]
    seqs = []
    with open(seqs_path, encoding="utf-8") as f:
        for line in f:
            seqs.append(collapse(line.lower().split()))
    if len(seqs) != len(labels):
        raise ValueError(f"{len(seqs)} sequences but {len(labels)} labels")
    if limit:
        seqs, labels = seqs[:limit], labels[:limit]
    return seqs, labels


def split(labels, seed=SEED, parts=(0.70, 0.15)):
    """Stratified split. Returns train, validation and test index lists."""
    rng = random.Random(seed)
    by = {}
    for i, y in enumerate(labels):
        by.setdefault(y, []).append(i)
    tr, va, te = [], [], []
    for y in sorted(by):
        idx = by[y][:]
        rng.shuffle(idx)
        a = int(round(len(idx) * parts[0]))
        b = a + int(round(len(idx) * parts[1]))
        tr += idx[:a]
        va += idx[a:b]
        te += idx[b:]
    return sorted(tr), sorted(va), sorted(te)


def build_vocab(seqs, min_count=2):
    c = Counter(api for s in seqs for api in s)
    vocab = {"<pad>": 0, "<unk>": 1}
    for api, n in sorted(c.items(), key=lambda kv: (-kv[1], kv[0])):
        if n >= min_count:
            vocab[api] = len(vocab)
    return vocab


def encode(seq, vocab, max_len):
    ids = [vocab.get(a, 1) for a in seq[:max_len]]
    return ids or [1]


def metrics(y_true, y_pred, classes):
    k = len(classes)
    cm = np.zeros((k, k), dtype=int)
    for t, p in zip(y_true, y_pred):
        cm[t, p] += 1
    per = {}
    for i, c in enumerate(classes):
        tp = cm[i, i]
        prec = tp / cm[:, i].sum() if cm[:, i].sum() else 0.0
        rec = tp / cm[i, :].sum() if cm[i, :].sum() else 0.0
        per[c] = round(float(2 * prec * rec / (prec + rec)) if prec + rec else 0.0, 4)
    return {"accuracy": round(float(np.trace(cm) / max(1, cm.sum())), 4),
            "macro_f1": round(float(np.mean(list(per.values()))), 4),
            "per_family_f1": per, "confusion": cm.tolist(), "n": int(cm.sum())}


def centroid_baseline(seqs, y, tr, te, vocab, classes):
    """Nearest centroid (cosine) on API count vectors."""
    def vec(s):
        v = np.zeros(len(vocab), dtype=np.float32)
        for a in s:
            v[vocab.get(a, 1)] += 1
        v = np.log1p(v)
        n = np.linalg.norm(v)
        return v / n if n else v
    X = np.stack([vec(s) for s in seqs])
    cents = np.stack([X[[i for i in tr if y[i] == c]].mean(0) for c in range(len(classes))])
    cents /= np.linalg.norm(cents, axis=1, keepdims=True) + 1e-9
    pred = (X[te] @ cents.T).argmax(1)
    return metrics([y[i] for i in te], pred.tolist(), classes)


def _torch():
    import torch
    from torch import nn

    class Net(nn.Module):
        def __init__(self, n_vocab, n_class, emb=64, hidden=128):
            super().__init__()
            self.emb = nn.Embedding(n_vocab, emb, padding_idx=0)
            self.lstm = nn.LSTM(emb, hidden, batch_first=True)
            self.out = nn.Linear(hidden, n_class)

        def forward(self, x, lengths=None):
            # x is left-padded, so the last time step is the last real call of every row.
            # (Packed sequences were about 40 times slower on CPU in our check.)
            _, (h, _) = self.lstm(self.emb(x))
            return self.out(h[-1])
    return torch, nn, Net


def _batch(torch, ids_list):
    lengths = torch.tensor([len(s) for s in ids_list])
    x = torch.zeros(len(ids_list), int(lengths.max()), dtype=torch.long)
    for i, s in enumerate(ids_list):
        x[i, x.shape[1] - len(s):] = torch.tensor(s)
    return x, lengths


def _predict_ids(torch, net, ids, bs=256):
    net.eval()
    order = sorted(range(len(ids)), key=lambda j: len(ids[j]))
    probs = [None] * len(ids)
    with torch.no_grad():
        for i in range(0, len(order), bs):
            chunk = order[i:i + bs]
            x, ln = _batch(torch, [ids[j] for j in chunk])
            for j, row in zip(chunk, torch.softmax(net(x, ln), dim=1).numpy()):
                probs[j] = row
    return np.stack(probs)


def train(epochs=EPOCHS, max_len=MAX_LEN, out=None, limit=None, log=print):
    torch, nn, Net = _torch()
    torch.manual_seed(SEED)
    random.seed(SEED)
    np.random.seed(SEED)
    torch.set_num_threads(max(1, os.cpu_count() or 1))
    seqs, labels = load_dataset(limit)
    classes = sorted(set(labels))
    y = [classes.index(v) for v in labels]
    tr, va, te = split(labels)
    vocab = build_vocab([seqs[i] for i in tr])
    ids = [encode(s, vocab, max_len) for s in seqs]
    net = Net(len(vocab), len(classes))
    opt = torch.optim.Adam(net.parameters(), lr=1e-3)
    lossf = nn.CrossEntropyLoss()
    best, best_state, history = -1.0, None, []
    rng = random.Random(SEED)
    t0 = time.time()
    for ep in range(1, epochs + 1):
        net.train()
        # Batches of similar length (less padding), in random order.
        order = tr[:]
        rng.shuffle(order)
        order.sort(key=lambda j: len(ids[j]))
        batches = [order[i:i + 64] for i in range(0, len(order), 64)]
        rng.shuffle(batches)
        total = 0.0
        for b in batches:
            x, ln = _batch(torch, [ids[j] for j in b])
            opt.zero_grad()
            loss = lossf(net(x, ln), torch.tensor([y[j] for j in b]))
            loss.backward()
            nn.utils.clip_grad_norm_(net.parameters(), 1.0)
            opt.step()
            total += float(loss.detach()) * len(b)
        vm = metrics([y[i] for i in va], _predict_ids(torch, net, [ids[i] for i in va]).argmax(1).tolist(), classes)
        history.append({"epoch": ep, "train_loss": round(total / len(tr), 4), "val_accuracy": vm["accuracy"],
                        "val_macro_f1": vm["macro_f1"]})
        log(f"epoch {ep:2d}  loss {total / len(tr):.4f}  val acc {vm['accuracy']:.4f}  "
            f"val macro F1 {vm['macro_f1']:.4f}  ({time.time() - t0:.0f}s)")
        if vm["macro_f1"] > best:
            best = vm["macro_f1"]
            best_state = {k: v.clone() for k, v in net.state_dict().items()}
            best_epoch = ep
    net.load_state_dict(best_state)
    test = metrics([y[i] for i in te], _predict_ids(torch, net, [ids[i] for i in te]).argmax(1).tolist(), classes)
    base = centroid_baseline(seqs, y, tr, te, vocab, classes)
    result = {
        "dataset": "Mal-API-2019 (ocatak/malware_api_class @ 446f0c7)", "samples": len(seqs),
        "split": {"train": len(tr), "validation": len(va), "test": len(te), "seed": SEED},
        "settings": {"max_len": max_len, "epochs": epochs, "best_epoch": best_epoch, "emb": 64, "hidden": 128,
                     "lr": 1e-3, "batch": 64, "vocab": len(vocab), "torch": torch.__version__},
        "classes": classes, "history": history, "lstm_test": test, "centroid_baseline_test": base,
        "train_seconds": round(time.time() - t0, 1),
        "date": datetime.datetime.now().isoformat(timespec="seconds"),
    }
    if out:
        out = Path(out)
        out.mkdir(parents=True, exist_ok=True)
        torch.save(net.state_dict(), out / "model.pt")
        (out / "vocab.json").write_text(json.dumps({"vocab": vocab, "classes": classes, "max_len": max_len}),
                                        encoding="utf-8")
        (out / "metrics.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
        (out / "metrics.md").write_text(report_md(result), encoding="utf-8")
    return result


def report_md(r):
    lt, b = r["lstm_test"], r["centroid_baseline_test"]
    s = r["settings"]
    lines = [f"# LSTM family classifier, {r['date'][:10]}", "",
             f"Dataset: {r['dataset']}, {r['samples']} sequences, {len(r['classes'])} families. "
             f"Split {r['split']['train']}/{r['split']['validation']}/{r['split']['test']} (seed {r['split']['seed']}).",
             f"Model: embedding {s['emb']}, LSTM {s['hidden']}, max length {s['max_len']} after collapsing repeats, "
             f"best epoch {s['best_epoch']} of {s['epochs']} by validation macro F1. CPU, torch {s['torch']}. "
             f"Training time {r['train_seconds']} s. One run, one seed.", "",
             "| Model (test set) | Accuracy | Macro F1 |", "|---|---|---|",
             f"| LSTM | {lt['accuracy']:.4f} | {lt['macro_f1']:.4f} |",
             f"| Nearest centroid on API counts (baseline) | {b['accuracy']:.4f} | {b['macro_f1']:.4f} |", "",
             "| Family | LSTM F1 | Baseline F1 |", "|---|---|---|"]
    lines += [f"| {c} | {lt['per_family_f1'][c]:.4f} | {b['per_family_f1'][c]:.4f} |" for c in r["classes"]]
    lines += ["", "LSTM confusion matrix (rows = true, columns = predicted):", "",
              "| | " + " | ".join(r["classes"]) + " |", "|---" * (len(r["classes"]) + 1) + "|"]
    lines += [f"| {c} | " + " | ".join(str(v) for v in row) + " |" for c, row in zip(r["classes"], lt["confusion"])]
    return "\n".join(lines) + "\n"


def load_model(model_dir):
    torch, _, Net = _torch()
    d = Path(model_dir)
    meta = json.loads((d / "vocab.json").read_text(encoding="utf-8"))
    net = Net(len(meta["vocab"]), len(meta["classes"]))
    net.load_state_dict(torch.load(d / "model.pt", map_location="cpu"))
    net.eval()
    return {"torch": torch, "net": net, **meta}


def predict(model, api_calls):
    """Family guess for one API-call list. Returns {family, score, scores}."""
    ids = encode(collapse([a.lower() for a in api_calls]), model["vocab"], model["max_len"])
    p = _predict_ids(model["torch"], model["net"], [ids])[0]
    k = int(p.argmax())
    unknown = sum(1 for a in api_calls if a.lower() not in model["vocab"])
    return {"family": model["classes"][k], "score": float(p[k]),
            "scores": {c: round(float(v), 4) for c, v in zip(model["classes"], p)},
            "unknown_api_share": round(unknown / max(1, len(api_calls)), 3)}


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("train")
    t.add_argument("--epochs", type=int, default=EPOCHS)
    t.add_argument("--max-len", type=int, default=MAX_LEN)
    t.add_argument("--limit", type=int, default=None)
    t.add_argument("--out", default=None)
    p = sub.add_parser("predict")
    p.add_argument("model_dir")
    p.add_argument("report")
    a = ap.parse_args(argv)
    if a.cmd == "train":
        out = a.out or REPO / "results" / "runs" / f"{datetime.datetime.now():%Y%m%d_%H%M}_lstm_family"
        r = train(a.epochs, a.max_len, out, a.limit)
        print(report_md(r))
        print(f"Saved to {out}")
    else:
        from sandbox.report_reader import read_sandbox_report
        rep = read_sandbox_report(a.report)
        print(json.dumps(predict(load_model(a.model_dir), rep["api_calls"]), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
