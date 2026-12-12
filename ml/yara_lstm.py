"""
LSTM behaviour profiler for RQ3 (data/rq3/PLAN.md, generator "lstm").

Each report is a sequence of artifact tokens: fields in the fixed order of ml.yara_profile.FIELDS,
each field in the report's own order, token = "<field index>:<normalised value>" (normalisation from
ml.cape_family.norm). Implementation limits (not in the plan, fixed before the run): at most 64
artifacts per field and 512 per report; vocabulary = tokens in at least 5 training reports.

The model is a one-way LSTM over packed sequences (padding never reaches it), classifying the
family from the last hidden state. A candidate string's importance for family F is the mean drop in
P(F) when every artifact containing the string is removed, over up to 200 F reports holding it.
"""
import collections

import numpy as np
import torch
from torch import nn
from torch.nn.utils.rnn import pack_padded_sequence

from ml.cape_family import norm

PER_FIELD, MAX_LEN, MIN_DF = 64, 512, 5
EMB, HID = 64, 128
EPOCHS, BATCH, LR = 6, 128, 2e-3
SEED = 100


def token_strings(artifact_list):
    count, out = collections.Counter(), []
    for f, v in artifact_list:
        if count[f] < PER_FIELD and len(out) < MAX_LEN:
            count[f] += 1
            out.append(f"{f}:{norm(v)}")
    return out


def kept_artifacts(artifact_list):
    """The artifacts that token_strings keeps, in the same order."""
    count, out = collections.Counter(), []
    for f, v in artifact_list:
        if count[f] < PER_FIELD and len(out) < MAX_LEN:
            count[f] += 1
            out.append((f, v))
    return out


class Vocab:
    def __init__(self, seqs):
        df = collections.Counter()
        for s in seqs:
            df.update(set(s))
        self.index = {t: i + 2 for i, t in enumerate(sorted(t for t, n in df.items() if n >= MIN_DF))}

    def encode(self, seq):
        return np.asarray([self.index.get(t, 1) for t in seq] or [1], dtype=np.int64)  # 1 = unknown

    def __len__(self):
        return len(self.index) + 2


class Profiler(nn.Module):
    def __init__(self, n_vocab, n_classes):
        super().__init__()
        self.emb = nn.Embedding(n_vocab, EMB, padding_idx=0)
        self.lstm = nn.LSTM(EMB, HID, batch_first=True)
        self.out = nn.Linear(HID, n_classes)

    def forward(self, padded, lengths):
        packed = pack_padded_sequence(self.emb(padded), lengths.cpu(), batch_first=True, enforce_sorted=False)
        _, (h, _) = self.lstm(packed)
        return self.out(h[-1])


def _pad(seqs):
    lengths = torch.tensor([len(s) for s in seqs])
    x = torch.zeros(len(seqs), int(lengths.max()), dtype=torch.long)
    for i, s in enumerate(seqs):
        x[i, :len(s)] = torch.as_tensor(s)
    return x, lengths


def train(encoded, labels, n_classes, log=print):
    torch.manual_seed(SEED)
    rng = np.random.default_rng(SEED)
    model = Profiler(int(max(int(s.max()) for s in encoded)) + 1, n_classes)
    opt = torch.optim.Adam(model.parameters(), lr=LR)
    y = torch.as_tensor(labels)
    order = np.argsort([len(s) for s in encoded], kind="stable")   # length buckets: less padding
    batches = [order[i:i + BATCH] for i in range(0, len(order), BATCH)]
    for ep in range(EPOCHS):
        model.train()
        total = 0.0
        for b in rng.permutation(len(batches)):
            idx = batches[b]
            x, ln = _pad([encoded[i] for i in idx])
            loss = nn.functional.cross_entropy(model(x, ln), y[idx])
            opt.zero_grad()
            loss.backward()
            opt.step()
            total += float(loss.detach()) * len(idx)
        log(f"  lstm epoch {ep + 1}/{EPOCHS} loss {total / len(order):.4f}")
    model.eval()
    return model


@torch.no_grad()
def predict_proba(model, seqs, batch=256):
    out = []
    for i in range(0, len(seqs), batch):
        x, ln = _pad(seqs[i:i + batch])
        out.append(torch.softmax(model(x, ln), 1).numpy())
    return np.concatenate(out) if out else np.zeros((0, model.out.out_features))


def occlusion_scores(model, vocab, pool, class_index, cand_strings, max_reports=200):
    """{candidate: mean drop in P(class)} over pool reports holding the candidate.

    pool: list of kept_artifacts lists for reports of the family.
    """
    base_seqs = [vocab.encode([f"{f}:{norm(v)}" for f, v in arts]) for arts in pool]
    base = predict_proba(model, base_seqs)[:, class_index]
    scores = {}
    for c in cand_strings:
        rows, seqs = [], []
        for i, arts in enumerate(pool):
            keep = [j for j, (_, v) in enumerate(arts) if c not in v]
            if len(keep) < len(arts):
                rows.append(i)
                seqs.append(base_seqs[i][keep] if keep else np.asarray([1], dtype=np.int64))
                if len(rows) >= max_reports:
                    break
        if rows:
            p = predict_proba(model, seqs)[:, class_index]
            scores[c] = float(np.mean(base[rows] - p))
    return scores
