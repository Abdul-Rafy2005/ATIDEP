"""ml/yara_lstm.py: padding-free model, field caps, and occlusion picks the informative string."""
import numpy as np
import torch

from ml import yara_lstm as L


def test_token_caps_per_field_and_total():
    arts = [(0, f"api{i}") for i in range(100)] + [(5, "c:\\a.dll")]
    toks = L.token_strings(arts)
    assert len(toks) == L.PER_FIELD + 1 and toks[-1].startswith("5:")
    assert L.kept_artifacts(arts)[-1] == (5, "c:\\a.dll")


def test_padding_does_not_change_output():
    torch.manual_seed(0)
    m = L.Profiler(20, 3).eval()
    a = np.asarray([3, 4, 5])
    alone = L.predict_proba(m, [a])
    with_long = L.predict_proba(m, [a, np.arange(2, 15)])
    assert np.allclose(alone[0], with_long[0], atol=1e-6)


def test_occlusion_finds_the_string_the_model_relies_on():
    rng = np.random.default_rng(0)
    pool, seqs, labels = [], [], []
    noise = [f"noise{i}" for i in range(30)]
    for i in range(400):
        fam = i % 2
        arts = [(5, str(x)) for x in rng.choice(noise, 4)]
        if fam == 1:
            arts.insert(int(rng.integers(0, 4)), (10, "evil_marker"))
        pool.append(arts)
        labels.append(fam)
    vocab = L.Vocab([L.token_strings(a) for a in pool])
    enc = [vocab.encode(L.token_strings(a)) for a in pool]
    old = L.EPOCHS
    L.EPOCHS = 4
    try:
        model = L.train(enc, labels, 2, log=lambda *_: None)
    finally:
        L.EPOCHS = old
    fam1 = [a for a, y in zip(pool, labels) if y == 1]
    s = L.occlusion_scores(model, vocab, fam1, 1, ["evil_marker", "noise3", "noise7"])
    assert s["evil_marker"] > 0.3 and s["evil_marker"] > max(s["noise3"], s["noise7"]) + 0.2
