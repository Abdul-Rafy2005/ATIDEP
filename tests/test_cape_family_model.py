"""Saved CAPE family model: same features as the experiment, same predictions after loading."""
import numpy as np

from ml import cape_family as cf
from ml import cape_family_model as cfm


def _raw(fam, k, rng):
    """A small fake CAPE report: family marker strings plus shared noise."""
    summ = {"mutexes": [f"{fam}_mutex", f"noise{rng.integers(3)}"],
            "resolved_apis": [f"kernel32.{fam}api", "kernel32.getprocaddress"],
            "write_files": [f"c:\\temp\\{fam}.dat", f"c:\\temp\\x{rng.integers(3)}.tmp"],
            "keys": [f"hklm\\software\\{fam}"], "executed_commands": [f"{fam}.exe /run"]}
    return {"behavior": {"summary": summ}, "static": {"pe": {"imports": [], "sections": [{"name": ".text"}]}}}


def _data():
    rng = np.random.default_rng(1)
    raws, rows = [], []
    for k in range(240):
        fam = ["alpha", "beta", "gamma"][k % 3]
        date = "2019-03-01" if k < 180 else "2019-09-01"
        raw = _raw(fam, k, rng)
        b, s = cf.tokens(raw)
        raws.append(raw)
        rows.append({"sha256": str(k), "family": fam, "date": date, "b": b, "s": s})
    return raws, rows


def test_vocab_matches_experiment_features():
    _, rows = _data()
    train = [i for i, r in enumerate(rows) if r["date"] < cf.SPLIT_DATE]
    (indptr, indices, data), nf = cf.vectorise(rows, train, True)
    vocab, idf = cfm.build_vocab(rows, train, True)
    assert nf == len(vocab)
    ids = indices[indptr[0]:indptr[1]]
    w = idf[ids] / np.linalg.norm(idf[ids])
    assert np.allclose(w, data[indptr[0]:indptr[1]])


def test_saved_model_predicts_like_experiment(tmp_path):
    raws, rows = _data()
    acc, _ = cfm.train_and_save(tmp_path, rows=rows, log=lambda s: None)
    assert acc == 1.0
    model = cfm.load_model(tmp_path)
    for k in (0, 1, 2, 200, 201, 202):
        g = cfm.predict(model, raws[k])
        assert g["family"] == rows[k]["family"]
        assert 0 < g["score"] <= 1 and g["known_tokens"] >= cfm.MIN_KNOWN


def test_no_guess_without_known_behaviour(tmp_path):
    raws, rows = _data()
    cfm.train_and_save(tmp_path, rows=rows, log=lambda s: None)
    model = cfm.load_model(tmp_path)
    assert cfm.predict(model, {"behavior": {"summary": {"mutexes": ["never_seen"]}}}) is None
    assert cfm.predict(model, {"behavior": {}}) is None


def test_sandbox_analyse_reports_cape_family(tmp_path):
    from sandbox.behaviour import analyse
    raws, rows = _data()
    cfm.train_and_save(tmp_path, rows=rows, log=lambda s: None)
    raw = dict(raws[1])
    raw["behavior"] = dict(raw["behavior"], processes=[])
    res = analyse(raw, None, None, "t", cape_model_dir=str(tmp_path))
    assert res["cape_family"]["family"] == "beta"
    assert analyse(raw, None, None, "t")["cape_family"] is None
