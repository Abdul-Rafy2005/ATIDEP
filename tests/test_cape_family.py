"""Tests for ml/cape_family.py (tokens, vectors, metrics, a small training run)."""
import json
import os
import sys

import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO)
pytest.importorskip("torch")

from ml import cape_family as C  # noqa: E402

SAMPLE = os.path.join(REPO, "data", "sandbox_samples", "sample_cape_reduced.json")


def test_norm_replaces_variable_parts():
    a = C.norm("C:\\Users\\comp\\AppData\\Local\\Temp\\0349C3CCD61DEB0F2634.exe")
    b = C.norm("C:\\Users\\bob\\AppData\\Local\\Temp\\AAAABBBBCCCCDDDD1234.exe")
    assert a == b == "c:\\users\\<u>\\appdata\\local\\temp\\<hex>.exe"
    assert C.norm("{9E554C6E-7D11-4FC0-AFA1-FF49DBC84412}") == "<guid>"
    assert C.norm("Global\\mtx_12345") == "global\\mtx_#"


def test_tokens_from_reduced_report():
    with open(SAMPLE, encoding="utf-8") as f:
        beh, stat = C.tokens(json.load(f))
    assert "api:kernel32.dll.createtoolhelp32snapshot" in beh
    assert any(t.startswith("wkey:hkey_current_user\\software\\microsoft\\windows\\currentversion\\run") for t in beh)
    assert "ext:vbs" in beh and "mutex:sample_mutex_#" in beh
    assert any(t.startswith("cmd:") and "sc stop windefend" in t for t in beh)
    assert stat == []  # the sample has no imports or sections


def test_vectorise_uses_fit_rows_only():
    rows = [{"b": ["a", "b"], "s": ["x"]}, {"b": ["a"], "s": []}, {"b": ["c"], "s": []}]
    X, nf = C.vectorise(rows, [0, 1], use_static=False, min_df=1)
    assert nf == 2  # 'c' only in a non-fit row
    indptr, indices, data = X
    assert indptr[3] - indptr[2] == 0
    assert abs(sum(v * v for v in data[indptr[0]:indptr[1]]) - 1) < 1e-5


def test_metrics():
    m = C.metrics([0, 0, 1, 1], [0, 1, 1, 1], ["a", "b"])
    assert m["accuracy"] == 0.75 and m["per_family"]["a"]["recall"] == 0.5
    assert m["per_family"]["b"]["precision"] == round(2 / 3, 4) and m["confusion"] == [[1, 1], [0, 2]]


def test_small_training_run_learns_separable_data():
    rows = [{"b": [f"f{k % 3}", f"n{i}"], "s": []} for i, k in enumerate(range(90))]
    y = [k % 3 for k in range(90)]
    X, nf = C.vectorise(rows, list(range(60)), use_static=False, min_df=1)
    pred = C.train_lr(X, nf, y, list(range(60)), 3, 1e-6, epochs=30)
    assert C.metrics(y[60:], pred(list(range(60, 90))), ["0", "1", "2"])["accuracy"] == 1.0
