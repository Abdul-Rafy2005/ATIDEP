"""Tests for ml/family_round2.py (model shapes, padding handling, n-grams, report)."""
import os
import sys

import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO)
torch = pytest.importorskip("torch")

from ml import family_round2 as R  # noqa: E402


def test_ngrams_counts_unigrams_and_bigrams():
    c = R._ngrams(["a", "b", "a", "b"])
    assert c["a"] == 2 and c["a b"] == 2 and c["b a"] == 1


@pytest.mark.parametrize("kind", ["cnn", "bilstm_pool"])
def test_nets_output_shape_and_padding_ignored(kind):
    _, _, nets = R._nets()
    torch.manual_seed(0)
    net = nets[kind](20, 8).eval()
    x = torch.tensor([[0, 0, 0, 5, 6, 7], [1, 2, 3, 4, 5, 6]])
    out = net(x)
    assert out.shape == (2, 8)
    # Left padding must not change the result for the padded row.
    assert torch.allclose(net(torch.tensor([[5, 6, 7]])), out[:1], atol=1e-5)


def test_to_md_lists_candidates_and_test_score():
    r = {"date": "2026-12-12T10:00:00", "chosen": "cnn", "classes": ["a", "b"],
         "candidates": {"tfidf_lr": {"val_macro_f1": 0.5, "weight_decay": 1e-4, "features": 10, "seconds": 1},
                        "cnn": {"val_macro_f1": 0.6, "best_epoch": 3, "seconds": 2}},
         "test": {"accuracy": 0.7, "macro_f1": 0.65, "per_family_f1": {"a": 0.6, "b": 0.7}},
         "round1_test": {"accuracy": 0.4592, "macro_f1": 0.4536}}
    md = R.to_md(r)
    assert "Chosen: cnn" in md and "0.6500" in md and "| tfidf_lr | 0.5000" in md
