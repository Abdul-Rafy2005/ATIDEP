"""Tests for tools/eval_rq4.py on small hand-made cases (no network)."""
import os
import sys

import numpy as np
import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(REPO, "tools"))

import eval_rq4 as R  # noqa: E402

IDS = {"map": {"T1": "T1", "T1.001": "T1.001", "T2": "T2", "T3": "T3", "T4": "T4", "TOLD": "T3", "TOLD.002": "T4"},
       "active": {"T1": {}, "T1.001": {}, "T2": {}, "T3": {}, "T4": {}}}


def test_current_parent_follows_map_and_folds():
    assert R.current_parent("T1.001", IDS) == "T1"
    assert R.current_parent("TOLD", IDS) == "T3"
    assert R.current_parent("TOLD.002", IDS) == "T4"
    assert R.current_parent("T9", IDS) is None
    assert R.universe(IDS) == ["T1", "T2", "T3", "T4"]


def test_group_scores_count_distinct_groups_per_parent():
    scores, dropped = R.group_scores({"G1": ["T1", "T1.001"], "G2": ["T1.001", "TOLD"], "G3": ["T9"]}, IDS)
    assert scores == {"T1": 2, "T3": 1} and dropped == ["T9"]


def test_cvss_scores_take_the_highest_per_parent():
    maps = [{"capability_id": "CVE-1", "attack_object_id": "T1.001"},
            {"capability_id": "CVE-2", "attack_object_id": "T1"},
            {"capability_id": "CVE-3", "attack_object_id": "TOLD"}]
    rows = [{"cve": "CVE-1", "score": "7.5"}, {"cve": "CVE-2", "score": "9.8"}, {"cve": "CVE-3", "score": ""}]
    assert R.cvss_scores(maps, rows, IDS) == ({"T1": 9.8}, [])


def test_midranks_share_tied_ranks():
    ranks = R.midranks({"T1": 5, "T2": 5, "T3": 1}, ["T1", "T2", "T3", "T4"])
    assert ranks == {"T1": 1.5, "T2": 1.5, "T3": 3, "T4": 4}


def test_auc_perfect_worst_and_ties():
    ranks = {"A": 1, "B": 2, "C": 3, "D": 4}
    assert R.auc(ranks, ["A"]) == 1.0 and R.auc(ranks, ["D"]) == 0.0
    assert R.auc({"A": 2.5, "B": 2.5, "C": 2.5, "D": 2.5}, ["A"]) == 0.5  # all tied = random
    assert R.top_k(ranks, ["A", "D"], k=2) == 1


def test_random_auc_matches_direct_computation_and_centres_on_half():
    rng = np.random.default_rng(R.SEED)
    perm = rng.permutation(10)
    truth_pos = np.sort(perm[:3])
    ranks = {i: i + 1 for i in range(10)}
    truth = [int(p) for p in truth_pos]
    assert R.random_aucs(10, 3, n=1)[0] == pytest.approx(R.auc(ranks, truth))
    assert abs(R.random_aucs(227, 10, n=4000).mean() - 0.5) < 0.01


def test_truth_sets_fold_and_dedupe():
    gt = {"lists": {"a": {"ranked": [["T1.001", ""], ["T1", ""], ["TOLD", ""]]}, "b": {"ranked": [["T9", ""]]}}}
    sets, dropped = R.truth_sets(gt, IDS)
    assert sets["a"] == ["T1", "T3"] and sets["b"] == [] and dropped == [("b", "T9")]


def test_frozen_inputs_are_consistent():
    ids = R.load_json("attack_ids.json")
    gt = R.load_json("ground_truth.json")
    sets, dropped = R.truth_sets(gt, ids)
    assert dropped == [] and len(R.universe(ids)) == 227
    assert len(sets["red_canary_2026"]) == 9 and len(sets["picus_red_report_2026"]) == 10  # T1059 subs fold to one
