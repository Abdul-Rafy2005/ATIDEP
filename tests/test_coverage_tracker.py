"""Tests for the coverage tracker (coverage_tracker/tracker.py): statuses, snapshots, regression alerts."""
import os
import sys

import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO)

from coverage_tracker import tracker  # noqa: E402
from library.rule_library import RuleLibrary  # noqa: E402
from dashboard.pipeline_service import find_reference_rule, get_all_supported_techniques  # noqa: E402

SUP = get_all_supported_techniques()


def ref(tech):
    return find_reference_rule(tech, SUP[tech])


COPY = ("title: copy\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  sel:\n"
        "    CommandLine: 'whoami.exe /priv /nothing'\n  condition: sel\nlevel: low\n")


@pytest.fixture
def env(tmp_path):
    lib, hist = RuleLibrary(str(tmp_path / "lib.db")), tracker.History(str(tmp_path / "hist.db"))
    yield lib, hist
    lib.close()
    hist.close()


def test_empty_library(env):
    lib, _ = env
    cov = tracker.current_coverage(lib)
    c = tracker.counts(cov)
    assert c["total"] >= 706 and c["covered"] == 0 and c["quarantined"] == 0
    assert c["testable"] == len(tracker.testable_techniques() & set(cov))
    assert c["testable"] >= 60


def test_statuses_from_rules(env):
    lib, _ = env
    lib.add_rule("T1105", ref("T1105"))  # certutil reference rule
    lib.add_rule("T1033", COPY)
    cov = tracker.current_coverage(lib)
    assert cov["T1105"] in ("validated", "robust") and cov["T1033"] == "quarantined"
    assert cov["T1033"] != "none" and cov["T1525"] == "none"
    tac = tracker.by_tactic(cov)
    assert sum(t["covered"] for t in tac.values()) >= 1


def test_best_rule_wins_and_retired_do_not_count(env):
    lib, _ = env
    bad, _ = lib.add_rule("T1033", COPY)
    good, _ = lib.add_rule("T1033", ref("T1033"))
    assert tracker.current_coverage(lib)["T1033"] in ("validated", "robust")
    lib.set_status(good["id"], "retired", note="test")
    assert tracker.current_coverage(lib)["T1033"] == "quarantined"
    lib.set_status(bad["id"], "retired")
    assert tracker.current_coverage(lib)["T1033"] == "testable"


def test_snapshots_and_regression_alert(env):
    lib, hist = env
    good, _ = lib.add_rule("T1105", ref("T1105"), note="first")
    first = tracker.take_snapshot(lib, hist, "start")
    assert first["previous_id"] is None and first["counts"]["covered"] == 1
    lib.set_status(good["id"], "retired", note="rule caused alerts in production")
    second = tracker.take_snapshot(lib, hist, "after retire")
    assert second["counts"]["covered"] == 0 and second["previous_id"] == first["snapshot_id"]
    (reg,) = second["regressions"]
    assert reg["technique"] == "T1105" and reg["to"] == "testable"
    assert "retired" in reg["reason"] and "production" in reg["reason"]
    lib.set_status(good["id"], "ready")
    third = tracker.take_snapshot(lib, hist, "restored")
    assert third["regressions"] == [] and [i["technique"] for i in third["improvements"]] == ["T1105"]
    assert [s["note"] for s in hist.list()] == ["start", "after retire", "restored"]
    assert hist.items(first["snapshot_id"])["T1105"] in ("validated", "robust")


def test_moved_attack_ids_count_under_current_id(env):
    lib, _ = env
    assert {"T1685.005", "T1685.001", "T1685"} <= tracker.testable_techniques()
    assert not {"T1070.001", "T1562.001", "T1562.002", "T1562.006"} & tracker.testable_techniques()
    rule = open(os.path.join(REPO, "data", "sigmahq_rules_set4", "proc_creation_win_auditpol_susp_execution.yml"),
                encoding="utf-8").read()
    lib.add_rule("T1562.002", rule)
    cov = tracker.current_coverage(lib)
    assert cov["T1685.001"] in ("validated", "robust") and "T1562.002" not in cov


def test_cli(tmp_path, capsys):
    lib = RuleLibrary(str(tmp_path / "lib.db"))
    lib.add_rule("T1033", ref("T1033"))
    lib.close()
    a = ["--library", str(tmp_path / "lib.db"), "--history", str(tmp_path / "h.db")]
    tracker.main(["snapshot", "--note", "cli"] + a)
    assert tracker.main(["report"] + a)["covered"] == 1
    assert "#1" in capsys.readouterr().out
