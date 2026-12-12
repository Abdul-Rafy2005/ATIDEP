"""Module 6 extra inputs: active campaigns and engineering effort (tools/build_prioritisation_inputs.py)."""
import json
import os
import sys
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))

import build_prioritisation_inputs as bpi  # noqa: E402
from export import prioritisation as pr  # noqa: E402


def _ap(sid, tid, **kw):
    return dict({"type": "attack-pattern", "id": sid,
                 "external_references": [{"source_name": "mitre-attack", "external_id": tid}]}, **kw)


def _rel(kind, src, dst):
    return {"type": "relationship", "id": f"rel--{kind}-{src}-{dst}", "relationship_type": kind,
            "source_ref": src, "target_ref": dst}


def _bundle():
    return [
        _ap("ap--1", "T1001"), _ap("ap--2", "T1002"), _ap("ap--3", "T1003"),
        _ap("ap--old", "T1999.001", revoked=True),
        {"type": "campaign", "id": "c--new", "name": "New Op", "last_seen": "2025-03-01T00:00:00Z"},
        {"type": "campaign", "id": "c--old", "name": "Old Op", "last_seen": "2019-03-01T00:00:00Z"},
        {"type": "x-mitre-data-component", "id": "dc--proc",
         "external_references": [{"source_name": "mitre-attack", "external_id": "DC0032"}]},
        {"type": "x-mitre-data-component", "id": "dc--ad",
         "external_references": [{"source_name": "mitre-attack", "external_id": "DC0084"}]},
        {"type": "x-mitre-analytic", "id": "an--1",
         "x_mitre_log_source_references": [{"x_mitre_data_component_ref": "dc--proc"}]},
        {"type": "x-mitre-analytic", "id": "an--2",
         "x_mitre_log_source_references": [{"x_mitre_data_component_ref": "dc--ad"}]},
        {"type": "x-mitre-detection-strategy", "id": "ds--1", "x_mitre_analytic_refs": ["an--1", "an--2"]},
        {"type": "x-mitre-detection-strategy", "id": "ds--2", "x_mitre_analytic_refs": ["an--2"]},
        _rel("uses", "c--new", "ap--1"), _rel("uses", "c--old", "ap--1"), _rel("uses", "c--old", "ap--2"),
        _rel("detects", "ds--1", "ap--1"), _rel("detects", "ds--2", "ap--2"),
        _rel("revoked-by", "ap--old", "ap--1"),
    ]


def test_rubric_on_a_small_bundle():
    techs, revoked = bpi.build(_bundle())
    assert set(techs) == {"T1001", "T1002", "T1003"}  # revoked id is not a live technique
    assert techs["T1001"]["recent_campaigns"] == ["New Op"] and techs["T1001"]["all_campaigns"] == 2
    assert techs["T1001"]["effort"] == "low" and techs["T1001"]["simulated_logs"] == ["process_creation"]
    assert techs["T1002"]["recent_campaigns"] == [] and techs["T1002"]["effort"] == "medium"
    assert techs["T1003"]["effort"] == "high" and techs["T1003"]["detection_strategies"] == 0
    assert revoked == {"T1999.001": "T1001"}


def test_revoked_id_uses_replacement_data():
    techs, revoked = bpi.build(_bundle())
    inputs = {"techniques": techs, "revoked_by": revoked}
    assert pr._extra_inputs("T1999.001", inputs)["recent_campaigns"] == 1
    assert pr._extra_inputs("T4242", inputs)["effort"] is None


def test_priority_score():
    assert pr.priority_score({"group_count": 10, "recent_campaigns": 2, "effort": "low"}) == 12
    assert pr.priority_score({"group_count": 10, "recent_campaigns": 2, "effort": "medium"}) == 6
    assert pr.priority_score({"group_count": 3, "recent_campaigns": 0, "effort": None}) == 1.5


def test_committed_inputs_file():
    with open(os.path.join(ROOT, "data", "prioritisation_inputs.json"), encoding="utf-8") as f:
        d = json.load(f)
    assert d["attack_version"] == "20.1" and d["campaign_cutoff"] == "2024-01-01"
    assert len(d["techniques"]) > 600
    assert d["revoked_by"]["T1562.001"].startswith("T1685")


def test_backlog_orders():
    groups = {"G1": ["T1059.001", "T1105"], "G2": ["T1105"]}
    with patch("data.taxii_ingest.list_groups", return_value=groups), \
            patch("export.prioritisation._save_group_cache"):
        cov = pr.build_priority_backlog(timeout=1)
        score = pr.build_priority_backlog(timeout=1, order="score")
    assert cov["order"] == "coverage" and score["order"] == "score"
    assert [r["id"] for r in cov["backlog"]] != [r["id"] for r in score["backlog"]]
    assert {r["id"] for r in cov["backlog"]} == {r["id"] for r in score["backlog"]}
    row = next(r for r in score["backlog"] if r["id"] == "T1105")
    assert row["group_count"] == 2 and row["effort"] == "low" and row["recent_campaigns"] >= 1
    s = [r["priority_score"] for r in score["backlog"] if not r["covered"]]
    assert s == sorted(s, reverse=True)
    assert all(not r["covered"] for r in score["backlog"][:len(s)])
