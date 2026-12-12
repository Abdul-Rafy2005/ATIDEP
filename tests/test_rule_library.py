"""Tests for the FYP-II rule library (library/rule_library.py) and its API (dashboard/library_api.py)."""
import os
import sys

import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO)

from library.rule_library import RuleLibrary  # noqa: E402
from library import import_saved  # noqa: E402


def rule(lines, title="t"):
    body = "".join(f"    {x}\n" for x in lines)
    return (f"title: {title}\nstatus: test\nlogsource:\n  category: process_creation\n  product: windows\n"
            f"detection:\n  selection:\n{body}  condition: selection\nlevel: low\n")


GOOD = rule([r"Image|endswith: '\certutil.exe'", "CommandLine|contains: 'urlcache'"], "certutil download")
NARROW = rule([r"Image|endswith: '\certutil.exe'", "CommandLine|contains: 'payload.exe'"], "narrow")


@pytest.fixture
def lib(tmp_path):
    lb = RuleLibrary(str(tmp_path / "lib.db"))
    yield lb
    lb.close()


def test_add_gates_and_sets_status(lib):
    r, created = lib.add_rule("T1105", GOOD)
    assert created and r["status"] == "ready" and r["verdict"] == "PASS" and r["version"] == 1
    assert r["title"] == "certutil download"
    r2, _ = lib.add_rule("T1105", NARROW)
    assert r2["status"] == "quarantined" and r2["verdict"] == "TOO_NARROW" and r2["version"] == 2


def test_same_text_stored_once(lib):
    a, c1 = lib.add_rule("T1105", GOOD)
    b, c2 = lib.add_rule("T1105", GOOD + "\n")
    assert c1 and not c2 and a["id"] == b["id"]
    assert len(lib.list_rules("T1105")) == 1


def test_cannot_mark_failing_rule_ready(lib):
    r, _ = lib.add_rule("T1105", NARROW)
    with pytest.raises(ValueError):
        lib.set_status(r["id"], "ready")


def test_retire_and_restore_with_history(lib):
    r, _ = lib.add_rule("T1105", GOOD)
    assert lib.set_status(r["id"], "retired", "replaced")["status"] == "retired"
    assert lib.current("T1105") is None
    assert lib.set_status(r["id"], "ready")["status"] == "ready"
    actions = [(h["action"], h["to_status"]) for h in lib.history(r["id"])]
    assert actions == [("added", "ready"), ("status", "retired"), ("status", "ready")]


def test_unknown_technique_and_empty_rule(lib):
    with pytest.raises(ValueError):
        lib.add_rule("T9999", GOOD)
    with pytest.raises(ValueError):
        lib.add_rule("T1105", "  ")


def test_syntax_error_is_quarantined(lib):
    r, _ = lib.add_rule("T1105", "title: broken\ndetection: [")
    assert r["status"] == "quarantined" and r["verdict"] == "SYNTAX_ERROR"


def test_diff_and_current(lib):
    lib.add_rule("T1105", GOOD)
    lib.add_rule("T1105", NARROW)
    d = lib.diff("T1105", 1, 2)
    assert "-    CommandLine|contains: 'urlcache'" in d and "+    CommandLine|contains: 'payload.exe'" in d
    assert lib.current("T1105")["version"] == 1
    with pytest.raises(KeyError):
        lib.diff("T1105", 1, 9)


def test_regate_keeps_unchanged_rules(lib):
    lib.add_rule("T1105", GOOD)
    assert lib.regate() == []


def test_summary_counts(lib):
    lib.add_rule("T1105", GOOD)
    lib.add_rule("T1105", NARROW)
    s = lib.summary()
    assert s["rules"] == 2 and s["by_status"]["ready"] == 1 and s["by_status"]["quarantined"] == 1
    assert s["techniques"] == 1 and s["techniques_ready"] == 1


def test_import_saved_fills_library(tmp_path):
    s = import_saved.main(["--db", str(tmp_path / "imp.db")])
    assert s["techniques"] == 44
    assert s["techniques_ready"] == 44  # every SigmaHQ reference rule passes gate v2
    lb = RuleLibrary(str(tmp_path / "imp.db"))
    assert len(lb.list_rules(status=None)) == s["rules"]
    assert all(r["source"] in ("sigmahq", "model") for r in lb.list_rules())
    # A second import adds nothing.
    assert import_saved.import_reference(lb) == 0
    lb.close()


@pytest.fixture
def client(tmp_path):
    from dashboard.app import app
    from dashboard import library_api
    library_api.reset_library(str(tmp_path / "api.db"))
    app.config["TESTING"] = True
    yield app.test_client()
    library_api.reset_library(None)


def test_api_add_list_status_diff(client):
    r = client.post("/api/library", json={"technique": "T1105", "rule": GOOD})
    assert r.status_code == 201 and r.get_json()["rule"]["status"] == "ready"
    r = client.post("/api/library", json={"technique": "T1105", "rule": GOOD})
    assert r.status_code == 200 and r.get_json()["created"] is False
    client.post("/api/library", json={"technique": "T1105", "rule": NARROW})
    data = client.get("/api/library?technique=T1105").get_json()
    assert [x["status"] for x in data["rules"]] == ["ready", "quarantined"]
    qid = data["rules"][1]["id"]
    assert client.post(f"/api/library/rule/{qid}/status", json={"status": "ready"}).status_code == 400
    assert client.post(f"/api/library/rule/{qid}/status", json={"status": "retired"}).status_code == 200
    assert client.get(f"/api/library/rule/{qid}").get_json()["history"][-1]["to_status"] == "retired"
    assert "payload.exe" in client.get("/api/library/T1105/diff?a=1&b=2").get_json()["diff"]
    assert client.get("/api/library/T1105/current").get_json()["rule"]["version"] == 1


def test_api_errors(client):
    assert client.post("/api/library", json={"technique": "T9999", "rule": GOOD}).status_code == 400
    assert client.get("/api/library/rule/999").status_code == 404
    assert client.get("/api/library/T1105/current").status_code == 404
    assert client.get("/api/library/T1105/diff?a=x&b=2").status_code == 400
