"""Tests for Elastic EQL export (export/eql_backend.py) and its checker (export/eql_check.py)."""
import csv
import os
import sys

import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO)
for sub in ("validator", "generator"):
    sys.path.insert(0, os.path.join(REPO, sub))

from export.eql_backend import to_eql, ECS_FIELDS  # noqa: E402
from export.eql_check import eql_matches, compile_eql  # noqa: E402
from export.rule_export import convert, convert_all, FORMATS  # noqa: E402
from gate_v2 import matches_nocase  # noqa: E402
from hard_cases import hard_events  # noqa: E402
from runner import rule_to_sql  # noqa: E402

REF = {1: ("sigmahq_rules", "techniques.csv"), 2: ("sigmahq_rules_set2", "techniques_set2.csv"),
       3: ("sigmahq_rules_set3", "techniques_set3.csv")}


def reference_rules():
    out = []
    for s, (folder, csv_name) in REF.items():
        for row in csv.DictReader(open(os.path.join(REPO, "results", csv_name), encoding="utf-8")):
            out.append((s, row["technique"], open(os.path.join(REPO, "data", folder, row["rule_file"]),
                                                  encoding="utf-8").read()))
    return out


WHOAMI = open(os.path.join(REPO, "data", "sigmahq_rules", "proc_creation_win_whoami_priv_discovery.yml"),
              encoding="utf-8").read()


def test_whoami_output():
    assert to_eql(WHOAMI) == ('process where event.type == "start" and ((process.executable : "*\\\\whoami.exe" or '
                              'process.pe.original_file_name : "whoami.exe") and '
                              '(process.command_line : ("* /priv*", "* -priv*")))')


@pytest.mark.parametrize("s,t,text", reference_rules())
def test_eql_matches_same_events_as_sql(s, t, text):
    """For each reference rule, EQL and the gate's SQL fire on the same gate v2 events."""
    q, sql = to_eql(text), rule_to_sql(text)
    ev = hard_events(s, t)
    events = [ev["shown"], ev["variant"], ev["benign"]] + ev["extra_benign"] + list(ev["evasions"].values())
    assert [eql_matches(q, e) for e in events] == [matches_nocase(sql, e) for e in events]
    assert eql_matches(q, ev["shown"]) is True


def test_escaping_of_quotes_and_backslashes():
    rule = ("title: t\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  sel:\n"
            "    CommandLine|contains: 'say \"hi\" C:\\Temp'\n  condition: sel\n")
    q = to_eql(rule)
    assert '"*say \\"hi\\" C:\\\\Temp*"' in q
    assert eql_matches(q, {"CommandLine": 'x say "hi" C:\\Temp y'})
    assert not eql_matches(q, {"CommandLine": "say hi"})


def test_not_and_case_insensitive():
    rule = ("title: t\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n"
            "  a:\n    Image|endswith: '\\net.exe'\n  b:\n    CommandLine|contains: 'start'\n  condition: a and not b\n")
    q = to_eql(rule)
    assert eql_matches(q, {"Image": "C:\\WINDOWS\\SYSTEM32\\NET.EXE", "CommandLine": "net stop x"})
    assert not eql_matches(q, {"Image": "C:\\Windows\\System32\\net.exe", "CommandLine": "net start x"})


def test_other_log_sources_and_unsupported():
    reg = ("title: t\nlogsource:\n  category: registry_set\n  product: windows\ndetection:\n  sel:\n"
           "    TargetObject|contains: '\\CurrentVersion\\Run'\n  condition: sel\n")
    assert to_eql(reg).startswith("registry where registry.path : ")
    bad = "title: t\nlogsource:\n  category: dns_query\n  product: windows\ndetection:\n  sel:\n    QueryName: x\n  condition: sel\n"
    with pytest.raises(ValueError):
        to_eql(bad)


def test_checker_rejects_bad_text():
    with pytest.raises(ValueError):
        compile_eql("process process.executable : \"x\"")
    with pytest.raises(ValueError):
        compile_eql('process where process.executable : "x" )')


def test_ecs_fields_cover_gate_fields():
    for f in ("Image", "CommandLine", "ParentImage", "OriginalFileName", "User"):
        assert f in ECS_FIELDS


def test_rule_export_has_eql():
    assert "eql" in FORMATS
    assert convert(WHOAMI, "eql").startswith("process where")
    assert convert_all(WHOAMI)["eql"].startswith("process where")


def test_api_export_eql():
    from dashboard.app import app
    client = app.test_client()
    r = client.post("/api/export", json={"rule_yaml": WHOAMI, "format": "eql"})
    assert r.status_code == 200 and r.get_json()["result"].startswith("process where")
