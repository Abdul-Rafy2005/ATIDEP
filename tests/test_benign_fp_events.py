"""Benign FP run 3 (registry, file, network): same matching as the gate, routing by logsource."""
import hashlib
import json

import pytest

from tools import eval_benign_fp_events as E
from tools import convert_evtx_baseline_events as CE
from validator.runner import rule_matches, rule_to_sql, CATEGORY_FIELDS
from validator import event_match
from generator.techniques_registry import make_triple_registry, TECHNIQUES_REGISTRY
from generator.techniques_file_create import make_triple_file, TECHNIQUES_FILE


def _rule(cat, body):
    return f"title: t\nlogsource:\n  category: {cat}\n  product: windows\ndetection:\n{body}\n  condition: selection\n"


def _events():
    reg, fil = [], []
    for t in sorted(TECHNIQUES_REGISTRY):
        for e in make_triple_registry(t):
            reg.append(dict(e, EventID=13, host="h"))
    for t in sorted(TECHNIQUES_FILE):
        for e in make_triple_file(t):
            fil.append(dict(e, EventID=11, host="h"))
    return {"process": [], "registry": reg, "file": fil, "network": []}


def test_bulk_count_equals_gate_rule_matches_for_reference_rules():
    evs = _events()
    tables = E.Tables(evs)
    refs = E.reference_rules()
    assert len(refs) == 14
    fired = 0
    for name, text in refs:
        r = E.run_rule(text, tables)
        assert r["status"] == "ok", name
        kind = "registry" if r["category"].startswith("registry") else "file"
        plain = [{k: v for k, v in e.items() if k not in ("EventID", "host")} for e in evs[kind]]
        # E1 gate path (validator/gate_events.py uses event_match: REGEXP, no case)
        fields = CATEGORY_FIELDS[r["category"]]
        sql = rule_to_sql(text)
        e1 = sum(event_match.matches(sql, e, fields) for e in plain)
        assert r["nocase"]["events"] == e1, name
        # FYP-I gate path (validator/runner.py, used by score_rule) where it can run
        if "REGEXP" not in sql:
            assert r["main"]["events"] == sum(rule_matches(text, e) for e in plain), name
        fired += e1 > 0
    assert fired >= 5  # the check is not all zeros


def test_routing_by_category():
    evs = {"process": [], "file": [], "network": [], "registry": [
        {"EventID": 12, "EventType": "CreateKey", "TargetObject": "HKLM\\X\\Run", "Image": "a.exe", "host": "h"},
        {"EventID": 12, "EventType": "DeleteKey", "TargetObject": "HKLM\\X\\Run", "Image": "a.exe", "host": "h"},
        {"EventID": 13, "EventType": "SetValue", "TargetObject": "HKLM\\X\\Run", "Image": "a.exe", "host": "h"},
        {"EventID": 14, "EventType": "RenameKey", "TargetObject": "HKLM\\X\\Run", "Image": "a.exe", "host": "h"}]}
    t = E.Tables(evs)
    body = "  selection:\n    TargetObject|endswith: '\\Run'"
    got = {c: E.run_rule(_rule(c, body), t)["main"]["events"]
           for c in ("registry_add", "registry_delete", "registry_set", "registry_rename", "registry_event")}
    assert got == {"registry_add": 1, "registry_delete": 1, "registry_set": 1, "registry_rename": 1, "registry_event": 4}
    assert E.run_rule(_rule("image_load", body), t)["status"] == "category_not_covered"
    assert E.run_rule("title: x\nnot a rule", t)["status"] == "syntax_error"


def test_category_with_no_events_runs_and_counts_zero():
    evs = {"process": [], "file": [], "network": [], "registry": [
        {"EventID": 13, "EventType": "SetValue", "TargetObject": "HKLM\\X\\Run", "Image": "a.exe", "host": "h"}]}
    t = E.Tables(evs)
    r = E.run_rule(_rule("registry_rename", "  selection:\n    TargetObject|endswith: '\\Run'"), t)
    assert r["status"] == "ok" and r["main"]["events"] == 0 and r["events_in_category"] == 0
    assert t.count("registry_rename") == 0 and t.count("registry_set") == 1


def test_network_port_compares_as_text():
    evs = {"process": [], "file": [], "registry": [], "network": [
        {"EventID": 3, "Image": "C:\\a.exe", "DestinationPort": "443", "DestinationHostname": "x", "Initiated": "true", "host": "h"}]}
    t = E.Tables(evs)
    r = E.run_rule(_rule("network_connection", "  selection:\n    DestinationPort: 443\n    Initiated: 'true'"), t)
    assert r["main"]["events"] == 1


def test_model_rules_are_the_four_event_runs():
    rules = E.model_rules()
    assert len(rules) == 64
    assert sorted({r[1] for r in rules}) == ["file", "network", "registry"]


def test_load_kind_checks_hash(tmp_path):
    (tmp_path / "file.jsonl").write_text('{"EventID": 11}\n', encoding="utf-8")
    info = tmp_path / "i.json"
    info.write_text(json.dumps({"files": {"file": {"sha256": "0" * 64}}}), encoding="utf-8")
    with pytest.raises(ValueError):
        E.load_kind("file", info, tmp_path)
    h = hashlib.sha256((tmp_path / "file.jsonl").read_bytes()).hexdigest()
    info.write_text(json.dumps({"files": {"file": {"sha256": h}}}), encoding="utf-8")
    assert E.load_kind("file", info, tmp_path) == [{"EventID": 11}]


def test_converter_parse_and_stream(tmp_path):
    ns = "http://schemas.microsoft.com/win/2004/08/events/event"
    x = (f'<Event xmlns="{ns}"><System><EventID>13</EventID><EventRecordID>5</EventRecordID></System>'
         '<EventData><Data Name="TargetObject">HKLM\\a</Data><Data Name="Details">DWORD (0x1)</Data></EventData></Event>')
    assert CE.parse_event(x) == {"TargetObject": "HKLM\\a", "Details": "DWORD (0x1)", "EventID": 13, "record": 5}
    assert CE.parse_event(x.replace("<EventID>13<", "<EventID>1<")) is None
    p = tmp_path / "d.txt"
    p.write_text("a\x1eb\nc\x1e\x1ed", encoding="utf-8")
    assert list(CE.iter_records(p, block=2)) == ["a", "b\nc", "d"]
