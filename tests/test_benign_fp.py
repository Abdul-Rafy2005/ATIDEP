"""Benign false-positive test: the bulk matcher agrees with the gate, and the helpers are right."""
import json
import struct
import zlib

import pytest

from tools import eval_benign_fp as B
from tools import convert_evtx_baseline as C
from validator.runner import rule_matches, FIELDS
from generator.techniques_set3 import make_triple3, TECHNIQUES3


def _rule(body, category="process_creation", product="windows"):
    return (f"title: t\nlogsource:\n  category: {category}\n  product: {product}\n"
            f"detection:\n{body}\n  condition: selection\n")


def _events():
    evs = []
    for tech in sorted(TECHNIQUES3)[:4]:
        for k, e in enumerate(make_triple3(tech)):
            ev = {f: e.get(f, "") for f in FIELDS}
            ev.update(host=f"h{k}", record=str(len(evs)))
            evs.append(ev)
    return evs


def test_bulk_count_equals_gate_rule_matches():
    """Same code path as the gate: per-event rule_matches summed == one bulk query."""
    evs = _events()
    tables = {"main": B.build_table(evs, nocase=False), "nocase": B.build_table(evs, nocase=True)}
    refs = [t for _, t in B.reference_rules(["sigmahq_rules_set3"])]
    assert len(refs) >= 10
    checked = 0
    for text in refs:
        r = B.run_rule(text, tables)
        assert r["status"] == "ok"
        gate = sum(rule_matches(text, {f: e[f] for f in FIELDS}) for e in evs)
        assert r["main"]["events"] == gate
        assert r["nocase"]["events"] >= r["main"]["events"]
        checked += 1
    assert checked == len(refs)


def test_copy_of_event_fires_and_unrelated_rule_is_quiet():
    evs = _events()
    tables = {"main": B.build_table(evs, nocase=False)}
    e = evs[0]
    cl = e["CommandLine"].replace("'", "''")
    copy = _rule(f"  selection:\n    CommandLine: '{cl}'")
    r = B.run_rule(copy, tables)
    assert r["status"] == "ok" and r["main"]["events"] >= 1
    assert r["main"]["examples"][0]["command_line"] == e["CommandLine"][:300]
    quiet = _rule("  selection:\n    Image|endswith: '\\\\no_such_tool_xyz.exe'")
    assert B.run_rule(quiet, tables)["main"]["events"] == 0


def test_plain_values_ignore_case_in_both_counts():
    """The pySigma SQLite backend compares plain values with LIKE, which ignores ASCII case,
    so the main count is already case-insensitive for them."""
    evs = [{"Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd /c whoami", "host": "h", "record": "1"}]
    tables = {"main": B.build_table(evs, nocase=False), "nocase": B.build_table(evs, nocase=True)}
    r = B.run_rule(_rule("  selection:\n    Image: 'C:\\WINDOWS\\SYSTEM32\\CMD.EXE'"), tables)
    assert r["main"]["events"] == 1 and r["nocase"]["events"] == 1


def test_statuses():
    tables = {"main": B.build_table([{"Image": "a", "CommandLine": "b", "host": "h"}], nocase=False)}
    assert B.run_rule("title: x\nnot a rule", tables)["status"] == "syntax_error"
    reg = _rule("  selection:\n    TargetObject|contains: 'Run'", category="registry_set")
    assert B.run_rule(reg, tables)["status"] == "not_process_creation"
    odd = _rule("  selection:\n    NoSuchField: 'x'")
    assert B.run_rule(odd, tables)["status"] == "cannot_run"


def test_statistics():
    assert B.wilson(0, 10) == [0.0, 0.2775]
    assert B.wilson(5, 10) == [0.2366, 0.7634]
    assert abs(B.fisher_two_sided(1, 9, 11, 3) - 0.002759) < 1e-5
    assert B.fisher_two_sided(3, 3, 3, 3) == 1.0


def test_load_events_checks_hash(tmp_path):
    ev = tmp_path / "e.jsonl"
    ev.write_text('{"Image": "a", "host": "h"}\n', encoding="utf-8")
    info = tmp_path / "i.json"
    info.write_text(json.dumps({"sha256": "0" * 64}), encoding="utf-8")
    with pytest.raises(ValueError):
        B.load_events(ev, info)
    import hashlib
    info.write_text(json.dumps({"sha256": hashlib.sha256(ev.read_bytes()).hexdigest()}), encoding="utf-8")
    assert B.load_events(ev, info) == [{"Image": "a", "host": "h"}]


def test_model_rules_are_the_five_set3_runs():
    rules = B.model_rules()
    assert len(rules) == 360  # v1 run has both models: 120 + 4 x 60
    assert {r[0] for r in rules} == set(B.MODEL_RUNS)
    assert all(r[3].startswith("T") for r in rules)


def _fake_evtx(path, runs, header_last, header_next):
    h = bytearray(C.HEADER)
    h[:8] = b"ElfFile\x00"
    struct.pack_into("<QQQ", h, 0x08, 0, header_last, header_next)
    struct.pack_into("<H", h, 0x2A, header_last + 1)
    struct.pack_into("<I", h, 0x78, 1)
    struct.pack_into("<I", h, 0x7C, zlib.crc32(bytes(h[:0x78])))
    body = bytearray()
    for first, last in runs:
        c = bytearray(C.CHUNK)
        c[:8] = b"ElfChnk\x00"
        struct.pack_into("<QQ", c, 0x18, first, last)
        body += c
    path.write_bytes(bytes(h) + bytes(body))


def test_repair_header_fixes_stale_header(tmp_path):
    p = tmp_path / "s.evtx"
    _fake_evtx(p, [(10, 19), (20, 29), (30, 39)], header_last=1, header_next=30)
    rep = C.repair_header(p)
    assert rep["after"] == {"first_chunk": 0, "last_chunk": 2, "next_record": 40, "chunk_count": 3, "flags": 0}
    h = p.read_bytes()[:C.HEADER]
    assert struct.unpack_from("<I", h, 0x7C)[0] == zlib.crc32(h[:0x78])
    assert C.repair_header(p) is None  # already matches now
    # record data untouched
    assert p.read_bytes()[C.HEADER:C.HEADER + 8] == b"ElfChnk\x00"


def test_repair_header_refuses_gap(tmp_path):
    p = tmp_path / "s.evtx"
    _fake_evtx(p, [(10, 19), (25, 29)], header_last=0, header_next=20)
    with pytest.raises(ValueError):
        C.repair_header(p)


def test_parse_event_keeps_fields_and_skips_other_ids():
    ns = "http://schemas.microsoft.com/win/2004/08/events/event"
    one = (f'<Event xmlns="{ns}"><System><EventID>1</EventID><EventRecordID>7</EventRecordID></System>'
           '<EventData><Data Name="Image">C:\\a.exe</Data><Data Name="CommandLine">a.exe\n/x</Data>'
           '<Data Name="User"/></EventData></Event>')
    assert C.parse_event(one) == {"Image": "C:\\a.exe", "CommandLine": "a.exe\n/x", "User": "", "record": 7}
    assert C.parse_event(one.replace("<EventID>1<", "<EventID>7<")) is None
    assert C.split_records("a\x1e\x1eb\x1e") == ["a", "b"]


def test_exposure_counts_program_events():
    events = [{"Image": "C:\\Windows\\System32\\reg.exe"}, {"Image": "C:\\x\\REG.EXE"}, {"Image": "c:\\a\\net.exe"}]
    rows = [{"technique": "T1", "status": "ok", "verdict": "PASS", "main": {"events": 2}},
            {"technique": "T1", "status": "ok", "verdict": "TOO_NARROW", "main": {"events": 0}},
            {"technique": "T2", "status": "syntax_error", "verdict": "SYNTAX_ERROR"}]
    ex = B.exposure(events, {"T1": "C:\\Windows\\reg.exe", "T2": "C:\\w\\mshta.exe"}, rows)
    assert ex["T1"] == {"program": "reg.exe", "baseline_events": 2, "rules": 2, "fire": 1,
                        "pass_rules": 1, "pass_fire": 1}
    assert ex["T2"]["baseline_events"] == 0 and ex["T2"]["rules"] == 0


def test_set1_runs_and_images():
    rules = B.model_rules(["20261111_1403_set1_v3a", "20261111_1413_set1_v3b"], set_id=1)
    assert len(rules) == 144
    imgs = B.shown_images(1)
    assert len(imgs) == 12 and B.program(imgs["T1053.005"]) == "schtasks.exe"
    with pytest.raises(ValueError):
        B.model_rules(["20261111_1403_set1_v3a"], set_id=3)
