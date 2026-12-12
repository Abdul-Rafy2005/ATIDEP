"""Tests for event set E1 (registry and file events), its gate and the event runner."""
import os
import sys

import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for sub in ("", "llm", "validator", "generator", "tools"):
    sys.path.insert(0, os.path.join(REPO, sub))

from techniques_events import EVENTS, FIELDS, items, event  # noqa: E402
import gate_events  # noqa: E402
from event_match import matches, missing_fields, run as em_run  # noqa: E402
from runner import rule_to_sql  # noqa: E402

ALL = [(c, t) for c, t, _ in items()]


def rule(category, detection):
    return (f"title: t\nstatus: test\nlogsource:\n    product: windows\n    category: {category}\n"
            f"detection:\n{detection}\n")


@pytest.mark.parametrize("cat, tid", ALL)
def test_reference_rule_passes_and_is_robust(cat, tid):
    r = gate_events.score(cat, tid, gate_events.reference_rule(cat, tid))
    assert r["verdict"] == "PASS" and r["robust"], r
    assert not r["missing_fields"]


@pytest.mark.parametrize("cat, tid", ALL)
def test_copy_rule_is_too_narrow(cat, tid):
    assert gate_events.score(cat, tid, gate_events.copy_rule(cat, tid))["verdict"] == "TOO_NARROW"


@pytest.mark.parametrize("cat, tid", ALL)
def test_events_are_distinct_and_complete(cat, tid):
    t = EVENTS[cat][tid]
    parts = [t["shown"], t["variant"], t["benign"], *t["extra_benign"], *t["evasions"].values()]
    for p in parts:
        assert set(event(cat, p)) == set(FIELDS[cat])
    keys = [tuple(sorted(p.items())) for p in parts]
    assert len(keys) == len(set(keys))
    assert t["extra_benign"] and t["evasions"]


def test_registry_user_keys_use_sysmon_form():
    """Sysmon writes a user's keys as HKU\\<SID>\\..., never HKCU\\."""
    for cat, tid, t in items():
        if cat != "registry_set":
            continue
        for p in [t["shown"], t["variant"], t["benign"], *t["extra_benign"], *t["evasions"].values()]:
            assert not p["TargetObject"].upper().startswith("HKCU"), (tid, p)


def test_hkcu_prefix_rule_misses_real_form():
    det = ("    selection:\n        TargetObject|startswith: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'\n"
           "    condition: selection")
    assert gate_events.score("registry_set", "T1547.001", rule("registry_set", det))["verdict"] == "MISSED_SHOWN"


def test_software_classes_rule_misses_user_classes_hive():
    det = ("    selection:\n        TargetObject|contains: '\\Software\\Classes\\txtfile\\shell\\open\\command'\n"
           "    condition: selection")
    assert gate_events.score("registry_set", "T1546.001", rule("registry_set", det))["verdict"] == "MISSED_SHOWN"


def test_wrong_logsource():
    det = "    selection:\n        CommandLine|contains: 'reg add'\n    condition: selection"
    assert gate_events.score("registry_set", "T1547.001", rule("process_creation", det))["verdict"] == "WRONG_LOGSOURCE"


def test_too_broad_run_rule_is_noisy():
    det = "    selection:\n        TargetObject|contains: '\\CurrentVersion\\Run'\n    condition: selection"
    assert gate_events.score("registry_set", "T1547.001", rule("registry_set", det))["verdict"] == "NOISY"


def test_value_only_rule_is_noisy_extra_or_noisy():
    det = "    selection:\n        Details: 'DWORD (0x00000001)'\n    condition: selection"
    assert gate_events.score("registry_set", "T1562.001", rule("registry_set", det))["verdict"] in ("NOISY", "NOISY_EXTRA")


def test_exact_path_rule_is_not_robust():
    det = ("    selection:\n        TargetFilename|endswith:\n            - '\\update.vbs'\n            - '\\sync.bat'\n"
           "        TargetFilename|contains: 'C:\\Users\\student\\'\n"
           "    selection2:\n        TargetFilename|contains: 'C:\\ProgramData\\Microsoft\\Windows\\Start Menu'\n"
           "    condition: selection or selection2")
    r = gate_events.score("file_event", "T1547.001", rule("file_event", det))
    assert r["verdict"] == "PASS" and not r["robust"]


def test_syntax_error():
    assert gate_events.score("file_event", "T1027", "title: x\ndetection: [")["verdict"] == "SYNTAX_ERROR"


def test_regex_rules_work_and_are_case_sensitive_by_default():
    det = "    selection:\n        TargetFilename|re: '\\.pdf\\.exe$'\n    condition: selection"
    sql = rule_to_sql(rule("file_event", det))
    assert matches(sql, {"TargetFilename": "C:\\a\\x.pdf.exe"}, FIELDS["file_event"])
    assert not matches(sql, {"TargetFilename": "C:\\a\\X.PDF.EXE"}, FIELDS["file_event"])
    det_i = "    selection:\n        TargetFilename|re|i: '\\.pdf\\.exe$'\n    condition: selection"
    assert matches(rule_to_sql(rule("file_event", det_i)), {"TargetFilename": "C:\\a\\X.PDF.EXE"}, FIELDS["file_event"])


def test_unknown_field_is_empty_not_a_crash():
    det = "    selection:\n        CommandLine|contains: 'x'\n        TargetFilename|endswith: '.exe'\n    condition: selection"
    sql = rule_to_sql(rule("file_event", det))
    hit, missing = em_run(sql, {"TargetFilename": "a.exe"}, FIELDS["file_event"])
    assert not hit and missing == ["CommandLine"]
    assert missing_fields(sql, FIELDS["file_event"]) == ["CommandLine"]


def test_runner_reference_and_copy(tmp_path):
    import run_events
    rows = run_events.run(run_events._Fake("reference"), str(tmp_path / "ref"), log=lambda *_: None)
    assert all(r["verdict_first"] == "PASS" and r["robust_final"] for r in rows) and len(rows) == len(ALL)
    rows = run_events.run(run_events._Fake("copy"), str(tmp_path / "copy"), log=lambda *_: None)
    assert all(r["verdict_first"] == "TOO_NARROW" for r in rows)
    summary = (tmp_path / "copy" / "summary.md").read_text(encoding="utf-8")
    assert "PASS first try 0/14" in summary and "TOO_NARROW" in summary
    assert not (tmp_path / "copy" / "RUN_IN_PROGRESS.txt").exists()


def test_prompt_shows_the_sysmon_event():
    import run_events
    p = run_events.build_prompt("registry_set", "T1546.015")
    assert "_Classes\\CLSID" in p and "Technique: T1546.015" in p
    p = run_events.build_prompt("file_event", "T1027")
    assert "invoice.pdf.exe" in p


def test_lock_is_valid():
    import lock_events
    assert lock_events.verify() == []
