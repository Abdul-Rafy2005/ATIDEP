"""Tests for sandbox/summary_events.py, the reduced-report reader fields and tools/eval_avast_cape.py helpers."""
import os
import sys

import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO)

from sandbox.report_reader import read_sandbox_report, to_events  # noqa: E402
from sandbox.summary_events import (SID, RuleSet, image_of, load_rule_dirs, summary_events,  # noqa: E402
                                    sysmon_key)
from sandbox.behaviour import api_hints  # noqa: E402

SAMPLE = os.path.join(REPO, "data", "sandbox_samples", "sample_cape_reduced.json")


@pytest.fixture(scope="module")
def report():
    return read_sandbox_report(SAMPLE)


@pytest.fixture(scope="module")
def rules():
    return RuleSet(load_rule_dirs([os.path.join(REPO, "data", d) for d in
                                   ("sigmahq_rules", "sigmahq_rules_set2", "sigmahq_rules_set3",
                                    "sigmahq_rules_set4", "sigmahq_rules_events")]))


@pytest.mark.parametrize("key, want", [
    ("HKEY_CURRENT_USER\\Software\\Run", f"HKU\\{SID}\\Software\\Run"),
    ("HKEY_CURRENT_USER\\Software\\Classes\\txtfile", f"HKU\\{SID}_Classes\\txtfile"),
    ("HKEY_CURRENT_USER\\SOFTWARE\\CLASSES\\x", f"HKU\\{SID}_Classes\\x"),
    ("HKEY_LOCAL_MACHINE\\SOFTWARE\\x", "HKLM\\SOFTWARE\\x"),
    ("HKEY_CLASSES_ROOT\\CLSID\\x", "HKLM\\SOFTWARE\\Classes\\CLSID\\x"),
    ("HKEY_USERS\\.DEFAULT\\x", "HKU\\.DEFAULT\\x"),
    ("DisableNotifications", "DisableNotifications"),
])
def test_sysmon_key(key, want):
    assert sysmon_key(key) == want


@pytest.mark.parametrize("cmd, want", [
    ('"C:\\Windows\\system32\\schtasks.exe" /create /tn x', "C:\\Windows\\system32\\schtasks.exe"),
    ("C:\\Windows\\system32\\cmd.exe /c sc stop WinDefend", "C:\\Windows\\system32\\cmd.exe"),
    ("C:\\Program Files\\App\\a.exe -x", "C:\\Program"),  # unquoted path with a space: CAPE keeps it as given
    ("sc  stop WinDefend", "sc"),
    ("", ""),
])
def test_image_of(cmd, want):
    assert image_of(cmd) == want


def test_reduced_report_is_read(report):
    assert report["processes"] == [] and to_events(report) == []
    assert len(report["commands"]) == 3 and len(report["registry_written"]) == 4
    assert "createtoolhelp32snapshot" in report["resolved_apis"]
    assert not any(a.startswith("#") for a in report["resolved_apis"])


def test_summary_events(report):
    ev = summary_events(report)
    assert len(ev["process_creation"]) == 3 and len(ev["registry_set"]) == 4 and len(ev["file_event"]) == 3
    assert ev["process_creation"][2]["CommandLine"].endswith("abc.exe")  # no-break space removed
    assert ev["process_creation"][0]["OriginalFileName"] == "SCHTASKS.EXE"
    assert ev["registry_set"][0]["TargetObject"].startswith(f"HKU\\{SID}\\Software")


def test_rules_fire_on_reduced_report(report, rules):
    fired = rules.fire(summary_events(report))
    assert "sigmahq_rules/proc_creation_win_schtasks_creation_temp_folder.yml" in fired
    assert "sigmahq_rules_events/file_event_win_creation_system_file.yml" in fired
    assert "sigmahq_rules_events/file_event_win_susp_startup_folder_persistence.yml" in fired
    # Registry rules need the written value (Details), which the summary does not have.
    assert not any("registry_set" in r for r in fired)


def test_ruleset_counts_matches_and_knows_missing_fields(rules):
    assert sum(len(r) for r in rules.rules.values()) == 80 and not rules.skipped
    assert rules.needs_unknown("sigmahq_rules_events/registry_set_windows_defender_tamper.yml") == ["Details", "Image"]
    assert rules.needs_unknown("sigmahq_rules/proc_creation_win_schtasks_creation_temp_folder.yml") == []
    one = {"process_creation": [], "registry_set": [], "file_event": [
        {"TargetFilename": "C:\\Users\\Public\\svchost.exe", "Image": "", "User": ""},
        {"TargetFilename": "C:\\ProgramData\\lsass.exe", "Image": "", "User": ""}]}
    assert rules.fire(one)["sigmahq_rules_events/file_event_win_creation_system_file.yml"] == 2


def test_ruleset_matches_gate_on_e1(rules):
    """The bulk matcher must agree with gate_events on every E1 shown and benign event."""
    sys.path.insert(0, os.path.join(REPO, "generator"))
    from techniques_events import items, event
    for cat, tid, t in items():
        ref = "sigmahq_rules_events/" + t["reference"]
        for part, want in (("shown", True), ("variant", True), ("benign", False)):
            got = ref in rules.fire({cat: [event(cat, t[part])]})
            assert got == want, (cat, tid, part)


def test_api_hints_basis(report):
    hints = {h["technique"]: h for h in api_hints(report)}
    assert hints["T1057"]["basis"] == "resolved" and hints["T1112"]["basis"] == "resolved"
    with_calls = dict(report, api_calls=["createtoolhelp32snapshot", "process32firstw"])
    assert {h["basis"] for h in api_hints(with_calls) if h["technique"] == "T1057"} == {"calls"}


def test_eval_shape():
    sys.path.insert(0, os.path.join(REPO, "tools"))
    from eval_avast_cape import shape
    a = shape('"C:\\Users\\comp\\AppData\\Local\\Temp\\0349C3CCD61DEB0F2634.exe" /C')
    b = shape("C:\\Users\\other\\x.exe /C")
    assert a == b == "<userpath> /c"
    assert shape("schtasks /create /tn {9E554C6E-7D11-4FC0-AFA1-FF49DBC84412}") == "schtasks /create /tn <guid>"
