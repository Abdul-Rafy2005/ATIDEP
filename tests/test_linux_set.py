"""Event set L1 (Linux process creation) and its gate."""
import os
import sys

import pytest
import yaml

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for sub in ("validator", "generator", "llm", "tools"):
    sys.path.insert(0, os.path.join(REPO, sub))

import gate_linux  # noqa: E402
from techniques_linux import EVENTS, FIELDS  # noqa: E402
from runner import rule_to_sql  # noqa: E402

ALL = list(EVENTS)


def rule(detection, product="linux", category="process_creation"):
    return yaml.safe_dump({"title": "t", "status": "test", "logsource": {"product": product, "category": category},
                           "detection": detection, "level": "low"}, sort_keys=False)


@pytest.mark.parametrize("tid", ALL)
def test_reference_rule_passes_and_is_robust(tid):
    r = gate_linux.score(tid, gate_linux.reference_rule(tid))
    assert r["verdict"] == "PASS" and r["robust"], r
    assert r["missing_fields"] == []


@pytest.mark.parametrize("tid", ALL)
def test_copy_rule_is_too_narrow(tid):
    assert gate_linux.score(tid, gate_linux.copy_rule(tid))["verdict"] == "TOO_NARROW"


@pytest.mark.parametrize("tid", ALL)
def test_events_are_distinct_and_complete(tid):
    t = EVENTS[tid]
    evs = [t["shown"], t["variant"], t["benign"]] + t["extra_benign"] + list(t["evasions"].values())
    assert len({tuple(sorted(e.items())) for e in evs}) == len(evs)
    assert all(set(e) <= set(FIELDS) and e["Image"].startswith("/") for e in evs)
    assert t["description"] and t["reference"].startswith("proc_creation_lnx_") and t["sigma_tag"]


@pytest.mark.parametrize("tid", ALL)
def test_image_only_rule_is_noisy(tid):
    """The near-miss events use the same program, so matching the program alone is not enough."""
    img = "/" + EVENTS[tid]["shown"]["Image"].rsplit("/", 1)[1]
    v = gate_linux.score(tid, rule({"selection": {"Image|endswith": img}, "condition": "selection"}))["verdict"]
    assert v in ("NOISY", "NOISY_EXTRA")


def test_windows_rule_is_wrong_logsource():
    r = rule({"selection": {"CommandLine|contains": "/var/log/syslog"}, "condition": "selection"}, product="windows")
    assert gate_linux.score("T1070.002", r)["verdict"] == "WRONG_LOGSOURCE"
    r = rule({"selection": {"CommandLine|contains": "/var/log/syslog"}, "condition": "selection"},
             category="file_event")
    assert gate_linux.score("T1070.002", r)["verdict"] == "WRONG_LOGSOURCE"


def test_full_path_image_rule_is_not_robust():
    r = rule({"selection": {"Image": "/usr/bin/rm", "CommandLine|contains": "/var/log/syslog"},
              "condition": "selection"})
    s = gate_linux.score("T1070.002", r)
    assert s["verdict"] == "TOO_NARROW"  # the variant uses truncate


def test_syntax_error():
    assert gate_linux.score("T1105", "title: x\ndetection: [")["verdict"] == "SYNTAX_ERROR"


def test_regex_is_case_sensitive():
    """The wget reference rule uses \\s-O\\s as regex; -o (lower case) is another flag."""
    r = rule({"selection": {"Image|endswith": "/wget", "CommandLine|re": r"\s-O\s"}, "condition": "selection"})
    sql = rule_to_sql(r)
    from event_match import run
    assert run(sql, {"Image": "/usr/bin/wget", "CommandLine": "wget x -O /tmp/a"}, FIELDS)[0]
    assert not run(sql, {"Image": "/usr/bin/wget", "CommandLine": "wget x -o /tmp/log"}, FIELDS)[0]


def test_prompt_examples_are_valid_and_not_in_the_set():
    from prompts import linux_v1
    blocks = linux_v1.EXAMPLES.split("Rule:\n")[1:]
    for b in blocks:
        text = b.split("\nExample")[0]
        body = "\n".join(line for line in text.splitlines() if not line.startswith("#"))
        rule_to_sql(body)
        assert "product: linux" in body
    for tid in ("T1033", "T1136.001"):
        assert tid not in EVENTS


def test_runner_reference_and_copy(tmp_path):
    import run_linux
    rows = run_linux.run(run_linux._Fake("reference"), str(tmp_path / "ref"), log=lambda *_: None)
    assert len(rows) == len(ALL) and all(r["verdict_first"] == "PASS" and r["robust_final"] for r in rows)
    rows = run_linux.run(run_linux._Fake("copy"), str(tmp_path / "copy"), log=lambda *_: None)
    assert all(r["verdict_first"] == "TOO_NARROW" for r in rows)
    summary = (tmp_path / "copy" / "summary.md").read_text(encoding="utf-8")
    assert f"PASS first try 0/{len(ALL)}" in summary and "TOO_NARROW" in summary
    assert not (tmp_path / "copy" / "RUN_IN_PROGRESS.txt").exists()


def test_prompt_shows_the_event():
    import run_linux
    p = run_linux.build_prompt("T1070.002")
    assert "Technique: T1070.002" in p and "rm -f /var/log/syslog" in p and "Image: /usr/bin/rm" in p
    assert "truncate" not in p.split("Now your turn.")[1]  # the variant is hidden


def test_lock_is_valid():
    import lock_linux
    assert lock_linux.verify() == []
