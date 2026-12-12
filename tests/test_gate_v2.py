"""Tests for gate v2 (FYP-II): generator/hard_cases.py, validator/gate_v2.py, tools/rescore_gate_v2.py."""
import csv
import json
import os
import sys

import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for sub in ("validator", "generator", "llm", "tools"):
    sys.path.insert(0, os.path.join(REPO, sub))

from gate_v2 import score_rule_v2, matches_nocase  # noqa: E402
from hard_cases import EXTRA_BENIGN, EVASION_TYPES, hard_events, set_of, evasion_lines  # noqa: E402
from generate import TECHNIQUES as T1, make_triple as mt1  # noqa: E402
from techniques_set2 import TECHNIQUES2 as T2  # noqa: E402
from techniques_set3 import TECHNIQUES3 as T3  # noqa: E402
from runner import rule_to_sql  # noqa: E402
import rescore_gate_v2  # noqa: E402

ALL = [(1, t) for t in T1] + [(2, t) for t in T2] + [(3, t) for t in T3]
REF = {1: ("sigmahq_rules", "techniques.csv"), 2: ("sigmahq_rules_set2", "techniques_set2.csv"),
       3: ("sigmahq_rules_set3", "techniques_set3.csv")}


def reference_rules():
    out = []
    for s, (folder, csv_name) in REF.items():
        for row in csv.DictReader(open(os.path.join(REPO, "results", csv_name), encoding="utf-8")):
            path = os.path.join(REPO, "data", folder, row["rule_file"])
            out.append((s, row["technique"], open(path, encoding="utf-8").read()))
    return out


def q(v):
    return "'" + v.replace("'", "''") + "'"


def rule(selection_lines):
    body = "".join(f"    {line}\n" for line in selection_lines)
    return ("title: t\nstatus: test\nlogsource:\n  category: process_creation\n  product: windows\n"
            f"detection:\n  selection:\n{body}  condition: selection\nlevel: low\n")


def test_every_technique_has_two_extra_benign_lines():
    assert set(EXTRA_BENIGN) == {t for _, t in ALL}
    for s, t in ALL:
        lines = EXTRA_BENIGN[t]
        assert len(lines) == 2
        table = {1: T1, 2: T2, 3: T3}[s][t]
        for line in lines:
            assert line not in (table["malicious"], table["variant"], table["benign"])


def test_hard_events_keep_fyp1_events_unchanged():
    for t in T1:
        ev = hard_events(1, t)
        assert (ev["shown"], ev["variant"], ev["benign"]) == mt1(t)


@pytest.mark.parametrize("s,t", ALL)
def test_evasions_differ_from_shown_line(s, t):
    shown = hard_events(s, t)["shown"]["CommandLine"]
    lines = evasion_lines(s, t)
    assert set(lines) == set(EVASION_TYPES)
    for kind, (_, line) in lines.items():
        assert line != shown, kind


def test_set_of():
    assert set_of("T1105") == 1 and set_of("T1489") == 2 and set_of("T1615") == 3 and set_of("T9999") is None


@pytest.mark.parametrize("s,t,text", reference_rules())
def test_reference_rule_passes_gate_v2(s, t, text):
    """Fairness: the real SigmaHQ rule is quiet on every extra harmless line."""
    r = score_rule_v2(s, t, text)
    assert r["extra_benign_fired"] == 0
    assert r["verdict_v2"] == "PASS"


def test_copy_the_line_rule_is_too_narrow():
    for t in T1:
        shown = hard_events(1, t)["shown"]
        text = rule([f"Image|endswith: {q(chr(92) + shown['Image'].split(chr(92))[-1])}",
                     f"CommandLine|contains: {q(shown['CommandLine'])}"])
        r = score_rule_v2(1, t, text)
        assert r["verdict_v2"] in ("TOO_NARROW", "NOISY", "NOISY_EXTRA"), (t, r["verdict_v2"])
        assert r["verdict_v2"] != "PASS"


def test_original_file_name_is_case_insensitive():
    sql = rule_to_sql(rule(["OriginalFileName: 'CertUtil.exe'"]))
    assert matches_nocase(sql, {"OriginalFileName": "CERTUTIL.EXE"})
    assert not matches_nocase(sql, {"OriginalFileName": "notepad.exe"})


def test_renamed_binary_caught_only_with_original_file_name():
    image_only = rule([r"Image|endswith: '\certutil.exe'", "CommandLine|contains: 'urlcache'"])
    with_ofn = ("title: t\nstatus: test\nlogsource:\n  category: process_creation\n  product: windows\n"
                "detection:\n  img:\n    - Image|endswith: '\\certutil.exe'\n    - OriginalFileName: 'CertUtil.exe'\n"
                "  flag:\n    CommandLine|contains: 'urlcache'\n  condition: img and flag\nlevel: low\n")
    a = score_rule_v2(1, "T1105", image_only)
    b = score_rule_v2(1, "T1105", with_ofn)
    assert a["ev_renamed_binary"] is False
    assert b["ev_renamed_binary"] is True
    assert a["verdict_v2"] == b["verdict_v2"] == "PASS"
    assert b["robust"] is True


def test_extra_spaces_breaks_multi_word_contains():
    text = rule([r"Image|endswith: '\certutil.exe'", "CommandLine|contains|all: ['-urlcache -f', 'http']"])
    r = score_rule_v2(1, "T1105", text)
    assert r["fires_shown"] and r["ev_extra_spaces"] is False


def test_noisy_extra_verdict():
    # Fires on any certutil run except the FYP-I benign -hashfile line, so only the extra lines catch it.
    text = ("title: t\nstatus: test\nlogsource:\n  category: process_creation\n  product: windows\n"
            "detection:\n  sel:\n    Image|endswith: '\\certutil.exe'\n  hash:\n    CommandLine|contains: 'hashfile'\n"
            "  condition: sel and not hash\nlevel: low\n")
    r = score_rule_v2(1, "T1105", text)
    assert r["verdict_v1"] == "PASS"
    assert r["verdict_v2"] == "NOISY_EXTRA"


def test_syntax_error():
    r = score_rule_v2(1, "T1105", "title: x\ndetection: [")
    assert r["verdict_v2"] == "SYNTAX_ERROR" and r["robust"] is False


def test_rescore_tool_on_temp_run(tmp_path):
    run = tmp_path / "runs" / "20990101_0000_set1_v9"
    mdir = run / "rules_first" / "qwen2.5-coder_7b"
    mdir.mkdir(parents=True)
    (run / "settings.json").write_text(json.dumps({"set": 1, "prompt": "v9", "models": ["qwen2.5-coder:7b"]}))
    (mdir / "T1105_repeat1.yml").write_text(rule([r"Image|endswith: '\certutil.exe'",
                                                  "CommandLine|contains: 'urlcache'"]), encoding="utf-8")
    (mdir / "T1033_repeat1.yml").write_text(rule(["CommandLine|contains: 'whoami.exe /priv'"]), encoding="utf-8")
    out = tmp_path / "out"
    rows = rescore_gate_v2.main(["--runs", str(tmp_path / "runs"), "--out", str(out)])
    assert len(rows) == 2
    verdicts = {r["technique"]: r["verdict_v2"] for r in rows}
    assert verdicts == {"T1105": "PASS", "T1033": "TOO_NARROW"}
    assert (out / "rescore_rules.csv").exists()
    summary = (out / "rescore_summary.md").read_text(encoding="utf-8")
    assert "qwen2.5-coder:7b" in summary and "| 2 | 1 | 1 |" in summary
