"""Tests for the FYP-II lab kit: Set 4, prompt v4, the Set 4 lock and llm/run_v4.py (fake model only)."""
import csv
import os
import re
import sys

import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for sub in ("llm", "validator", "generator", "tools", "tests"):
    p = os.path.join(REPO, sub)
    if p not in sys.path:
        sys.path.insert(0, p)

from techniques_set4 import TECHNIQUES4, DESCRIPTIONS4, make_triple4  # noqa: E402
from generate import TECHNIQUES as T1  # noqa: E402
from techniques_set2 import TECHNIQUES2 as T2  # noqa: E402
from techniques_set3 import TECHNIQUES3 as T3  # noqa: E402
from gate_v2 import score_rule_v2, matches_nocase  # noqa: E402
from hard_cases import hard_events, set_of  # noqa: E402
from runner import rule_to_sql  # noqa: E402
from prompts import v3b, v4  # noqa: E402
import lock_set4  # noqa: E402
import run_v4  # noqa: E402

REF = {r["technique"]: r for r in csv.DictReader(open(os.path.join(REPO, "results", "techniques_set4.csv"),
                                                      encoding="utf-8"))}
TECHS = list(TECHNIQUES4)


def test_set4_shape_and_fresh_ids():
    assert len(TECHNIQUES4) == 20 and set(DESCRIPTIONS4) == set(TECHNIQUES4) == set(REF)
    used = set(T1) | set(T2) | set(T3) | {"T1071.004", "T1059.007", "T1070.004"}  # sets 1-3 and prompt examples
    assert not used & set(TECHNIQUES4)
    for tech, t in TECHNIQUES4.items():
        assert len(t["extra_benign"]) == 2 and t["variant"] != t["malicious"] and t["benign"] != t["malicious"]
        assert set_of(tech) == 4


@pytest.mark.parametrize("tech", TECHS)
def test_reference_rule_passes_both_gates(tech):
    text = open(os.path.join(REPO, "data", "sigmahq_rules_set4", REF[tech]["rule_file"]), encoding="utf-8").read()
    r = score_rule_v2(4, tech, text)
    assert (r["verdict_v1"], r["verdict_v2"], r["extra_benign_fired"]) == ("PASS", "PASS", 0)


@pytest.mark.parametrize("tech", TECHS)
def test_copy_the_line_rule_is_too_narrow(tech):
    r = score_rule_v2(4, tech, run_v4.copy_rule(4, tech))
    assert (r["verdict_v1"], r["verdict_v2"]) == ("TOO_NARROW", "TOO_NARROW")


def test_set4_events_and_evasions():
    ev = hard_events(4, "T1562.001")
    assert ev["variant"]["Image"].endswith(r"Platform\4.18.24090.11-0\MpCmdRun.exe")
    assert ev["evasions"]["renamed_binary"]["OriginalFileName"] == "MPCMDRUN.EXE"
    assert len(ev["extra_benign"]) == 2
    assert make_triple4("T1018")[0]["CommandLine"] == "nltest.exe /dclist:corp.local"


def test_v4_examples_convert_and_catch_rename():
    rules = [e.split("\nExample")[0] for e in v4.EXAMPLES.split("Rule:\n")[1:]]
    assert len(rules) == 3
    sqls = [rule_to_sql(r) for r in rules]
    assert all("OriginalFileName" in s for s in sqls)
    renamed = {"Image": r"C:\Users\Public\x.exe", "CommandLine": "x.exe  -type=txt  a.b",
               "OriginalFileName": "NSLOOKUP.EXE"}
    assert matches_nocase(sqls[0], renamed)


def test_v4_prompt_shows_only_the_shown_line():
    for tech, t in TECHNIQUES4.items():
        p = v4.build_prompt(tech, TECHNIQUES4, DESCRIPTIONS4)
        assert p.endswith(f"Observed command line: {t['malicious']}\nRule:\n")
        rest = p.replace(t["malicious"], "")  # a hidden line may be part of the shown one (VaultCmd /list)
        assert all(x not in rest for x in [t["variant"], t["benign"]] + t["extra_benign"])
    assert v4.INSTRUCTIONS != v3b.INSTRUCTIONS and "OriginalFileName" in v4.INSTRUCTIONS


def test_lock_verifies_and_ignores_line_endings(tmp_path, monkeypatch):
    assert lock_set4.verify() == []
    locked = lock_set4.read_lock()
    assert "llm/prompts/v4.py" in locked and "generator/techniques_set4.py" in locked and len(locked) == 25
    # A CRLF copy of a locked file hashes the same.
    src = os.path.join(REPO, "llm", "prompts", "v4.py")
    crlf = tmp_path / "llm" / "prompts"
    crlf.mkdir(parents=True)
    (crlf / "v4.py").write_bytes(open(src, "rb").read().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
    monkeypatch.setattr(lock_set4, "REPO", str(tmp_path))
    assert lock_set4.sha("llm/prompts/v4.py") == locked["llm/prompts/v4.py"]


def summary_rows(folder):
    return list(csv.DictReader(open(os.path.join(folder, "results.csv"), encoding="utf-8")))


def run_folder(out):
    return re.search(r"RUN_FOLDER (.+)", out).group(1).strip()


def test_pipeline_copy_rule_is_too_narrow_in_run_summary(tmp_path, capsys):
    assert run_v4.main(["dev", "--fake", "copy", "--results-dir", str(tmp_path)]) == 0
    folder = run_folder(capsys.readouterr().out)
    rows = summary_rows(folder)
    assert len(rows) == 4 * 12 * 3
    assert {r["verdict_v1"] for r in rows} == {"TOO_NARROW"} and {r["verdict_v2"] for r in rows} == {"TOO_NARROW"}
    summary = open(os.path.join(folder, "summary.md"), encoding="utf-8").read()
    assert "| qwen2.5-coder:14b | v4 | 36 | 0 | 0 | 0 |" in summary and "TOO_NARROW=36" in summary
    assert not os.path.exists(tmp_path / "RUN_IN_PROGRESS.txt")


def test_pipeline_repair_path(tmp_path, capsys):
    assert run_v4.main(["dev", "--fake", "broken", "--techniques", "T1033", "--results-dir", str(tmp_path)]) == 0
    folder = run_folder(capsys.readouterr().out)
    rows = summary_rows(folder)
    assert {r["verdict_v2"] for r in rows} == {"SYNTAX_ERROR"} and all(r["final_pass_v2"] == "True" for r in rows)
    assert "| qwen2.5-coder:7b | v3a | 3 | 3 | 0 | 0 | 0 | 3 |" in open(os.path.join(folder, "summary.md"),
                                                                     encoding="utf-8").read()


def test_final_stage_runs_once_and_logs(tmp_path, capsys):
    assert run_v4.main(["final", "--fake", "reference", "--results-dir", str(tmp_path)]) == 2  # no --reason
    assert "needs --reason" in capsys.readouterr().out
    assert run_v4.main(["final", "--fake", "reference", "--reason", "test", "--results-dir", str(tmp_path)]) == 0
    folder = run_folder(capsys.readouterr().out)
    rows = summary_rows(folder)
    assert len(rows) == 4 * 20 * 3 and all(r["verdict_v2"] == "PASS" for r in rows)
    log = list(csv.DictReader(open(tmp_path / "set4_use_log.csv", encoding="utf-8")))
    assert log[0]["fake"] == "reference"
    assert run_v4.main(["final", "--fake", "reference", "--reason", "again", "--results-dir", str(tmp_path)]) == 2
    assert "already run" in capsys.readouterr().out


def test_final_refused_when_lock_breaks(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(lock_set4, "verify", lambda path=None: ["generator/techniques_set4.py: changed"])
    assert run_v4.main(["final", "--fake", "reference", "--reason", "x", "--results-dir", str(tmp_path)]) == 2
    assert "SET4_LOCK: generator/techniques_set4.py: changed" in capsys.readouterr().out
    assert not (tmp_path / "runs").exists()


def test_refused_while_another_run_is_going(tmp_path, capsys):
    (tmp_path / "RUN_IN_PROGRESS.txt").write_text("x")
    assert run_v4.main(["dev", "--fake", "reference", "--results-dir", str(tmp_path)]) == 2
    assert "another run is going" in capsys.readouterr().out


def test_crash_marks_folder_and_blocks_next_run(tmp_path, capsys, monkeypatch):
    calls = []

    def dying(*a, **k):
        calls.append(1)
        if len(calls) == 5:
            raise ConnectionError("Ollama stopped")
        return run_v4.fake_ask("reference", 1, "T1033", False)
    monkeypatch.setattr(run_v4, "fake_ask", dying)
    with pytest.raises(ConnectionError):
        run_v4.main(["dev", "--fake", "reference", "--results-dir", str(tmp_path)])
    runs = list((tmp_path / "runs").iterdir())
    assert len(runs) == 1 and (runs[0] / "INVALID_PARTIAL.txt").exists()
    assert (tmp_path / "RUN_IN_PROGRESS.txt").exists()
    capsys.readouterr()
    assert run_v4.main(["dev", "--fake", "reference", "--results-dir", str(tmp_path)]) == 2
    assert "crashed" in capsys.readouterr().out


def test_final_needs_all_techniques(tmp_path):
    assert run_v4.main(["final", "--techniques", "T1018", "--reason", "x", "--results-dir", str(tmp_path)]) == 2


def test_missing_model_stops(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(run_v4, "tags", lambda url: [{"name": "qwen2.5-coder:7b"}])
    assert run_v4.main(["dev", "--results-dir", str(tmp_path)]) == 2
    assert "Missing in ollama list: qwen2.5-coder:14b" in capsys.readouterr().out
