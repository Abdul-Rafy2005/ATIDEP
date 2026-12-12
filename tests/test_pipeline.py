"""Tests for the FYP-II end-to-end pipeline (pipeline/) and tools/eval_pipeline.py. Fake models only."""
import json
import os
import sys

import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for p in (REPO, os.path.join(REPO, "tools")):
    if p not in sys.path:
        sys.path.insert(0, p)

from pipeline.run_report import process_report, read_report, rq2_counts, main  # noqa: E402
from pipeline.models import get_model, FakeModel, OllamaModel  # noqa: E402
from library.rule_library import RuleLibrary  # noqa: E402

KEY = os.path.join(REPO, "data", "report_answer_key")


@pytest.fixture
def lib(tmp_path):
    lib = RuleLibrary(str(tmp_path / "lib.db"))
    yield lib
    lib.close()


def run(name, kind, lib, prompt="v4"):
    return process_report(read_report(os.path.join(KEY, name)), FakeModel(kind), prompt, lib, name)["items"]


def test_reference_model_rules_are_ready_and_stored(lib):
    items = run("r01_loader.txt", "reference", lib)
    assert {i["technique"] for i in items} == {"T1105", "T1547.001", "T1033"}
    assert all(i["status"] == "ready" and i["verdict_v2"] == "PASS" and i["context"] == "report" for i in items)
    assert len(lib.list_rules()) == 3 and all(r["source"] == "pipeline" for r in lib.list_rules())
    assert next(i for i in items if i["technique"] == "T1033")["fires_on_report_line"]


def test_copy_model_is_quarantined_and_counted_for_rq2(lib):
    items = run("r01_loader.txt", "copy", lib)
    assert all(i["status"] == "quarantined" for i in items)
    assert all(i["fires_on_report_line"] for i in items)  # a copy fires on its own line, nothing else
    c = rq2_counts(items)
    assert (c["would_ship_without_gate"], c["broken_shipped_without_gate"], c["ready"]) == (3, 3, 0)


def test_broken_first_try_is_repaired(lib):
    items = run("r03_lateral.txt", "broken", lib)
    assert items and all(i["repaired"] and i["syntax_ok"] and i["status"] == "ready" for i in items)


def test_technique_id_only_uses_template_context(lib):
    t1197 = next(i for i in run("r06_ids_only.txt", "reference", lib) if i["technique"] == "T1197")
    assert t1197["context"] == "template" and t1197["command"].startswith("bitsadmin")


def test_report_without_techniques(lib):
    assert run("r05_no_technique.txt", "reference", lib) == []


def test_same_rule_is_not_stored_twice(lib):
    run("r01_loader.txt", "reference", lib)
    items = run("r01_loader.txt", "reference", lib)
    assert len(lib.list_rules()) == 3 and not any(i["new_in_library"] for i in items)


def test_prompt_versions(lib):
    for p in ("v3a", "v3b", "v4"):
        assert run("r01_loader.txt", "reference", lib, prompt=p)


def test_get_model():
    assert isinstance(get_model("fake:copy"), FakeModel) and isinstance(get_model("qwen2.5-coder:7b"), OllamaModel)
    with pytest.raises(ValueError):
        get_model("fake:nothing")
    assert not OllamaModel("qwen2.5-coder:7b", url="http://127.0.0.1:9").available()


def test_cli_fake_uses_run_folder_library(tmp_path, capsys):
    real_db = os.path.join(REPO, "data", "rule_library.db")
    before = os.path.getmtime(real_db) if os.path.exists(real_db) else None
    assert main([os.path.join(KEY, "r01_loader.txt"), "--model", "fake:reference", "--out", str(tmp_path)]) == 0
    folder = capsys.readouterr().out.split("RUN_FOLDER ")[1].strip()
    res = json.load(open(os.path.join(folder, "result.json"), encoding="utf-8"))
    assert res["settings"]["library"].endswith("library.db") and res["rq2"]["ready"] == 3
    assert os.path.exists(os.path.join(folder, "summary.md"))
    assert (os.path.getmtime(real_db) if os.path.exists(real_db) else None) == before


def test_cli_stops_when_model_missing(tmp_path, capsys):
    assert main([os.path.join(KEY, "r01_loader.txt"), "--model", "qwen2.5-coder:14b",
                 "--url", "http://127.0.0.1:9", "--out", str(tmp_path)]) == 2
    assert "not available" in capsys.readouterr().out


def test_eval_pipeline(tmp_path):
    import eval_pipeline
    res = eval_pipeline.main(["--model", "fake:reference", "--out", str(tmp_path)])
    dev = res["development"]
    assert (dev["expected"], dev["found"], dev["ready"], dev["unexpected"]) == (18, 18, 18, 0)
    copy = eval_pipeline.main(["--model", "fake:copy", "--out", str(tmp_path)])
    assert copy["development"]["ready"] == 0 and copy["development"]["rq2"]["broken_shipped_without_gate"] == 18
