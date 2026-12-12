"""Implicit TTP layer (reports/implicit_ttp.py) and its CISA-based test (tools/eval_implicit.py)."""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))

from reports import implicit_ttp as it  # noqa: E402
import eval_implicit as ev  # noqa: E402

IDS = ({"T1059", "T1059.001", "T1685", "T1016"}, {"T1562.001": "T1685"})


def test_chunks_keep_text_and_size():
    text = "\n\n".join(f"para {i} " + "word " * 120 for i in range(30))
    parts = it.chunks(text, 1000)
    assert all(len(p) <= 1000 for p in parts) and len(parts) > 5
    assert " ".join(" ".join(parts).split()) == " ".join(text.split())
    long_line = "x" * 50 + " " + "word " * 600
    parts = it.chunks(long_line, 1000)
    assert all(len(p) <= 1000 for p in parts) and " ".join(" ".join(parts).split()) == " ".join(long_line.split())


def test_parse_line_forms():
    ans = "T1059.001 | ran powershell -enc to load the payload\n- T1016: ran ipconfig /all on hosts\nNONE\nnoise"
    assert it.parse(ans) == [("T1059.001", "ran powershell -enc to load the payload"),
                             ("T1016", "ran ipconfig /all on hosts")]


def test_check_drops_made_up_answers():
    chunk = 'The actors ran "ipconfig /all" on the hosts\nand then disabled the antivirus with a script.'
    items = [("T1016", "ran ipconfig /all on the hosts"),            # kept (quote marks ignored)
             ("T1562.001", "and then disabled the antivirus"),       # kept, old id mapped
             ("T9999", "ran ipconfig /all on the hosts"),            # unknown id
             ("T1059", "ran a PowerShell script"),                   # quote not in text
             ("T1059.001", "ran")]                                   # too short
    kept, dropped = it.check(items, chunk, *IDS)
    assert kept == [("T1016", "ran ipconfig /all on the hosts"), ("T1685", "and then disabled the antivirus")]
    assert dropped == {"unknown_id": 1, "quote_not_in_text": 1, "quote_too_short": 1}


def test_key_and_masked_texts():
    key = json.load(open(os.path.join(ROOT, "data", "report_implicit", "key.json"), encoding="utf-8"))
    assert len(key["reports"]) == 8 and key["attack_version"] == "20.1"
    assert sum(len(r["techniques"]) for r in key["reports"].values()) == 308
    assert ev.check_texts(key) == []
    live, _ = it.load_ids()
    for rep, r in key["reports"].items():
        assert set(r["techniques"]) <= live
        for c in ("A", "B"):
            text = open(os.path.join(ROOT, "data", "report_implicit", f"{rep}.{c}.txt"), encoding="utf-8").read()
            assert not re.search(r"\bT\d{4}\b", text) and "attack.mitre.org" not in text.lower()
        b = open(os.path.join(ROOT, "data", "report_implicit", f"{rep}.B.txt"), encoding="utf-8").read()
        assert "[name]" in b


def test_score_exact_and_parent():
    s = ev.score({"r": {"T1059.003", "T1016", "T1005"}}, {"r": {"T1059.001", "T1016"}})
    assert s["exact"] == {"tp": 1, "fp": 2, "fn": 1, "precision": 0.3333, "recall": 0.5}
    assert s["parent"]["tp"] == 2 and s["parent"]["fp"] == 1 and s["parent"]["fn"] == 0


def test_eval_with_fake_models(tmp_path):
    key = json.load(open(os.path.join(ROOT, "data", "report_implicit", "key.json"), encoding="utf-8"))
    rep = "aa25-071a_medusa"
    none = ev.run(ev.FakeModel("none"), tmp_path / "none", log=lambda *_: None, reports=[rep])
    a = none["conditions"]["A"]
    assert a["model"]["exact"]["tp"] == 0 and a["answers"] == 0
    assert a["baseline"]["exact"]["tp"] > 0  # the extractor still finds command lines
    oracle = ev.FakeModel("key", key["reports"][rep]["techniques"])
    res = ev.run(oracle, tmp_path / "key", log=lambda *_: None, reports=[rep])
    for c in ("A", "B"):
        m = res["conditions"][c]["model"]["exact"]
        assert m["recall"] == 1.0 and m["precision"] == 1.0
        assert res["conditions"][c]["dropped_share"] == 0
    assert "Implicit TTP test" in (tmp_path / "key" / "summary.md").read_text(encoding="utf-8")
    assert not (tmp_path / "key" / "RUN_IN_PROGRESS.txt").exists()


def test_changed_text_is_refused(tmp_path, monkeypatch):
    import shutil
    src = os.path.join(ROOT, "data", "report_implicit")
    dst = tmp_path / "ri"
    shutil.copytree(src, dst)
    p = dst / "aa25-071a_medusa.A.txt"
    p.write_text(p.read_text(encoding="utf-8") + "extra", encoding="utf-8")
    monkeypatch.setattr(ev, "DATA", dst)
    key = json.load(open(dst / "key.json", encoding="utf-8"))
    assert ev.check_texts(key) == ["aa25-071a_medusa.A.txt: missing or changed"]
