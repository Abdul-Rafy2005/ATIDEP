"""Tests for Module 5: sandbox report reading, behaviour analysis and the LSTM helpers.

No sandbox and no malware: the two reports in data/sandbox_samples/ are hand-written
harmless examples. LSTM training tests run only if the Mal-API-2019 text dataset
has been downloaded (python tools/download_malapi.py).
"""
import json
import os
import sys

import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO)

from sandbox.report_reader import read_sandbox_report, to_events, collapse_repeats  # noqa: E402
from sandbox import behaviour  # noqa: E402
from export.yara_gen import yara_matches  # noqa: E402
from library.rule_library import RuleLibrary  # noqa: E402
from pipeline.models import get_model  # noqa: E402
from ml import lstm_family as L  # noqa: E402

CAPE = os.path.join(REPO, "data", "sandbox_samples", "sample_cape.json")
CUCKOO = os.path.join(REPO, "data", "sandbox_samples", "sample_cuckoo.json")
HAVE_DATA = os.path.exists(os.path.join(L.DATA, "all_analysis_data.txt"))


def test_read_cape_layout():
    r = read_sandbox_report(CAPE)
    assert r["sandbox"] == "CAPE"
    assert len(r["processes"]) == 4
    assert r["api_calls"][:2] == ["ldrloaddll", "ldrgetprocedureaddress"]
    assert any("certutil" in c for c in r["commands"])
    assert r["domains"] == ["files.invoice-viewer.example"]
    assert "192.168.56.1" in r["hosts"]
    assert r["registry_written"][0].endswith("\\Run\\OfficeUpdate")


def test_read_cuckoo_layout_and_dict_input():
    with open(CUCKOO, encoding="utf-8-sig") as f:
        data = json.load(f)
    r = read_sandbox_report(data)
    assert r["sandbox"] == "Cuckoo"
    assert r["hosts"] == ["203.0.113.9"]
    assert r["mutexes"] == ["kh_single"]
    assert "writeprocessmemory" in r["api_calls"]


def test_not_a_report_is_refused():
    with pytest.raises(ValueError):
        read_sandbox_report({"info": {}})


def test_events_have_parent_and_gate_fields():
    events = to_events(read_sandbox_report(CAPE))
    cert = [e for e in events if "certutil" in e["CommandLine"]][0]
    assert cert["ParentImage"].endswith("invoice_viewer.exe")
    assert cert["Image"].endswith("certutil.exe")
    assert cert["OriginalFileName"] == "CERTUTIL.EXE"
    sys.path.insert(0, os.path.join(REPO, "validator"))
    from runner import FIELDS
    assert set(FIELDS) <= set(cert)


def test_collapse_repeats():
    assert collapse_repeats(["a", "a", "b", "a", "a"]) == ["a", "b", "a"]
    assert L.collapse(["x", "x"]) == ["x"]


def test_api_hints():
    cuckoo = {h["technique"] for h in behaviour.api_hints(read_sandbox_report(CUCKOO))}
    assert {"T1055", "T1056.001", "T1105"} <= cuckoo
    cape = {h["technique"] for h in behaviour.api_hints(read_sandbox_report(CAPE))}
    assert {"T1622", "T1057", "T1082", "T1112", "T1547.001"} <= cape
    assert "T1055" not in cape  # no write + remote thread pair in the CAPE sample


def test_injection_needs_both_groups():
    r = {"api_calls": ["writeprocessmemory"], "registry_written": []}
    assert "T1055" not in {h["technique"] for h in behaviour.api_hints(r)}


def test_behaviour_yara():
    r = read_sandbox_report(CAPE)
    y = behaviour.behaviour_yara(r, "cape sample")
    assert "198.51.100.23/update.bin" in y and "inv_viewer_mtx_31" in y
    assert "192.168.56.1" not in y  # private address left out
    assert yara_matches(y, b"set u=http://198.51.100.23/update.bin\r\n")
    assert yara_matches(y, "Global\\inv_viewer_mtx_31".encode("utf-16-le"))
    assert not yara_matches(y, b"certutil -urlcache -f http://example.org/tool.zip")
    assert behaviour.behaviour_yara({"commands": ["whoami"], "domains": [], "hosts": ["10.0.0.5"],
                                     "mutexes": []}, "none") == ""


def test_pipeline_and_library_hits(tmp_path):
    lib = RuleLibrary(str(tmp_path / "lib.db"))
    res = behaviour.analyse(CAPE, lib, name="cape", rule_model=get_model("fake:reference"))
    items = {i["technique"]: i for i in res["pipeline"]["items"]}
    assert {"T1033", "T1105", "T1053.005"} <= set(items)
    assert items["T1105"]["status"] == "ready" and items["T1105"]["fires_on_report_line"]
    # The ready T1105 rule now in the library fires on the certutil process event.
    hits = {h["technique"] for h in behaviour.library_hits(read_sandbox_report(CAPE), lib)}
    assert "T1105" in hits
    techs = {t["technique"]: t["sources"] for t in res["techniques"]}
    assert "api_hint" in techs["T1622"] and "command" in techs["T1105"]
    lib.close()


def test_copy_rules_from_sandbox_are_stopped(tmp_path):
    lib = RuleLibrary(str(tmp_path / "lib.db"))
    res = behaviour.analyse(CAPE, lib, name="cape", rule_model=get_model("fake:copy"))
    assert res["pipeline"]["items"]
    assert all(i["status"] == "quarantined" for i in res["pipeline"]["items"])
    lib.close()


def test_write_summary(tmp_path):
    res = behaviour.analyse(CUCKOO, None, name="cuckoo")
    behaviour.write_summary(res, tmp_path)
    md = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert "T1055" in md and "not validated" in md


def test_split_is_stratified_disjoint_and_fixed():
    labels = ["a"] * 100 + ["b"] * 40
    tr, va, te = L.split(labels)
    assert not (set(tr) & set(va)) and not (set(tr) & set(te)) and not (set(va) & set(te))
    assert len(tr) + len(va) + len(te) == 140
    assert sum(labels[i] == "b" for i in te) == 6
    assert (tr, va, te) == L.split(labels)


def test_vocab_and_encode():
    v = L.build_vocab([["a", "a", "b"], ["c"]])
    assert "a" in v and "b" not in v and v["<pad>"] == 0
    assert L.encode(["a", "zzz"], v, 10) == [v["a"], 1]
    assert L.encode([], v, 10) == [1]
    assert len(L.encode(["a"] * 50, v, 10)) == 10


def test_metrics():
    m = L.metrics([0, 0, 1, 1], [0, 1, 1, 1], ["x", "y"])
    assert m["accuracy"] == 0.75 and m["confusion"] == [[1, 1], [0, 2]]
    assert m["per_family_f1"]["x"] == pytest.approx(0.6667, abs=1e-3)


def test_left_padding_keeps_last_call_at_end():
    torch, _, Net = L._torch()
    x, _ = L._batch(torch, [[5, 6, 7], [9]])
    assert x.tolist() == [[5, 6, 7], [0, 0, 9]]
    assert Net(10, 3)(x).shape == (2, 3)


@pytest.mark.skipif(not HAVE_DATA, reason="Mal-API-2019 not downloaded")
def test_tiny_training_run_and_predict(tmp_path):
    r = L.train(epochs=1, max_len=50, out=tmp_path, limit=300, log=lambda *_: None)
    assert r["split"]["train"] + r["split"]["validation"] + r["split"]["test"] == 300
    assert 0.0 <= r["lstm_test"]["accuracy"] <= 1.0
    m = L.load_model(tmp_path)
    p = L.predict(m, read_sandbox_report(CAPE)["api_calls"])
    assert p["family"] in m["classes"] and abs(sum(p["scores"].values()) - 1) < 0.01
    assert "LSTM" in (tmp_path / "metrics.md").read_text(encoding="utf-8")
