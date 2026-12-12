"""End-to-end run of tools/eval_rq3.py on synthetic reports (no real data touched).

Family A always shows a shared behaviour plus one random file; family B likewise with its own.
Later (test-period) reports are new variants: new random files, same shared behaviour.
Expected: contrast and lstm catch the variants; copy (one report's own strings) does not.
"""
import json
import os
import sys

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import eval_rq3 as E  # noqa: E402
from ml import yara_lstm as L  # noqa: E402
from ml import yara_profile as Y  # noqa: E402


def _rows():
    rng = np.random.default_rng(1)
    rows = []
    for i in range(360):
        fam = "A" if i % 2 else "B"
        date = "2019-01-01" if i < 240 else ("2019-07-01" if i < 300 else "2019-09-01")
        shared = ([(1, "hklm\\software\\alphaco\\settings"), (10, "alpha_lock_mutex")] if fam == "A"
                  else [(1, "hklm\\software\\betaco\\config"), (7, "c:\\programdata\\betaco\\beta.cfg")])
        noise = [(5, f"c:\\temp\\{''.join(rng.choice(list('qwrtypsdfgh'), 7))}.tmp") for _ in range(3)]
        common = [(0, "kernel32.createfilew"), (1, "hklm\\software\\microsoft\\oleaut")]
        rows.append({"sha256": f"s{i}", "family": fam, "date": date, "a": common + shared + noise})
    return rows


def test_pipeline_end_to_end(tmp_path, monkeypatch):
    rows = _rows()
    monkeypatch.setattr(Y, "stream", lambda path=None: iter(json.loads(json.dumps(rows))))
    monkeypatch.setattr(Y, "CACHE", tmp_path / "exists")
    (tmp_path / "exists").write_text("x")
    monkeypatch.setattr(L, "EPOCHS", 3)
    monkeypatch.setattr(L, "MIN_DF", 2)
    res = E.run(out=str(tmp_path / "out"), with_lstm=True)
    assert res["counts"] == {"train": 300, "fit": 240, "val": 60, "test": 60}
    for g in ("contrast", "lstm"):
        assert res["macro"][g]["recall"] == 1.0 and res["macro"][g]["fp"] == 0.0, (g, res["macro"][g])
    assert res["macro"]["copy"]["recall"] == 0.0          # a copied report does not generalise
    assert res["decision"]["contrast"] == "yes"
    yar = (tmp_path / "out" / "rules_contrast.yar").read_text(encoding="utf-8")
    assert "alphaco" in yar and ".tmp" not in yar
    parsed = Y.parse_yara(yar.split("\n\n", 1)[1])        # the saved file parses with our own parser
    assert {p[1]["family"] for p in parsed} == {"A", "B"}
