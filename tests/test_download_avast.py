"""Tests for tools/download_avast_cape.py file checks (no network)."""
import os
import sys

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(REPO, "tools"))

import download_avast_cape as D  # noqa: E402


def test_check_reports_missing_and_changed_files(tmp_path, monkeypatch):
    monkeypatch.setattr(D, "OUT", tmp_path)
    assert len(D.check(log=lambda *_: None)) == 3
    (tmp_path / "public_labels.csv").write_text("sha256,classification_family\n", encoding="utf-8")
    problems = D.check(log=lambda *_: None)
    assert "public_labels.csv: SHA-256 differs from the 2026-12-12 download" in problems
    assert len(problems) == 3


def test_recorded_hashes_cover_every_file_the_code_reads():
    assert set(D.SHA256) >= {"public_labels.csv", "public_small_reports.zip", D.ARCHIVE}
    assert all(len(h) == 64 for h in D.SHA256.values())
