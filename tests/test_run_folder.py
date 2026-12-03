"""FR-039 and FR-040: every batch run is saved to its own timestamped folder with the rule files,
a results CSV, a summary and a record of its settings. Uses a fake model and a temp results folder."""
import csv
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for sub in ("", "validator", "generator", "llm"):
    sys.path.insert(0, os.path.join(REPO_ROOT, sub))

from generate import TECHNIQUES
import run_experiment

RULE = """title: Test rule {t}
status: test
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains: 'zzz-never-matches'
  condition: selection
level: low
"""


class TestRunFolder(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="atidep_runfolder_")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run(self, repeats):
        def fake_ask(url, model, prompt_text, max_tokens, temperature=0, seed=None):
            techs = [l.split(":", 1)[1].strip() for l in prompt_text.splitlines() if l.startswith("Technique:")]
            return RULE.format(t=techs[-1]), 0.05, 50.0, "stop", 25
        args = ["--set", "1", "--prompt", "v3a", "--models", "qwen2.5-coder:7b", "--repeats", str(repeats),
                "--temperature", "0.2", "--seed", "100", "--results-dir", self.tmp]
        with patch("run_experiment.ask", side_effect=fake_ask), \
             patch("run_experiment.tags", return_value=[{"name": "qwen2.5-coder:7b", "digest": "dae161e27b0e"}]), \
             patch("run_experiment.command_output", return_value="mocked"):
            self.assertEqual(run_experiment.main(args), 0)
        folders = os.listdir(os.path.join(self.tmp, "runs"))
        self.assertEqual(len(folders), 1)
        return folders[0], os.path.join(self.tmp, "runs", folders[0])

    def test_run_is_saved_in_its_own_timestamped_folder(self):
        name, folder = self._run(repeats=2)
        self.assertRegex(name, r"^\d{8}_\d{4}_set1_v3a")
        for f in ("settings.json", "results.csv", "summary.md"):
            self.assertTrue(os.path.isfile(os.path.join(folder, f)), f)
        for d in ("rules_raw", "rules_first", "rules_final"):
            model_dir = os.path.join(folder, d, "qwen2.5-coder_7b")
            self.assertTrue(os.path.isdir(model_dir), d)
            files = sorted(os.listdir(model_dir))
            self.assertEqual(len(files), len(TECHNIQUES) * 2, d)
            ext = "txt" if d == "rules_raw" else "yml"
            for tech in TECHNIQUES:
                self.assertIn(f"{tech}_repeat1.{ext}", files)
                self.assertIn(f"{tech}_repeat2.{ext}", files)

    def test_results_csv_has_one_row_per_rule(self):
        _, folder = self._run(repeats=2)
        with open(os.path.join(folder, "results.csv"), encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        self.assertEqual(len(rows), len(TECHNIQUES) * 2)
        for col in ("model", "technique", "repeat", "verdict", "strict_pass", "seed", "seconds"):
            self.assertIn(col, rows[0])
        self.assertEqual({r["repeat"] for r in rows}, {"1", "2"})

    def test_settings_record_the_run_options(self):
        _, folder = self._run(repeats=1)
        with open(os.path.join(folder, "settings.json"), encoding="utf-8") as f:
            s = json.load(f)
        self.assertEqual((s["set"], s["prompt"], s["repeats"], s["temperature"], s["seed"]), (1, "v3a", 1, 0.2, 100))
        self.assertEqual(s["models"], ["qwen2.5-coder:7b"])
        self.assertTrue(re.match(r"^\d{4}-\d{2}-\d{2}", s["date"]))


if __name__ == "__main__":
    unittest.main()
