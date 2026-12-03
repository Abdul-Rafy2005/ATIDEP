"""The Overview radar's second series: how many MITRE groups use the techniques we track, per tactic."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from dashboard import data_loader

# Two fake groups: group A uses T1059.001 and T1003.001, group B uses only T1059.001.
GROUPS = {"A": ["T1059.001", "T1003.001"], "B": ["T1059.001"]}


class TestTacticThreat(unittest.TestCase):
    def test_threat_numbers_follow_the_saved_group_data(self):
        with patch("export.prioritisation._load_group_cache", return_value=(GROUPS, "2026-12-03")):
            rows = data_loader.load_tactic_coverage()
        self.assertTrue(rows)
        for r in rows:
            self.assertEqual(r["threat_groups_saved"], "2026-12-03")
            self.assertGreaterEqual(r["threat_avg_pct"], 0)
            self.assertLessEqual(r["threat_avg_pct"], 100)
        # relative scale: the highest tactic is exactly 100 and none is above it
        self.assertEqual(max(r["threat_pct"] for r in rows), 100.0)
        self.assertTrue(all(0 <= r["threat_pct"] <= 100 for r in rows))
        # one tactic checked by hand: average over its tracked techniques of (groups using it / 2 groups) x 100
        execution = next(r for r in rows if r["tactic_name"] == "Execution")
        users = {"T1059.001": 2, "T1003.001": 1}
        expected = round(100 * sum(users.get(t, 0) for t in execution["techniques"]) / len(execution["techniques"]) / 2, 1)
        self.assertEqual(execution["threat_avg_pct"], expected)

    def test_no_group_data_gives_none_not_made_up_numbers(self):
        with patch("export.prioritisation._load_group_cache", return_value=(None, None)):
            rows = data_loader.load_tactic_coverage()
        self.assertTrue(all(r["threat_avg_pct"] is None and r["threat_pct"] is None for r in rows))

    def test_coverage_numbers_are_unchanged(self):
        with patch("export.prioritisation._load_group_cache", return_value=(None, None)):
            rows = data_loader.load_tactic_coverage()
        self.assertEqual(sum(1 for r in rows), 10)
        self.assertTrue(all(0 <= r["coverage_pct"] <= 100 for r in rows))


if __name__ == "__main__":
    unittest.main()
