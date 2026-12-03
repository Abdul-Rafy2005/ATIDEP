"""The priority backlog keeps the last good MITRE group data on disk and uses it when MITRE is down."""
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO_ROOT)

from export import prioritisation

GROUPS = {"APT-TEST": ["T1059.001", "T1003.001"], "APT-OTHER": ["T1059.001"]}


class TestGroupCache(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="atidep_groups_")
        self.path = os.path.join(self.tmp, "groups_cache.json")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_good_taxii_result_is_saved(self):
        with patch.object(prioritisation, "GROUP_CACHE", self.path), \
             patch("data.taxii_ingest.list_groups", return_value=GROUPS):
            r = prioritisation.build_priority_backlog()
        self.assertEqual(r["source"], "taxii")
        with open(self.path, encoding="utf-8") as f:
            self.assertEqual(json.load(f)["groups"], GROUPS)

    def test_saved_copy_is_used_when_taxii_is_down(self):
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump({"saved": "2026-11-24", "groups": GROUPS}, f)
        with patch.object(prioritisation, "GROUP_CACHE", self.path), \
             patch("data.taxii_ingest.list_groups", return_value=None):
            r = prioritisation.build_priority_backlog()
        self.assertEqual((r["source"], r["saved_date"], r["total_groups"]), ("saved", "2026-11-24", 2))
        row = next(x for x in r["backlog"] if x["id"] == "T1059.001")
        self.assertEqual(row["group_count"], 2)

    def test_no_saved_copy_and_no_taxii_is_local_only(self):
        with patch.object(prioritisation, "GROUP_CACHE", self.path), \
             patch("data.taxii_ingest.list_groups", return_value=None):
            r = prioritisation.build_priority_backlog()
        self.assertEqual((r["source"], r["total_groups"]), ("local_only", 0))


if __name__ == "__main__":
    unittest.main()
