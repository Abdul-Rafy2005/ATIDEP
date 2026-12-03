"""Regression tests for the gaps fixed on 2026-12-01/02 (dashboard pipeline, API input
handling, coverage consistency, re-scored run verdicts, demo verdict order)."""
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from dashboard import app as app_module
from dashboard import pipeline_service as ps
from dashboard.app import app

REG_RULE = """title: Run key
logsource: {category: registry_set, product: windows}
detection:
  sel:
    TargetObject|contains: '\\\\CurrentVersion\\\\Run'
  condition: sel
"""
PROC_RULE = """title: Gpresult
logsource: {category: process_creation, product: windows}
detection:
  sel:
    Image|endswith: '\\\\gpresult.exe'
    CommandLine|contains|windash: '/z'
  condition: sel
"""
WHOAMI_RULE = """title: Whoami privileges
logsource: {category: process_creation, product: windows}
detection:
  sel:
    Image|endswith: '\\\\whoami.exe'
    CommandLine|contains|windash: '/priv'
  condition: sel
"""


class TestPipelineExtraction(unittest.TestCase):
    def setUp(self):
        self.supported = ps.get_all_supported_techniques()

    def test_unrelated_text_finds_no_technique(self):
        for text in ("The weather was sunny.", "Beacon to 45.77.12.9 and hxxp://bad[.]com/x",
                     "The EDR protects lsass from tampering.", "dotnet.exe build ran."):
            self.assertEqual(ps.extract_technique_and_command(text, self.supported), (None, ""), text)

    def test_command_line_has_no_trailing_prose(self):
        tid, cmd = ps.extract_technique_and_command(
            "The actor ran whoami.exe /priv to list privileges.", self.supported)
        self.assertEqual((tid, cmd), ("T1033", "whoami.exe /priv"))

    def test_program_name_without_exe(self):
        self.assertEqual(ps.extract_technique_and_command("They ran whoami /priv.", self.supported)[0], "T1033")

    def test_shared_program_picks_matching_subcommand(self):
        cases = {
            "net.exe user backdoor P@ss /add was run": "T1136.001",
            "net use \\\\10.0.0.5\\C$ /user:admin x": "T1021.002",
            'net.exe stop "Windows Defender Antivirus Service" before encrypting': "T1489",
            "netsh.exe interface portproxy add v4tov4 listenport=4444": "T1090",
            "netsh.exe add helper C:\\temp\\x.dll": "T1546.007",
        }
        for text, want in cases.items():
            self.assertEqual(ps.extract_technique_and_command(text, self.supported)[0], want, text)

    def test_quoted_arguments_keep_their_quotes(self):
        _, cmd = ps.extract_technique_and_command(
            'net.exe stop "Windows Defender Antivirus Service" before encrypting.', self.supported)
        self.assertEqual(cmd, 'net.exe stop "Windows Defender Antivirus Service"')

    def test_every_supported_attack_line_is_found(self):
        for tid, info in self.supported.items():
            got, cmd = ps.extract_technique_and_command(f"The attacker ran {info['malicious']} on the host.",
                                                        self.supported)
            self.assertEqual(got, tid)
            self.assertTrue(cmd)


class TestPipelineRun(unittest.TestCase):
    def test_no_technique_result_has_no_rule_and_no_verdict(self):
        r = ps.run_pipeline("Nothing suspicious happened today.", use_llm=False)
        self.assertEqual(r["status"], "no_technique")
        self.assertEqual((r["technique_id"], r["rule_yaml"], r["verdict"], r["model"]), ("", "", "", ""))

    def test_each_technique_gets_its_own_reference_rule(self):
        for tid, info in ps.get_all_supported_techniques().items():
            r = ps.run_pipeline(f"The attacker ran {info['malicious']}.", use_llm=False)
            self.assertEqual(r["rule_source"], "sigmahq_reference", tid)
            self.assertEqual(r["verdict"], "PASS", tid)

    def test_scoring_error_is_reported_as_error_not_pass(self):
        with mock.patch.object(ps, "score_rule", side_effect=RuntimeError("boom")):
            r = ps.run_pipeline("The actor ran whoami.exe /priv.", use_llm=False)
        self.assertEqual(r["verdict"], "ERROR")
        self.assertIn("boom", r["verdict_explanation"])

    def test_llm_rule_is_used_and_labelled(self):
        with mock.patch.object(ps, "draft_rule_with_llm", return_value=(WHOAMI_RULE, "m (prompt v3b)")):
            r = ps.run_pipeline("The actor ran whoami.exe /priv.", use_llm=True)
        self.assertEqual((r["rule_source"], r["model"], r["verdict"]), ("llm", "m (prompt v3b)", "PASS"))

    def test_model_unavailable_uses_the_stored_model_rule_with_a_note(self):
        with mock.patch.object(ps, "draft_rule_with_llm", side_effect=OSError("refused")):
            r = ps.run_pipeline("The actor ran whoami.exe /priv.", use_llm=True)
        self.assertEqual(r["rule_source"], "saved_model")
        self.assertIn("Local model not available", r["verdict_explanation"])
        self.assertIn("not drafted now", r["verdict_explanation"])
        self.assertIn("qwen2.5-coder:14b (prompt v3b), stored from run", r["model"])
        self.assertIn(r["verdict"], ("PASS", "TOO_NARROW", "NOISY", "MISSED_SHOWN", "SYNTAX_ERROR"))

    def test_model_unavailable_and_no_stored_rule_falls_back_to_the_reference_rule(self):
        with mock.patch.object(ps, "draft_rule_with_llm", side_effect=OSError("refused")),              mock.patch.object(ps, "find_saved_model_rule", return_value=None):
            r = ps.run_pipeline("The actor ran whoami.exe /priv.", use_llm=True)
        self.assertEqual(r["rule_source"], "sigmahq_reference")
        self.assertIn("Local model not available", r["verdict_explanation"])
        self.assertNotIn("qwen", r["model"])

    def test_stored_rule_is_chosen_by_configuration_not_by_verdict(self):
        text, label = ps.find_saved_model_rule("T1547.001")
        self.assertIn("qwen2.5-coder:14b (prompt v3b)", label)
        self.assertIn("title:", text)


class TestApiInputHandling(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_non_json_bodies_get_json_400(self):
        for path in ("/api/gate", "/api/pipeline/run", "/api/export", "/api/ioc/extract", "/api/taxii/ingest"):
            for kwargs in ({"data": "x", "content_type": "text/plain"}, {"json": [1, 2]}, {}):
                res = self.client.post(path, **kwargs)
                self.assertEqual(res.status_code, 400, f"{path} {kwargs}")
                self.assertIn("error", res.get_json())

    def test_wrong_value_types_get_400(self):
        self.assertEqual(self.client.post("/api/pipeline/run", json={"text": 5}).status_code, 400)
        self.assertEqual(self.client.post("/api/export", json={"rule_yaml": 5}).status_code, 400)
        self.assertEqual(self.client.post("/api/ioc/extract", json={"text": 5}).status_code, 400)
        self.assertEqual(self.client.post("/api/gate", json={"rule_yaml": 5, "technique": "T1615"}).status_code, 400)

    def test_gate_rejects_technique_not_in_set(self):
        res = self.client.post("/api/gate", json={"rule_yaml": PROC_RULE, "set": 1, "technique": "T1615"})
        self.assertEqual(res.status_code, 400)
        self.assertIn("not in set 1", res.get_json()["error"])

    def test_gate_rejects_unknown_set(self):
        res = self.client.post("/api/gate", json={"rule_yaml": PROC_RULE, "set": 9, "technique": "T1615"})
        self.assertEqual(res.status_code, 400)

    def test_gate_scores_registry_set(self):
        res = self.client.post("/api/gate", json={"rule_yaml": REG_RULE, "set": "registry", "technique": "T1547.001-reg"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIn(data["verdict"], {"PASS", "TOO_NARROW", "NOISY", "MISSED_SHOWN"})
        self.assertIn("CurrentVersion", data["events"]["shown"])

    def test_gate_field_from_other_log_type_gets_422(self):
        res = self.client.post("/api/gate", json={"rule_yaml": REG_RULE, "set": 3, "technique": "T1615"})
        self.assertEqual(res.status_code, 422)
        self.assertIn("TargetObject", res.get_json()["error"])

    def test_sets_lists_all_log_types(self):
        sets = self.client.get("/api/sets").get_json()
        self.assertEqual(set(sets), {"1", "2", "3", "registry", "file", "network"})
        self.assertEqual(len(sets["registry"]), 8)

    def test_export_of_broken_rule_is_400(self):
        res = self.client.post("/api/export", json={"rule_yaml": "title: [", "format": "splunk"})
        self.assertEqual(res.status_code, 400)
        self.assertIn("Could not convert", res.get_json()["error"])

    def test_no_technique_pipeline_response(self):
        data = self.client.post("/api/pipeline/run", json={"text": "The weather was sunny."}).get_json()
        self.assertEqual(data["status"], "no_technique")
        self.assertEqual(data["verdict"], "")


class TestTaxiiCache(unittest.TestCase):
    def setUp(self):
        app_module._taxii_cache.clear()
        self.client = app.test_client()

    def tearDown(self):
        app_module._taxii_cache.clear()

    def _backlog(self, source):
        return {"source": source, "total_attack_techniques": 1, "total_groups": 0, "our_techniques": 44,
                "covered": 0, "backlog": [{"id": "T1", "covered": False, "in_pipeline": True}]}

    def test_taxii_result_is_cached(self):
        with mock.patch("export.prioritisation.build_priority_backlog", return_value=self._backlog("taxii")) as m:
            self.client.get("/api/priority-backlog")
            self.client.get("/api/priority-backlog?filter=uncovered")
        self.assertEqual(m.call_count, 1)

    def test_local_fallback_is_not_cached(self):
        with mock.patch("export.prioritisation.build_priority_backlog", return_value=self._backlog("local_only")) as m:
            self.client.get("/api/priority-backlog")
            self.client.get("/api/priority-backlog")
        self.assertEqual(m.call_count, 2)


class TestCoverageConsistency(unittest.TestCase):
    def test_dashboard_backlog_and_template_agree(self):
        from dashboard.data_loader import load_overview, official_covered
        from export.prioritisation import _covered_techniques
        overview = load_overview()
        self.assertEqual(overview["covered"], len(official_covered()))
        self.assertEqual(len(_covered_techniques()), overview["covered"])
        self.assertEqual(overview["covered"], 29)

    def test_pre_fix_runs_are_rescored(self):
        from dashboard.data_loader import load_runs
        run = next(r for r in load_runs() if r["folder"] == "20261021_1528_set1_v1")
        self.assertEqual(run["strict_pass"], 10)
        stale = [row for row in run["results"] if row["stored_verdict"] == "PASS" and row["verdict"] == "TOO_NARROW"]
        self.assertGreater(len(stale), 0)

    def test_best_rule_is_a_saved_rule(self):
        from dashboard.data_loader import load_technique_detail
        best = load_technique_detail("T1033")["best_rule"]
        self.assertEqual(best["source"], "model")
        self.assertEqual(best["verdict"], "PASS")
        self.assertIn("title:", best["rule_text"])


class TestDemoVerdictOrder(unittest.TestCase):
    def test_noisy_is_reported_before_too_narrow(self):
        evaluate_gate = ps._load_demo_module().evaluate_gate
        info = {"image": "C:\\Windows\\System32\\whoami.exe", "variant_image": "C:\\Windows\\System32\\whoami.exe",
                "variant": "whoami.exe -all", "benign": "whoami.exe /priv /fo list"}
        status, reason, _ = evaluate_gate(WHOAMI_RULE, "T1033", "whoami.exe /priv", info)
        self.assertEqual(status, "FAIL")
        self.assertIn("Noisy", reason)


if __name__ == "__main__":
    unittest.main()
