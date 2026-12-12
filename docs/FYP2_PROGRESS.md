# ATIDEP FYP-II progress

Started 2026-12-12 on the personal laptop (Python 3.14.4, no Ollama). No model was run for anything below:
every number comes from rules already saved by the FYP-I runs, or from code and data in this repository.

## 1. Gate v2: harder tests for every rule (TC-102, TC-103)

Files: generator/hard_cases.py, validator/gate_v2.py, tools/rescore_gate_v2.py, tests/test_gate_v2.py.
Results: results/gate_v2/rescore_summary.md, results/gate_v2/rescore_rules.csv.

What changed compared with the FYP-I strict gate:
- 2 extra harmless lines per technique (88 in total), written as normal admin use of the same program.
  A rule that fires on one is NOISY_EXTRA.
- 3 evasions made automatically from the shown attack line: the program written another way (bare name or
  full quoted path), two spaces between arguments, and the program copied to another name
  (C:\Users\Public\update_helper.exe) with OriginalFileName still showing the real program. Evasions are
  counted, not part of the PASS verdict.
- Matching is case-insensitive, as the Sigma standard says. The FYP-I gate uses SQLite '=' for plain field
  values, which is case-sensitive, so a rule with OriginalFileName: 'CertUtil.exe' did not match our event
  value 'CERTUTIL.EXE'. This did not change any FYP-I verdict (v1 PASS and v2 PASS counts agree except one
  NOISY_EXTRA rule), but it hid OriginalFileName matches.
- Fairness check: all 44 SigmaHQ reference rules pass gate v2 and stay quiet on all 88 extra harmless lines.

Findings (911 saved first-draft rules, all FYP-I runs on Sets 1 to 3; re-score, not a new test):
- Extra harmless lines: only 1 rule out of 463 FYP-I strict passes fired on them (qwen2.5-coder:7b, prompt v1,
  Set 3). The new harmless lines are not hard enough to separate the rules; more varied ones are needed.
- Renamed program: 0 of 462 gate v2 passes caught it. No saved model rule uses OriginalFileName, although
  every prompt lists it as an allowed field. SigmaHQ reference rules caught it for 22 of 44 techniques.
- Extra spaces: rules that match several words in one string (for example '-urlcache -f') miss it.
  Frozen configurations on Set 3: 57 of 57 (14b v3b) and 58 of 58 (7b v3a) still caught it; on Set 1
  18 of 21 (14b v3b) and 14 of 16 (7b v3a).
- Path form: every passing rule caught it.
- Robust (gate v2 PASS and all 3 evasions caught): 0 model rules.

Next step for the lab PC: a prompt that asks for OriginalFileName next to Image, tested on Set 1 (development)
and then on a new locked Set 4.

## 2. Rule library (proposal Module 7)

Files: library/rule_library.py, library/import_saved.py, dashboard/library_api.py (routes /api/library...),
dashboard/frontend/src/views/RuleLibraryView.tsx (new "Rule Library" page), tests/test_rule_library.py.

- SQLite database data/rule_library.db (not in git; rebuild with python library/import_saved.py).
- Every rule is gated by gate v2 when added: PASS gives 'ready', anything else 'quarantined'.
  A person can retire a rule or restore it, but cannot mark a failing rule ready.
- Versions per technique, a history of every status change, and a line by line diff between versions.
- After import: 169 rules (44 SigmaHQ, 125 distinct drafts from the two frozen configurations on Sets 1 and 3),
  146 ready, 23 quarantined. All 44 techniques have a ready rule; 21 have a robust one (all SigmaHQ).
- Checked in the browser: page loads, rule opens, retire and restore work and appear in the history.

## 3. Report parsing with an answer key (TC-101)

Files: reports/report_parser.py, tools/eval_extraction.py, data/report_answer_key/ (development, 8 reports),
data/report_answer_key_holdout/ (held out, 5 reports), tests/test_report_parser.py.
Results: results/extraction_eval/ and results/extraction_eval_holdout/.

- Reads plain text or HTML (standard library), refangs, splits into passages, and finds every supported
  technique in a report with its command line. ATT&CK ids named in the text are also recorded.
- The answer keys are report-style passages written by us, not copies of vendor reports.
- Development key, first run with the FYP-I extractor applied per passage: 14 of 18 techniques, 0 false
  positives, 10 of 17 command lines. After changes made on this key: 18 of 18, 0 false positives, 17 of 17.
  These are development numbers.
- Held-out key, first and only clean run (results/extraction_eval_holdout/extraction_eval_first_run.md):
  8 of 8 techniques, 2 false positives (precision 80%), 6 of 8 command lines.
  The 2 false positives are harmless tool use named in a guidance text (certutil -hashfile, gpresult /r):
  program name matching cannot tell a mention from an attack. The 2 command misses were bugs (quoted program
  path, wrapped line) and were fixed after that run, so later held-out numbers (8 of 8 commands) are not clean.
- Not done: PDF input, spaCy or BERT, real public reports. A larger held-out key from real reports is needed.

## 4. Elastic EQL export (objective O8)

Files: export/eql_backend.py, export/eql_check.py, tests/test_eql_export.py; "eql" added to
export/rule_export.py and the Gate Validator export menu.

- The official pysigma-backend-elasticsearch needs pySigma 2.x, which breaks the SQLite backend our gate
  uses (pySigma 1.5.1). So the EQL backend is written on pySigma 1.5.1's own TextQueryBackend.
  Fields are mapped to Elastic Common Schema; strings use EQL ':' (case-insensitive, wildcards).
- Not run on Elasticsearch. Instead export/eql_check.py evaluates the EQL forms we write, and the tests
  check that EQL and the gate's SQL fire on the same events: 44 SigmaHQ rules x 8 gate v2 events
  (352 checks) and all 862 saved model rules that pySigma can read (6,896 checks), 0 differences.

## 5. YARA generation (objective O8)

Files: export/yara_gen.py, tools/eval_yara.py, tests/test_yara_gen.py; "yara" added to export/rule_export.py
and the Gate Validator export menu. Results: results/yara_eval/.

- yara-x 1.25.0 (VirusTotal's YARA engine) is used to compile and scan; yara-python has no build for Python 3.14.
- sigma_to_yara: a Sigma rule becomes a YARA rule that looks for the same command text in files (scripts,
  memory, saved logs). Command line values become strings (nocase, ascii, wide); program fields become the
  program name; fields a file cannot show are dropped and listed in the rule's meta. AND / OR / NOT and
  windash alternatives are kept.
- iocs_to_yara: URLs, domains and IPv4 addresses as strings, file hashes through the hash module.
- Check (each line written as a batch script): all 44 SigmaHQ rules give YARA that fires on the shown and
  variant lines and stays quiet on all 3 harmless lines. Frozen configurations' saved rules: Set 3 14b v3b
  57 of 60, 7b v3a 58 of 59; Set 1 14b v3b 27 of 36 (6 noisy), 7b v3a 22 of 36.
- YARA does not see fields, so it is looser than the Sigma gate: a program name such as 'net' also matches
  'net1', and a string can match in the wrong place (the 6 noisy Set 1 rules). Not a replacement for the gate.

## 6. Package note (laptop)
pip install pysigma-backend-elasticsearch (run as admin) put pySigma 2.4.0 in C:\Program Files\Python314.
pySigma 1.5.1 and PyYAML 6.0.3 were reinstalled in the user folder, which Python loads first; all tests,
frozen hashes and the gate v2 re-score give the same results as before. The 2.4.0 copy and the
Elastic package are still in C:\Program Files and should be removed from an admin PowerShell.

## 7. Lab PC kit: prompt v4 and Set 4 (2026-12-12)

Files: llm/prompts/v4.py, generator/techniques_set4.py, data/sigmahq_rules_set4/ (20 rules),
results/techniques_set4.csv, tools/download_set4_rules.py, tools/lock_set4.py, SET4_LOCK.md,
llm/run_v4.py, tests/test_set4_kit.py (53 tests), docs/LAB_RUN.md.
Small edits: generator/hard_cases.py and validator/gate_v2.py now also read Set 4.

- Prompt v4 = v3b plus two changes from the gate v2 findings: match the program with Image|endswith
  OR OriginalFileName, and one word or flag per value. Written before Set 4 existed.
- Set 4: 20 techniques whose ids are not in sets 1 to 3 or the prompt examples; only findstr.exe was
  used before. SigmaHQ reference rules come from commit 97a340da (checked with the download script).
  All 20 PASS the FYP-I strict gate and gate v2 and fire on none of the 40 extra harmless lines.
  A copy of the shown line is TOO_NARROW under both gates for all 20 techniques.
- One change while building, before the lock and before any model: the T1003.005 shown line was
  'cmdkey.exe /list', which is part of its variant, so a copied line would have passed. The shown line
  became 'cmdkey.exe /list:TERMSRV/*' and the variant 'cmdkey.exe /list:Domain:target=fileserver01'.
- The FYP-I scorer (llm/scoring.py) is frozen and knows only sets 1 to 3. For Set 4, gate_v2.verdict_v1
  applies the same FYP-I ladder with the same matching code (runner.rule_matches).
- llm/run_v4.py runs 4 configurations (14b v3b, 14b v4, 7b v3a, 7b v4) at the round 3 settings and
  scores the first try with both gates. Tested only with a fake model.
- Limitation: the same author (with Claude) wrote prompt v4 and Set 4.

## 8. Dependencies tracked for the lab PC (2026-12-12)
requirements.txt (all pinned) and requirements-ml.txt (torch CPU build) list every package the code uses.
tools/check_env.py compares what is installed with the pins. docs/LAB_RUN.md step 1 installs from them.
New packages approved by the user: pypdf 7.3.1 (PDF reports) and torch 2.15.0+cpu (LSTM).

## 9. Report to rules, end to end (proposal Modules 1 to 3 and 7)
pipeline/run_report.py: report (text or PDF) -> techniques -> model writes a rule -> gate v2 -> library
(ready or quarantined). tools/eval_pipeline.py runs both report answer keys and counts found, ready,
fires on the report's own line, and the RQ2 view (readable rules that would ship with no gate but fail
gate v2). Tested with fake models only; the real model run is step 6 of docs/LAB_RUN.md.
- fake:reference (SigmaHQ rules): development key 18/18 found, 18 ready, 15 fire on the report line;
  held-out key 8/8 found, 8 ready, 7 fire, 2 unexpected techniques.
- fake:copy (copies the line): 0 ready; all 28 readable rules would have shipped with no gate.
- PDF reading (reports/pdf_text.py, pypdf): findings from a PDF equal the text findings for all 8
  development reports. The test PDFs are simple generated ones; real published PDFs are not tested yet.

## 10. Coverage history and regression alerts (proposal Module 7)
coverage_tracker/tracker.py: coverage of all 706 ATT&CK techniques from the rule library, saved as
snapshots in data/coverage_history.db; a technique whose status gets worse is a regression, with the
latest library history note as the reason. Current library: 44 covered (21 robust, 23 validated).
WARN: data/attack_lookup.json is a newer ATT&CK release in which T1070.001, T1562.001, T1562.002 and
T1562.006 moved to T1685.x. Set 4 is locked and keeps the old ids; the tracker maps them (ALIASES).

## 11. Sandbox reports and the LSTM family classifier (proposal Module 5)
No sandbox and no malware are run on this laptop. The code reads the JSON a sandbox writes.
- sandbox/report_reader.py reads CAPE and Cuckoo 2 reports: processes, API calls, files, registry keys,
  mutexes, domains, hosts. to_events() gives process creation events in our log format.
- sandbox/behaviour.py: ready library rules run on those events; the report parser runs on the executed
  commands; a fixed table of API patterns gives technique hints (marked "not validated"); a YARA rule is
  built from URLs, public IPs, domains and mutexes; optionally the commands go through the pipeline so
  a model writes rules and gate v2 checks them. CLI: python -m sandbox.behaviour REPORT.json.
- data/sandbox_samples/ has two hand-written harmless reports (one per layout). On the CAPE sample with
  fake:reference, the SigmaHQ rules for T1033 and T1053.005 pass gate v2 but do not fire on the
  sample's own whoami and schtasks commands; the T1105 rule does.
- Dataset: Mal-API-2019 (github.com/ocatak/malware_api_class, MIT, commit 446f0c7), 7107 API-call
  sequences, 8 families, text only. tools/download_malapi.py fetches it into data/external/ (not in git)
  and records SHA-256 values. Approved by the user (text dataset only).
- ml/lstm_family.py: LSTM (embedding 64, LSTM 128, first 400 calls after collapsing repeats), stratified
  70/15/15 split, seed 100, best of 15 epochs by validation macro F1 (epoch 12), test set used once.
  Result (2026-12-12, CPU, torch 2.15.0+cpu, one run, one seed, results/runs/20261212_lstm_family/):
  test accuracy 0.4592, macro F1 0.4536. Nearest-centroid baseline on API counts, same split: 0.4000 and
  0.3960. Best families: Adware 0.64, Downloader 0.62; worst: Spyware 0.18, Trojan 0.31 (often confused
  with Backdoor and Dropper). The family guess is shown as a guess, not a verdict.
- Dashboard: Report to Rules, Coverage History and Sandbox Report pages; routes in dashboard/fyp2_api.py.
- Design change: the proposal named Spring Boot for the backend; the project stays on Flask, which
  already serves every page and API.

## 12. Not done yet
- Run docs/LAB_RUN.md on the lab PC. Registry, file and network prompts; user trial; real attack logs;
  real public reports for a larger held-out extraction key (need the lab PC or the team).
