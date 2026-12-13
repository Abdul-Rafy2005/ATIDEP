# Benign false-positive test, run 3 (registry, file, network rules), plan

Written 2026-12-13, after runs 1 and 2 and before any registry, file or network rule was scored on
these events. PLAN.md holds where not changed here.

## Data
- Same evtx-baseline downloads (v0.8.5, win10-client, win11-client-2023).
- Sysmon event ids 3 (network), 11 (file create), 12, 13, 14 (registry), converted by
  tools/convert_evtx_baseline_events.py to data/external/evtx_baseline/{network,file,registry}.jsonl.
  SHA-256 and counts in data/benign_fp/events_e.json; the scorer refuses a changed file.
- Process starts for any rule that names process_creation: the run 1 file (same hash check).
- Every event is treated as benign.

## Routing
Each rule runs on the events its logsource category names, as a SIEM routes it:
process_creation id 1, network_connection id 3, file_event id 11, registry_add id 12 CreateKey,
registry_delete id 12 DeleteKey or DeleteValue, registry_set id 13, registry_rename id 14,
registry_event ids 12, 13, 14. Any other category, or a product other than windows, is
"category not covered" and left out of the rates.

## Rules
1. Model rules: rules_final of the four event-type runs (lab PC, 2026-11-26, qwen2.5-coder:14b and
   qwen2.5-coder:7b, Q4_K_M, one repeat, 8 techniques each), 64 rules:
   20261126_1153_registry_v1 (prompt registry_v1), 20261126_1159_registry_registry_v2 (registry_v2),
   20261126_1206_file_file_v1 (file_v1), 20261126_1208_network_network_v1 (network_v1).
   Verdicts are computed again with llm/scoring.py score_rule(<set>, technique, rule) and compared
   with each run's results.csv. In those runs 17 rules were PASS (15 registry, 2 network, 0 file).
2. Reference rules: data/sigmahq_rules_events (9 registry_set, 5 file_event; the E1 rules).
   Same tuning caveat as in PLAN.md.

## Matching
As in PLAN.md. Checked before the run (tests/test_benign_fp_events.py): the main count equals the
FYP-I gate path (validator/runner.py rule_matches, used by score_rule) for rules without regular
expressions, and the NOCASE count equals the E1 gate path (validator/event_match.py) for all 14
reference rules on the synthetic registry and file events.

## Reading
- Q1, Q2, Q3 as in PLAN.md, pooled over the 64 rules, and per event type.
- Expected low power for Q2: only 17 PASS rules, none for file events. Reported as counts, no claim.
- Hand check: every model rule that fires, PASS or not, gets its top matches read and labelled
  "true behaviour, benign intent" or "unrelated".

## Output
results/benign_fp/run3/
