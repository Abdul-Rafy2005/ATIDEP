# Benign false-positive test (evtx-baseline), plan

Written 2026-12-13, before any rule was scored on these events. Not to be changed after the run.
If something here turns out to be wrong, the fix goes in a new plan with a new run folder.

## Why
All earlier "quiet" results come from one hand-written near-miss line per technique (the gate's
benign event), and the CAPE data has no clean reports. This test counts how often rules fire on
real benign Windows process starts. It gives evidence for RQ1 (are model rules usable in practice)
and RQ2 (does the gate's PASS predict fewer false alarms on real benign data).

## Data
- NextronSystems/evtx-baseline release v0.8.5 (Apache 2.0): win10-client.tgz and
  win11-client-2023.tgz, downloaded by tools/download_evtx_baseline.py (SHA-256 in
  data/external/evtx_baseline/SHA256.txt).
- Events: every Sysmon event id 1 (process creation) in the two Sysmon logs, converted by
  tools/convert_evtx_baseline.py to data/external/evtx_baseline/process_creation.jsonl. Its
  SHA-256 and counts are in data/benign_fp/events.json. The scorer refuses a file with another hash.
- Every event is treated as benign: the VMs were clean installs with normal software installs and
  user work. So every match is counted as a false positive.
- Known limit, stated before the run: SigmaHQ's own CI (goodlog-tests.yml) checks SigmaHQ rules
  against these baselines, so the SigmaHQ reference rules have been tuned on this data. Their
  number is reported but is not a fair false-positive rate. The model rules were never tuned on it.

## Rules
Only rules with logsource product windows and category process_creation are run on the events.
Other rules are counted as "not process_creation" and left out of the rates.

1. Model rules (main group): rules_final of all five Set 3 runs (temperature 0.2, seed 100,
   3 repeats, 20 techniques, Q4_K_M, lab PC, 2026-11-11), 360 rules in total (60 per model
   and run; the v1 run has both models):
   - 20261111_1449_set3_v1 (qwen2.5-coder:14b and qwen2.5-coder:7b, prompt v1)
   - 20261111_1500_set3_v3b (qwen2.5-coder:14b, v3b; the chosen pair)
   - 20261111_1507_set3_v3a (qwen2.5-coder:7b, v3a; the chosen pair)
   - 20261111_1512_set3_v3a (qwen2.5-coder:14b, v3a)
   - 20261111_1518_set3_v3b (qwen2.5-coder:7b, v3b)
   Each rule's gate verdict is computed again with llm/scoring.py score_rule(3, technique, rule),
   the same code that made the Set 3 numbers. No model is run.
2. Reference rules: the SigmaHQ process_creation rules in data/sigmahq_rules, _set2, _set3 and
   _set4 (one copy per rule id).

## Matching
- Each rule is turned into SQL by validator/runner.py rule_to_sql (pySigma SQLite backend, as in
  the gate) and run on one SQLite table "logs" holding all events, one column per Sysmon field.
- Main count: columns compared the way the gate's table compares them (SQLite defaults).
- Second count: the same with COLLATE NOCASE on every column, because Sigma values are meant to be
  case-insensitive. Reported next to the main count, not instead of it. (Checked before the run:
  the backend already uses LIKE for plain values, which ignores ASCII case, so the two counts can
  only differ for comparisons the backend writes with = or for non-ASCII text.)
- A rule whose SQL cannot run on the table (for example a field Sysmon event 1 does not have) is
  counted as "cannot run" and left out of the rates.

## Measures
Per rule: number of matching events, number of distinct (Image, CommandLine) pairs matched,
and up to 5 example command lines. Per group: rules run, rules with at least one match
("fires on baseline"), share with a Wilson 95% interval, median and maximum matches.

## Questions and how they are read
- Q1: share of gate-PASS model rules that fire on the baseline (main count).
- Q2 (RQ2): gate-PASS model rules against model rules the gate rejected for a reason other than
  syntax (MISSED_SHOWN, NOISY, TOO_NARROW). Written before the run: the gate "helps" on this data
  if the PASS share is lower than the rejected share. With these group sizes this is described,
  with a two-sided Fisher exact p, not claimed as a general result.
- Q3: rules the gate called NOISY against all other runnable model rules: does firing on the one
  synthetic near-miss line go with firing on real benign events?
- Per model and prompt: the same shares for each of the five runs (descriptive only).
- Reference rules: share and counts, with the tuning caveat above.

## Hand check
For every gate-PASS model rule that fires, look at its top matched command lines and say whether
the match is an admin or install action that the rule's technique would also describe
(a "true behaviour, benign intent" match) or an unrelated process. This is reported as a count; it
does not change the main numbers.

## Output
results/benign_fp/run1/: results.json, rules.csv, summary.md.
