# Benign false-positive test, run 2 (Set 1 round 3 rules), plan

Written 2026-12-13, after run 1 and before any Set 1 rule was scored on these events.
Everything in PLAN.md holds (events, matching, measures, hand check) except the rule groups below.

## Why a second run
Run 1 (Set 3 model rules, results/benign_fp/run1) found 0 of 358 model rules firing. A check made
after that run showed it had little power: only 2 of the 20 Set 3 techniques use a program that
runs in the baseline at all (chrome.exe 304 events, firefox.exe 32), and every model rule has a
condition on the program name. So 322 of the 358 rules were quiet because their program never ran.

Set 1 techniques use common Windows tools, and 7 of the 12 programs run in the baseline
(counted before scoring, by program name of the gate's shown event):
schtasks.exe 48, regsvr32.exe 93, rundll32.exe 74, reg.exe 53, net.exe 22, powershell.exe 12,
whoami.exe 1. Not present: procdump, wmic, certutil, bitsadmin, mshta.

## Rules
rules_final of the two prompt round 3 runs on Set 1 (temperature 0.2, seed 100, 3 repeats,
12 techniques, Q4_K_M, lab PC, 2026-11-11), 144 rules:
- 20261111_1403_set1_v3a (qwen2.5-coder:7b and qwen2.5-coder:14b, prompt v3a)
- 20261111_1413_set1_v3b (qwen2.5-coder:7b and qwen2.5-coder:14b, prompt v3b)
Gate verdicts are computed again with score_rule(1, technique, rule) and compared with the runs'
own results.csv. Reference rules: the same 66 SigmaHQ rules as run 1 (reported again for the table).

Set 1 is the development set: the v3a and v3b prompts were chosen on Set 1 gate scores. They were
never tuned on this baseline, so the false-positive count is still new evidence, but it is a count
on development-set rules, not a final test.

## Reading
- Q1, Q2, Q3 as in PLAN.md, on these 144 rules.
- Per technique: baseline events of the technique's program, rules, rules that fire.
- The main question for this run: of the gate-PASS rules whose program runs in the baseline,
  how many fire on benign events.

## Output
results/benign_fp/run2/
