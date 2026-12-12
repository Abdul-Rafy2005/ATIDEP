# RQ3 test plan, development round on Avast-CTU CAPE (frozen 2026-12-12, before any rule was built)

RQ3 (proposal): can behavioural profiling of sandbox behaviour generate YARA rules that detect
malware variants not seen in training? The proposal names LummaC2, Vidar, StealC and RedLine.
Their reports will come from Triage (tools/fetch_triage_reports.py) once API access is approved.
Until then the method is built and measured on the Avast-CTU CAPEv2 reduced reports (10 families),
with Lokibot (a password stealer) as the infostealer case. The Triage round gets its own frozen plan.

## Data and split
- 48,976 reports, behavior.summary only (no static PE data; this is behaviour profiling).
- Time split from the dataset paper: first seen before 2019-08-01 = train, later = test.
  Test-period samples are the "unseen variants": none of them is used to build or tune rules.
- Tuning uses only the train period: validation = train reports first seen on or after
  2019-06-01, fit = the older rest. The chosen setting is rebuilt on the whole train period and
  scored on the test period once.

## What a rule is matched against
The report's behaviour document: every string value in behavior.summary (registry keys, files,
commands, mutexes, resolved APIs, services), lowercased, one per line. Rules are written in YARA
syntax with text strings, `nocase`, and a condition `N of them`. They are matched against this
behaviour text, not against malware files (we never handle binaries). A small matcher in our code
implements exactly these three YARA features; no YARA library is installed.

## Candidate strings
From each artifact: the value itself, and for paths and keys the last 1, 2 and 3 components
(with a leading backslash). Length 5 to 100. Dropped before any counting, because they describe the
sandbox machine and not the malware:
- anything containing `\users\` or `documents and settings` (sandbox user profile),
- a run of 8 or more hex characters containing both a digit and a letter (machine-derived names,
  such as Lokibot's MachineGuid mutex),
- a run of 5 or more digits.

## Generators
1. contrast (baseline): sequential covering. For family F, rank candidates (share of other-family
   fit reports containing it at most tau) by how many still-uncovered F reports contain them; a rule
   takes the top 6 and the smallest N (1 to 6) whose false-positive share on other-family fit
   reports is at most 0.1%. Up to 10 rules per family; stop when a rule adds under 2% coverage.
   tau is chosen per family from {0.001, 0.005, 0.02}: highest validation recall with validation
   false-positive share at most 0.2% (if none qualifies, the smallest tau).
2. lstm (the proposal's method): an LSTM family classifier reads each report's artifacts as a
   sequence (fields in a fixed order; each field keeps the report's own order). Candidates are
   ranked by occlusion: the mean drop in the predicted probability of F when every artifact
   containing the candidate is removed, over up to 200 F fit reports containing it. The same
   covering procedure then uses this ranking instead of coverage. Same tau choice.
3. copy (sanity check): one rule per family made from a single fit report's strings that no
   other-family fit report has, condition all of them. Expected to catch almost no test variants;
   if it scores well, the test is not measuring generalisation.

## Metrics (test period, per family and macro mean)
- Recall: share of the family's test reports matched by any of its rules (unseen variants caught).
- False-positive share: share of other-family test reports matched.
- Number of rules and strings.
There is no benign data in this set, so false positives are measured against other malware only.

## Decision rule (fixed now)
RQ3 is answered "yes" for this data if the chosen generator's macro recall on test is at least 0.5
with macro false-positive share at most 1%, and copy stays below 0.2 recall. The LSTM method is
called better than contrast only if its macro recall is higher at a false-positive share no higher
than contrast's + 0.1 points. Lokibot is reported on its own.

## Known limits (stated before the run)
- All samples ran in one sandbox setup; strings that depend on that setup are filtered by the
  rules above, but the filter can miss some.
- Behaviour text is not memory or file content; YARA rules made here would need the same behaviour
  text (for example from a sandbox) to run.
- The reduced reports do not keep the order of events across fields, so the LSTM sees only a
  partial sequence.
