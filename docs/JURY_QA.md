# ATIDEP FYP-I: Likely Jury Questions and Short Answers

Keep answers short. Say "we did not measure that" when it is true. Numbers are from `docs/FYP1_FINAL_RESULTS.md` and the code on 2 December 2026.

**1. What is new in your project?**
Existing tools extract techniques or write rules. We did not find one in our gap analysis that also tests every generated rule on a shown attack, a hidden variant and a benign event before it is marked ready. The gate is our main contribution. (The gap analysis is from the proposal, not a full survey.)

**2. Why a local model and not ChatGPT or another cloud API?**
Threat report text stays on the machine, there is no per-call cost, and runs repeat exactly (same model file, seed and output). We also measured that models this size are good enough: 95% and 96.7% strict pass on the locked test.

**3. How do you know the rules work on real attacks?**
We do not. The logs are hand-written. We checked that 44 real SigmaHQ rules fire on our synthetic attack lines and variants, but we cannot claim detection of real malware. Replaying on real attack logs is planned for FYP-II.

**4. What is the "hidden variant"?**
The same attack with different flags, values or order. The model never sees it. A rule that only copies the shown line fails on it and gets TOO_NARROW.

**5. Why is a strict test needed? Is a simple test not enough?**
On the baseline prompt, a one-log test would have approved 56 of 60 rules from the 7B model. 21 of them (37.5%) failed the hidden variant. With the final prompts the gap fell to 1.7% (7B) and 5.0% (14B).

**6. Did you tune on the test set?**
No. Set 1 was used for tuning and closed on 11 November. Set 3 was built after review, locked, and pre-registered at 14:45 on 11 November. It was run once (five runs between 14:49 and 15:18, logged in `results/set3_use_log.csv`). Prompts and scoring are frozen with SHA-256 hashes.

**7. Is 95% good? Compared with what?**
Compared with the same models under the baseline prompt: 47/60 (78.3%) for 14B and 35/60 (58.3%) for 7B. We did not compare with human-written rules.

**8. 14B and 7B are almost the same. Why keep both?**
They cannot be told apart on Set 3 (57 and 58 of 60). 7B is faster (4.08 s against 6.27 s per rule). 14B was chosen as primary by a rule fixed in advance, using Set 1 scores (21/36 against 16/36).

**9. What went wrong on the one technique that failed?**
T1529. Our own description said "immediate reboot" (`/t 0`) but the hidden variant used `/t 30`, so correct rules were marked too narrow. All 3 misses of the 14B primary came from it. We report 57/60 as the headline and show 57/57 without T1529 as an after-the-fact check.

**10. Did you find any bug in your own method?**
Yes. On 6 November the run pipeline scored Set 1 without the hidden variant, so two prompts looked equal. On 10 November we found it, wrote one scoring module, re-scored all saved runs and redid the model choice.

**11. Could the model have seen the Sigma rules in training?**
Possibly. Public models may include SigmaHQ rules. We list this as a limitation.

**12. How reliable is the extraction from reports?**
The dashboard finds one of 44 supported programs by name. We tested it on 132 sentences built from the 44 attack lines, all correct, but not on real reports. If no supported program is named it gives no rule. NLP extraction from real reports is FYP-II.

**13. What happens if the model or the internet is down?**
The gate, coverage and run views do not need the model. The dashboard pipeline then shows the rule the model drafted earlier (the stored result from our runs, 32 of the 44 techniques) and labels it "not drafted now"; for the other 12 it shows the stored SigmaHQ rule and labels that. If the MITRE server is down it uses local data (it also rate-limited us, so results are cached for one hour).

**14. What did each team member do?**
Abdul Rafy: backend, models, experiments, dashboard. Abdul Ahad: governance and coverage metrics. Muhammad Owais: threat ground truth and the malware sandbox (FYP-II). (Agree this wording with the team before the defence.)

**15. Did you use AI tools?**
Be honest and brief: AI coding assistants were used during development; the team reviewed and tested all code. Check FAST's rule on disclosure.

**16. What is left for FYP-II?**
NLP extraction from real reports, more benign events and evasion variants, tuned prompts for registry, file and network events, YARA and Elastic EQL, malware sandbox and LSTM, replay on real attack logs, a user trial, and a new locked final test.

**Numbers to remember:** 44 techniques (12 + 12 + 20), 68 definitions with 4 log types, 60 rules per configuration, 57/60 and 58/60, 47/60 and 35/60, 37.5%, 29/44 covered, 258 tests, 6 views, 17 endpoints.
