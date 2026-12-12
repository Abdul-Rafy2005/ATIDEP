# Implicit TTP test: plan (frozen 2026-12-13, before any model run)

Question: can a local LLM infer the ATT&CK techniques in a threat report when the report's
ATT&CK ids are removed (proposal Module 1, "implicit TTPs that are not explicitly tagged
with ATT&CK IDs")?

Data: the 8 CISA advisories in data/report_real/ and data/report_real_2/ (public domain).
Key: every technique id CISA wrote in each advisory, mapped to ATT&CK 20.1 with MITRE's
revoked-by links. 308 (report, technique) pairs. Built by tools/build_implicit_key.py;
key.json and the masked texts are committed before any model run, and tools/eval_implicit.py
refuses to run if a text hash changed.

Conditions:
- A: every T/TA id and attack.mitre.org link replaced by [id].
- B: as A, plus every ATT&CK technique or sub-technique name of two or more words replaced
  by [name]. B is the stricter test; it also removes some plain behaviour words that happen
  to be technique names (for example "scheduled task").

Method: prompt llm/prompts/implicit_v1.py (frozen), text in chunks of about 2,500
characters, temperature 0, seed 100, num_ctx 4096, at most 800 answer tokens per chunk.
An answer is kept only if its id is an ATT&CK 20.1 Enterprise technique (old ids mapped)
and its evidence quote (3 or more words) is in the chunk, ignoring case, spaces and quote marks.

Models: qwen2.5-coder:14b (primary) and qwen2.5-coder:7b, one run each, lab PC.
Baseline: our command-line extractor (reports/report_parser.extract_all), same masked text.

Metrics: micro precision and recall over (report, technique) pairs, exact id and parent
technique. Share of model answers dropped (unknown id, quote not in text, quote too short).

What would count as "yes, the layer helps": on condition B, union (model or baseline)
recall at least 0.15 higher than baseline recall, with model precision of at least 0.5 at
the parent level. Anything else is reported as it is.

Known limits:
- CISA's key is not complete: an advisory may describe a technique without tagging it, so
  some "false positives" may be right. A hand check of 30 random model false positives
  will be reported separately and will not change the scores.
- The baseline covers only our 44 techniques, so its recall is low by design.
- Public models may have read these advisories in training.
- Do not change the prompt, the masking or the key after the first run.
