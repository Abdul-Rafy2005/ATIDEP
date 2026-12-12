# YARA rules made from Sigma rules

Date: 2026-12-12. Each Sigma rule was turned into YARA (export/yara_gen.py), compiled
with yara-x, and scanned against the technique's lines written as batch scripts. No model was run.
PASS: fires on the shown attack and the hidden variant, quiet on all 3 harmless lines.

| Rules | Count | YARA compiled | PASS | TOO_NARROW | NOISY | MISSED_SHOWN | Rules with dropped fields |
|---|---:|---:|---:|---:|---:|---:|---:|
| SigmaHQ reference | 44 | 44 | 44 | 0 | 0 | 0 | 0 |
| qwen2.5-coder:7b v3a set 1 | 36 | 36 | 22 | 14 | 0 | 0 | 0 |
| qwen2.5-coder:14b v3b set 1 | 36 | 36 | 27 | 3 | 6 | 0 | 0 |
| qwen2.5-coder:14b v3b set 3 | 60 | 60 | 57 | 3 | 0 | 0 | 0 |
| qwen2.5-coder:7b v3a set 3 | 59 | 59 | 58 | 1 | 0 | 0 | 0 |

Rules that did not PASS (SigmaHQ reference only):

