# Gate v2 re-score of saved rules

Date: 2026-12-12. No model was run: these are the first drafts saved by the FYP-I runs,
scored again with validator/gate_v2.py. Gate v2 = FYP-I strict gate with case-insensitive matching,
plus 2 extra harmless lines per technique (NOISY_EXTRA). Evasions are counted separately.
Set 3 rows re-score the locked FYP-I outputs; they are not a new clean test.

| Run | Set | Prompt | Model | Rules | v1 PASS | v2 PASS | NOISY_EXTRA | path_form | extra_spaces | renamed_binary | Robust |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 20261021_1510_01_set1_v1 | 1 | v1 | qwen2.5-coder:7b | 12 | 2 | 2 | 0 | 2/2 | 1/2 | 0/2 | 0 |
| 20261021_1510_set1_v1 | 1 | v1 | qwen2.5-coder:7b | 12 | 2 | 2 | 0 | 2/2 | 1/2 | 0/2 | 0 |
| 20261021_1511_set1_v2 | 1 | v2 | qwen2.5-coder:14b | 12 | 1 | 1 | 0 | 1/1 | 1/1 | 0/1 | 0 |
| 20261021_1511_set1_v2 | 1 | v2 | qwen2.5-coder:7b | 12 | 3 | 3 | 0 | 3/3 | 3/3 | 0/3 | 0 |
| 20261021_1528_set1_v1 | 1 | v1 | qwen2.5-coder:14b | 36 | 3 | 3 | 0 | 3/3 | 3/3 | 0/3 | 0 |
| 20261021_1528_set1_v1 | 1 | v1 | qwen2.5-coder:7b | 36 | 7 | 7 | 0 | 7/7 | 4/7 | 0/7 | 0 |
| 20261021_1534_set1_v2 | 1 | v2 | qwen2.5-coder:14b | 4 | 1 | 1 | 0 | 1/1 | 1/1 | 0/1 | 0 |
| 20261021_1534_set1_v2 | 1 | v2 | qwen2.5-coder:7b | 36 | 9 | 9 | 0 | 9/9 | 9/9 | 0/9 | 0 |
| 20261021_1536_set1_v2 | 1 | v2 | qwen2.5-coder:14b | 31 | 5 | 5 | 0 | 5/5 | 5/5 | 0/5 | 0 |
| 20261021_1536_set1_v2 | 1 | v2 | qwen2.5-coder:7b | 36 | 9 | 9 | 0 | 9/9 | 9/9 | 0/9 | 0 |
| 20261104_1503_set1_v2 | 1 | v2 | qwen2.5-coder:14b | 36 | 8 | 8 | 0 | 8/8 | 8/8 | 0/8 | 0 |
| 20261104_1503_set1_v2 | 1 | v2 | qwen2.5-coder:7b | 36 | 9 | 9 | 0 | 9/9 | 9/9 | 0/9 | 0 |
| 20261106_1338_set1_v2 | 1 | v2 | qwen2.5-coder:14b | 36 | 8 | 8 | 0 | 8/8 | 8/8 | 0/8 | 0 |
| 20261106_1344_set1_v2_1 | 1 | v2_1 | qwen2.5-coder:14b | 36 | 8 | 8 | 0 | 8/8 | 8/8 | 0/8 | 0 |
| 20261106_1344_set1_v2_1 | 1 | v2_1 | qwen2.5-coder:7b | 36 | 11 | 11 | 0 | 11/11 | 11/11 | 0/11 | 0 |
| 20261111_1403_set1_v3a | 1 | v3a | qwen2.5-coder:14b | 36 | 19 | 19 | 0 | 19/19 | 18/19 | 0/19 | 0 |
| 20261111_1403_set1_v3a | 1 | v3a | qwen2.5-coder:7b | 36 | 16 | 16 | 0 | 16/16 | 14/16 | 0/16 | 0 |
| 20261111_1413_set1_v3b | 1 | v3b | qwen2.5-coder:14b | 36 | 21 | 21 | 0 | 21/21 | 18/21 | 0/21 | 0 |
| 20261111_1413_set1_v3b | 1 | v3b | qwen2.5-coder:7b | 36 | 15 | 15 | 0 | 15/15 | 12/15 | 0/15 | 0 |
| 20261111_1449_set3_v1 | 3 | v1 | qwen2.5-coder:14b | 60 | 47 | 47 | 0 | 47/47 | 44/47 | 0/47 | 0 |
| 20261111_1449_set3_v1 | 3 | v1 | qwen2.5-coder:7b | 60 | 35 | 34 | 1 | 34/34 | 31/34 | 0/34 | 0 |
| 20261111_1500_set3_v3b | 3 | v3b | qwen2.5-coder:14b | 60 | 57 | 57 | 0 | 57/57 | 57/57 | 0/57 | 0 |
| 20261111_1507_set3_v3a | 3 | v3a | qwen2.5-coder:7b | 60 | 58 | 58 | 0 | 58/58 | 58/58 | 0/58 | 0 |
| 20261111_1512_set3_v3a | 3 | v3a | qwen2.5-coder:14b | 60 | 55 | 55 | 0 | 55/55 | 55/55 | 0/55 | 0 |
| 20261111_1518_set3_v3b | 3 | v3b | qwen2.5-coder:7b | 60 | 54 | 54 | 0 | 54/54 | 54/54 | 0/54 | 0 |

All rows: 911 rules, v1 PASS 463, v2 PASS 462, NOISY_EXTRA 1, robust 0.

Evasion columns count, among v2 PASS rules, how many still fire on that evasion.
v1 PASS can differ from the FYP-I reports for runs whose results.csv used rules_final (after repair).
