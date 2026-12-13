# RQ3 development round (Avast-CTU CAPE), 2026-12-12

Plan: data/rq3/PLAN.md (frozen before the run). Reports: train 37512, fit 33937, val 3575, test 11464.

Decision (rule fixed in the plan): contrast: yes, lstm: yes, lstm_better_than_contrast: no

| Generator | Macro recall (test) | Macro false-positive share (test) |
|---|---|---|
| contrast | 0.7974 | 0.00071 |
| lstm | 0.7720 | 0.00054 |
| copy | 0.0792 | 0.00000 |

## contrast

| Family | Test reports | Recall | FP share | Rules | Strings |
|---|---|---|---|---|---|
| Adload | 5 | 1.0000 | 0.00087 | 1 | 6 |
| Emotet | 3529 | 0.8351 | 0.00076 | 4 | 24 |
| HarHar | 69 | 0.6377 | 0.00026 | 1 | 6 |
| Lokibot | 685 | 0.8672 | 0.00250 | 2 | 12 |
| Qakbot | 393 | 0.9924 | 0.00009 | 1 | 6 |
| Swisyn | 4258 | 0.9984 | 0.00014 | 1 | 6 |
| Trickbot | 1336 | 0.9633 | 0.00039 | 4 | 24 |
| Ursnif | 502 | 0.9721 | 0.00109 | 1 | 6 |
| Zeus | 144 | 0.7083 | 0.00097 | 3 | 18 |
| njRAT | 543 | 0.0000 | 0.00000 | 0 | 0 |

## lstm

| Family | Test reports | Recall | FP share | Rules | Strings |
|---|---|---|---|---|---|
| Adload | 5 | 1.0000 | 0.00070 | 1 | 6 |
| Emotet | 3529 | 0.8351 | 0.00088 | 6 | 36 |
| HarHar | 69 | 0.9855 | 0.00158 | 3 | 13 |
| Lokibot | 685 | 0.8642 | 0.00046 | 1 | 6 |
| Qakbot | 393 | 0.9924 | 0.00000 | 1 | 6 |
| Swisyn | 4258 | 0.9880 | 0.00000 | 2 | 12 |
| Trickbot | 1336 | 0.6040 | 0.00010 | 2 | 12 |
| Ursnif | 502 | 0.7968 | 0.00046 | 4 | 24 |
| Zeus | 144 | 0.2361 | 0.00080 | 3 | 18 |
| njRAT | 543 | 0.4180 | 0.00046 | 1 | 6 |

## copy

| Family | Test reports | Recall | FP share | Rules | Strings |
|---|---|---|---|---|---|
| Adload | 5 | 0.0000 | 0.00000 | 1 | 3 |
| Emotet | 3529 | 0.0000 | 0.00000 | 1 | 15 |
| HarHar | 69 | 0.0000 | 0.00000 | 1 | 4 |
| Lokibot | 685 | 0.6190 | 0.00000 | 1 | 20 |
| Qakbot | 393 | 0.0127 | 0.00000 | 1 | 20 |
| Swisyn | 4258 | 0.1465 | 0.00000 | 1 | 3 |
| Trickbot | 1336 | 0.0000 | 0.00000 | 1 | 3 |
| Ursnif | 502 | 0.0000 | 0.00000 | 1 | 20 |
| Zeus | 144 | 0.0139 | 0.00000 | 1 | 20 |
| njRAT | 543 | 0.0000 | 0.00000 | 1 | 20 |
