# Benign false-positive test (evtx-baseline)

Plan: data/benign_fp/PLAN.md (frozen before the run). Events: 4538 Sysmon process starts (win10-client, win11-client-2023), all treated as benign.

## Main count (comparisons as in the gate)

| Group | Rules run | Fire on baseline | Share | Wilson 95% | Median events | Max events |
|---|---|---|---|---|---|---|
| Model rules, all | 358 | 0 | 0.000 | 0.000 to 0.011 | 0.0 | 0 |
| Model rules, gate PASS | 306 | 0 | 0.000 | 0.000 to 0.012 | 0.0 | 0 |
| Model rules, gate rejected (not syntax) | 52 | 0 | 0.000 | 0.000 to 0.069 | 0.0 | 0 |
| SigmaHQ reference (tuned on this data) | 66 | 3 | 0.045 | 0.016 to 0.125 | 0.0 | 44 |

Q2 PASS vs rejected: table [[0, 306], [0, 52]] (fires, quiet), Fisher p = 1.0
Q3 NOISY vs other model rules: table [[0, 0], [0, 358]], Fisher p = None

| Run | Model | Prompt | All: run / fire | PASS: run / fire |
|---|---|---|---|---|
| 20261111_1449_set3_v1 | qwen2.5-coder:14b | v1 | 60 / 0 | 47 / 0 |
| 20261111_1449_set3_v1 | qwen2.5-coder:7b | v1 | 59 / 0 | 35 / 0 |
| 20261111_1500_set3_v3b | qwen2.5-coder:14b | v3b | 60 / 0 | 57 / 0 |
| 20261111_1507_set3_v3a | qwen2.5-coder:7b | v3a | 59 / 0 | 58 / 0 |
| 20261111_1512_set3_v3a | qwen2.5-coder:14b | v3a | 60 / 0 | 55 / 0 |
| 20261111_1518_set3_v3b | qwen2.5-coder:7b | v3b | 60 / 0 | 54 / 0 |

Model rules not run: 0 not process_creation, 2 syntax error, 0 cannot run.

## Second count (COLLATE NOCASE)

| Group | Rules run | Fire on baseline | Share | Wilson 95% | Median events | Max events |
|---|---|---|---|---|---|---|
| Model rules, all | 358 | 0 | 0.000 | 0.000 to 0.011 | 0.0 | 0 |
| Model rules, gate PASS | 306 | 0 | 0.000 | 0.000 to 0.012 | 0.0 | 0 |
| Model rules, gate rejected (not syntax) | 52 | 0 | 0.000 | 0.000 to 0.069 | 0.0 | 0 |
| SigmaHQ reference (tuned on this data) | 66 | 3 | 0.045 | 0.016 to 0.125 | 0.0 | 44 |

Q2 PASS vs rejected: table [[0, 306], [0, 52]] (fires, quiet), Fisher p = 1.0
Q3 NOISY vs other model rules: table [[0, 0], [0, 358]], Fisher p = None

| Run | Model | Prompt | All: run / fire | PASS: run / fire |
|---|---|---|---|---|
| 20261111_1449_set3_v1 | qwen2.5-coder:14b | v1 | 60 / 0 | 47 / 0 |
| 20261111_1449_set3_v1 | qwen2.5-coder:7b | v1 | 59 / 0 | 35 / 0 |
| 20261111_1500_set3_v3b | qwen2.5-coder:14b | v3b | 60 / 0 | 57 / 0 |
| 20261111_1507_set3_v3a | qwen2.5-coder:7b | v3a | 59 / 0 | 58 / 0 |
| 20261111_1512_set3_v3a | qwen2.5-coder:14b | v3a | 60 / 0 | 55 / 0 |
| 20261111_1518_set3_v3b | qwen2.5-coder:7b | v3b | 60 / 0 | 54 / 0 |

Model rules not run: 0 not process_creation, 2 syntax error, 0 cannot run.

## Gate-PASS model rules that fire (main count)


## Reference rules that fire (main count)

- sigmahq_rules/proc_creation_win_reg_add_run_key.yml: 1 events; top: `C:\Windows\System32\reg.exe add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v Discord /d "C:\Users\User\AppData\Local\Discord\Update.exe --processStart `
- sigmahq_rules_set2/proc_creation_win_net_stop_service.yml: 44 events; top: `net stop "TeamViewer 10"`
- sigmahq_rules_set4/proc_creation_win_sc_create_service.yml: 6 events; top: `C:\Windows\System32\sc.exe create DbxSvc binPath=C:\Windows\System32\DbxSvc.exe start=auto`
