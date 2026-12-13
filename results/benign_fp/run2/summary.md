# Benign false-positive test (evtx-baseline)

Plan: data/benign_fp/PLAN.md (frozen before the run). Events: 4538 Sysmon process starts (win10-client, win11-client-2023), all treated as benign.

## Main count (comparisons as in the gate)

| Group | Rules run | Fire on baseline | Share | Wilson 95% | Median events | Max events |
|---|---|---|---|---|---|---|
| Model rules, all | 144 | 21 | 0.146 | 0.097 to 0.213 | 0.0 | 4 |
| Model rules, gate PASS | 71 | 5 | 0.070 | 0.030 to 0.154 | 0 | 4 |
| Model rules, gate rejected (not syntax) | 73 | 16 | 0.219 | 0.140 to 0.327 | 0 | 4 |
| SigmaHQ reference (tuned on this data) | 66 | 3 | 0.045 | 0.016 to 0.125 | 0.0 | 44 |

Q2 PASS vs rejected: table [[5, 66], [16, 57]] (fires, quiet), Fisher p = 0.0169
Q3 NOISY vs other model rules: table [[10, 5], [11, 118]], Fisher p = 0.0

| Run | Model | Prompt | All: run / fire | PASS: run / fire |
|---|---|---|---|---|
| 20261111_1403_set1_v3a | qwen2.5-coder:14b | v3a | 36 / 6 | 19 / 2 |
| 20261111_1403_set1_v3a | qwen2.5-coder:7b | v3a | 36 / 3 | 16 / 0 |
| 20261111_1413_set1_v3b | qwen2.5-coder:14b | v3b | 36 / 9 | 21 / 3 |
| 20261111_1413_set1_v3b | qwen2.5-coder:7b | v3b | 36 / 3 | 15 / 0 |

Model rules not run: 0 not process_creation, 0 syntax error, 0 cannot run.

## Second count (COLLATE NOCASE)

| Group | Rules run | Fire on baseline | Share | Wilson 95% | Median events | Max events |
|---|---|---|---|---|---|---|
| Model rules, all | 144 | 21 | 0.146 | 0.097 to 0.213 | 0.0 | 4 |
| Model rules, gate PASS | 71 | 5 | 0.070 | 0.030 to 0.154 | 0 | 4 |
| Model rules, gate rejected (not syntax) | 73 | 16 | 0.219 | 0.140 to 0.327 | 0 | 4 |
| SigmaHQ reference (tuned on this data) | 66 | 3 | 0.045 | 0.016 to 0.125 | 0.0 | 44 |

Q2 PASS vs rejected: table [[5, 66], [16, 57]] (fires, quiet), Fisher p = 0.0169
Q3 NOISY vs other model rules: table [[10, 5], [11, 118]], Fisher p = 0.0

| Run | Model | Prompt | All: run / fire | PASS: run / fire |
|---|---|---|---|---|
| 20261111_1403_set1_v3a | qwen2.5-coder:14b | v3a | 36 / 6 | 19 / 2 |
| 20261111_1403_set1_v3a | qwen2.5-coder:7b | v3a | 36 / 3 | 16 / 0 |
| 20261111_1413_set1_v3b | qwen2.5-coder:14b | v3b | 36 / 9 | 21 / 3 |
| 20261111_1413_set1_v3b | qwen2.5-coder:7b | v3b | 36 / 3 | 15 / 0 |

Model rules not run: 0 not process_creation, 0 syntax error, 0 cannot run.

## Exposure: does the technique's program run in the baseline? (main count)

| Technique | Program | Baseline events | Rules run | Fire | PASS rules | PASS fire |
|---|---|---|---|---|---|---|
| T1003.001 | procdump.exe | 0 | 12 | 0 | 0 | 0 |
| T1033 | whoami.exe | 1 | 12 | 0 | 12 | 0 |
| T1047 | wmic.exe | 0 | 12 | 0 | 9 | 0 |
| T1053.005 | schtasks.exe | 48 | 12 | 6 | 3 | 2 |
| T1059.001 | powershell.exe | 12 | 12 | 0 | 0 | 0 |
| T1105 | certutil.exe | 0 | 12 | 0 | 12 | 0 |
| T1136.001 | net.exe | 22 | 12 | 0 | 0 | 0 |
| T1197 | bitsadmin.exe | 0 | 12 | 0 | 5 | 0 |
| T1218.005 | mshta.exe | 0 | 12 | 0 | 12 | 0 |
| T1218.010 | regsvr32.exe | 93 | 12 | 0 | 12 | 0 |
| T1218.011 | rundll32.exe | 74 | 12 | 3 | 6 | 3 |
| T1547.001 | reg.exe | 53 | 12 | 12 | 0 | 0 |

Techniques whose program runs in the baseline: 7 of 12; their gate-PASS rules: 33, of which fire: 5.

## Gate-PASS model rules that fire (main count)

- T1053.005 qwen2.5-coder:14b v3a repeat 2: 1 events, 1 distinct; top: `C:\Windows\system32\schtasks /Create /TN TVInstallRestore /TR "\"C:\Program Files\TeamViewer\RollbackTemp\TeamViewer_.exe\" /RESTORE" /RU SYSTEM /SC ONLOGON /F` (1)
- T1053.005 qwen2.5-coder:14b v3a repeat 3: 1 events, 1 distinct; top: `C:\Windows\system32\schtasks /Create /TN TVInstallRestore /TR "\"C:\Program Files\TeamViewer\RollbackTemp\TeamViewer_.exe\" /RESTORE" /RU SYSTEM /SC ONLOGON /F` (1)
- T1218.011 qwen2.5-coder:14b v3b repeat 1: 4 events, 4 distinct; top: `rundll32.exe "C:\Windows\Installer\MSI3793.tmp",zzzzInvokeManagedCustomActionOutOfProc SfxCA_5912500 696 Avira.OE.Setup.CustomActions!Avira.OE.Setup.CustomActio` (1)
- T1218.011 qwen2.5-coder:14b v3b repeat 2: 4 events, 4 distinct; top: `rundll32.exe "C:\Windows\Installer\MSI3793.tmp",zzzzInvokeManagedCustomActionOutOfProc SfxCA_5912500 696 Avira.OE.Setup.CustomActions!Avira.OE.Setup.CustomActio` (1)
- T1218.011 qwen2.5-coder:14b v3b repeat 3: 4 events, 4 distinct; top: `rundll32.exe "C:\Windows\Installer\MSI3793.tmp",zzzzInvokeManagedCustomActionOutOfProc SfxCA_5912500 696 Avira.OE.Setup.CustomActions!Avira.OE.Setup.CustomActio` (1)

## Reference rules that fire (main count)

- sigmahq_rules/proc_creation_win_reg_add_run_key.yml: 1 events; top: `C:\Windows\System32\reg.exe add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v Discord /d "C:\Users\User\AppData\Local\Discord\Update.exe --processStart `
- sigmahq_rules_set2/proc_creation_win_net_stop_service.yml: 44 events; top: `net stop "TeamViewer 10"`
- sigmahq_rules_set4/proc_creation_win_sc_create_service.yml: 6 events; top: `C:\Windows\System32\sc.exe create DbxSvc binPath=C:\Windows\System32\DbxSvc.exe start=auto`
