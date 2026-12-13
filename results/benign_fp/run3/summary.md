# Benign false-positive test, run 3 (registry, file, network)

Plan: data/benign_fp/PLAN_run3.md (frozen before the run). Events per category: process_creation 4538, network_connection 7271, file_event 232824, registry_add 562341, registry_delete 11671, registry_set 391500, registry_rename 0, registry_event 965512.

## Main count (comparisons as in the gate)

| Group | Rules run | Fire on baseline | Share | Wilson 95% | Median events | Max events |
|---|---|---|---|---|---|---|
| Model rules, all | 62 | 18 | 0.290 | 0.192 to 0.413 | 0.0 | 76417 |
| Model rules, gate PASS | 17 | 3 | 0.176 | 0.062 to 0.410 | 0 | 12 |
| Model rules, gate rejected (not syntax) | 45 | 15 | 0.333 | 0.214 to 0.479 | 0 | 76417 |
| SigmaHQ reference (tuned on this data) | 14 | 0 | 0.000 | 0.000 to 0.215 | 0.0 | 0 |
| registry: all | 32 | 9 | 0.281 | 0.156 to 0.454 | 0.0 | 76417 |
| registry: PASS | 15 | 3 | 0.200 | 0.070 to 0.452 | 0 | 12 |
| registry: rejected | 17 | 6 | 0.353 | 0.173 to 0.587 | 0 | 76417 |
| file: all | 14 | 6 | 0.429 | 0.214 to 0.674 | 0.0 | 71 |
| file: PASS | 0 | 0 | - | - | None | None |
| file: rejected | 14 | 6 | 0.429 | 0.214 to 0.674 | 0.0 | 71 |
| network: all | 16 | 3 | 0.188 | 0.066 to 0.430 | 0.0 | 89 |
| network: PASS | 2 | 0 | 0.000 | 0.000 to 0.658 | 0.0 | 0 |
| network: rejected | 14 | 3 | 0.214 | 0.076 to 0.476 | 0.0 | 89 |

Q2 PASS vs rejected: table [[3, 14], [15, 30]] (fires, quiet), Fisher p = 0.3484
Q3 NOISY vs other model rules: table [[7, 4], [11, 40]], Fisher p = 0.0097

Model rules not run: 0 category not covered, 2 syntax error, 0 cannot run.

| Run | Model | Prompt | All: run / fire | PASS: run / fire |
|---|---|---|---|---|
| 20261126_1153_registry_v1 | qwen2.5-coder:14b | registry_v1 | 8 / 2 | 4 / 1 |
| 20261126_1153_registry_v1 | qwen2.5-coder:7b | registry_v1 | 8 / 1 | 3 / 0 |
| 20261126_1159_registry_registry_v2 | qwen2.5-coder:14b | registry_v2 | 8 / 3 | 4 / 1 |
| 20261126_1159_registry_registry_v2 | qwen2.5-coder:7b | registry_v2 | 8 / 3 | 4 / 1 |
| 20261126_1206_file_file_v1 | qwen2.5-coder:14b | file_v1 | 8 / 2 | 0 / 0 |
| 20261126_1206_file_file_v1 | qwen2.5-coder:7b | file_v1 | 6 / 4 | 0 / 0 |
| 20261126_1208_network_network_v1 | qwen2.5-coder:14b | network_v1 | 8 / 2 | 1 / 0 |
| 20261126_1208_network_network_v1 | qwen2.5-coder:7b | network_v1 | 8 / 1 | 1 / 0 |

## Second count (COLLATE NOCASE)

| Group | Rules run | Fire on baseline | Share | Wilson 95% | Median events | Max events |
|---|---|---|---|---|---|---|
| Model rules, all | 62 | 18 | 0.290 | 0.192 to 0.413 | 0.0 | 76417 |
| Model rules, gate PASS | 17 | 3 | 0.176 | 0.062 to 0.410 | 0 | 12 |
| Model rules, gate rejected (not syntax) | 45 | 15 | 0.333 | 0.214 to 0.479 | 0 | 76417 |
| SigmaHQ reference (tuned on this data) | 14 | 0 | 0.000 | 0.000 to 0.215 | 0.0 | 0 |
| registry: all | 32 | 9 | 0.281 | 0.156 to 0.454 | 0.0 | 76417 |
| registry: PASS | 15 | 3 | 0.200 | 0.070 to 0.452 | 0 | 12 |
| registry: rejected | 17 | 6 | 0.353 | 0.173 to 0.587 | 0 | 76417 |
| file: all | 14 | 6 | 0.429 | 0.214 to 0.674 | 0.0 | 71 |
| file: PASS | 0 | 0 | - | - | None | None |
| file: rejected | 14 | 6 | 0.429 | 0.214 to 0.674 | 0.0 | 71 |
| network: all | 16 | 3 | 0.188 | 0.066 to 0.430 | 0.0 | 89 |
| network: PASS | 2 | 0 | 0.000 | 0.000 to 0.658 | 0.0 | 0 |
| network: rejected | 14 | 3 | 0.214 | 0.076 to 0.476 | 0.0 | 89 |

Q2 PASS vs rejected: table [[3, 14], [15, 30]] (fires, quiet), Fisher p = 0.3484
Q3 NOISY vs other model rules: table [[7, 4], [11, 40]], Fisher p = 0.0097

Model rules not run: 0 category not covered, 2 syntax error, 0 cannot run.

| Run | Model | Prompt | All: run / fire | PASS: run / fire |
|---|---|---|---|---|
| 20261126_1153_registry_v1 | qwen2.5-coder:14b | registry_v1 | 8 / 2 | 4 / 1 |
| 20261126_1153_registry_v1 | qwen2.5-coder:7b | registry_v1 | 8 / 1 | 3 / 0 |
| 20261126_1159_registry_registry_v2 | qwen2.5-coder:14b | registry_v2 | 8 / 3 | 4 / 1 |
| 20261126_1159_registry_registry_v2 | qwen2.5-coder:7b | registry_v2 | 8 / 3 | 4 / 1 |
| 20261126_1206_file_file_v1 | qwen2.5-coder:14b | file_v1 | 8 / 2 | 0 / 0 |
| 20261126_1206_file_file_v1 | qwen2.5-coder:7b | file_v1 | 6 / 4 | 0 / 0 |
| 20261126_1208_network_network_v1 | qwen2.5-coder:14b | network_v1 | 8 / 2 | 1 / 0 |
| 20261126_1208_network_network_v1 | qwen2.5-coder:7b | network_v1 | 8 / 1 | 1 / 0 |

## Model rules that fire (main count)

- T1547.001-reg qwen2.5-coder:14b registry_v1 [NOISY] (registry_set): 76417 of 391500 events, 69963 distinct; top: `C:\Windows\system32\lsass.exe` -> `HKLM\System\CurrentControlSet\Services\W32Time\SecureTimeLimits\RunTime\SecureTimeConfidence` (104)
- T1562.004-reg qwen2.5-coder:14b registry_v1 [PASS] (registry_set): 12 of 391500 events, 6 distinct; top: `C:\Windows\system32\svchost.exe` -> `HKLM\System\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile\DisableNotifications` (2)
- T1547.001-reg qwen2.5-coder:7b registry_v1 [NOISY] (registry_set): 76417 of 391500 events, 69963 distinct; top: `C:\Windows\system32\lsass.exe` -> `HKLM\System\CurrentControlSet\Services\W32Time\SecureTimeLimits\RunTime\SecureTimeConfidence` (104)
- T1546.015-reg qwen2.5-coder:14b registry_v2 [NOISY] (registry_set): 1338 of 391500 events, 1338 distinct; top: `C:\Program Files (x86)\Avira\Antivirus\avguard.exe` -> `HKLM\SOFTWARE\WOW6432Node\Avira\Antivirus\Overwrite_Keys\HKEY_LOCAL_MACHINE\Software\Classes\CLSID\{42aedc87-2188-41fd-b9a3-0c966feabec1}\InProcServer` (1)
- T1547.001-reg qwen2.5-coder:14b registry_v2 [NOISY] (registry_set): 76417 of 391500 events, 69963 distinct; top: `C:\Windows\system32\lsass.exe` -> `HKLM\System\CurrentControlSet\Services\W32Time\SecureTimeLimits\RunTime\SecureTimeConfidence` (104)
- T1562.004-reg qwen2.5-coder:14b registry_v2 [PASS] (registry_set): 12 of 391500 events, 6 distinct; top: `C:\Windows\system32\svchost.exe` -> `HKLM\System\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile\DisableNotifications` (2)
- T1546.015-reg qwen2.5-coder:7b registry_v2 [NOISY] (registry_set): 6467 of 391500 events, 5908 distinct; top: `C:\Program Files (x86)\Dropbox\Update\DropboxUpdate.exe` -> `HKCR\WOW6432Node\CLSID\{78F1393A-63FD-494A-BA89-2C3ECA4E8EC8}\InprocServer32\(Default)` (6)
- T1547.001-reg qwen2.5-coder:7b registry_v2 [NOISY] (registry_set): 76417 of 391500 events, 69963 distinct; top: `C:\Windows\system32\lsass.exe` -> `HKLM\System\CurrentControlSet\Services\W32Time\SecureTimeLimits\RunTime\SecureTimeConfidence` (104)
- T1562.004-reg qwen2.5-coder:7b registry_v2 [PASS] (registry_set): 12 of 391500 events, 6 distinct; top: `C:\Windows\system32\svchost.exe` -> `HKLM\System\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile\DisableNotifications` (2)
- T1059.001-file qwen2.5-coder:14b file_v1 [NOISY] (file_event): 19 of 232824 events, 19 distinct; top: `C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe` -> `C:\Users\User\AppData\Local\Temp\__PSScriptPolicyTest_1mg2qoup.ap0.ps1` (1)
- T1570-file qwen2.5-coder:14b file_v1 [TOO_NARROW] (file_event): 71 of 232824 events, 68 distinct; top: `C:\Program Files\Opera\launcher.exe` -> `C:\Windows\Temp\.opera\8D91583AECBF\installer.exe` (3)
- T1059.001-file qwen2.5-coder:7b file_v1 [TOO_NARROW] (file_event): 23 of 232824 events, 23 distinct; top: `C:\Program Files\PowerShell\7\pwsh.exe` -> `C:\Users\User\AppData\Local\Temp\__PSScriptPolicyTest_4m2kxpfg.40d.ps1` (1)
- T1074.001-file qwen2.5-coder:7b file_v1 [TOO_NARROW] (file_event): 7 of 232824 events, 7 distinct; top: `C:\Program Files (x86)\Notepad++\updater\gup.exe` -> `C:\Users\User\AppData\Local\Temp\JSLintNPP.0.8.3.zip` (1)
- T1547.001-file qwen2.5-coder:7b file_v1 [TOO_NARROW] (file_event): 1 of 232824 events, 1 distinct; top: `C:\Windows\SysWOW64\cmd.exe` -> `C:\Program Files (x86)\Avira\System Speedup\setup\avira_speedup_setup.exe` (1)
- T1570-file qwen2.5-coder:7b file_v1 [TOO_NARROW] (file_event): 1 of 232824 events, 1 distinct; top: `C:\Windows\SysWOW64\cmd.exe` -> `C:\Program Files (x86)\Avira\System Speedup\setup\avira_speedup_setup.exe` (1)
- T1048.003-net qwen2.5-coder:14b network_v1 [TOO_NARROW] (network_connection): 14 of 7271 events, 2 distinct; top: `C:\Windows\Temp\asw.d848456770fa0008\Instup.exe` -> `-` (7)
- T1095-net qwen2.5-coder:14b network_v1 [TOO_NARROW] (network_connection): 89 of 7271 events, 21 distinct; top: `C:\Users\User\AppData\Local\Temp\2F8E42~1\avg_antivirus_free_setup_offline.exe` -> `-` (12)
- T1048.003-net qwen2.5-coder:7b network_v1 [TOO_NARROW] (network_connection): 14 of 7271 events, 2 distinct; top: `C:\Windows\Temp\asw.d848456770fa0008\Instup.exe` -> `-` (7)

## Reference rules that fire (main count)


