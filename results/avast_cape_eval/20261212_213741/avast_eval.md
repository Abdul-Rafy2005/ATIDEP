# Avast-CTU CAPEv2 reduced reports, 2026-12-12

48976 reports read, 0 read failures, 0 without label. Run time 2261.2 s.

All reports are malware. Counts are reports where something fired. There are no clean reports, so false positives cannot be measured here.

Events per log type (reports with at least one): process_creation 138637 (43471), registry_set 560147 (33647), file_event 183817 (41521)

## Reports per family

| | Total | Adload | Emotet | HarHar | Lokibot | Qakbot | Swisyn | Trickbot | Ursnif | Zeus | njRAT |
|---|---|---|---|---|---|---|---|---|---|---|---|
| reports | 48976 | 704 | 14429 | 655 | 4191 | 4895 | 12591 | 4202 | 1343 | 2594 | 3372 |
| any rule fired | 12923 | 0 | 1 | 0 | 201 | 0 | 11978 | 0 | 0 | 9 | 734 |
| any extractor finding | 4723 | 0 | 10 | 0 | 39 | 2736 | 36 | 1460 | 16 | 26 | 400 |

## SigmaHQ reference rules that fired

| | Total | Adload | Emotet | HarHar | Lokibot | Qakbot | Swisyn | Trickbot | Ursnif | Zeus | njRAT |
|---|---|---|---|---|---|---|---|---|---|---|---|
| sigmahq_rules_events/file_event_win_creation_system_file.yml | 12473 | 0 | 1 | 0 | 8 | 0 | 11977 | 0 | 0 | 3 | 484 |
| sigmahq_rules_events/file_event_win_susp_startup_folder_persistence.yml | 473 | 0 | 0 | 0 | 195 | 0 | 0 | 0 | 0 | 5 | 273 |
| sigmahq_rules/proc_creation_win_reg_add_run_key.yml | 9 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 9 |
| sigmahq_rules_events/file_event_win_susp_double_extension.yml | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| sigmahq_rules/proc_creation_win_wmic_process_creation.yml | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| sigmahq_rules_set2/proc_creation_win_cipher_overwrite_deleted_data.yml | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| sigmahq_rules/proc_creation_win_powershell_susp_download_patterns.yml | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| sigmahq_rules_set3/proc_creation_win_at_interactive_execution.yml | 1 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 |
| sigmahq_rules_set4/proc_creation_win_attrib_hiding_files.yml | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |

## Report extractor findings on the commands

| | Total | Adload | Emotet | HarHar | Lokibot | Qakbot | Swisyn | Trickbot | Ursnif | Zeus | njRAT |
|---|---|---|---|---|---|---|---|---|---|---|---|
| T1053.005 | 3053 | 0 | 1 | 0 | 14 | 2732 | 0 | 2 | 1 | 0 | 303 |
| T1489 | 1482 | 0 | 0 | 0 | 1 | 0 | 19 | 1435 | 0 | 20 | 7 |
| T1218.011 | 103 | 0 | 9 | 0 | 6 | 1 | 5 | 5 | 14 | 2 | 61 |
| T1218.010 | 37 | 0 | 0 | 0 | 21 | 0 | 11 | 0 | 1 | 0 | 4 |
| T1547.001 | 23 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 23 |
| T1197 | 17 | 0 | 0 | 0 | 0 | 0 | 0 | 17 | 0 | 0 | 0 |
| T1112 | 14 | 0 | 0 | 0 | 7 | 0 | 1 | 0 | 0 | 1 | 5 |
| T1059.001 | 13 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 12 |
| T1105 | 6 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 4 |
| T1047 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 4 | 0 |
| T1033 | 3 | 0 | 0 | 0 | 0 | 3 | 0 | 0 | 0 | 0 | 0 |
| T1490 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 1 |
| T1053.002 | 2 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| T1485 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| T1059 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |

## API hints (resolved APIs only; weaker than calls)

| | Total | Adload | Emotet | HarHar | Lokibot | Qakbot | Swisyn | Trickbot | Ursnif | Zeus | njRAT |
|---|---|---|---|---|---|---|---|---|---|---|---|
| T1012 | 29570 | 204 | 12180 | 125 | 3330 | 4847 | 1074 | 2096 | 1113 | 1752 | 2849 |
| T1057 | 20230 | 3 | 350 | 124 | 121 | 4837 | 12459 | 364 | 39 | 1524 | 409 |
| T1082 | 13334 | 581 | 2675 | 224 | 710 | 4830 | 281 | 994 | 108 | 1196 | 1735 |
| T1083 | 11363 | 34 | 868 | 224 | 561 | 4855 | 376 | 997 | 1232 | 1521 | 695 |
| T1112 | 10559 | 2 | 331 | 1 | 381 | 4838 | 359 | 280 | 804 | 1497 | 2066 |
| T1622 | 9534 | 2 | 841 | 224 | 216 | 4584 | 71 | 1460 | 317 | 1338 | 481 |
| T1055 | 9495 | 0 | 473 | 0 | 1113 | 4836 | 382 | 677 | 52 | 1651 | 311 |
| T1547.001 | 6012 | 0 | 13 | 0 | 448 | 2772 | 106 | 27 | 260 | 882 | 1504 |
| T1056.001 | 2200 | 6 | 2 | 0 | 290 | 0 | 105 | 5 | 65 | 8 | 1719 |
| T1105 | 52 | 0 | 0 | 0 | 29 | 0 | 6 | 1 | 0 | 9 | 7 |

## Rules that need fields a summary does not have

- sigmahq_rules_events/file_event_win_creation_system_file.yml: Image
- sigmahq_rules_events/file_event_win_powershell_drop_binary_or_script.yml: Image
- sigmahq_rules_events/file_event_win_susp_task_write.yml: Image
- sigmahq_rules_events/registry_set_asep_reg_keys_modification_session_manager.yml: Details
- sigmahq_rules_events/registry_set_disable_defender_firewall.yml: Details
- sigmahq_rules_events/registry_set_hidden_extention.yml: Details
- sigmahq_rules_events/registry_set_netsh_helper_dll_potential_persistence.yml: Details, Image
- sigmahq_rules_events/registry_set_persistence_com_hijacking_builtin.yml: Details
- sigmahq_rules_events/registry_set_susp_run_key_img_folder.yml: Details, Image
- sigmahq_rules_events/registry_set_susp_shell_open_keys_modification_patterns.yml: Details
- sigmahq_rules_events/registry_set_windows_defender_tamper.yml: Details, Image
- sigmahq_rules_set4/proc_creation_win_attrib_hiding_files.yml: ParentImage, ParentCommandLine
- sigmahq_rules_set4/proc_creation_win_pua_rclone_execution.yml: Description
- sigmahq_rules_set4/proc_creation_win_sc_create_service.yml: ParentImage
- sigmahq_rules_set4/proc_creation_win_sdbinst_shim_persistence.yml: ParentImage
- sigmahq_rules_set4/proc_creation_win_setspn_spn_enumeration.yml: Description
- sigmahq_rules_set4/proc_creation_win_susp_eventlog_clear.yml: ParentImage

## Most common command shapes and what found them

Shape = command with user paths, long hex names and GUIDs replaced. Counts are commands.

| Commands | Example | Found by (commands) |
|---|---|---|
| 40858 | `C:\Users\comp\AppData\Roaming\Microsoft\Tiafuzdii\ikkzowxr.exe` | extractor:T1218.011 (3) |
| 10404 | `c:\windows\system\explorer.exe` | - |
| 8305 | `C:\Users\comp\AppData\Local\Temp\00003D128A7EB859F65F.exe /C` | - |
| 4796 | `"C:\Windows\System32\cmd.exe"  /c ping.exe -n 6 127.0.0.1 &  type "C:\Windows\System32\calc.exe" > "C:\Users\c` | - |
| 4789 | `cmd.exe /c ping.exe -n 6 127.0.0.1 &  type "C:\Windows\System32\calc.exe" > "C:\Users\comp\AppData\Local\Temp\` | - |
| 4584 | `ping.exe  -n 6 127.0.0.1` | - |
| 4538 | `C:\Windows\system32\PING.EXE ping.exe  -n 6 127.0.0.1` | - |
| 3507 | `C:\Windows\SysWOW64\explorer.exe` | - |
| 2743 | `"C:\Users\comp\AppData\Roaming\Microsoft\Tiafuzdii\ikkzowxr.exe" /W` | - |
| 2474 | `"C:\Windows\system32\schtasks.exe" /create /tn {9028B79B-9BA9-4F9B-A9A3-7A9DDC73B07E} /tr "cmd.exe /C \"start ` | extractor:T1053.005 (2474) |
| 2153 | `"C:\Windows\system32\schtasks.exe" /create /tn {9E554C6E-7D11-4FC0-AFA1-FF49DBC84412} /tr "\"C:\Users\comp\App` | extractor:T1053.005 (2153) |
| 1670 | `C:\Windows\system32\cmd.exe /c ""C:\Users\comp\AppData\Local\Temp\RarSFX0\Decrypt.bat" "` | - |
| 1568 | `c:\windows\resources\themes\explorer.exe` | - |
| 1530 | `C:\Windows\system32\cmd.exe /c powershell Set-MpPreference -DisableRealtimeMonitoring $true` | - |
| 1488 | `C:\Windows\system32\cmd.exe /c sc stop WinDefend` | extractor:T1489 (1488) |
| 1486 | `C:\Windows\system32\cmd.exe /c sc delete WinDefend` | - |
| 1434 | `/c sc stop WinDefend` | extractor:T1489 (1434) |
| 1433 | `/c sc delete WinDefend` | - |
| 1433 | `/c powershell Set-MpPreference -DisableRealtimeMonitoring $true` | - |
| 1422 | `sc  stop WinDefend` | extractor:T1489 (1422) |
| 1374 | `sc  delete WinDefend` | - |
| 1319 | `powershell  Set-MpPreference -DisableRealtimeMonitoring $true` | - |
| 802 | `--232c618a` | - |
| 801 | `C:\Users\comp\AppData\Local\scrnadjust\scrnadjust.exe --232c618a` | - |
| 749 | `cmd.exe /C move /Y "C:\Users\comp\AppData\Local\Temp\002F7A0EE770C2AF3732.exe" "C:\Users\comp\AppData\Local\Mi` | - |
| 720 | `--7e96ca0a` | - |
| 720 | `C:\Users\comp\AppData\Local\cplfsi\cplfsi.exe --7e96ca0a` | - |
| 571 | `--95f1de16` | - |
| 570 | `C:\Users\comp\AppData\Local\dmibody\dmibody.exe --95f1de16` | - |
| 519 | `"C:\Windows\system32\schtasks.exe" /create /tn {E6A0862F-3475-49C1-8EE4-F81488D0885F} /tr ""C:\Users\comp\AppD` | extractor:T1053.005 (519) |
| 501 | `"C:\Windows\Microsoft.NET\Framework\v2.0.50727\RegAsm.exe"` | - |
| 500 | `C:\Windows\SysWOW64\svchost.exe -k netsvcs` | - |
| 446 | `C:\Windows\system32\svchost.exe` | - |
| 441 | `"C:\Users\comp\AppData\Local\Temp\B474\141A.bat" "C:\Users\comp\AppData\Roaming\MICROS~1\Bitsprop\asfepcfg.exe` | - |
| 436 | `C:\Windows\system32\control.exe /?` | - |
| 424 | `--8264150a` | - |
| 424 | `C:\Users\comp\AppData\Local\wrapmore\wrapmore.exe --8264150a` | - |
| 381 | `C:\Windows\SysWOW64\svchost.exe` | - |
| 379 | `netsh firewall add allowedprogram "C:\Windows\Microsoft.NET\Framework\v2.0.50727\RegAsm.exe" "RegAsm.exe" ENAB` | - |
| 375 | `"C:\Windows\System32\eventvwr.exe"` | - |
| 373 | `eventvwr` | - |
| 363 | `C:\Users\comp\AppData\Roaming\uvh\bhh.exe C:\Users\comp\AppData\Roaming\uvh\IJOEJ` | - |
| 321 | `C:\Windows\Resources\Themes\icsys.icn.exe` | - |
| 294 | `--e2bb6d8a` | - |
| 293 | `C:\Users\comp\AppData\Local\wndpaint\wndpaint.exe --e2bb6d8a` | - |
| 244 | `--aa9e550a` | - |
| 244 | `C:\Users\comp\AppData\Local\vscmouse\vscmouse.exe --aa9e550a` | - |
| 222 | `c:\windows\system32\explorer.exe` | - |
| 220 | `C:\Windows\system32\cmd.exe /c ""C:\Users\comp\AppData\Local\Temp\B474\141A.bat" "C:\Users\comp\AppData\Roamin` | - |
| 220 | `cmd  /C ""C:\Users\comp\AppData\Roaming\MICROS~1\Bitsprop\asfepcfg.exe" "C:\Users\comp\AppData\Local\Temp\0218` | - |
