# Extractor on real CISA advisory PDFs, 2026-12-12

Recall 19/19 = 1.0. Precision 37/39 = 0.949. False positives: 2.

| Report | Hits | Missed | Acceptable found | False positives |
|---|---|---|---|---|
| aa23-136a_bianlian.pdf | T1003.001 T1033 T1053.005 T1059.001 T1112 T1482 | - | T1021.002 T1082 T1090 T1105 T1136.001 T1218.011 | T1489 T1546.007 |
| aa23-319a_rhysida.pdf | T1033 T1482 | - | T1059.001 T1112 | - |
| aa24-060a_phobos.pdf | T1047 T1218.005 T1490 | - | T1003.001 T1082 T1105 | - |
| aa24-109a_akira.pdf | T1003.001 T1059.001 T1222.001 T1482 T1490 T1560.001 T1572 | - | T1003.002 T1082 T1090 T1105 T1136.001 | - |
| aa24-242a_ransomhub.pdf | T1490 | - | T1047 T1059.001 | - |

## What the extractor found

### aa23-136a_bianlian.pdf

- T1003.001 (program): `rundll32.exe C:\windows\System32\comsvcs.dll`
- T1021.002 (attack_id): ``
- T1033 (attack_id): ``
- T1053.005 (program): `schtasks.exe /RU SYSTEM /create /sc ONCE /<user> /tr "cmd.exe /crundll32.exe c:\programdata\netsh.dll,Entry" /ST 04:43 Creates a Scheduled Task run as SYSTEM at`
- T1059.001 (program): `PowerShell.exe -arg C:\Users\Public\Music\<file>.ps1 -`
- T1082 (attack_id): ``
- T1090 (attack_id): ``
- T1105 (attack_id): ``
- T1112 (program): `reg.exe add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentCo ntrolSet\Services\Sophos Endpoint * Defense\TamperProtection\Config" /t`
- T1136.001 (program): `net.exe localgroup "Remote Desktop Users" <user> /add Adds a user account`
- T1218.011 (program): `rundll32.exe`
- T1482 (attack_id): ``
- T1489 (program): `net.exe user <admin> <password> /domain Modifies the password`
- T1546.007 (program): `netsh.exe advfirewall firewall add rule "name=allow RemoteDesktop" dir=in * protocol=TCP localport=<port num> action=allow Adds a new rule`

### aa23-319a_rhysida.pdf

- T1033 (attack_id): ``
- T1059.001 (program): `PowerShell.exe A native command line tool used`
- T1112 (attack_id): ``
- T1482 (attack_id): ``

### aa24-060a_phobos.pdf

- T1003.001 (attack_id): ``
- T1047 (attack_id): ``
- T1082 (attack_id): ``
- T1105 (attack_id): ``
- T1218.005 (attack_id): ``
- T1490 (program): `bcdedit /set {default} recoveryenabled no [T1490]`
- T1547.001 (attack_id): ``

### aa24-109a_akira.pdf

- T1003.001 (program): `rundll32.exe c:\Windows\System32\comsvcs.dll`
- T1003.002 (attack_id): ``
- T1059.001 (program): `powershell.exe -Command "Get-WmiObject Win32_Shadowcopy | Remove-WmiObject" [T1490]`
- T1082 (attack_id): ``
- T1090 (attack_id): ``
- T1105 (attack_id): ``
- T1136.001 (attack_id): ``
- T1222.001 (attack_id): ``
- T1482 (attack_id): ``
- T1490 (attack_id): ``
- T1560.001 (attack_id): ``
- T1572 (attack_id): ``

### aa24-242a_ransomhub.pdf

- T1047 (attack_id): ``
- T1059.001 (attack_id): ``
- T1490 (attack_id): ``

