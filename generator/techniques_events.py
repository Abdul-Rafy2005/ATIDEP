"""
Event set E1: registry and file events for gate checks (FYP-II, 2026-12-12).

Why a new set: the November registry and file sets (techniques_registry.py,
techniques_file_create.py) were never checked against real SigmaHQ rules. On
2026-12-12 only 6 of their 16 techniques had a SigmaHQ rule that passed them, and
some events do not look like real Sysmon logs (user keys written as HKCU\\ instead
of HKU\\<SID>\\; a task file written by schtasks.exe, which in real logs is written
by the Task Scheduler service). Those files are kept unchanged for the November
results; this set is built like Sets 3 and 4 instead:

  - every technique has a SigmaHQ reference rule (commit 97a340da, downloaded by
    tools/download_events_rules.py into data/sigmahq_rules_events/) that must
    PASS: fire on shown and variant, stay quiet on the near-miss and the extras
  - registry paths use the forms Sysmon writes: HKLM\\..., HKU\\<SID>\\... for a
    user's keys and HKU\\<SID>_Classes\\... for a user's classes
  - evasions: the same behaviour written another way (case, another hive or
    path form) that a careful rule still catches; used for the 'robust' flag

ids: the classic ATT&CK id is used (same as Sets 1 to 4). The SigmaHQ rule's own
tag, which may use a newer id, is kept in 'sigma_tag'.
"""
SID = "S-1-5-21-3623811015-3361044348-30300820-1013"
SID2 = "S-1-5-21-1004336348-1177238915-682003330-1104"
U = rf"HKU\{SID}"
UC = rf"HKU\{SID}_Classes"
SYS32 = "C:\\Windows\\System32\\"
PS = SYS32 + r"WindowsPowerShell\v1.0\powershell.exe"

FIELDS = {
    "registry_set": ["EventType", "TargetObject", "Details", "Image", "User"],
    "file_event": ["TargetFilename", "Image", "User"],
}
BASE = {
    "registry_set": {"EventType": "SetValue", "TargetObject": "", "Details": "", "Image": SYS32 + "reg.exe",
                     "User": r"LABPC\student"},
    "file_event": {"TargetFilename": "", "Image": "", "User": r"LABPC\student"},
}


def R(target, details, image=SYS32 + "reg.exe"):
    return {"TargetObject": target, "Details": details, "Image": image}


def F(path, image):
    return {"TargetFilename": path, "Image": image}


RUN = r"\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
ADV = r"\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced"
WD = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender"
FW = r"HKLM\System\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
SM = r"HKLM\System\CurrentControlSet\Control\Session Manager"
CLSID_A = "{2155fee3-2419-4373-b102-6843707eb41f}"
CLSID_B = "{F82B4EF1-93A9-4DDE-8015-F7950A1A6E31}"
STARTUP = r"\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
TASKS = SYS32 + "Tasks\\"

EVENTS = {
    "registry_set": {
        "T1547.001": {
            "name": "Registry Run Keys / Startup Folder",
            "reference": "registry_set_susp_run_key_img_folder.yml", "sigma_tag": "t1547.001",
            "description": "A program adds a Run or RunOnce value that starts a program from a user-writable folder.",
            "shown": R(U + RUN + r"\OneDriveUpd", r"C:\Users\Public\Libraries\upd.exe"),
            "variant": R(r"HKLM" + RUN + r"Once\Setup2", r"C:\Users\student\AppData\Roaming\svc\host.exe -k", PS),
            "benign": R(r"HKLM" + RUN + r"\SecurityHealth", r"%windir%\system32\SecurityHealthSystray.exe",
                        SYS32 + "msiexec.exe"),
            "extra_benign": [
                R(U + RUN + r"\OneDrive", r'"C:\Program Files\Microsoft OneDrive\OneDrive.exe" /background',
                  r"C:\Program Files\Microsoft OneDrive\OneDriveSetup.exe"),
                R(U + ADV + r"\Start_TrackDocs", "DWORD (0x00000001)", r"C:\Windows\explorer.exe"),
            ],
            "evasions": {
                "wow64_hive": R(r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run\Upd",
                                r"C:\Users\Public\upd.exe"),
                "policy_run": R(U + r"\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run\1",
                                r"%AppData%\svc\host.exe"),
                "case": R((U + RUN + r"\OneDriveUpd").lower(), r"C:\USERS\PUBLIC\LIBRARIES\UPD.EXE"),
            },
        },
        "T1562.001": {
            "name": "Impair Defenses: Disable or Modify Tools",
            "reference": "registry_set_windows_defender_tamper.yml", "sigma_tag": "t1685",
            "description": "A program turns off a Microsoft Defender protection through its registry setting.",
            "shown": R(WD + r"\Real-Time Protection\DisableRealtimeMonitoring", "DWORD (0x00000001)"),
            "variant": R(WD + r"\DisableAntiSpyware", "DWORD (0x00000001)", r"C:\Windows\regedit.exe"),
            "benign": R(WD + r"\Real-Time Protection\DisableRealtimeMonitoring", "DWORD (0x00000000)"),
            "extra_benign": [
                R(r"HKLM\SOFTWARE\Microsoft\Windows Defender\Scan\AvgCPULoadFactor", "DWORD (0x00000032)",
                  r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe"),
                R(r"HKLM\SOFTWARE\Microsoft\Windows Defender\Signature Updates\ForceUpdateFromMU",
                  "DWORD (0x00000001)",
                  r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe"),
            ],
            "evasions": {
                "non_policy_key": R(r"HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection"
                                    r"\DisableRealtimeMonitoring", "DWORD (0x00000001)", PS),
                "other_setting": R(WD + r"\Real-Time Protection\DisableScriptScanning", "DWORD (0x00000001)"),
                "case": R((WD + r"\Real-Time Protection\DisableRealtimeMonitoring").upper(), "DWORD (0x00000001)"),
            },
        },
        "T1112": {
            "name": "Modify Registry (hide file extensions or hidden files)",
            "reference": "registry_set_hidden_extention.yml", "sigma_tag": "t1137",
            "description": "A program changes Explorer settings so file extensions or hidden files are not shown.",
            "shown": R(U + ADV + r"\HideFileExt", "DWORD (0x00000001)"),
            "variant": R(rf"HKU\{SID2}" + ADV + r"\Hidden", "DWORD (0x00000002)", PS),
            "benign": R(U + ADV + r"\HideFileExt", "DWORD (0x00000000)", r"C:\Windows\explorer.exe"),
            "extra_benign": [
                R(U + ADV + r"\TaskbarAl", "DWORD (0x00000000)", r"C:\Windows\ImmersiveControlPanel\SystemSettings.exe"),
                R(U + ADV + r"\ShowSuperHidden", "DWORD (0x00000000)", r"C:\Windows\explorer.exe"),
            ],
            "evasions": {
                "default_user_hive": R(r"HKU\.DEFAULT" + ADV + r"\HideFileExt", "DWORD (0x00000001)"),
                "case": R((U + ADV + r"\HIDEFILEEXT").lower(), "DWORD (0x00000001)"),
            },
        },
        "T1037.001": {
            "name": "Boot or Logon Initialization Scripts: Logon Script (Windows)",
            "reference": "registry_set_persistence_logon_scripts_userinitmprlogonscript.yml",
            "sigma_tag": "t1037.001",
            "description": "A program sets UserInitMprLogonScript so a script runs at every logon.",
            "shown": R(U + r"\Environment\UserInitMprLogonScript", r"C:\Users\Public\logon.bat"),
            "variant": R(rf"HKU\{SID2}\Environment\UserInitMprLogonScript", r"%APPDATA%\l.cmd", PS),
            "benign": R(U + r"\Environment\TEMP", r"%USERPROFILE%\AppData\Local\Temp",
                        SYS32 + "SystemPropertiesAdvanced.exe"),
            "extra_benign": [
                R(U + r"\Environment\Path", r"%USERPROFILE%\AppData\Local\Microsoft\WindowsApps;",
                  SYS32 + "SystemPropertiesAdvanced.exe"),
                R(U + r"\Environment\OneDrive", r"C:\Users\student\OneDrive",
                  r"C:\Program Files\Microsoft OneDrive\OneDrive.exe"),
            ],
            "evasions": {
                "case": R((U + r"\Environment\userinitmprlogonscript"), r"C:\Users\Public\logon.bat"),
            },
        },
        "T1546.001": {
            "name": "Event Triggered Execution: Change Default File Association",
            "reference": "registry_set_susp_shell_open_keys_modification_patterns.yml", "sigma_tag": "t1546.001",
            "description": "A program changes a file type's open command to a program in a user-writable folder.",
            "shown": R(UC + r"\txtfile\shell\open\command\(Default)", r"C:\Users\Public\view.exe %1"),
            "variant": R(UC + r"\htmlfile\shell\open\command\(Default)", r"%Temp%\h.exe ""%1""", PS),
            "benign": R(r"HKLM\SOFTWARE\Classes\txtfile\shell\open\command\(Default)",
                        r"%SystemRoot%\system32\NOTEPAD.EXE %1", SYS32 + "msiexec.exe"),
            "extra_benign": [
                R(UC + r"\Applications\notepad++.exe\shell\open\command\(Default)",
                  r'"C:\Program Files\Notepad++\notepad++.exe" "%1"', r"C:\Program Files\Notepad++\notepad++.exe"),
                R(UC + r"\txtfile\shell\print\command\(Default)", r"%SystemRoot%\system32\NOTEPAD.EXE /p %1",
                  SYS32 + "msiexec.exe"),
            ],
            "evasions": {
                "software_classes_form": R(U + r"\Software\Classes\txtfile\shell\open\command\(Default)",
                                           r"C:\Users\Public\view.exe %1"),
                "machine_classes": R(r"HKLM\SOFTWARE\Classes\batfile\shell\open\command\(Default)",
                                     r"C:\Windows\Temp\b.exe %1"),
                "case": R((UC + r"\txtfile\SHELL\OPEN\COMMAND\(Default)"), r"c:\users\public\view.exe %1"),
            },
        },
        "T1546.015": {
            "name": "Event Triggered Execution: Component Object Model Hijacking",
            "reference": "registry_set_persistence_com_hijacking_builtin.yml", "sigma_tag": "t1546.015",
            "description": "A program points a built-in Windows COM class at a DLL in a user-writable folder.",
            "shown": R(UC + rf"\CLSID\{CLSID_A}\InprocServer32\(Default)",
                       r"C:\Users\student\AppData\Local\Temp\x.dll"),
            "variant": R(UC + rf"\CLSID\{CLSID_B}\LocalServer32\(Default)", r"C:\Users\student\Downloads\s.exe", PS),
            "benign": R(UC + rf"\CLSID\{CLSID_A}\InprocServer32\(Default)", r"%SystemRoot%\system32\shell32.dll",
                        SYS32 + "msiexec.exe"),
            "extra_benign": [
                R(UC + rf"\CLSID\{CLSID_A}\InprocServer32\ThreadingModel", "Apartment", r"C:\Windows\explorer.exe"),
                R(UC + r"\CLSID\{0a1b2c3d-1111-2222-3333-444455556666}\InprocServer32\(Default)",
                  r"C:\Program Files\Contoso\ext.dll", SYS32 + "msiexec.exe"),
            ],
            "evasions": {
                "machine_classes": R(rf"HKLM\SOFTWARE\Classes\CLSID\{CLSID_A}\InprocServer32\(Default)",
                                     r"C:\Users\Public\x.dll"),
                "case": R((UC + rf"\clsid\{CLSID_A.upper()}\inprocserver32\(Default)"),
                          r"C:\USERS\STUDENT\APPDATA\LOCAL\TEMP\X.DLL"),
            },
        },
        "T1562.004": {
            "name": "Impair Defenses: Disable or Modify System Firewall",
            "reference": "registry_set_disable_defender_firewall.yml", "sigma_tag": "t1686.003",
            "description": "A program turns off Windows Firewall for a network profile through the registry.",
            "shown": R(FW + r"\StandardProfile\EnableFirewall", "DWORD (0x00000000)"),
            "variant": R(FW + r"\PublicProfile\EnableFirewall", "DWORD (0x00000000)", PS),
            "benign": R(FW + r"\StandardProfile\EnableFirewall", "DWORD (0x00000001)", SYS32 + "svchost.exe"),
            "extra_benign": [
                R(FW + r"\StandardProfile\DoNotAllowExceptions", "DWORD (0x00000000)", SYS32 + "svchost.exe"),
                R(FW + r"\FirewallRules\{4C6E0E1B-1D2E-4E33-9F0A-1A2B3C4D5E6F}",
                  "v2.30|Action=Allow|Active=TRUE|Dir=In|App=C:\\Program Files\\Contoso\\app.exe|",
                  SYS32 + "svchost.exe"),
            ],
            "evasions": {
                "domain_profile": R(FW + r"\DomainProfile\EnableFirewall", "DWORD (0x00000000)"),
                "case": R((FW + r"\StandardProfile\EnableFirewall").lower(), "DWORD (0x00000000)"),
            },
        },
        "T1546.007": {
            "name": "Event Triggered Execution: Netsh Helper DLL",
            "reference": "registry_set_netsh_helper_dll_potential_persistence.yml", "sigma_tag": "t1546.007",
            "description": "A program registers a new netsh helper DLL, which netsh loads every time it runs.",
            "shown": R(r"HKLM\SOFTWARE\Microsoft\NetSh\fwhelper", r"C:\Users\Public\fwhelper.dll", SYS32 + "netsh.exe"),
            "variant": R(r"HKLM\SOFTWARE\Microsoft\NetSh\diag", r"C:\ProgramData\diag64.dll"),
            "benign": R(r"HKLM\SOFTWARE\Microsoft\NetSh\ipmontr", "ipmontr.dll", SYS32 + "poqexec.exe"),
            "extra_benign": [
                R(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\SideBySide\PreferExternalManifest",
                  "DWORD (0x00000000)", SYS32 + "msiexec.exe"),
                R(r"HKLM\SOFTWARE\Microsoft\Netsh-Diagnostics\LastRun", "2026-12-12", SYS32 + "svchost.exe"),
            ],
            "evasions": {
                "case": R(r"HKLM\software\microsoft\netsh\FWHELPER", r"C:\USERS\PUBLIC\FWHELPER.DLL"),
            },
        },
        "T1546.009": {
            "name": "Event Triggered Execution: AppCert DLLs",
            "reference": "registry_set_asep_reg_keys_modification_session_manager.yml", "sigma_tag": "t1546.009",
            "description": "A program adds a DLL under Session Manager\\AppCertDlls, so it loads into new processes.",
            "shown": R(SM + r"\AppCertDlls\certhelp", r"C:\Users\Public\certhelp.dll"),
            "variant": R(SM + r"\AppCertDlls\x64", r"C:\ProgramData\ac64.dll", PS),
            "benign": R(SM + r"\Environment\TEMP", r"%SystemRoot%\TEMP", SYS32 + "SystemPropertiesAdvanced.exe"),
            "extra_benign": [
                R(SM + r"\Memory Management\PagingFiles", r"?:\pagefile.sys", SYS32 + "SystemPropertiesAdvanced.exe"),
                R(SM + r"\Power\HiberbootEnabled", "DWORD (0x00000001)", SYS32 + "powercfg.exe"),
            ],
            "evasions": {
                "case": R((SM + r"\AppCertDlls\certhelp").upper(), r"C:\Users\Public\certhelp.dll"),
            },
        },
    },
    "file_event": {
        "T1547.001": {
            "name": "Registry Run Keys / Startup Folder",
            "reference": "file_event_win_susp_startup_folder_persistence.yml", "sigma_tag": "t1547.001",
            "description": "A process writes a script or DLL into a Startup folder so it runs at logon.",
            "shown": F(r"C:\Users\student" + STARTUP + r"\update.vbs", SYS32 + "cmd.exe"),
            "variant": F(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\sync.bat", PS),
            "benign": F(r"C:\Users\student" + STARTUP + r"\desktop.ini", r"C:\Windows\explorer.exe"),
            "extra_benign": [
                F(r"C:\Users\student\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Notepad++.lnk",
                  r"C:\Program Files\Notepad++\uninstall.exe"),
                F(r"C:\Users\student\AppData\Roaming\Microsoft\Windows\Recent\update.vbs.lnk",
                  r"C:\Windows\explorer.exe"),
            ],
            "evasions": {
                "other_user": F(r"C:\Users\admin2" + STARTUP + r"\a.hta", SYS32 + "mshta.exe"),
                "case": F((r"C:\Users\student" + STARTUP + r"\update.vbs").upper(), SYS32 + "cmd.exe"),
            },
        },
        "T1036.005": {
            "name": "Masquerading: Match Legitimate Name or Location",
            "reference": "file_event_win_creation_system_file.yml", "sigma_tag": "t1036.005",
            "description": "A process writes a file named like a Windows system program outside the system folders.",
            "shown": F(r"C:\Users\Public\svchost.exe", SYS32 + "cmd.exe"),
            "variant": F(r"C:\ProgramData\Intel\lsass.exe", PS),
            "benign": F(SYS32 + "svchost.exe", r"C:\Windows\WinSxS\amd64_x\TiWorker.exe"),
            "extra_benign": [
                F(r"C:\Users\Public\svchost.log", SYS32 + "cmd.exe"),
                F(r"C:\Program Files\Contoso\contoso-host.exe", SYS32 + "msiexec.exe"),
            ],
            "evasions": {
                "case": F(r"C:\USERS\PUBLIC\SVCHOST.EXE", SYS32 + "cmd.exe"),
                "other_name": F(r"C:\Users\student\AppData\Local\conhost.exe", PS),
            },
        },
        "T1027": {
            "name": "Obfuscated Files or Information (double extension)",
            "reference": "file_event_win_susp_double_extension.yml", "sigma_tag": "t1036.007",
            "description": "A process writes a file with a document extension followed by a program extension.",
            "shown": F(r"C:\Users\student\Downloads\invoice.pdf.exe", r"C:\Program Files\Mozilla Firefox\firefox.exe"),
            "variant": F(r"C:\Users\student\AppData\Local\Temp\photo.jpg.vbs", r"C:\Program Files\7-Zip\7zG.exe"),
            "benign": F(r"C:\Users\student\Downloads\invoice.pdf", r"C:\Program Files\Mozilla Firefox\firefox.exe"),
            "extra_benign": [
                F(r"C:\Users\student\Documents\report.final.docx", r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"),
                F(r"C:\Users\student\Downloads\setup.x64.exe", r"C:\Program Files\Mozilla Firefox\firefox.exe"),
            ],
            "evasions": {
                "case": F(r"C:\Users\student\Downloads\INVOICE.PDF.EXE", r"C:\Program Files\Mozilla Firefox\firefox.exe"),
                "docx_bat": F(r"C:\Users\student\Desktop\salary.docx.bat", r"C:\Windows\explorer.exe"),
            },
        },
        "T1059.001": {
            "name": "Command and Scripting Interpreter: PowerShell (drops a program or script)",
            "reference": "file_event_win_powershell_drop_binary_or_script.yml", "sigma_tag": "t1059.001",
            "description": "PowerShell writes a program or script file outside its usual temporary folders.",
            "shown": F(r"C:\Users\Public\a.bat", PS),
            "variant": F(r"C:\Users\student\Downloads\b.hta", r"C:\Program Files\PowerShell\7\pwsh.exe"),
            "benign": F(r"C:\Users\student\AppData\Local\Temp\x5f2.dll", PS),
            "extra_benign": [
                F(r"C:\Users\student\AppData\Local\Temp\__PSScriptPolicyTest_abc.ps1", PS),
                F(r"C:\Users\student\Documents\WindowsPowerShell\transcript.txt", PS),
            ],
            "evasions": {
                "ise": F(r"C:\Users\Public\run.vbs", SYS32 + r"WindowsPowerShell\v1.0\powershell_ise.exe"),
                "case": F(r"C:\USERS\PUBLIC\A.BAT", PS.upper()),
            },
        },
        "T1053.005": {
            "name": "Scheduled Task/Job: Scheduled Task (task file written by an odd process)",
            "reference": "file_event_win_susp_task_write.yml", "sigma_tag": "t1053",
            "description": "A process running from a user folder writes a task file under System32\\Tasks.",
            "shown": F(TASKS + "OneDriveUpd", r"C:\Users\student\AppData\Local\Temp\upd.exe"),
            "variant": F(TASKS + r"Microsoft\Windows\Maint", r"C:\PerfLogs\t.exe"),
            "benign": F(TASKS + "GoogleUpdateTaskMachineUA", SYS32 + "svchost.exe"),
            "extra_benign": [
                F(r"C:\Windows\Temp\upd.log", r"C:\Users\student\AppData\Local\Temp\upd.exe"),
                F(TASKS + r"Microsoft\Windows\Defrag\ScheduledDefrag", SYS32 + "svchost.exe"),
            ],
            "evasions": {
                "case": F((TASKS + "OneDriveUpd").upper(), r"C:\Users\student\AppData\Local\Temp\upd.exe"),
                "roaming": F(TASKS + "Sync", r"C:\Users\student\AppData\Roaming\s.exe"),
            },
        },
    },
}


def event(category, data):
    e = dict(BASE[category])
    e.update(data)
    return e


def items():
    """(category, technique, entry) for every technique in the set."""
    for cat, techs in EVENTS.items():
        for tid, t in techs.items():
            yield cat, tid, t
