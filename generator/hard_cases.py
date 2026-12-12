"""
Gate v2 test data (FYP-II): harder cases for the 44 process creation techniques.

FYP-I gave each technique one shown attack line, one hidden variant and one
harmless line. Gate v2 keeps those and adds:

  EXTRA_BENIGN : two more harmless lines per technique, written as normal admin
                 use of the same program. A rule that fires on any of them is
                 NOISY_EXTRA.
  evasions     : three lines made automatically from the shown attack line.
                 Each one runs the same attack, so a rule that misses it is
                 easy to dodge:
                   path_form      : the program is written another way
                                    (bare name <-> full quoted path)
                   extra_spaces   : two spaces between arguments (Windows
                                    reads the arguments the same way)
                   renamed_binary : the program is copied to another name;
                                    OriginalFileName still shows the real one,
                                    as in a real Sysmon event

Fairness rule: the real SigmaHQ rule for each technique must stay quiet on
every EXTRA_BENIGN line (checked by tests/test_hard_cases.py). Evasions are
not required to be caught by SigmaHQ rules; their result is reported as a
baseline.

This file does not change Sets 1 to 3 or the FYP-I gate.
Set 4 (generator/techniques_set4.py) keeps its own extra harmless lines; this file reads them.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
from generate import TECHNIQUES as TECH1, build_event, make_triple as make_triple1
from techniques_set2 import TECHNIQUES2 as TECH2, make_triple as make_triple2
from techniques_set3 import TECHNIQUES3 as TECH3, make_triple3
from techniques_set4 import TECHNIQUES4 as TECH4, make_triple4

S32 = r"C:\Windows\System32"
RUBY = r"C:\Ruby30-x64\bin\ruby.exe"
TSHARK = r"C:\Program Files\Wireshark\tshark.exe"
DTRACE = r"C:\Program Files\DTrace\dtrace.exe"
VBOX = r"C:\Program Files\Oracle\VirtualBox\VBoxDrvInst.exe"
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
FIREFOX = r"C:\Program Files\Mozilla Firefox\firefox.exe"
SSM = r"C:\Program Files\Amazon\SSM\amazon-ssm-agent.exe"

# Two extra harmless lines per technique (same program as the attack).
EXTRA_BENIGN = {
    # Set 1
    "T1059.001": [r"powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File C:\Scripts\cleanup_logs.ps1",
                  r"powershell.exe -Command Get-Content C:\Logs\app.log -Tail 50"],
    "T1218.011": [r"rundll32.exe printui.dll,PrintUIEntry /in /n \\PRINTSRV\Floor2",
                  r"rundll32.exe C:\Windows\System32\shell32.dll,Control_RunDLL timedate.cpl"],
    "T1218.005": [r'mshta.exe "C:\Program Files\Vendor\Setup\welcome.hta"',
                  r"mshta.exe C:\ProgramData\Helpdesk\ticket.hta"],
    "T1218.010": [r'regsvr32.exe /s "C:\Program Files\Common Files\Microsoft Shared\ink\tipband.dll"',
                  r"regsvr32.exe /u /s C:\Windows\System32\msxml3.dll"],
    "T1105": [r"certutil.exe -verify -urlfetch C:\Certs\server.cer",
              r"certutil.exe -store My"],
    "T1053.005": [r"schtasks.exe /query /fo LIST /v",
                  r'schtasks.exe /run /tn "\Microsoft\Windows\Defrag\ScheduledDefrag"'],
    "T1547.001": [r"reg.exe query HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                  r"reg.exe add HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced /v HideFileExt /t REG_DWORD /d 0 /f"],
    "T1136.001": [r"net.exe user hacker /delete",
                  r"net.exe accounts"],
    "T1003.001": [r"procdump.exe -ma chrome.exe C:\Dumps\chrome.dmp",
                  r"procdump.exe -e -ma w3wp.exe C:\Dumps\iis.dmp"],
    "T1197": [r"bitsadmin.exe /info job1 /verbose",
              r"bitsadmin.exe /cancel job1"],
    "T1047": [r"wmic.exe logicaldisk get name,freespace",
              r'wmic.exe process where name="notepad.exe" get processid'],
    "T1033": [r"whoami.exe /groups",
              r"whoami.exe"],
    # Set 2
    "T1218.001": [r"hh.exe C:\Windows\Help\mmc.chm",
                  r'hh.exe "C:\Program Files\Vendor\Help\guide.chm"'],
    "T1021.002": [r"net.exe use",
                  r"net.exe use P: \\PRINTSRV\Shared /persistent:yes"],
    "T1560.001": [r"rar.exe x C:\Downloads\drivers.rar C:\Drivers",
                  r"rar.exe a -m5 C:\Temp\logs.rar C:\Logs\*.log"],
    "T1222.001": [r"takeown.exe /f C:\Temp\old_report.docx",
                  r"takeown.exe /f C:\ProgramData\Vendor\config.ini /a"],
    "T1489": [r"net.exe start wuauserv",
              r"net.exe statistics workstation"],
    "T1482": [r"dsquery.exe computer -name WS*",
              r'dsquery.exe group -name "IT Staff"'],
    "T1218.008": [r'odbcconf.exe /a {CONFIGSYSDSN "SQL Server" "DSN=Reports|Server=DBSRV"}',
                  r'odbcconf.exe /S /Lv C:\Temp\odbc.log /A {INSTALLDRIVER "Driver|Driver=C:\Windows\System32\sqlsrv32.dll"}'],
    "T1546.007": [r"netsh.exe show helper",
                  r"netsh.exe advfirewall show allprofiles"],
    "T1090": [r"netsh.exe interface portproxy delete v4tov4 listenport=8080",
              r"netsh.exe interface ipv4 show addresses"],
    "T1485": [r"cipher.exe /c C:\Users\student\secret\plan.docx",
              r"cipher.exe /d C:\Users\student\old"],
    "T1490": [r'bcdedit.exe /set {current} description "Windows 11 Lab"',
              r"bcdedit.exe /timeout 10"],
    "T1059": [r"forfiles.exe /p C:\Logs /m *.log /d -30",
              r"forfiles.exe /p D:\Reports /s /m *.pdf /d +2026-01-01"],
    # Set 3 (programs written as full paths, like the Set 3 lines)
    "T1003.002": [r"C:\tools\pypykatz.exe --help",
                  r"C:\tools\pypykatz.exe version"],
    "T1021.006": [RUBY + r" -v",
                  RUBY + r" C:\Projects\blog\bin\rails server -p 3000"],
    "T1040": [TSHARK + r" -r C:\Captures\old.pcap",
              TSHARK + r" -v"],
    "T1053.002": [S32 + r"\at.exe",
                  S32 + r"\at.exe 3 /delete"],
    "T1082": [DTRACE + r" -V",
              DTRACE + r' -n "syscall:::entry { @[execname] = count(); }"'],
    "T1112": [VBOX + r' driver install "C:\Program Files\Oracle\VirtualBox\drivers\vboxsup\VBoxSup.inf"',
              VBOX + r' driver uninstall "C:\Program Files\Oracle\VirtualBox\drivers\vboxsup\VBoxSup.inf"'],
    "T1113": [S32 + r"\Psr.exe",
              S32 + r"\Psr.exe /?"],
    "T1123": [S32 + r"\SoundRecorder.exe /?",
              S32 + r"\SoundRecorder.exe /help"],
    "T1176.001": [CHROME + r" --new-window https://intranet.lab.local",
                  CHROME + r' --profile-directory="Profile 1"'],
    "T1185": [FIREFOX + r" -private-window https://example.org",
              FIREFOX + r" -P work"],
    "T1202": [S32 + r"\Runscripthelper.exe",
              S32 + r"\Runscripthelper.exe -help"],
    "T1218": [S32 + r'\dsacls.exe "CN=Computers,DC=lab,DC=local" /G LAB\HelpDesk:GR',
              S32 + r'\dsacls.exe "OU=Staff,DC=lab,DC=local" /A'],
    "T1219.002": [SSM + r" -help",
                  SSM + r" start"],
    "T1220": [r"C:\Windows\msxsl.exe C:\Reports\data.xml C:\Reports\style.xsl -o C:\Reports\out.html",
              r"C:\Windows\msxsl.exe -?"],
    "T1529": [S32 + r"\shutdown.exe /?",
              S32 + r"\shutdown.exe /i"],
    "T1563.002": [S32 + r"\mstsc.exe /v:RDPGW01 /admin",
                  S32 + r"\mstsc.exe C:\Users\student\Documents\work.rdp"],
    "T1564.004": [S32 + r"\spool\tools\PrintBrm.exe -r -f C:\Backups\printers.printerExport",
                  S32 + r"\spool\tools\PrintBrm.exe"],
    "T1572": [S32 + r"\OpenSSH\ssh.exe -i C:\Users\student\.ssh\id_ed25519 admin@10.0.0.20",
              S32 + r"\OpenSSH\ssh.exe -V"],
    "T1574": [S32 + r"\register-cimprovider.exe -help",
              S32 + r"\register-cimprovider.exe"],
    "T1615": [S32 + r"\gpresult.exe /r",
              S32 + r"\gpresult.exe /h C:\Reports\gp.html"],
}

EVASION_TYPES = ("path_form", "extra_spaces", "renamed_binary")
RENAMED_IMAGE = r"C:\Users\Public\update_helper.exe"


def _table(set_id):
    return {1: TECH1, 2: TECH2, 3: TECH3, 4: TECH4}[int(set_id)]


def set_of(technique):
    """Return 1, 2, 3 or 4 for a process creation technique id, or None."""
    for n, t in ((1, TECH1), (2, TECH2), (3, TECH3), (4, TECH4)):
        if technique in t:
            return n
    return None


def _triple(set_id, technique):
    return {1: make_triple1, 2: make_triple2, 3: make_triple3, 4: make_triple4}[int(set_id)](technique)


def split_program(command_line, image):
    """Split a command line into (program part, rest).

    The program part is the full image path or its file name, as written.
    """
    base = image.split("\\")[-1]
    low = command_line.lower()
    for head in (image, base, base[:-4] if base.lower().endswith(".exe") else None):
        if head and low.startswith(head.lower()):
            return command_line[:len(head)], command_line[len(head):]
    first, _, rest = command_line.partition(" ")
    return first, (" " + rest) if rest else ""


def _double_spaces_outside_quotes(text):
    out, quoted = [], False
    for ch in text:
        if ch == '"':
            quoted = not quoted
        out.append("  " if ch == " " and not quoted else ch)
    return "".join(out)


def evasion_lines(set_id, technique):
    """Return {evasion_type: (image, command_line)} built from the shown line."""
    t = _table(set_id)[technique]
    image, shown = t["image"], t["malicious"]
    program, rest = split_program(shown, image)
    base = image.split("\\")[-1]
    if program.lower() == image.lower():
        path_form = base + rest
    else:
        path_form = '"' + image + '"' + rest
    return {
        "path_form": (image, path_form),
        "extra_spaces": (image, program + _double_spaces_outside_quotes(rest)),
        "renamed_binary": (RENAMED_IMAGE, RENAMED_IMAGE.split("\\")[-1] + rest),
    }


def hard_events(set_id, technique):
    """All gate v2 events for one technique.

    Returns a dict:
      shown, variant, benign : the FYP-I events (unchanged)
      extra_benign           : list of events
      evasions               : {evasion_type: event}
    """
    shown, variant, benign = _triple(set_id, technique)
    image = _table(set_id)[technique]["image"]
    lines = EXTRA_BENIGN[technique] if int(set_id) != 4 else _table(4)[technique]["extra_benign"]
    extra = [build_event(image, line) for line in lines]
    evasions = {}
    for kind, (img, line) in evasion_lines(set_id, technique).items():
        ev = build_event(img, line)
        # A renamed copy keeps the PE header, so OriginalFileName shows the real program.
        ev["OriginalFileName"] = shown["OriginalFileName"]
        evasions[kind] = ev
    return {"shown": shown, "variant": variant, "benign": benign,
            "extra_benign": extra, "evasions": evasions}


if __name__ == "__main__":
    for tech in list(TECH1) + list(TECH2) + list(TECH3):
        s = set_of(tech)
        print(f"{tech} (set {s})")
        for kind, (img, line) in evasion_lines(s, tech).items():
            print(f"   {kind:15} {line}")
