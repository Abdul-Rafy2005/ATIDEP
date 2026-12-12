"""
Turn a sandbox report's behaviour summary into Sysmon-style events, and run many
Sigma rules over them (FYP-II, 2026-12-12).

Why: real CAPE reports (for example the Avast-CTU reduced reports) often keep only
behavior.summary: executed_commands, write_keys, write_files, with no process tree.
sandbox/report_reader.to_events only used the process tree, so such a report gave
no events, and written registry keys and files were never checked by any rule.

Events made here (fields as in validator/runner.FIELDS and generator/techniques_events.FIELDS):
  process_creation  one per executed command: CommandLine, Image (first program in
                    the line), OriginalFileName; parent fields are unknown ('')
  registry_set      one per written key: TargetObject in Sysmon form, EventType SetValue;
                    Details (the value written) and Image are not in the summary ('')
  file_event        one per written file: TargetFilename; Image unknown ('')
Unknown fields are empty, so a rule that needs them cannot fire. That is a limit of
the summary, reported by RuleSet.needs_unknown().
"""
import os
import re
import sqlite3
import sys

import yaml

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for sub in ("validator", "generator"):
    p = os.path.join(REPO, sub)
    if p not in sys.path:
        sys.path.insert(0, p)

from runner import FIELDS as PROC_FIELDS, rule_to_sql  # noqa: E402
from techniques_events import FIELDS as EVENT_FIELDS  # noqa: E402
from event_match import _regexp  # noqa: E402

SID = "S-1-5-21-0000000000-0000000000-0000000000-1001"  # placeholder: the summary has no SID
FIELDS = {"process_creation": list(PROC_FIELDS), "registry_set": EVENT_FIELDS["registry_set"],
          "file_event": EVENT_FIELDS["file_event"]}
CATEGORY = {"process_creation": "process_creation", "registry_set": "registry_set",
            "registry_event": "registry_set", "registry_add": "registry_set", "file_event": "file_event"}
UNKNOWN = {"process_creation": {"ParentImage", "ParentCommandLine", "User", "IntegrityLevel", "Description",
                                "Product", "Company"},
           "registry_set": {"Details", "Image", "User"}, "file_event": {"Image", "User"}}
# Longest prefix first. Sysmon writes a user's classes as HKU\<SID>_Classes.
HIVES = [
    ("HKEY_CURRENT_USER\\SOFTWARE\\CLASSES\\", f"HKU\\{SID}_Classes\\"),
    ("HKEY_CURRENT_USER\\", f"HKU\\{SID}\\"),
    ("HKEY_LOCAL_MACHINE\\", "HKLM\\"),
    ("HKEY_CLASSES_ROOT\\", "HKLM\\SOFTWARE\\Classes\\"),
    ("HKEY_USERS\\", "HKU\\"),
    ("HKCU\\SOFTWARE\\CLASSES\\", f"HKU\\{SID}_Classes\\"),
    ("HKCU\\", f"HKU\\{SID}\\"),
    ("HKLM\\", "HKLM\\"),
]
_PROG = re.compile(r'^\s*"([^"]+)"|^\s*(\S+?\.(?:exe|com|bat|cmd|scr|pif))(?=[\s"]|$)|^\s*(\S+)', re.I)


def sysmon_key(key):
    """Registry path in the form Sysmon writes it. Keys without a hive are returned unchanged."""
    up = key.upper()
    for prefix, repl in HIVES:
        if up.startswith(prefix):
            return repl + key[len(prefix):]
    return key


def image_of(command):
    m = _PROG.match(command or "")
    if not m:
        return ""
    return (m.group(1) or m.group(2) or m.group(3) or "").strip()


def summary_events(report):
    """{category: [event, ...]} from a report read by sandbox.report_reader.read_sandbox_report."""
    procs = []
    for c in report.get("commands") or []:
        c = c.replace("\xa0", " ").strip()
        if not c:
            continue
        img = image_of(c)
        e = {f: "" for f in FIELDS["process_creation"]}
        e.update(CommandLine=c, Image=img, OriginalFileName=os.path.basename(img.replace("\\", "/")).upper())
        procs.append(e)
    regs = [{"EventType": "SetValue", "TargetObject": sysmon_key(k), "Details": "", "Image": "", "User": ""}
            for k in report.get("registry_written") or [] if k]
    files = [{"TargetFilename": f, "Image": "", "User": ""} for f in report.get("files_written") or [] if f]
    return {"process_creation": procs, "registry_set": regs, "file_event": files}


class RuleSet:
    """Sigma rules converted once, run on one small table per report and log type."""

    def __init__(self, rules):
        """rules: iterable of (name, rule_text). Rules of other log types are skipped."""
        self.rules = {c: [] for c in FIELDS}
        self.skipped = []
        self.columns = {c: list(f) for c, f in FIELDS.items()}
        self.fields_used = {}
        for name, text in rules:
            try:
                cat = CATEGORY.get(((yaml.safe_load(text) or {}).get("logsource") or {}).get("category"))
                sql = rule_to_sql(text) if cat else None
            except Exception as e:
                self.skipped.append((name, f"error: {str(e)[:80]}"))
                continue
            if not cat:
                self.skipped.append((name, "log type not covered"))
                continue
            self.rules[cat].append((name, sql))
            self.fields_used[name] = self._fields(cat, sql)

    def _fields(self, cat, sql):
        used = [f for f in self.columns[cat] if f'"{f}"' in sql or re.search(rf"\b{f}\b", sql)]
        while True:  # add columns the rule needs but this log type does not carry
            con = self._table(cat)
            try:
                con.execute(sql).fetchall()
                return used
            except sqlite3.OperationalError as e:
                m = re.search(r'no such column: "?([^"\s]+)"?', str(e))
                if not m or m.group(1) in self.columns[cat]:
                    raise
                self.columns[cat].append(m.group(1))
                used.append(m.group(1))
            finally:
                con.close()

    def _table(self, cat, events=()):
        con = sqlite3.connect(":memory:")
        con.create_function("REGEXP", 2, _regexp, deterministic=True)
        cols = self.columns[cat]
        con.execute("CREATE TABLE logs (" + ", ".join(f'"{c}" TEXT COLLATE NOCASE' for c in cols) + ")")
        con.executemany("INSERT INTO logs VALUES (" + ",".join("?" * len(cols)) + ")",
                        [[e.get(c, "") for c in cols] for e in events])
        return con

    def needs_unknown(self, name):
        """Fields this rule uses that a sandbox summary cannot fill."""
        cat = next(c for c, rs in self.rules.items() if any(n == name for n, _ in rs))
        return [f for f in self.fields_used[name] if f in UNKNOWN[cat] or f not in FIELDS[cat]]

    def fire(self, events):
        """{rule name: number of events it matched} for one report's events."""
        hits = {}
        for cat, rules in self.rules.items():
            evs = events.get(cat) or []
            if not evs or not rules:
                continue
            con = self._table(cat, evs)
            try:
                for name, sql in rules:
                    n = len(con.execute(sql).fetchall())
                    if n:
                        hits[name] = n
            finally:
                con.close()
        return hits


def load_rule_dirs(dirs):
    """[(name, text)] for every .yml in the given folders (name = folder/file)."""
    out = []
    for d in dirs:
        for f in sorted(os.listdir(d)):
            if f.endswith(".yml"):
                with open(os.path.join(d, f), encoding="utf-8") as fh:
                    out.append((f"{os.path.basename(d)}/{f}", fh.read()))
    return out
