"""
YARA rule generation (FYP-II, proposal Module 2, objective O8).

Two kinds of YARA rule, both checked by compiling with yara-x (the YARA engine
from VirusTotal, installed as the yara-x Python package):

1. sigma_to_yara(rule_yaml)
   Turns a Sigma process creation rule into a YARA rule that looks for the same
   command text in files: scripts (.bat, .ps1, .vbs), shortcut targets, saved
   logs, or memory. YARA sees bytes, not event fields, so:
     - CommandLine / ParentCommandLine values become text strings (nocase, ascii and wide)
     - Image / OriginalFileName / ParentImage values become the program name
       ('\\certutil.exe' -> 'certutil'), because a script names the program,
       not its full path
     - any other field (User, IntegrityLevel, ...) cannot be seen in a file; it
       becomes 'true' and is listed in the rule's meta 'dropped_fields'
   The AND / OR / NOT structure of the Sigma condition is kept.

2. iocs_to_yara(iocs, name)
   Turns IOCs from export/ioc_extract.py into a YARA rule: URLs and domains as
   strings, IPv4 addresses as strings, file hashes through the hash module.

Check: tools/eval_yara.py writes each attack line, hidden variant and harmless
line as a small batch script and reports which ones the YARA rule fires on.
"""
import re

import yara_x
from sigma.collection import SigmaCollection
from sigma.conditions import (ConditionAND, ConditionFieldEqualsValueExpression, ConditionNOT, ConditionOR,
                              ConditionValueExpression)
from sigma.types import SigmaExpansion, SigmaRegularExpression, SigmaString, SpecialChars

TEXT_FIELDS = {"CommandLine", "ParentCommandLine"}
PROGRAM_FIELDS = {"Image", "OriginalFileName", "ParentImage"}
MODIFIERS = "nocase ascii wide"


def _identifier(text, prefix="r"):
    s = re.sub(r"[^A-Za-z0-9_]", "_", text).strip("_")
    if not s or s[0].isdigit():
        s = prefix + "_" + s
    return s[:120]


def _yara_text(s):
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")


def _yara_regex(parts):
    out = []
    for p in parts:
        if p is SpecialChars.WILDCARD_MULTI:
            out.append(".*")
        elif p is SpecialChars.WILDCARD_SINGLE:
            out.append(".")
        else:
            out.append(re.sub(r"([\\/^$.|?*+()\[\]{}])", r"\\\1", p))
    return "".join(out)


def _program_name(value):
    """'*\\certutil.exe' -> 'certutil'; 'CertUtil.exe' -> 'CertUtil'."""
    text = value.replace("*", "").replace("?", "")
    name = re.split(r"[\\/]", text)[-1]
    return re.sub(r"\.(exe|com|dll)$", "", name, flags=re.IGNORECASE)


class _Builder:
    def __init__(self):
        self.strings = {}  # definition -> identifier
        self.dropped = set()

    def _add(self, definition):
        if definition not in self.strings:
            self.strings[definition] = f"$s{len(self.strings) + 1}"
        return self.strings[definition]

    def text(self, s):
        return self._add(f'"{_yara_text(s)}" {MODIFIERS}')

    def regex(self, rx):
        return self._add(f"/{rx}/ nocase ascii wide")

    def value(self, field, value):
        if isinstance(value, SigmaExpansion):
            # windash and similar modifiers: any one of the alternatives.
            return "(" + " or ".join(self.value(field, v) for v in value.values) + ")"
        if isinstance(value, SigmaRegularExpression):
            if field in TEXT_FIELDS:
                return self.regex(str(value.regexp).replace("/", "\\/"))
            self.dropped.add(field)
            return "true"
        if isinstance(value, SigmaString):
            parts = [p for p in value.s]
        else:
            parts = [str(value)]
        if field in PROGRAM_FIELDS:
            name = _program_name("".join(p if isinstance(p, str) else "*" for p in parts))
            return self.text(name) if name else "true"
        # Strip leading and trailing '*': YARA strings match anywhere.
        while parts and parts[0] is SpecialChars.WILDCARD_MULTI:
            parts = parts[1:]
        while parts and parts[-1] is SpecialChars.WILDCARD_MULTI:
            parts = parts[:-1]
        if not parts:
            return "true"
        if all(isinstance(p, str) for p in parts):
            return self.text("".join(parts))
        return self.regex(_yara_regex(parts))

    def walk(self, node):
        if isinstance(node, ConditionAND):
            return "(" + " and ".join(self.walk(a) for a in node.args) + ")"
        if isinstance(node, ConditionOR):
            return "(" + " or ".join(self.walk(a) for a in node.args) + ")"
        if isinstance(node, ConditionNOT):
            return "not " + self.walk(node.args[0])
        if isinstance(node, ConditionFieldEqualsValueExpression):
            if node.field in TEXT_FIELDS or node.field in PROGRAM_FIELDS:
                return self.value(node.field, node.value)
            self.dropped.add(node.field)
            return "true"
        if isinstance(node, ConditionValueExpression):
            return self.value("CommandLine", node.value)
        raise ValueError(f"cannot turn {type(node).__name__} into YARA")


def sigma_to_yara(rule_yaml, name=None):
    """Return (yara_text, dropped_fields). Raises ValueError for rules YARA cannot express."""
    rule = SigmaCollection.from_yaml(rule_yaml).rules[0]
    b = _Builder()
    conds = [b.walk(pc.parse()) for pc in rule.detection.parsed_condition]
    condition = " or ".join(conds)
    if not b.strings:
        raise ValueError("the rule has no command text or program name that YARA can look for")
    rule_name = _identifier(name or rule.title or "sigma_rule")
    tags = " ".join(_identifier(str(t)) for t in (rule.tags or []))
    meta = [f'source = "Sigma: {_yara_text(rule.title or "")}"',
            f'dropped_fields = "{", ".join(sorted(b.dropped))}"']
    strings = "\n".join(f"        {ident} = {definition}" for definition, ident in b.strings.items())
    text = (f"rule {rule_name}{' : ' + tags if tags else ''}\n{{\n    meta:\n"
            + "\n".join(f"        {m}" for m in meta)
            + f"\n    strings:\n{strings}\n    condition:\n        {condition}\n}}\n")
    yara_x.compile(text)  # raises yara_x.CompileError if the rule is not valid YARA
    return text, sorted(b.dropped)


def iocs_to_yara(iocs, name="report_iocs"):
    """YARA rule from export/ioc_extract.extract_iocs() output. Returns the text, or '' if there are no IOCs."""
    strings, hash_conds = [], []
    for kind in ("urls", "domains", "ipv4"):
        for v in iocs.get(kind, []):
            strings.append(f'"{_yara_text(v)}" nocase ascii wide')
    for h in iocs.get("hashes", []):
        if h.get("type") in ("md5", "sha1", "sha256"):
            hash_conds.append(f'hash.{h["type"]}(0, filesize) == "{h["value"].lower()}"')
    if not strings and not hash_conds:
        return ""
    parts = []
    if strings:
        parts.append("any of them")
    parts.extend(hash_conds)
    body = "\n".join(f"        $i{i + 1} = {s}" for i, s in enumerate(strings))
    text = ('import "hash"\n\n' if hash_conds else "") + f"rule {_identifier(name)}\n{{\n"
    if strings:
        text += f"    strings:\n{body}\n"
    text += "    condition:\n        " + " or\n        ".join(parts) + "\n}\n"
    yara_x.compile(text)
    return text


def yara_matches(yara_text, data):
    """True if the YARA rule fires on the bytes."""
    return bool(yara_x.compile(yara_text).scan(data).matching_rules)


def as_script(command_line):
    """The command line written as a small Windows batch file."""
    return ("@echo off\r\n" + command_line + "\r\n").encode("utf-8")
