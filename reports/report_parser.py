"""
Report parsing (FYP-II, proposal Module 1, test TC-101).

Turns a threat report (plain text or HTML) into a list of supported
techniques, each with the command line found for it.

Steps:
  1. HTML to text (standard library html.parser). Script and style are
     dropped; block tags and <code>/<pre> blocks start new lines.
  2. Refang (hxxp -> http, [.] -> .), using export/ioc_extract.py.
  3. Split into passages (lines, then sentences).
  4. Run the FYP-I extractor (dashboard/pipeline_service.py,
     extract_technique_and_command) on each passage, so one report can give
     several techniques.
  5. Also record ATT&CK ids written in the text (for example "T1105") for the
     44 supported techniques; these have no command line unless step 4 found one.

PDF is not supported yet (it needs a PDF library); save the report as text or HTML.
"""
import os
import re
import sys
from html.parser import HTMLParser

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO not in sys.path:
    sys.path.insert(0, REPO)

from export.ioc_extract import _refang  # noqa: E402
from dashboard.pipeline_service import extract_technique_and_command, get_all_supported_techniques  # noqa: E402

BLOCK_TAGS = {"p", "div", "br", "li", "tr", "td", "th", "h1", "h2", "h3", "h4", "h5", "h6", "pre", "code",
              "blockquote", "section", "article", "table", "ul", "ol"}
SKIP_TAGS = {"script", "style", "noscript", "head"}
ATTACK_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
SENTENCE_END = re.compile(r"(?<=[.!?])\s+(?=[A-Z(\"'])")


class _TextParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in SKIP_TAGS:
            self.skip += 1
        elif tag in BLOCK_TAGS:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in SKIP_TAGS:
            self.skip = max(0, self.skip - 1)
        elif tag in BLOCK_TAGS:
            self.parts.append("\n")

    def handle_data(self, data):
        if not self.skip:
            self.parts.append(data)


def looks_like_html(text):
    return bool(re.search(r"<(html|body|p|div|pre|code|h[1-6])[\s>]", text, re.IGNORECASE))


def html_to_text(html):
    p = _TextParser()
    p.feed(html)
    p.close()
    text = "".join(p.parts)
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in text.splitlines()]
    return "\n".join(ln for ln in lines if ln)


def to_text(raw):
    """HTML or plain text in, refanged plain text out."""
    text = html_to_text(raw) if looks_like_html(raw) else raw
    return _refang(text)


def passages(text):
    """Split text into lines, then sentences. Short lines are kept whole."""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        out.extend(s.strip() for s in SENTENCE_END.split(line) if s.strip())
    return out


PROSE_CUT = re.compile(
    r"[.;,?](?=\s|$)|\s+(?:to|in order to|so that|which|and|then|was|were|is|are|before|after|during|while|because|on|for)\s",
    re.IGNORECASE,
)
QUOTES = "\"'`"


def _program_info(info):
    """(stem, sub-command) for a technique: sub-command is the token after the program in its attack line."""
    binary = os.path.basename(info["image"])
    stem = binary[:-4] if binary.lower().endswith(".exe") else binary
    low = info["malicious"].lower()
    i = low.find(binary.lower())
    rest = info["malicious"][i + len(binary):] if i >= 0 else ""
    tokens = rest.split()
    sub = tokens[0] if tokens else ""
    return stem, sub


def _patterns(stem, sub):
    s = re.escape(stem) + r"(?:64)?"
    pats = [rf"(?<![\w.-]){s}\.exe(?![\w.])"]
    if len(stem) >= 4:
        pats.append(rf"(?<![\w.\\/-]){s}(?=\s+[-/])")
    if sub and sub[0] not in "-/" and len(sub) <= 20:
        pats.append(rf"(?<![\w.\\/-]){s}(?:\.exe)?\s+{re.escape(sub)}(?![\w])")
    return pats


def _command_at(passage, start):
    """The command line that starts at position start, without the prose around it."""
    # Start earlier if the program sits at the end of an unquoted full path.
    m = re.search(r"([A-Za-z]:\\[^\"'\n]*)$", passage[:start])
    if m and not re.search(r"\s[-/]", m.group(1)):
        start = m.start(1)
    before = passage[start - 1] if start > 0 else ""
    if before in QUOTES:
        end = passage.find(before, start)
        if end > start:
            inner = passage[start:end].strip()
            # A quoted program path ("C:\...\tool.exe" -x ...): the arguments follow the quote.
            if not re.search(r"\.exe$", inner, re.IGNORECASE):
                return inner
            start = start - 1
    frag = passage[start:]
    cut = PROSE_CUT.search(frag)
    if cut:
        frag = frag[:cut.start()]
    frag = frag.strip()
    if frag.endswith(")") and frag.count(")") > frag.count("("):
        frag = frag[:-1].rstrip()
    return frag


def _overlap(cmd, info):
    words = {w.lower() for w in re.split(r"[\s\"']+", info["malicious"]) if len(w) > 1}
    low = cmd.lower()
    return sum(1 for w in words if w in low)


def _sub_of(cmd, stem):
    m = re.match(rf".*?{re.escape(stem)}(?:64)?(?:\.exe)?\"?\s+(\S+)", cmd, re.IGNORECASE)
    return m.group(1).lower() if m else ""


# Arguments a command must (and must not) have to count as the technique. Added 2026-12-12 after
# the first run on real CISA reports: "net user" alone is a listing, not account creation;
# "reg add" to a non-Run key is not a Run key; "mstsc /v" without /shadow is plain RDP;
# "net use ... /delete" removes a share mapping.
ARG_RULES = {
    "T1136.001": (r"\buser\b.*\s/add\b", r"\s/dom(?:ain)?\b"),
    # Shared programs (net, netsh): the sub-command must be the technique's own (second real-report run).
    "T1489": (r"\bstop\b", None),
    "T1546.007": (r"\badd\s+helper\b", None),
    "T1090": (r"\bportproxy\b", None),
    "T1547.001": (r"\\run(?:once)?(?:ex)?(?:[\\\"'\s]|$)", None),
    "T1563.002": (r"/shadow\b", None),
    "T1021.002": (r"\\\\[^\s\\]+\\\w*\$", r"\s/d(?:elete)?\b"),
    # Added after the run on real CAPE reports (Avast-CTU): starting a browser or naming
    # rar.exe (taskkill /im Rar.exe, "rar e" to extract) is not the technique.
    "T1176.001": (r"--load-extension\b", None),
    "T1185": (r"(?:^|\s)--?(?:start-debugger-server|remote-debugging-port)\b", None),
    "T1560.001": (r"(?:rar|7z|7za|winrar)(?:\.exe)?\"?\s+a\s", None),
    # rundll32 needs a DLL and entry point; the Windows-internal calls seen in every sandbox run are not proxy execution.
    "T1218.011": (r"rundll32(?:\.exe)?\"?\s+\S[^\n]*,",
                  r"wininet\.dll\"?,\s*dispatchapicall|shell32\.dll\"?,\s*(?:control_rundll|openas_rundll)"),
    # regsvr32 needs a file to register, not only switches.
    "T1218.010": (r"regsvr32(?:\.exe)?\"?\s+(?:[-/]\S+\s+)*\"?[^\s\"/-]|\s/i:\S", None),
    # certutil -decode is T1140 (decode), not a download.
    "T1105": (r"https?://|ftp://|\\\\\w|-urlcache|-verifyctl", None),
}

# Built-in Windows programs: the same file name outside C:\Windows is a look-alike, not the tool
# (seen in real CAPE reports: C:\Users\comp\difx64\forfiles.exe, ...\RtkAudioService64\bcdedit.exe).
_PATH_PROGRAM = re.compile(r'^\s*"?((?:[A-Za-z]:)?\\[^"]*?\\)[^\\"\s]+\.exe\b', re.IGNORECASE)
# A program name given as the value of an option (schtasks /tn certutil, taskkill /im rar.exe) is not a command.
_OPTION_VALUE = re.compile(r'(?:^|\s)/(?:tn|im|fi)\s+["\']?$', re.IGNORECASE)

# Common real-world forms of supported techniques whose test-log program is a different tool.
# Each pattern marks where the command starts; the score is fixed.
EXTRA_PATTERNS = {
    "T1003.002": [r"(?<![\w.\\/-])reg(?:\.exe)?\s+save\s+\S*hklm\\(?:sam|security|system)\b"],
    "T1112": [r"(?<![\w.\\/-])reg(?:\.exe)?\s+(?:add|delete)\s+\S*hk"],
    "T1003.001": [r"(?<![\w.\\/-])rundll32(?:\.exe)?\s+\S*comsvcs(?:\.dll)?[\s,]+(?:minidump|#24)"],
    # sc stop <service>: seen in real CAPE reports (sc stop WinDefend).
    "T1489": [r"(?<![\w.\\/-])sc(?:\.exe)?\s+stop\s+\S"],
}
EXTRA_SCORE = 2


def _args_ok(tid, cmd):
    rule = ARG_RULES.get(tid)
    if not rule:
        return True
    need, forbid = rule
    if need and not re.search(need, cmd, re.IGNORECASE):
        return False
    return not (forbid and re.search(forbid, cmd, re.IGNORECASE))


def find_candidates(passage, supported, table=None):
    """Every (technique, command, score) found in one passage.

    When several techniques use the same program at the same place
    (net use / net user / net stop), only the best match is kept: the one
    whose sub-command matches, then the one sharing the most words.
    A command that fails the technique's ARG_RULES is not a candidate.
    """
    table = table or {tid: _program_info(info) for tid, info in supported.items()}
    at = {}

    def offer(tid, start, score_of):
        cmd = _command_at(passage, start)
        if not cmd or not _args_ok(tid, cmd) or _OPTION_VALUE.search(passage[:start]):
            return
        m = _PATH_PROGRAM.match(cmd)
        if m and supported[tid]["image"].lower().startswith("c:\\windows\\") \
                and "\\windows\\" not in m.group(1).lower():
            return
        score = score_of(cmd)
        if start not in at or score > at[start][2]:
            at[start] = (tid, cmd, score)

    for tid, info in supported.items():
        stem, sub = table[tid]
        for pat in _patterns(stem, sub):
            for m in re.finditer(pat, passage, re.IGNORECASE):
                offer(tid, m.start(), lambda cmd, info=info, stem=stem, sub=sub: _overlap(cmd, info) + (
                    3 if sub and _sub_of(cmd, stem) == sub.lower() else 0))
        for pat in EXTRA_PATTERNS.get(tid, []):
            for m in re.finditer(pat, passage, re.IGNORECASE):
                offer(tid, m.start(), lambda cmd: EXTRA_SCORE)
    return list(at.values())


def _join_wrapped(text):
    """Join lines of a paragraph, but keep a line that starts like a command on its own."""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            out.append("")
            continue
        starts_cmd = bool(re.match(r"^(?:\"?[A-Za-z]:\\[^\"\n]*?\.exe\b|[\w-]+(?:\.exe)?\s+[-/*\\\w])", line)) and not re.match(
            r"^[A-Z][a-z]+\s+[a-z]", line)
        if out and out[-1] and not starts_cmd and not out[-1].endswith(":"):
            out[-1] += " " + line
        else:
            out.append(line)
    return "\n".join(out)


def extract_all(raw, supported=None):
    """Return a list of findings: {technique, command, evidence, method}.

    method is 'program' (found from a program name and command line) or
    'attack_id' (the report names the technique id but no command was found).
    """
    supported = supported or get_all_supported_techniques()
    table = {tid: _program_info(info) for tid, info in supported.items()}
    text = to_text(raw)
    best = {}
    for source in (text, _join_wrapped(text)):
        for passage in passages(source):
            for tid, cmd, score in find_candidates(passage, supported, table):
                # On a tie keep the longer command (a wrapped line joined to the next one).
                if tid not in best or (score, len(cmd)) > (best[tid][0], len(best[tid][1])):
                    best[tid] = (score, cmd, passage)
    found = {tid: {"technique": tid, "command": cmd, "evidence": passage[:300], "method": "program"}
             for tid, (score, cmd, passage) in best.items()}
    for m in ATTACK_ID.finditer(text):
        tid = m.group(0)
        if tid in supported and tid not in found:
            start = max(0, m.start() - 120)
            found[tid] = {"technique": tid, "command": "", "evidence": text[start:m.end() + 120].strip(),
                          "method": "attack_id"}
    return list(found.values())
