"""
RQ3: behaviour profiles -> YARA rules, scored on later (unseen) variants.

Follows data/rq3/PLAN.md (frozen 2026-12-12, commit 5f85602). This module holds the parts that do
not depend on a model: behaviour documents, candidate strings, YARA text in and out, the matcher,
and the contrast and copy generators. ml/yara_lstm.py adds the LSTM ranking. tools/eval_rq3.py runs
the whole test.

A rule is matched against a report's behaviour document: every string value in
behavior.summary, lowercased, one per line. Only the YARA features we write are supported:
text strings with `nocase`, and a condition `N of them`.
"""
import gzip
import json
import re
import time
import zipfile
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parent.parent
DATA = REPO / "data" / "external" / "avast_cape"
CACHE = DATA / "artifacts_v1.jsonl.gz"
SPLIT_DATE, VAL_DATE = "2019-08-01", "2019-06-01"
FIELDS = ["resolved_apis", "keys", "read_keys", "write_keys", "delete_keys", "files", "read_files",
          "write_files", "delete_files", "executed_commands", "mutexes", "started_services",
          "created_services"]
MIN_LEN, MAX_LEN = 5, 100
RULE_FP_MAX = 0.001      # per rule, on other-family fit reports
STRINGS_PER_RULE = 6
MAX_RULES = 10
MIN_GAIN = 0.02          # a rule must cover this share of the family's fit reports
MIN_DF = 5
TAUS = (0.001, 0.005, 0.02)
VAL_FP_MAX = 0.002

_HEX = re.compile(r"[0-9a-f]{8,}")
_DIGITS = re.compile(r"\d{5,}")


# ---------------------------------------------------------------- documents and candidates
def artifacts(report):
    """[(field index, lowercased value)] in a fixed field order; each field keeps its own order."""
    summ = (report.get("behavior") or {}).get("summary") or {}
    out = []
    for i, f in enumerate(FIELDS):
        for v in summ.get(f) or []:
            if isinstance(v, str) and v.strip():
                out.append((i, " ".join(v.lower().split())))
    return out


def machine_specific(s):
    """True for strings that describe the sandbox machine rather than the malware (PLAN.md)."""
    if "\\users\\" in s or "documents and settings" in s:
        return True
    if _DIGITS.search(s):
        return True
    return any(re.search(r"\d", m) and re.search(r"[a-f]", m) for m in _HEX.findall(s))


def candidates(value):
    """Candidate rule strings from one artifact: the value and its last 1 to 3 path components."""
    out = {value}
    parts = [p for p in value.split("\\") if p]
    for n in (1, 2, 3):
        if len(parts) > n:
            out.add("\\" + "\\".join(parts[-n:]))
    return {c for c in out if MIN_LEN <= len(c) <= MAX_LEN and not machine_specific(c)}


def build_cache(log=print):
    """One gzip JSON line per report: sha256, family, date, artifacts."""
    import csv
    with open(DATA / "public_labels.csv", encoding="utf-8") as f:
        labels = {r["sha256"]: r for r in csv.DictReader(f)}
    z = zipfile.ZipFile(DATA / "public_small_reports.zip")
    names = sorted(n for n in z.namelist() if n.endswith(".json"))
    t0 = time.time()
    tmp = CACHE.with_suffix(".tmp")
    with gzip.open(tmp, "wt", encoding="utf-8") as out:
        for i, n in enumerate(names):
            sha = n.rsplit("/", 1)[-1][:-5]
            lab = labels[sha]
            out.write(json.dumps({"sha256": sha, "family": lab["classification_family"], "date": lab["date"],
                                  "a": artifacts(json.loads(z.read(n)))}) + "\n")
            if (i + 1) % 10000 == 0:
                log(f"artifacts: {i + 1}/{len(names)} ({time.time() - t0:.0f}s)")
    tmp.replace(CACHE)


def stream(path=CACHE):
    with gzip.open(path, "rt", encoding="utf-8") as f:
        for line in f:
            yield json.loads(line)


class Corpus:
    """Candidate ids per report (int32), with family and date; raw text is streamed when needed."""

    def __init__(self, rows):
        self.vocab, self.strings = {}, []
        self.family, self.date, self.sha, offsets, ids = [], [], [], [0], []
        for r in rows:
            cs = set()
            for _, v in r["a"]:
                cs |= candidates(v)
            arr = sorted(self._id(c) for c in cs)
            ids.append(np.asarray(arr, dtype=np.int32))
            offsets.append(offsets[-1] + len(arr))
            self.family.append(r["family"])
            self.date.append(r["date"])
            self.sha.append(r["sha256"])
        self.flat = np.concatenate(ids) if ids else np.zeros(0, np.int32)
        self.offsets = np.asarray(offsets, dtype=np.int64)
        self.owner = np.repeat(np.arange(len(ids)), np.diff(self.offsets))
        self.family = np.asarray(self.family)
        self.date = np.asarray(self.date)

    def _id(self, s):
        k = self.vocab.get(s)
        if k is None:
            k = self.vocab[s] = len(self.strings)
            self.strings.append(s)
        return k

    def __len__(self):
        return len(self.family)

    def presence(self, cand_ids, reports):
        """Boolean matrix (len(reports), len(cand_ids)): report has the candidate (derived sets)."""
        cand_ids = np.asarray(cand_ids)
        mask = self._report_mask(reports)[self.owner] & np.isin(self.flat, cand_ids)
        pos = {r: i for i, r in enumerate(reports)}
        col = {c: j for j, c in enumerate(cand_ids)}
        m = np.zeros((len(reports), len(cand_ids)), dtype=bool)
        for o, c in zip(self.owner[mask], self.flat[mask]):
            m[pos[o], col[c]] = True
        return m

    def doc_freq(self, reports):
        """Count of reports (among `reports`) holding each candidate id."""
        keep = self._report_mask(reports)[self.owner]
        return np.bincount(self.flat[keep], minlength=len(self.strings))

    def _report_mask(self, reports):
        m = np.zeros(len(self.family), dtype=bool)
        m[np.asarray(reports, dtype=np.int64)] = True
        return m


# ---------------------------------------------------------------- YARA text
def _esc(s):
    out = []
    for ch in s:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif 32 <= ord(ch) < 127:
            out.append(ch)
        else:
            out.extend(f"\\x{b:02x}" for b in ch.encode("utf-8"))
    return "".join(out)


def _unesc(s):
    out, i = bytearray(), 0
    while i < len(s):
        if s[i] == "\\":
            nxt = s[i + 1]
            if nxt == "x":
                out.append(int(s[i + 2:i + 4], 16))
                i += 4
                continue
            if nxt not in '\\"':
                raise ValueError(f"unsupported escape \\{nxt}")
            out.append(ord(nxt))
            i += 2
        else:
            out.extend(s[i].encode("utf-8"))
            i += 1
    return out.decode("utf-8")


def to_yara(rules, family, generator):
    """rules: [(strings, n)]. Returns YARA source text."""
    safe = re.sub(r"[^A-Za-z0-9_]", "_", family)
    blocks = []
    for i, (strings, n) in enumerate(rules, 1):
        lines = [f"rule atidep_{generator}_{safe}_{i}", "{", "    meta:",
                 f'        family = "{_esc(family)}"', f'        generator = "{generator}"',
                 '        matched_on = "behaviour report text"', "    strings:"]
        lines += [f'        $s{k} = "{_esc(s)}" nocase' for k, s in enumerate(strings, 1)]
        lines += ["    condition:", f"        {n} of them", "}"]
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks) + "\n"


_RULE = re.compile(r'rule\s+(\w+)\s*\{\s*meta:\s*(?P<meta>(?:\w+\s*=\s*"(?:[^"\\]|\\.)*"\s*)*)strings:\s*'
                   r'(?P<strings>(?:\$\w+\s*=\s*"(?:[^"\\]|\\.)*"\s+nocase\s*)+)condition:\s*'
                   r'(?P<cond>\d+|any|all)\s+of\s+them\s*\}')


def parse_yara(text):
    """[(name, meta, strings, n)] for rules in the subset we write; raises on anything else."""
    rules, pos = [], 0
    text = text.strip()
    while pos < len(text):
        m = _RULE.match(text, pos)
        if not m:
            raise ValueError(f"unsupported YARA near: {text[pos:pos + 60]!r}")
        meta = {k: _unesc(v) for k, v in re.findall(r'(\w+)\s*=\s*"((?:[^"\\]|\\.)*)"', m.group("meta"))}
        strings = [_unesc(v).lower() for v in re.findall(r'=\s*"((?:[^"\\]|\\.)*)"', m.group("strings"))]
        c = m.group("cond")
        n = 1 if c == "any" else len(strings) if c == "all" else int(c)
        if not 1 <= n <= len(strings):
            raise ValueError(f"bad condition in {m.group(1)}")
        rules.append((m.group(1), meta, strings, n))
        pos = m.end()
        while pos < len(text) and text[pos].isspace():
            pos += 1
    return rules


def matches(parsed, document):
    """Names of parsed rules that fire on a behaviour document (nocase substring search)."""
    doc = document.lower()
    return [name for name, _, strings, n in parsed if sum(1 for s in strings if s in doc) >= n]


def document(artifact_list):
    return "\n".join(v for _, v in artifact_list)


# ---------------------------------------------------------------- generators
def covering(corpus, fam_reports, other_reports, ranked, tau_ok):
    """Sequential covering with a given candidate ranking function (see PLAN.md).

    ranked(uncovered_reports) -> candidate ids in preference order (only those passing tau).
    Returns [(strings, n)].
    """
    rules, uncovered = [], np.asarray(fam_reports)
    n_fam, n_other = len(fam_reports), len(other_reports)
    for _ in range(MAX_RULES):
        if len(uncovered) == 0:
            break
        top = ranked(uncovered)[:STRINGS_PER_RULE]
        if len(top) == 0:
            break
        hits_fam = corpus.presence(top, uncovered).sum(1)
        hits_oth = corpus.presence(top, other_reports).sum(1)
        chosen = None
        for n in range(1, len(top) + 1):
            if (hits_oth >= n).sum() <= RULE_FP_MAX * n_other:
                chosen = n
                break
        if chosen is None:
            break
        covered = hits_fam >= chosen
        if covered.sum() < MIN_GAIN * n_fam:
            break
        rules.append(([corpus.strings[c] for c in top], chosen))
        uncovered = uncovered[~covered]
    return rules


def eligible(corpus, fam_reports, other_reports, tau):
    df_f = corpus.doc_freq(fam_reports)
    df_o = corpus.doc_freq(other_reports)
    ok = (df_f >= MIN_DF) & (df_o <= tau * len(other_reports))
    return np.flatnonzero(ok)


def contrast_rules(corpus, fam_reports, other_reports, tau):
    cand = eligible(corpus, fam_reports, other_reports, tau)

    def ranked(uncovered):
        cov = corpus.doc_freq(uncovered)[cand]
        order = np.lexsort((cand, -cov))       # most coverage first, ties by id (stable)
        return cand[order][cov[order] > 0]

    return covering(corpus, fam_reports, other_reports, ranked, None)


def score_ranked_rules(corpus, fam_reports, other_reports, tau, score):
    """Covering with a fixed score per candidate (higher first), e.g. LSTM occlusion importance.
    Candidates without a score keep coverage order after the scored ones."""
    cand = eligible(corpus, fam_reports, other_reports, tau)

    def ranked(uncovered):
        cov = corpus.doc_freq(uncovered)[cand]
        s = np.array([score.get(int(c), -np.inf) for c in cand])
        order = np.lexsort((cand, -cov, -s))
        return cand[order][cov[order] > 0]

    return covering(corpus, fam_reports, other_reports, ranked, None)


def copy_rules(corpus, fam_reports, other_reports, seed=100):
    """One rule from one report: its strings that no other-family fit report has, all of them."""
    rng = np.random.default_rng(seed)
    df_o = corpus.doc_freq(other_reports)
    for r in rng.permutation(fam_reports):
        ids = corpus.flat[corpus.offsets[r]:corpus.offsets[r + 1]]
        own = [int(c) for c in ids if df_o[c] == 0][:20]
        if len(own) >= 3:
            return [([corpus.strings[c] for c in own], len(own))]
    return []
