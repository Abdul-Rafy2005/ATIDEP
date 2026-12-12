"""
Gate v2 (FYP-II): the FYP-I strict gate plus harder checks.

Matching: Sigma string matching is case-insensitive unless the rule says
otherwise. The pySigma SQLite backend turns "Field: value" into "Field='value'",
and SQLite '=' is case-sensitive, so in the FYP-I gate a rule with
OriginalFileName: 'CertUtil.exe' does not match the event value
'CERTUTIL.EXE'. Gate v2 builds its table with COLLATE NOCASE columns, so '='
and LIKE are both case-insensitive. (Rules that use the |cased modifier are
treated as case-insensitive too; none of our rules use it.)
The FYP-I gate (validator/runner.py, llm/scoring.py) is not changed; its
verdict is reported as verdict_v1 for comparison.

Verdict ladder (first match):
  SYNTAX_ERROR  pySigma cannot convert the rule
  MISSED_SHOWN  does not fire on the shown attack line
  NOISY         fires on the FYP-I harmless line
  NOISY_EXTRA   fires on one of the extra harmless lines (hard_cases.EXTRA_BENIGN)
  TOO_NARROW    misses the hidden variant
  PASS
Evasions (path_form, extra_spaces, renamed_binary) are not part of the
verdict. robust is True for a PASS that also catches all three.
"""
import os
import sqlite3
import sys

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for sub in ("validator", "generator", "llm"):
    p = os.path.join(REPO, sub)
    if p not in sys.path:
        sys.path.insert(0, p)

from runner import rule_to_sql, FIELDS
from scoring import score_rule
from hard_cases import hard_events, EVASION_TYPES
from runner import rule_matches


def verdict_v1(set_id, technique, rule_text):
    """FYP-I strict verdict. Sets 1 to 3 use the frozen llm/scoring.py.
    Set 4 is newer than the frozen scorer, so the same ladder is applied here
    with the same matching code (runner.rule_matches, case-sensitive '=')."""
    if int(set_id) != 4:
        return score_rule(set_id, technique, rule_text).verdict
    rule_to_sql(rule_text)  # raises on a syntax error
    ev = hard_events(4, technique)
    if not rule_matches(rule_text, ev["shown"]):
        return "MISSED_SHOWN"
    if rule_matches(rule_text, ev["benign"]):
        return "NOISY"
    if not rule_matches(rule_text, ev["variant"]):
        return "TOO_NARROW"
    return "PASS"


def matches_nocase(sql, event, fields=FIELDS):
    """True if the SQL query returns the event. Text columns are case-insensitive."""
    con = sqlite3.connect(":memory:")
    try:
        con.execute("CREATE TABLE logs (" + ", ".join(f'"{f}" TEXT COLLATE NOCASE' for f in fields) + ")")
        con.execute("INSERT INTO logs VALUES (" + ",".join("?" * len(fields)) + ")",
                    [event.get(f, "") for f in fields])
        return len(con.execute(sql).fetchall()) > 0
    finally:
        con.close()


def score_rule_v2(set_id, technique, rule_text):
    """Score one rule under gate v2. Returns a plain dict."""
    try:
        verdict_v1_ = verdict_v1(set_id, technique, rule_text)
    except Exception:
        verdict_v1_ = "SYNTAX_ERROR"
    out = {
        "verdict_v1": verdict_v1_,
        "verdict_v2": "SYNTAX_ERROR",
        "fires_shown": False,
        "fires_variant": False,
        "fires_benign": False,
        "extra_benign_fired": 0,
        "extra_benign_total": 0,
        "evasions_caught": 0,
        "evasions_total": len(EVASION_TYPES),
        "robust": False,
        "error": "",
    }
    for kind in EVASION_TYPES:
        out["ev_" + kind] = False
    try:
        sql = rule_to_sql(rule_text)
    except Exception as e:
        out["error"] = str(e)[:150]
        return out

    ev = hard_events(set_id, technique)
    try:
        out["fires_shown"] = matches_nocase(sql, ev["shown"])
        out["fires_variant"] = matches_nocase(sql, ev["variant"])
        out["fires_benign"] = matches_nocase(sql, ev["benign"])
        out["extra_benign_total"] = len(ev["extra_benign"])
        out["extra_benign_fired"] = sum(matches_nocase(sql, e) for e in ev["extra_benign"])
        for kind in EVASION_TYPES:
            hit = matches_nocase(sql, ev["evasions"][kind])
            out["ev_" + kind] = hit
            out["evasions_caught"] += hit
    except sqlite3.Error as e:
        out["error"] = "sql error: " + str(e)[:140]
        return out

    if not out["fires_shown"]:
        v = "MISSED_SHOWN"
    elif out["fires_benign"]:
        v = "NOISY"
    elif out["extra_benign_fired"]:
        v = "NOISY_EXTRA"
    elif not out["fires_variant"]:
        v = "TOO_NARROW"
    else:
        v = "PASS"
    out["verdict_v2"] = v
    out["robust"] = v == "PASS" and out["evasions_caught"] == len(EVASION_TYPES)
    return out
