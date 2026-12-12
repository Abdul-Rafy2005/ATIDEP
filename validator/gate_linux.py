"""
Gate for Linux process creation rules on event set L1 (FYP-II, 2026-12-13).

Same ladder as the E1 gate (validator/gate_events.py), for generator/techniques_linux.py:
  SYNTAX_ERROR     pySigma cannot convert the rule
  WRONG_LOGSOURCE  the rule is not for product linux, category process_creation
                   (for example a Windows process_creation rule)
  MISSED_SHOWN     does not fire on the shown event
  NOISY            fires on the near-miss harmless event
  NOISY_EXTRA      fires on one of the extra harmless events
  TOO_NARROW       misses the hidden variant
  PASS             everything above is fine
robust = PASS and the rule also catches every evasion form.
Matching ignores case for plain values and runs Sigma regex case-sensitive (validator/event_match.py).
"""
import os
import sys

import yaml

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for sub in ("validator", "generator"):
    p = os.path.join(REPO, sub)
    if p not in sys.path:
        sys.path.insert(0, p)

from runner import rule_to_sql  # noqa: E402
from event_match import run  # noqa: E402
from techniques_linux import EVENTS, FIELDS, event  # noqa: E402

REF_DIR = os.path.join(REPO, "data", "sigmahq_rules_linux")
VERDICTS = ["SYNTAX_ERROR", "WRONG_LOGSOURCE", "MISSED_SHOWN", "NOISY", "NOISY_EXTRA", "TOO_NARROW", "PASS"]


def logsource(rule_text):
    try:
        ls = (yaml.safe_load(rule_text) or {}).get("logsource") or {}
        return str(ls.get("product", "")).lower(), str(ls.get("category", "")).lower()
    except (yaml.YAMLError, AttributeError):
        return None, None


def score(technique, rule_text):
    """Score one rule. Returns a plain dict."""
    t = EVENTS[technique]
    out = {"technique": technique, "verdict": "SYNTAX_ERROR", "robust": False, "evasions": {},
           "missing_fields": []}
    try:
        sql = rule_to_sql(rule_text)
    except Exception as e:
        out["error"] = str(e)[:200]
        return out
    if logsource(rule_text) != ("linux", "process_creation"):
        out["verdict"] = "WRONG_LOGSOURCE"
        return out

    def fires(data):
        hit, missing = run(sql, event(data), FIELDS)
        for m in missing:
            if m not in out["missing_fields"]:
                out["missing_fields"].append(m)
        return hit

    shown, variant, benign = fires(t["shown"]), fires(t["variant"]), fires(t["benign"])
    extra = [fires(e) for e in t["extra_benign"]]
    out["evasions"] = {k: fires(v) for k, v in t["evasions"].items()}
    out.update(fires_shown=shown, fires_variant=variant, fires_benign=benign, fires_extra=sum(extra))
    if not shown:
        out["verdict"] = "MISSED_SHOWN"
    elif benign:
        out["verdict"] = "NOISY"
    elif any(extra):
        out["verdict"] = "NOISY_EXTRA"
    elif not variant:
        out["verdict"] = "TOO_NARROW"
    else:
        out["verdict"] = "PASS"
    out["robust"] = out["verdict"] == "PASS" and all(out["evasions"].values())
    return out


def reference_rule(technique):
    with open(os.path.join(REF_DIR, EVENTS[technique]["reference"]), encoding="utf-8") as f:
        return f.read()


def copy_rule(technique):
    """A rule that copies every field of the shown event (the 'copy the line' baseline)."""
    shown = EVENTS[technique]["shown"]
    lines = [f"title: copy of shown {technique}", "status: test",
             "logsource:\n    product: linux\n    category: process_creation", "detection:", "    selection:"]
    for k, v in shown.items():
        lines.append(f"        {k}: '{v.replace(chr(39), chr(39) * 2)}'")
    lines.append("    condition: selection")
    return "\n".join(lines) + "\n"


def main():
    print(f"{'technique':10} {'reference':12} {'robust':6} evasions   copy-rule")
    bad = 0
    for tid in EVENTS:
        r = score(tid, reference_rule(tid))
        c = score(tid, copy_rule(tid))
        bad += r["verdict"] != "PASS" or c["verdict"] != "TOO_NARROW"
        ev = f"{sum(r['evasions'].values())}/{len(r['evasions'])}"
        print(f"{tid:10} {r['verdict']:12} {str(r['robust']):6} {ev:10} {c['verdict']}"
              + (f"  missing {r['missing_fields']}" if r["missing_fields"] else ""))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
