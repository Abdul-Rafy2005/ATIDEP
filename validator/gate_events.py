"""
Gate for registry and file rules on event set E1 (FYP-II, 2026-12-12).

Same ladder as gate v2 (validator/gate_v2.py), for generator/techniques_events.py:
  SYNTAX_ERROR     pySigma cannot convert the rule
  WRONG_LOGSOURCE  the rule's logsource category is not the event type under test
                   (for example a process_creation rule for a registry technique)
  MISSED_SHOWN     does not fire on the shown event
  NOISY            fires on the near-miss harmless event
  NOISY_EXTRA      fires on one of the extra harmless events
  TOO_NARROW       misses the hidden variant
  PASS             everything above is fine
robust = PASS and the rule also catches every evasion form.
Matching ignores case and supports Sigma regex (validator/event_match.py).
'missing_fields' lists fields the rule uses that this log type does not carry.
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
from techniques_events import EVENTS, FIELDS, event  # noqa: E402

REF_DIR = os.path.join(REPO, "data", "sigmahq_rules_events")
VERDICTS = ["SYNTAX_ERROR", "WRONG_LOGSOURCE", "MISSED_SHOWN", "NOISY", "NOISY_EXTRA", "TOO_NARROW", "PASS"]
# Sigma has several registry categories; registry_set rules may also be written as registry_event.
SAME_CATEGORY = {"registry_set": {"registry_set", "registry_event"}, "file_event": {"file_event"}}


def logsource_category(rule_text):
    try:
        doc = yaml.safe_load(rule_text)
        return ((doc or {}).get("logsource") or {}).get("category")
    except yaml.YAMLError:
        return None


def score(category, technique, rule_text):
    """Score one rule. Returns a plain dict."""
    t = EVENTS[category][technique]
    fields = FIELDS[category]
    out = {"category": category, "technique": technique, "verdict": "SYNTAX_ERROR", "robust": False,
           "evasions": {}, "missing_fields": []}
    try:
        sql = rule_to_sql(rule_text)
    except Exception as e:
        out["error"] = str(e)[:200]
        return out
    if logsource_category(rule_text) not in SAME_CATEGORY[category]:
        out["verdict"] = "WRONG_LOGSOURCE"
        return out

    def fires(data):
        hit, missing = run(sql, event(category, data), fields)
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


def reference_rule(category, technique):
    with open(os.path.join(REF_DIR, EVENTS[category][technique]["reference"]), encoding="utf-8") as f:
        return f.read()


def copy_rule(category, technique):
    """A rule that copies every field of the shown event (the 'copy the line' baseline)."""
    shown = EVENTS[category][technique]["shown"]
    lines = [f"title: copy of shown {technique}", "status: test",
             f"logsource:\n    product: windows\n    category: {category}", "detection:", "    selection:"]
    for k, v in shown.items():
        lines.append(f"        {k}: '{v.replace(chr(39), chr(39) * 2)}'")
    lines.append("    condition: selection")
    return "\n".join(lines) + "\n"


def main():
    print(f"{'category':13} {'technique':10} {'reference':8} {'robust':6} evasions   copy-rule")
    for cat, techs in EVENTS.items():
        for tid in techs:
            r = score(cat, tid, reference_rule(cat, tid))
            c = score(cat, tid, copy_rule(cat, tid))
            ev = f"{sum(r['evasions'].values())}/{len(r['evasions'])}"
            print(f"{cat:13} {tid:10} {r['verdict']:8} {str(r['robust']):6} {ev:10} {c['verdict']}"
                  + (f"  missing {r['missing_fields']}" if r["missing_fields"] else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
