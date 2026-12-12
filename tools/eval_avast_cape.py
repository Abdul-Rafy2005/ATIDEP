"""
Run the sandbox code on the Avast-CTU public CAPEv2 reduced reports (48,976 real
malware reports, 10 families; data/external/avast_cape/, not in git; see
tools/download_avast_cape.py). Text reports only: the dataset has no binaries.

For every report:
  - read it with sandbox.report_reader (count failures)
  - turn its summary into events (sandbox.summary_events) and run every SigmaHQ
    reference rule we hold (sets 1 to 4 process rules, event set E1 registry and file rules)
  - run the report extractor (reports.report_parser.extract_all) on its commands
  - API hints (sandbox.behaviour.api_hints; basis 'resolved' here, since the
    reduced reports have no API calls)
All reports are malware, so this measures how often each piece finds something
on real malware behaviour, not false positives (there are no clean reports).

Usage: python tools/eval_avast_cape.py [--limit N] [--out DIR]
Writes <out>/avast_eval.json and avast_eval.md.
"""
import argparse
import collections
import csv
import datetime
import json
import os
import re
import sys
import time
import zipfile

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO)

from sandbox.report_reader import read_sandbox_report  # noqa: E402
from sandbox.summary_events import RuleSet, load_rule_dirs, summary_events  # noqa: E402
from sandbox.behaviour import api_hints  # noqa: E402
from reports.report_parser import extract_all  # noqa: E402

DATA = os.path.join(REPO, "data", "external", "avast_cape")
RULE_DIRS = ["sigmahq_rules", "sigmahq_rules_set2", "sigmahq_rules_set3", "sigmahq_rules_set4",
             "sigmahq_rules_events"]


def shape(cmd):
    """Command with user paths and long hex names replaced, for grouping."""
    t = cmd.lower().replace('"', "").replace("\xa0", " ")
    t = re.sub(r"[a-z]:\\users\\\S*", "<userpath>", t)
    t = re.sub(r"\{[0-9a-f-]{36}\}", "<guid>", t)  # before hex, which would eat the GUID's last part
    t = re.sub(r"\b[0-9a-f]{12,}\b", "<hex>", t)
    return " ".join(t.split())[:120]


def labels():
    with open(os.path.join(DATA, "public_labels.csv"), encoding="utf-8") as f:
        return {r["sha256"]: r for r in csv.DictReader(f)}


def evaluate(limit=None, log=print):
    lab = labels()
    rules = RuleSet(load_rule_dirs([os.path.join(REPO, "data", d) for d in RULE_DIRS]))
    z = zipfile.ZipFile(os.path.join(DATA, "public_small_reports.zip"))
    names = sorted(n for n in z.namelist() if n.endswith(".json"))[:limit]
    fam_n = collections.Counter()
    rule_hits = collections.defaultdict(collections.Counter)    # rule -> family -> reports
    ext_hits = collections.defaultdict(collections.Counter)     # technique -> family -> reports
    hint_hits = collections.defaultdict(collections.Counter)
    shapes = collections.Counter()
    shape_found = collections.defaultdict(collections.Counter)  # shape -> rule / extractor id -> commands
    shape_example = {}
    any_rule = collections.Counter()
    any_ext = collections.Counter()
    failures, no_label, counts = [], 0, collections.Counter()
    t0 = time.time()
    for i, name in enumerate(names):
        sha = os.path.basename(name)[:-5]
        info = lab.get(sha)
        if info is None:
            no_label += 1
            continue
        fam = info["classification_family"]
        try:
            rep = read_sandbox_report(json.loads(z.read(name)))
        except Exception as e:
            failures.append((sha, str(e)[:100]))
            continue
        fam_n[fam] += 1
        ev = summary_events(rep)
        for c, evs in ev.items():
            counts[c] += len(evs)
            counts[c + "_reports"] += bool(evs)
        fired = rules.fire(ev)
        for r in fired:
            rule_hits[r][fam] += 1
        found = extract_all("\n".join(rep["commands"])) if rep["commands"] else []
        for t in {f["technique"] for f in found}:
            ext_hits[t][fam] += 1
        for h in {h["technique"] for h in api_hints(rep)}:
            hint_hits[h][fam] += 1
        any_rule[fam] += bool(fired)
        any_ext[fam] += bool(found)
        for e in ev["process_creation"]:
            s = shape(e["CommandLine"])
            if s in shape_example or len(shape_example) < 50000:
                shapes[s] += 1
                shape_example.setdefault(s, e["CommandLine"][:200])
                one = rules.fire({"process_creation": [e]})
                shape_found[s].update("rule:" + r for r in one)
                shape_found[s].update({"extractor:" + f["technique"] for f in extract_all(e["CommandLine"])})
        if (i + 1) % 5000 == 0:
            log(f"{i + 1}/{len(names)} reports, {time.time() - t0:.0f}s")
    n = sum(fam_n.values())
    top = [{"shape": s, "reports": c, "example": shape_example[s], "found": dict(shape_found[s].most_common())}
           for s, c in shapes.most_common(80)]
    return {
        "date": datetime.datetime.now().isoformat(timespec="seconds"),
        "dataset": "Avast-CTU Public CAPEv2, reduced reports", "reports": n, "no_label": no_label,
        "read_failures": failures, "families": dict(fam_n), "events": dict(counts),
        "rules_loaded": {c: len(r) for c, r in rules.rules.items()}, "rules_skipped": rules.skipped,
        "rules_need_unknown_fields": {r: rules.needs_unknown(r) for c in rules.rules for r, _ in rules.rules[c]
                                      if rules.needs_unknown(r)},
        "rule_hits": {r: dict(v) for r, v in rule_hits.items()},
        "extractor_hits": {t: dict(v) for t, v in ext_hits.items()},
        "api_hint_hits": {t: dict(v) for t, v in hint_hits.items()},
        "any_rule": dict(any_rule), "any_extractor": dict(any_ext),
        "top_commands": top, "seconds": round(time.time() - t0, 1),
    }


def _row(name, by_fam, fams):
    return f"| {name} | {sum(by_fam.values())} | " + " | ".join(str(by_fam.get(f, 0)) for f in fams) + " |"


def to_md(r):
    fams = sorted(r["families"])
    head = "| | Total | " + " | ".join(fams) + " |\n|---|---|" + "---|" * len(fams)
    lines = [f"# Avast-CTU CAPEv2 reduced reports, {r['date'][:10]}", "",
             f"{r['reports']} reports read, {len(r['read_failures'])} read failures, {r['no_label']} without label. "
             f"Run time {r['seconds']} s.", "",
             "All reports are malware. Counts are reports where something fired. "
             "There are no clean reports, so false positives cannot be measured here.", "",
             "Events per log type (reports with at least one): " +
             ", ".join(f"{c} {r['events'].get(c, 0)} ({r['events'].get(c + '_reports', 0)})"
                       for c in ("process_creation", "registry_set", "file_event")), "",
             "## Reports per family", "", head,
             "| reports | " + str(r["reports"]) + " | " + " | ".join(str(r["families"][f]) for f in fams) + " |",
             _row("any rule fired", r["any_rule"], fams), _row("any extractor finding", r["any_extractor"], fams),
             "", "## SigmaHQ reference rules that fired", "", head]
    lines += [_row(k, v, fams) for k, v in sorted(r["rule_hits"].items(), key=lambda x: -sum(x[1].values()))]
    lines += ["", "## Report extractor findings on the commands", "", head]
    lines += [_row(k, v, fams) for k, v in sorted(r["extractor_hits"].items(), key=lambda x: -sum(x[1].values()))]
    lines += ["", "## API hints (resolved APIs only; weaker than calls)", "", head]
    lines += [_row(k, v, fams) for k, v in sorted(r["api_hint_hits"].items(), key=lambda x: -sum(x[1].values()))]
    lines += ["", "## Rules that need fields a summary does not have", ""]
    lines += [f"- {k}: {', '.join(v)}" for k, v in sorted(r["rules_need_unknown_fields"].items())]
    lines += ["", "## Most common command shapes and what found them", "",
              "Shape = command with user paths, long hex names and GUIDs replaced. Counts are commands.", "",
              "| Commands | Example | Found by (commands) |", "|---|---|---|"]
    for t in r["top_commands"][:50]:
        ex = t["example"].replace("|", "/")[:110]
        found = ", ".join(f"{k} ({v})" for k, v in t["found"].items())
        lines.append(f"| {t['reports']} | `{ex}` | {found or '-'} |")
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int)
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    r = evaluate(a.limit)
    out = a.out or os.path.join(REPO, "results", "avast_cape_eval", f"{datetime.datetime.now():%Y%m%d_%H%M%S}")
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "avast_eval.json"), "w", encoding="utf-8") as f:
        json.dump(r, f, indent=1)
    with open(os.path.join(out, "avast_eval.md"), "w", encoding="utf-8") as f:
        f.write(to_md(r))
    print(f"Saved to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
