"""
ATT&CK coverage over time (proposal Module 4).

Coverage is read from the rule library (library/rule_library.py) for all 706 ATT&CK
enterprise techniques and sub-techniques in data/attack_lookup.json. Each technique gets
one status (best first):
  robust       a ready rule that also catches all 3 gate v2 evasions
  validated    a ready rule (passed gate v2)
  quarantined  rules exist, but none passed gate v2
  testable     we have synthetic logs for it, but no rule yet
  none         no synthetic logs and no rule
Retired rules do not count.

A snapshot stores every technique's status with a time and a note. Comparing two snapshots
gives regression alerts: a technique whose status got worse (for example validated ->
quarantined after a gate change and regate, or a ready rule retired), with the library's last
history entry for that technique as the reason.

  python -m coverage_tracker.tracker snapshot --note "after pipeline run"
  python -m coverage_tracker.tracker report
History is kept in data/coverage_history.db (or ATIDEP_COVERAGE_DB); it is not tracked by git.
"""
import argparse
import datetime
import json
import os
import sqlite3
import sys
from collections import Counter

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO not in sys.path:
    sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "generator"))

# Set 4 uses 4 technique ids that newer ATT&CK moved to T1685 (the lookup in data/ is the newer
# release). Coverage is counted under the current id; the mapping follows the SigmaHQ rules' own tags.
ALIASES = {
    "T1070.001": "T1685.005",  # Clear Windows Event Logs (wevtutil cl)
    "T1562.002": "T1685.001",  # Disable or Modify Windows Event Log (auditpol)
    "T1562.001": "T1685",      # Disable or Modify Tools (MpCmdRun -RemoveDefinitions)
    "T1562.006": "T1685",      # SigmaHQ tags the logman trace rule t1685 and t1685.005; the parent is used
    "T1562.004": "T1686.003",  # Disable or Modify System Firewall (event set E1; SigmaHQ tag t1686.003)
}


def current_id(tid):
    return ALIASES.get(tid, tid)


RANK = {"robust": 4, "validated": 3, "quarantined": 2, "testable": 1, "none": 0}
DEFAULT_DB = os.environ.get("ATIDEP_COVERAGE_DB", os.path.join(REPO, "data", "coverage_history.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS snapshots (id INTEGER PRIMARY KEY, taken_at TEXT, note TEXT, counts TEXT);
CREATE TABLE IF NOT EXISTS snapshot_items (snapshot_id INTEGER, technique TEXT, status TEXT,
    PRIMARY KEY (snapshot_id, technique));
"""


def attack_techniques():
    return json.load(open(os.path.join(REPO, "data", "attack_lookup.json"), encoding="utf-8"))


def testable_techniques():
    from hard_cases import TECH1, TECH2, TECH3, TECH4
    from techniques_events import items  # event set E1 (registry and file events)
    ids = set(TECH1) | set(TECH2) | set(TECH3) | set(TECH4) | {tid for _, tid, _ in items()}
    return {current_id(t) for t in ids}


def current_coverage(library):
    """{technique: status} for every ATT&CK technique, from the library's live rules."""
    best = {}
    for r in library.list_rules():
        if r["status"] == "retired":
            continue
        s = ("robust" if r["robust"] else "validated") if r["status"] == "ready" else "quarantined"
        tid = current_id(r["technique"])
        if RANK[s] > RANK.get(best.get(tid), -1):
            best[tid] = s
    testable = testable_techniques()
    cov = {}
    for tid in attack_techniques():
        cov[tid] = best.get(tid) or ("testable" if tid in testable else "none")
    for tid, s in best.items():  # a rule for an id missing from the lookup still counts
        cov.setdefault(tid, s)
    return cov


def counts(cov):
    c = Counter(cov.values())
    out = {k: c.get(k, 0) for k in RANK}
    out["total"] = len(cov)
    out["covered"] = out["robust"] + out["validated"]
    return out


def by_tactic(cov):
    lookup = attack_techniques()
    rows = {}
    for tid, s in cov.items():
        for tac in lookup.get(tid, {}).get("tactics", ["Unknown"]):
            r = rows.setdefault(tac, Counter())
            r["total"] += 1
            r["covered"] += s in ("robust", "validated")
    return {t: dict(c) for t, c in sorted(rows.items())}


class History:
    def __init__(self, path=None):
        self.path = path or DEFAULT_DB
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        self.con = sqlite3.connect(self.path)
        self.con.row_factory = sqlite3.Row
        self.con.executescript(SCHEMA)

    def close(self):
        self.con.close()

    def snapshot(self, cov, note=""):
        taken = datetime.datetime.now().isoformat(timespec="seconds")
        cur = self.con.execute("INSERT INTO snapshots (taken_at, note, counts) VALUES (?,?,?)",
                               (taken, note, json.dumps(counts(cov))))
        self.con.executemany("INSERT INTO snapshot_items VALUES (?,?,?)",
                             [(cur.lastrowid, t, s) for t, s in cov.items()])
        self.con.commit()
        return cur.lastrowid

    def list(self):
        return [{"id": r["id"], "taken_at": r["taken_at"], "note": r["note"], **json.loads(r["counts"])}
                for r in self.con.execute("SELECT * FROM snapshots ORDER BY id")]

    def items(self, snapshot_id):
        return {r["technique"]: r["status"] for r in
                self.con.execute("SELECT technique, status FROM snapshot_items WHERE snapshot_id=?", (snapshot_id,))}


def compare(old, new, library=None):
    """Changes between two coverage dicts. Returns (regressions, improvements)."""
    names = attack_techniques()
    regs, imps = [], []
    for tid in sorted(set(old) | set(new)):
        a, b = old.get(tid, "none"), new.get(tid, "none")
        if a == b:
            continue
        row = {"technique": tid, "name": names.get(tid, {}).get("name", ""), "from": a, "to": b}
        if RANK[b] < RANK[a]:
            row["reason"] = _reason(library, tid)
            regs.append(row)
        else:
            imps.append(row)
    return regs, imps


def _reason(library, tid):
    if library is None:
        return ""
    last = None
    old_ids = [t for t, new in ALIASES.items() if new == tid] + [tid]
    rules = [r for t in old_ids for r in library.list_rules(technique=t)]
    for r in rules:
        for h in library.history(r["id"]):
            if last is None or (h["at"], h["id"]) > (last["at"], last["id"]):
                last = dict(h, version=r["version"])
    if not last:
        return "no rule left in the library"
    return f"rule v{last['version']}: {last['action']} ({last.get('from_status') or '-'} -> {last['to_status']})" + (
        f", {last['note']}" if last.get("note") else "")


def take_snapshot(library, history, note=""):
    """Snapshot now and compare with the previous snapshot. Returns a dict for the API and CLI."""
    prev = history.list()
    cov = current_coverage(library)
    sid = history.snapshot(cov, note)
    regs, imps = compare(history.items(prev[-1]["id"]), cov, library) if prev else ([], [])
    return {"snapshot_id": sid, "counts": counts(cov), "regressions": regs, "improvements": imps,
            "previous_id": prev[-1]["id"] if prev else None}


def main(argv=None):
    from library.rule_library import RuleLibrary
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=("snapshot", "report"))
    ap.add_argument("--note", default="")
    ap.add_argument("--library")
    ap.add_argument("--history")
    args = ap.parse_args(argv)
    lib, hist = RuleLibrary(args.library), History(args.history)
    try:
        if args.action == "snapshot":
            res = take_snapshot(lib, hist, args.note)
            print(f"Snapshot {res['snapshot_id']}: {res['counts']}")
            for r in res["regressions"]:
                print(f"REGRESSION {r['technique']} {r['name']}: {r['from']} -> {r['to']} ({r['reason']})")
            print(f"{len(res['improvements'])} improvement(s), {len(res['regressions'])} regression(s)")
            return res
        c = counts(current_coverage(lib))
        print(f"Now: {c}")
        for s in hist.list():
            print(f"#{s['id']} {s['taken_at']} covered {s['covered']} (robust {s['robust']}) of {s['total']}  {s['note']}")
        return c
    finally:
        lib.close()
        hist.close()


if __name__ == "__main__":
    main()
