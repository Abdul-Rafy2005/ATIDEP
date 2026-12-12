"""
Rule library (FYP-II, proposal Module 7): every Sigma rule with its version
history, gate result and status, stored in SQLite.

Statuses:
  ready        passed gate v2 (validator/gate_v2.py)
  quarantined  any other gate v2 verdict; never offered for export
  retired      taken out of use by a person (kept for history)

Rules:
  - A rule is gated when it is added. Its status comes from the gate.
  - Status can be changed by hand only to 'retired', or back from 'retired'
    to what the gate says. Nobody can mark a failing rule 'ready'.
  - The same rule text for the same technique is stored once.
  - Every status change is written to the history table.

Database path: data/rule_library.db, or the ATIDEP_LIBRARY_DB environment variable.
"""
import difflib
import hashlib
import os
import sqlite3
import sys
from datetime import datetime

import yaml

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for sub in ("validator", "generator", "llm"):
    p = os.path.join(REPO, sub)
    if p not in sys.path:
        sys.path.insert(0, p)

from gate_v2 import score_rule_v2  # noqa: E402
from hard_cases import set_of  # noqa: E402

STATUSES = ("ready", "quarantined", "retired")
GATE_NAME = "gate_v2"

SCHEMA = """
CREATE TABLE IF NOT EXISTS rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    technique TEXT NOT NULL,
    version INTEGER NOT NULL,
    title TEXT,
    rule_text TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    source TEXT NOT NULL,
    model TEXT,
    prompt TEXT,
    origin TEXT,
    created_at TEXT NOT NULL,
    status TEXT NOT NULL,
    gate TEXT NOT NULL,
    verdict TEXT NOT NULL,
    verdict_v1 TEXT,
    evasions_caught INTEGER,
    robust INTEGER,
    gate_error TEXT,
    UNIQUE (technique, sha256),
    UNIQUE (technique, version)
);
CREATE TABLE IF NOT EXISTS history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id INTEGER NOT NULL REFERENCES rules(id),
    at TEXT NOT NULL,
    action TEXT NOT NULL,
    from_status TEXT,
    to_status TEXT,
    note TEXT
);
"""


def default_db_path():
    return os.environ.get("ATIDEP_LIBRARY_DB", os.path.join(REPO, "data", "rule_library.db"))


def _now():
    return datetime.now().isoformat(timespec="seconds")


def _title(rule_text):
    try:
        doc = yaml.safe_load(rule_text)
        if isinstance(doc, dict) and doc.get("title"):
            return str(doc["title"])[:200]
    except yaml.YAMLError:
        pass
    return ""


def _gate_status(verdict):
    return "ready" if verdict == "PASS" else "quarantined"


class RuleLibrary:
    def __init__(self, path=None):
        self.path = path or default_db_path()
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        self.con = sqlite3.connect(self.path, check_same_thread=False)
        self.con.row_factory = sqlite3.Row
        self.con.executescript(SCHEMA)

    def close(self):
        self.con.close()

    # ---- writing -------------------------------------------------------
    def add_rule(self, technique, rule_text, source="manual", model=None, prompt=None, origin=None, note=None):
        """Gate and store a rule. Returns (rule dict, created: bool).

        Raises ValueError for an empty rule or a technique gate v2 does not cover.
        """
        technique = (technique or "").strip()
        if not rule_text or not rule_text.strip():
            raise ValueError("rule text is empty")
        set_id = set_of(technique)
        if set_id is None:
            raise ValueError(f"technique {technique!r} is not in Sets 1 to 3, gate v2 cannot test it")
        digest = hashlib.sha256(rule_text.strip().encode("utf-8")).hexdigest()
        old = self.con.execute("SELECT * FROM rules WHERE technique=? AND sha256=?", (technique, digest)).fetchone()
        if old:
            return dict(old), False

        g = score_rule_v2(set_id, technique, rule_text)
        status = _gate_status(g["verdict_v2"])
        version = 1 + (self.con.execute("SELECT COALESCE(MAX(version),0) FROM rules WHERE technique=?",
                                        (technique,)).fetchone()[0])
        cur = self.con.execute(
            "INSERT INTO rules (technique, version, title, rule_text, sha256, source, model, prompt, origin,"
            " created_at, status, gate, verdict, verdict_v1, evasions_caught, robust, gate_error)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (technique, version, _title(rule_text), rule_text, digest, source, model, prompt, origin, _now(),
             status, GATE_NAME, g["verdict_v2"], g["verdict_v1"], g["evasions_caught"], int(g["robust"]),
             g["error"]))
        self._log(cur.lastrowid, "added", None, status, note or f"gate v2 verdict {g['verdict_v2']}")
        self.con.commit()
        return self.get(cur.lastrowid), True

    def set_status(self, rule_id, status, note=None):
        """Retire a rule, or bring a retired rule back to its gate status."""
        if status not in STATUSES:
            raise ValueError(f"unknown status {status!r}")
        r = self.get(rule_id)
        if r is None:
            raise KeyError(rule_id)
        gate_status = _gate_status(r["verdict"])
        if status != "retired" and status != gate_status:
            raise ValueError(f"rule {rule_id} has gate verdict {r['verdict']}, so its status can only be "
                             f"{gate_status!r} or 'retired'")
        if status == r["status"]:
            return r
        self.con.execute("UPDATE rules SET status=? WHERE id=?", (status, rule_id))
        self._log(rule_id, "status", r["status"], status, note)
        self.con.commit()
        return self.get(rule_id)

    def regate(self):
        """Score every stored rule again (for example after the gate changes). Returns changed rule ids."""
        changed = []
        for r in self.con.execute("SELECT * FROM rules").fetchall():
            g = score_rule_v2(set_of(r["technique"]), r["technique"], r["rule_text"])
            if g["verdict_v2"] == r["verdict"] and g["evasions_caught"] == r["evasions_caught"]:
                continue
            new_status = r["status"] if r["status"] == "retired" else _gate_status(g["verdict_v2"])
            self.con.execute("UPDATE rules SET verdict=?, verdict_v1=?, evasions_caught=?, robust=?, gate_error=?,"
                             " status=? WHERE id=?",
                             (g["verdict_v2"], g["verdict_v1"], g["evasions_caught"], int(g["robust"]),
                              g["error"], new_status, r["id"]))
            self._log(r["id"], "regate", r["status"], new_status, f"verdict {r['verdict']} -> {g['verdict_v2']}")
            changed.append(r["id"])
        self.con.commit()
        return changed

    def _log(self, rule_id, action, from_status, to_status, note):
        self.con.execute("INSERT INTO history (rule_id, at, action, from_status, to_status, note)"
                         " VALUES (?,?,?,?,?,?)", (rule_id, _now(), action, from_status, to_status, note))

    # ---- reading -------------------------------------------------------
    def get(self, rule_id):
        r = self.con.execute("SELECT * FROM rules WHERE id=?", (rule_id,)).fetchone()
        return dict(r) if r else None

    def list_rules(self, technique=None, status=None):
        sql, args = "SELECT * FROM rules WHERE 1=1", []
        if technique:
            sql += " AND technique=?"
            args.append(technique)
        if status:
            sql += " AND status=?"
            args.append(status)
        sql += " ORDER BY technique, version"
        return [dict(r) for r in self.con.execute(sql, args).fetchall()]

    def history(self, rule_id):
        return [dict(r) for r in self.con.execute(
            "SELECT * FROM history WHERE rule_id=? ORDER BY id", (rule_id,)).fetchall()]

    def current(self, technique):
        """The newest ready rule for a technique, preferring robust ones, or None."""
        r = self.con.execute("SELECT * FROM rules WHERE technique=? AND status='ready'"
                             " ORDER BY robust DESC, version DESC LIMIT 1", (technique,)).fetchone()
        return dict(r) if r else None

    def diff(self, technique, version_a, version_b):
        def text(v):
            r = self.con.execute("SELECT rule_text FROM rules WHERE technique=? AND version=?",
                                 (technique, v)).fetchone()
            if r is None:
                raise KeyError(f"{technique} version {v}")
            return r[0].splitlines(keepends=True)
        return "".join(difflib.unified_diff(text(version_a), text(version_b),
                                            f"{technique} v{version_a}", f"{technique} v{version_b}"))

    def summary(self):
        rows = self.con.execute("SELECT status, COUNT(*) FROM rules GROUP BY status").fetchall()
        counts = {s: 0 for s in STATUSES}
        counts.update({r[0]: r[1] for r in rows})
        techs = self.con.execute("SELECT COUNT(DISTINCT technique) FROM rules").fetchone()[0]
        ready = self.con.execute("SELECT COUNT(DISTINCT technique) FROM rules WHERE status='ready'").fetchone()[0]
        robust = self.con.execute("SELECT COUNT(DISTINCT technique) FROM rules WHERE status='ready' AND robust=1"
                                  ).fetchone()[0]
        return {"rules": sum(counts.values()), "by_status": counts, "techniques": techs,
                "techniques_ready": ready, "techniques_robust": robust, "gate": GATE_NAME}
