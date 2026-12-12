"""
Match one Sigma rule's SQL against one event, for any log type (FYP-II).

Same idea as gate_v2.matches_nocase (an in-memory SQLite table called logs,
text compared without case), with two additions needed for registry and file
rules from SigmaHQ:

  - REGEXP: the pySigma SQLite backend turns '|re' into 'x REGEXP pattern'.
    SQLite has no REGEXP function by default, so FYP-I code could not run
    those rules. Here it is Python re.search, case-sensitive as in the Sigma
    spec unless the pattern itself turns case off ((?i)).
  - Fields the rule uses but our log type does not carry (for example
    'Details' on a file event) are added as empty columns, so the condition on
    them is false instead of a crash. They are reported in missing_fields().

validator/runner.py and validator/gate_v2.py are frozen or locked and are not changed.
"""
import re
import sqlite3

_COL = re.compile(r'no such column: "?([^"\s]+)"?')


def _regexp(pattern, value):
    if value is None:
        return False
    try:
        return re.search(pattern, str(value)) is not None
    except re.error:
        return False


def _connect(fields):
    con = sqlite3.connect(":memory:")
    con.create_function("REGEXP", 2, _regexp, deterministic=True)
    con.execute("CREATE TABLE logs (" + ", ".join(f'"{f}" TEXT COLLATE NOCASE' for f in fields) + ")")
    return con


def run(sql, event, fields):
    """(matched, missing_fields) for one event."""
    fields = list(fields)
    missing = []
    for _ in range(20):
        con = _connect(fields)
        try:
            con.execute("INSERT INTO logs VALUES (" + ",".join("?" * len(fields)) + ")",
                        [event.get(f, "") for f in fields])
            return len(con.execute(sql).fetchall()) > 0, missing
        except sqlite3.OperationalError as e:
            m = _COL.search(str(e))
            if not m or m.group(1) in fields:
                raise
            fields.append(m.group(1))
            missing.append(m.group(1))
        finally:
            con.close()
    raise RuntimeError("too many unknown fields")


def matches(sql, event, fields):
    return run(sql, event, fields)[0]


def missing_fields(sql, fields):
    return run(sql, {}, fields)[1]
