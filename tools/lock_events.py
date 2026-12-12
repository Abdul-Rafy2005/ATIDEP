"""Lock event set E1 and the files that score it, by SHA-256, in EVENTS_LOCK.md.

  python tools/lock_events.py           write EVENTS_LOCK.md (only before the first model run on E1)
  python tools/lock_events.py --verify  check every file (exit 1 on any difference)

Same hashing as tools/lock_set4.py (CRLF turned into LF first).
"""
import argparse
import glob
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lock_set4 import REPO, read_lock, sha  # noqa: E402

LOCK = os.path.join(REPO, "EVENTS_LOCK.md")
FILES = [
    "generator/techniques_events.py",
    "validator/gate_events.py",
    "validator/event_match.py",
    "llm/prompts/registry_v2.py",
    "llm/prompts/file_v1.py",
]


def files_to_lock():
    rules = sorted(glob.glob(os.path.join(REPO, "data", "sigmahq_rules_events", "*.yml")))
    return FILES + [os.path.relpath(r, REPO).replace("\\", "/") for r in rules]


def verify(path=LOCK):
    if not os.path.exists(path):
        return ["EVENTS_LOCK.md is missing"]
    locked = read_lock(path)
    problems = [f"{rel}: changed" for rel, h in locked.items()
                if not os.path.exists(os.path.join(REPO, rel)) or sha(rel) != h]
    problems += [f"{rel}: not in the lock" for rel in files_to_lock() if rel not in locked]
    return problems


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify", action="store_true")
    a = ap.parse_args(argv)
    if a.verify:
        problems = verify()
        for p in problems:
            print("WARN", p)
        print("Event set E1 lock: " + ("all files unchanged" if not problems else f"{len(problems)} problem(s)"))
        return 1 if problems else 0
    rows = [(rel, sha(rel)) for rel in files_to_lock()]
    with open(LOCK, "w", encoding="utf-8") as out:
        out.write("# Event Set E1 Lock\n\nRegistry and file test events, their SigmaHQ reference rules, the prompts "
                  "and the gate code. Hashes are SHA-256 with CRLF turned into LF. Check with "
                  "`python tools/lock_events.py --verify`.\n\n| File | SHA-256 |\n| --- | --- |\n")
        for rel, h in rows:
            out.write(f"| {rel} | {h} |\n")
    print(f"Locked {len(rows)} files into EVENTS_LOCK.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
