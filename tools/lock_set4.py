"""Lock Set 4 and the files that score it, by SHA-256, in SET4_LOCK.md.

  python tools/lock_set4.py           write SET4_LOCK.md (only before the first Set 4 run)
  python tools/lock_set4.py --verify  check every file against SET4_LOCK.md (exit 1 on any difference)

Hashes are taken after turning CRLF into LF, so a git checkout with other line endings
(the problem seen with FROZEN.md on the laptop) does not change them.
"""
import argparse
import glob
import hashlib
import os
import re
import sys

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
LOCK = os.path.join(REPO, "SET4_LOCK.md")
FILES = [
    "generator/techniques_set4.py",
    "results/techniques_set4.csv",
    "generator/hard_cases.py",
    "validator/gate_v2.py",
    "llm/prompts/v4.py",
]


def files_to_lock():
    rules = sorted(glob.glob(os.path.join(REPO, "data", "sigmahq_rules_set4", "*.yml")))
    return FILES + [os.path.relpath(r, REPO).replace("\\", "/") for r in rules]


def sha(rel):
    data = open(os.path.join(REPO, rel), "rb").read().replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def read_lock(path=LOCK):
    return dict(re.findall(r"^\| (\S+) \| ([0-9a-f]{64}) \|$", open(path, encoding="utf-8").read(), re.M))


def verify(path=LOCK):
    """Return a list of problems; empty means every locked file is unchanged."""
    if not os.path.exists(path):
        return ["SET4_LOCK.md is missing"]
    locked = read_lock(path)
    problems = [f"{rel}: changed" for rel, h in locked.items()
                if not os.path.exists(os.path.join(REPO, rel)) or sha(rel) != h]
    problems += [f"{rel}: not in the lock" for rel in files_to_lock() if rel not in locked]
    return problems


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify", action="store_true")
    args = ap.parse_args(argv)
    if args.verify:
        problems = verify()
        for p in problems:
            print("WARN", p)
        print("Set 4 lock: " + ("all files unchanged" if not problems else f"{len(problems)} problem(s)"))
        return 1 if problems else 0
    rows = [(rel, sha(rel)) for rel in files_to_lock()]
    with open(LOCK, "w", encoding="utf-8") as out:
        out.write("# Set 4 Lock\n\nSet 4 test data, its SigmaHQ reference rules, prompt v4 and the gate v2 code.\n"
                  "Hashes are SHA-256 of the file with CRLF turned into LF. Check with "
                  "`python tools/lock_set4.py --verify`.\n\n| File | SHA-256 |\n| --- | --- |\n")
        for rel, h in rows:
            out.write(f"| {rel} | {h} |\n")
    print(f"Locked {len(rows)} files into SET4_LOCK.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
