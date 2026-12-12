"""Compare installed Python packages with requirements.txt and requirements-ml.txt.

  python tools/check_env.py
Prints one line per package (OK, WRONG VERSION or MISSING) and exits 1 if any is wrong.
Also warns when pysigma-backend-elasticsearch is installed (it needs pySigma 2.x).
"""
import os
import re
import sys
from importlib.metadata import PackageNotFoundError, version

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
FILES = ("requirements.txt", "requirements-ml.txt")


def pins(path):
    out = []
    for line in open(path, encoding="utf-8"):
        m = re.match(r"^\s*([A-Za-z0-9_.\-]+)==([^\s#]+)", line)
        if m:
            out.append((m.group(1), m.group(2)))
    return out


def check(files=FILES, repo=REPO):
    rows = []
    for name in files:
        for pkg, want in pins(os.path.join(repo, name)):
            try:
                have = version(pkg)
            except PackageNotFoundError:
                have = None
            status = "MISSING" if have is None else ("OK" if have == want else "WRONG VERSION")
            rows.append((name, pkg, want, have, status))
    return rows


def main():
    rows = check()
    for name, pkg, want, have, status in rows:
        print(f"{status:14} {pkg:38} want {want:14} have {have or '-'}   ({name})")
    try:
        version("pysigma-backend-elasticsearch")
        print("WARN pysigma-backend-elasticsearch is installed; it needs pySigma 2.x. Remove it if pySigma breaks.")
    except PackageNotFoundError:
        pass
    bad = [r for r in rows if r[4] != "OK"]
    print(f"{len(rows) - len(bad)} of {len(rows)} packages match")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
