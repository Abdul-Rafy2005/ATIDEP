"""Download the 20 SigmaHQ reference rules for Set 4 from a fixed SigmaHQ commit.

The rules in data/sigmahq_rules_set4/ were downloaded on 2026-12-12, when SigmaHQ master
was at the commit in generator/techniques_set4.SIGMAHQ_COMMIT. This script gets them again
from that commit.
  python tools/download_set4_rules.py           download any missing rule files
  python tools/download_set4_rules.py --check   compare the local files with the commit
Uses only the standard library. Needs internet.
"""
import argparse
import os
import sys
import urllib.request

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(REPO, "generator"))
from techniques_set4 import TECHNIQUES4, SIGMAHQ_COMMIT  # noqa: E402

URL = "https://raw.githubusercontent.com/SigmaHQ/sigma/{commit}/rules/windows/process_creation/{name}"
OUT = os.path.join(REPO, "data", "sigmahq_rules_set4")


def fetch(name):
    req = urllib.request.Request(URL.format(commit=SIGMAHQ_COMMIT, name=name), headers={"User-Agent": "atidep"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read()


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    os.makedirs(OUT, exist_ok=True)
    differ = 0
    for tech, t in TECHNIQUES4.items():
        path = os.path.join(OUT, t["rule_file"])
        if args.check:
            local = open(path, "rb").read().replace(b"\r\n", b"\n")
            same = local == fetch(t["rule_file"]).replace(b"\r\n", b"\n")
            differ += not same
            print(f"{tech:10} {t['rule_file']}: {'same' if same else 'DIFFERENT'}")
        elif not os.path.exists(path):
            open(path, "wb").write(fetch(t["rule_file"]))
            print("downloaded", t["rule_file"])
    if args.check:
        print(f"{len(TECHNIQUES4) - differ} of {len(TECHNIQUES4)} files match SigmaHQ commit {SIGMAHQ_COMMIT[:10]}")
    return 1 if differ else 0


if __name__ == "__main__":
    raise SystemExit(main())
