"""Download the SigmaHQ reference rules for event set L1 (generator/techniques_linux.py).

Pinned to the same SigmaHQ commit as Set 4 and E1. Writes data/sigmahq_rules_linux/<file>.yml
and data/sigmahq_rules_linux/SOURCES.txt (path and SHA-256 of each rule). Text files only.
Usage: python tools/download_linux_rules.py
"""
import hashlib
import sys
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "generator"))
from techniques_linux import items  # noqa: E402

COMMIT = "97a340da810a1dc0a0f937caf462c912a9923528"
DIR = "rules/linux/process_creation/"
OUT = REPO / "data" / "sigmahq_rules_linux"


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    lines = [f"SigmaHQ commit {COMMIT}"]
    for tid, t in items():
        name = t["reference"]
        url = f"https://raw.githubusercontent.com/SigmaHQ/sigma/{COMMIT}/{DIR}{name}"
        req = urllib.request.Request(url, headers={"User-Agent": "atidep-research"})
        data = urllib.request.urlopen(req, timeout=60).read()
        (OUT / name).write_bytes(data)
        lines.append(f"{DIR}{name} sha256 {hashlib.sha256(data).hexdigest()}")
        print(f"{tid:10} {name}")
    (OUT / "SOURCES.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
