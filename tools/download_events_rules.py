"""Download the SigmaHQ reference rules for event set E1 (generator/techniques_events.py).

Pinned to the same SigmaHQ commit as Set 4. Writes data/sigmahq_rules_events/<file>.yml
and data/sigmahq_rules_events/SOURCES.txt (path and SHA-256 of each rule).
Usage: python tools/download_events_rules.py
"""
import hashlib
import sys
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "generator"))
from techniques_events import items  # noqa: E402

COMMIT = "97a340da810a1dc0a0f937caf462c912a9923528"
DIRS = {"registry_set": "rules/windows/registry/registry_set/", "file_event": "rules/windows/file/file_event/"}
OUT = REPO / "data" / "sigmahq_rules_events"


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    lines = [f"SigmaHQ commit {COMMIT}"]
    done = set()
    for cat, tid, t in items():
        name = t["reference"]
        if name in done:
            continue
        url = f"https://raw.githubusercontent.com/SigmaHQ/sigma/{COMMIT}/{DIRS[cat]}{name}"
        data = urllib.request.urlopen(url, timeout=60).read()
        (OUT / name).write_bytes(data)
        lines.append(f"{DIRS[cat]}{name} sha256 {hashlib.sha256(data).hexdigest()}")
        done.add(name)
        print(f"{cat:13} {tid:10} {name}")
    (OUT / "SOURCES.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
