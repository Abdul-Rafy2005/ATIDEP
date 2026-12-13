"""
Download benign Windows event logs from NextronSystems/evtx-baseline (Apache 2.0).

The logs come from clean Windows VMs with Sysmon (process creation with command line) where
people installed common software and did basic user work. We use them to count how often
detection rules fire on benign activity.

Files (release v0.8.5, sizes checked 2026-12-13):
  win10-client.tgz        70,844,052 bytes
  win11-client-2023.tgz  169,460,461 bytes

Saved to data/external/evtx_baseline/ (git-ignored). Each archive is unpacked into a folder of
the same name with tarfile's "data" filter, so no path can land outside that folder.
The SHA-256 of each archive is written to data/external/evtx_baseline/SHA256.txt.

Usage: python tools/download_evtx_baseline.py
"""
import hashlib
import sys
import tarfile
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
OUT = REPO / "data" / "external" / "evtx_baseline"
RELEASE = "v0.8.5"
BASE = f"https://github.com/NextronSystems/evtx-baseline/releases/download/{RELEASE}/"
FILES = {"win10-client.tgz": 70844052, "win11-client-2023.tgz": 169460461}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def fetch(name, size, log=print):
    dest = OUT / name
    if dest.exists() and dest.stat().st_size == size:
        log(f"{name}: already here")
        return dest
    part = dest.with_suffix(dest.suffix + ".part")
    req = urllib.request.Request(BASE + name, headers={"User-Agent": "atidep-research-download"})
    with urllib.request.urlopen(req, timeout=60) as r, open(part, "wb") as fh:
        got = 0
        for block in iter(lambda: r.read(1 << 20), b""):
            fh.write(block)
            got += len(block)
    if got != size:
        raise RuntimeError(f"{name}: got {got} bytes, expected {size}")
    part.replace(dest)
    log(f"{name}: {got} bytes")
    return dest


def unpack(archive, log=print):
    target = OUT / archive.name[: -len(".tgz")]
    if target.exists():
        log(f"{archive.name}: already unpacked")
        return target
    target.mkdir(parents=True)
    with tarfile.open(archive, "r:gz") as tf:
        tf.extractall(target, filter="data")
    log(f"{archive.name}: unpacked to {target.relative_to(REPO)}")
    return target


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    lines = [f"# NextronSystems/evtx-baseline release {RELEASE}"]
    for name, size in FILES.items():
        path = fetch(name, size)
        lines.append(f"{sha256(path)}  {name}")
        unpack(path)
    (OUT / "SHA256.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
