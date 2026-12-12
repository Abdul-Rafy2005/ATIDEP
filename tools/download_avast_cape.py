"""Download, check and unpack the Avast-CTU Public CAPE Dataset, reduced reports (566 MB, MIT licence).

Source: https://github.com/avast/avast-ctu-cape-dataset (paper: arXiv 2209.03188).
CAPEv2 JSON reports of 48,976 real malware runs with family labels. Text only: the
executed files are not part of the dataset. Approved by the user on 2026-12-12.

Steps (each is skipped when its result is already there):
  1. download the archive to data/external/avast_cape/ (ignored by git). Uses curl
     when it is on PATH (resumes a broken download, about 5 times faster than
     Python's urllib on Google Drive in our test), else urllib.
  2. check its SHA-256 against the value recorded on 2026-12-12 (a different file stops here)
  3. unpack public_labels.csv, public_small_reports.zip and ReadMe.md next to it
  4. write DOWNLOAD_INFO.txt
ml/cape_family.py builds tokens_v1.jsonl.gz from the unpacked files on its first run.

Usage: python tools/download_avast_cape.py [--check]   (--check: only verify what is on disk)
"""
import argparse
import datetime
import hashlib
import shutil
import subprocess
import sys
import urllib.request
import zipfile
from pathlib import Path

FILE_ID = "1xujiSqV0sUv4GinS2xq8XFRpZLvvs1um"
URL = f"https://drive.usercontent.google.com/download?id={FILE_ID}&export=download&confirm=t"
OUT = Path(__file__).resolve().parent.parent / "data" / "external" / "avast_cape"
ARCHIVE = "Public_Avast_CTU_CAPEv2_Dataset_Small.zip"
# SHA-256 of the files as downloaded and unpacked on 2026-12-12.
SHA256 = {
    ARCHIVE: "1ea1706019547d0fa2a268ce783725d6090bb3acf992726d08f4637c46531433",
    "public_labels.csv": "e4be954df724aa05d2df7b0d38fbb5e6c33f5bfa289274105ab14fd224375b1e",
    "public_small_reports.zip": "41ba9993f37ccb85aeea791b29d7e6a290c089c5878464022488c228eb0cfc47",
}
ARCHIVE_BYTES = 592_988_050
UNPACK = ["public_labels.csv", "public_small_reports.zip", "ReadMe.md"]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def download(path, log=print):
    if shutil.which("curl"):
        log("Downloading with curl (resumes if a part is already there)...")
        r = subprocess.run(["curl", "-L", "-C", "-", "--fail", "-o", str(path), URL])
        if r.returncode not in (0, 33):  # 33: server refused a range; the file may already be whole
            raise RuntimeError(f"curl failed with exit code {r.returncode}")
        return
    log("curl not found; downloading with Python (slower, no resume)...")
    req = urllib.request.Request(URL, headers={"User-Agent": "python-urllib"})
    with urllib.request.urlopen(req, timeout=300) as r, open(path, "wb") as f:
        if "text/html" in r.headers.get("Content-Type", ""):
            raise RuntimeError("Google Drive returned a web page instead of the file; "
                               "download it by hand from the dataset README link")
        done = 0
        for chunk in iter(lambda: r.read(1 << 20), b""):
            f.write(chunk)
            done += len(chunk)
            if done % (50 << 20) < (1 << 20):
                log(f"{done >> 20} MB")


def check(log=print):
    """Return a list of problems with the files on disk (empty = all fine)."""
    problems = []
    for name, want in SHA256.items():
        p = OUT / name
        if not p.exists():
            problems.append(f"{name}: missing")
        elif sha256(p) != want:
            problems.append(f"{name}: SHA-256 differs from the 2026-12-12 download")
    for p in problems:
        log("WARN " + p)
    return problems


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    if a.check:
        problems = check()
        print("Avast-CTU dataset: " + ("all files match" if not problems else f"{len(problems)} problem(s)"))
        return 1 if problems else 0
    OUT.mkdir(parents=True, exist_ok=True)
    arc = OUT / ARCHIVE
    if not (arc.exists() and arc.stat().st_size == ARCHIVE_BYTES):
        download(arc)
    got = sha256(arc)
    if got != SHA256[ARCHIVE]:
        print(f"SHA-256 of {ARCHIVE} is {got}, expected {SHA256[ARCHIVE]}. Not unpacking. "
              "Delete the file and run again, or check whether the dataset was changed upstream.")
        return 1
    with zipfile.ZipFile(arc) as z:
        for name in UNPACK:
            target = OUT / name
            if target.exists() and (name not in SHA256 or sha256(target) == SHA256[name]):
                continue
            print(f"Unpacking {name}...")
            with z.open(name) as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
    problems = check()
    info = [f"source: {URL}", "dataset: Avast-CTU Public CAPE Dataset, reduced reports (MIT)",
            f"file: {ARCHIVE}", f"bytes: {arc.stat().st_size}"]
    info += [f"sha256 {n}: {h}" for n, h in SHA256.items()]
    info += [f"checked: {datetime.datetime.now().isoformat(timespec='seconds')}",
             "status: " + ("all files match" if not problems else "; ".join(problems))]
    (OUT / "DOWNLOAD_INFO.txt").write_text("\n".join(info) + "\n", encoding="utf-8")
    print("\n".join(info))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
