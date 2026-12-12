"""Download the Avast-CTU Public CAPE Dataset, reduced reports (566 MB, MIT licence).

Source: https://github.com/avast/avast-ctu-cape-dataset (paper: arXiv 2209.03188).
CAPEv2 JSON reports of 48,976 real malware runs with family labels. Text only: the
executed files are not part of the dataset. Approved by the user on 2026-12-12.

Writes data/external/avast_cape/ (ignored by git): the archive as downloaded and
DOWNLOAD_INFO.txt with its SHA-256. Unpack it with tools/unpack_avast_cape.py.

Usage: python tools/download_avast_cape.py
"""
import datetime
import hashlib
import sys
import urllib.request
from pathlib import Path

FILE_ID = "1xujiSqV0sUv4GinS2xq8XFRpZLvvs1um"
URL = f"https://drive.usercontent.google.com/download?id={FILE_ID}&export=download&confirm=t"
OUT = Path(__file__).resolve().parent.parent / "data" / "external" / "avast_cape"


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(URL, headers={"User-Agent": "python-urllib"})
    h = hashlib.sha256()
    with urllib.request.urlopen(req, timeout=300) as r:
        ctype = r.headers.get("Content-Type", "")
        name = "reduced_reports"
        disp = r.headers.get("Content-Disposition", "")
        if "filename=" in disp:
            name = disp.split("filename=")[-1].strip('"; ')
        if "text/html" in ctype:
            print("Google Drive returned a web page instead of the file; download it by hand from the README link.")
            return 1
        path = OUT / name
        done = 0
        with open(path, "wb") as f:
            while True:
                chunk = r.read(1 << 20)
                if not chunk:
                    break
                f.write(chunk)
                h.update(chunk)
                done += len(chunk)
                if done % (50 << 20) < (1 << 20):
                    print(f"{done >> 20} MB", flush=True)
    info = [f"source: {URL}", "dataset: Avast-CTU Public CAPE Dataset, reduced reports (MIT)",
            f"file: {path.name}", f"bytes: {done}", f"sha256: {h.hexdigest()}",
            f"downloaded: {datetime.datetime.now().isoformat(timespec='seconds')}"]
    (OUT / "DOWNLOAD_INFO.txt").write_text("\n".join(info) + "\n", encoding="utf-8")
    print("\n".join(info))
    return 0


if __name__ == "__main__":
    sys.exit(main())
