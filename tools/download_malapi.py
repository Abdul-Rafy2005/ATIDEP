"""Download the public Mal-API-2019 dataset (text only, no malware files).

Source: https://github.com/ocatak/malware_api_class (MIT licence), pinned to one commit.
The dataset holds 7107 API-call sequences recorded by Cuckoo Sandbox, each labelled
with one of 8 malware families. It contains API names only: no binaries, no hashes
that could be used to fetch samples.

Writes data/external/mal_api_2019/ (ignored by git):
  all_analysis_data.txt  one line per sample, API names separated by spaces
  labels.csv             one family label per line, same order
  DOWNLOAD_INFO.txt      source, commit, date and SHA-256 of each file

Usage: python tools/download_malapi.py
"""
import datetime
import hashlib
import io
import sys
import urllib.request
import zipfile
from pathlib import Path

COMMIT = "446f0c7643e93bda26599524d3cb796d9294cd91"
BASE = f"https://raw.githubusercontent.com/ocatak/malware_api_class/{COMMIT}/"
OUT = Path(__file__).resolve().parent.parent / "data" / "external" / "mal_api_2019"


def fetch(name):
    with urllib.request.urlopen(BASE + name, timeout=120) as r:
        return r.read()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    info = [f"source: {BASE}", f"commit: {COMMIT}",
            f"downloaded: {datetime.datetime.now().isoformat(timespec='seconds')}"]
    labels = fetch("labels.csv")
    (OUT / "labels.csv").write_bytes(labels)
    info.append(f"labels.csv sha256 {sha(labels)}")
    raw = fetch("mal-api-2019.zip")
    info.append(f"mal-api-2019.zip sha256 {sha(raw)}")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names = z.namelist()
        txt = [n for n in names if n.endswith(".txt")]
        if len(txt) != 1:
            print(f"Unexpected zip contents: {names}")
            return 1
        data = z.read(txt[0])
    # Only plain text is kept; nothing in the zip is executed.
    (OUT / "all_analysis_data.txt").write_bytes(data)
    info.append(f"all_analysis_data.txt sha256 {sha(data)}")
    (OUT / "DOWNLOAD_INFO.txt").write_text("\n".join(info) + "\n", encoding="utf-8")
    n_lines = data.count(b"\n") + (0 if data.endswith(b"\n") else 1)
    n_labels = len([x for x in labels.splitlines() if x.strip()])
    print(f"samples: {n_lines}, labels: {n_labels}")
    print("\n".join(info))
    return 0


if __name__ == "__main__":
    sys.exit(main())
