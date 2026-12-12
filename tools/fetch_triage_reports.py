"""Download TEXT sandbox reports (never samples) for the four infostealer families from Triage.

RQ3 needs behaviour traces for LummaC2, Vidar, StealC and RedLine. No public text dataset has
them, so this script pulls public analyses from the Triage sandbox (tria.ge) with a research
API key. Only three kinds of text report are fetched per sample:
  - /v1/samples/<id>/overview.json          family labels, tags, signatures summary
  - /v0/samples/<id>/<task>/report_triage.json  behavioural report (processes, signatures, network)
  - /v0/samples/<id>/<task>/logs/onemon.json    kernel monitor events (process, file, registry), JSONL
Every request passes through allowed_path(); anything else (the sample file, archives, memory
dumps, dropped files, PCAPs) is refused before a request is made.

Output (not in git): data/external/triage/<family>/<sample_id>/{overview.json,
<task>.report.json.gz, <task>.onemon.jsonl.gz} and data/external/triage/manifest.jsonl.

Usage:
  $env:TRIAGE_API_KEY = "<key from tria.ge account settings>"
  python tools/fetch_triage_reports.py --per-family 300
  python tools/fetch_triage_reports.py --search-only      # count matches, download nothing
"""
import argparse
import datetime
import gzip
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
OUT = REPO / "data" / "external" / "triage"
API = "https://tria.ge/api"
# Triage family names for the four families in the proposal.
FAMILIES = {"lummac2": "lumma", "vidar": "vidar", "stealc": "stealc", "redline": "redline"}

_ALLOWED = [
    re.compile(r"^/v0/search\?query=[^&]+&limit=\d+(&offset=[A-Za-z0-9_=+/-]+)?$"),
    re.compile(r"^/v1/samples/[0-9]{6}-[a-z0-9]{10}/overview\.json$"),
    re.compile(r"^/v0/samples/[0-9]{6}-[a-z0-9]{10}/behavioral\d+/report_triage\.json$"),
    re.compile(r"^/v0/samples/[0-9]{6}-[a-z0-9]{10}/behavioral\d+/logs/onemon\.json$"),
]


def allowed_path(path):
    """True only for the text endpoints listed above."""
    return any(p.match(path) for p in _ALLOWED)


class Client:
    def __init__(self, token, opener=None, pause=1.0):
        self.token, self.pause = token, pause
        self.opener = opener or (lambda req: urllib.request.urlopen(req, timeout=120).read())

    def get(self, path):
        if not allowed_path(path):
            raise PermissionError(f"refused non-text endpoint: {path}")
        req = urllib.request.Request(API + path, headers={
            "Authorization": f"Bearer {self.token}", "User-Agent": "atidep-text-reports"})
        for attempt in range(4):
            try:
                data = self.opener(req)
                time.sleep(self.pause)
                return data
            except urllib.error.HTTPError as e:
                if e.code == 429 and attempt < 3:
                    time.sleep(30 * (attempt + 1))
                    continue
                raise

    def search(self, query, limit):
        out, offset = [], None
        while len(out) < limit:
            path = f"/v0/search?query={urllib.parse.quote(query)}&limit={min(200, limit - len(out))}"
            if offset:
                path += f"&offset={urllib.parse.quote(str(offset), safe='')}"
            page = json.loads(self.get(path))
            out += page.get("data") or []
            offset = page.get("next")
            if not offset or not page.get("data"):
                break
        return out[:limit]


def behavioural_tasks(overview):
    """Windows behavioural task names (e.g. behavioral1) from an overview report."""
    names = []
    for t in overview.get("tasks", []):
        name = t.get("name") or t.get("id") or ""
        plat = (t.get("platform") or t.get("os") or "").lower()
        if name.startswith("behavioral") and "windows" in plat:
            names.append(name)
    return names


def families_of(overview):
    """Lower-case family labels Triage gives the sample."""
    fam = {f.lower() for f in overview.get("analysis", {}).get("family", []) or []}
    for t in overview.get("tasks", []):
        fam.update(f.lower() for f in t.get("family", []) or [])
    return sorted(fam)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def fetch_sample(client, family, sample, out=OUT):
    sid = sample["id"]
    folder = out / family / sid
    if (folder / "done").exists():
        return None
    folder.mkdir(parents=True, exist_ok=True)
    raw = client.get(f"/v1/samples/{sid}/overview.json")
    (folder / "overview.json").write_bytes(raw)
    ov = json.loads(raw)
    rec = {"id": sid, "family": family, "triage_families": families_of(ov),
           "submitted": sample.get("submitted") or ov.get("sample", {}).get("submitted"),
           "sha256": ov.get("sample", {}).get("sha256"), "tasks": {}}
    for task in behavioural_tasks(ov):
        files = {}
        for kind, path, name in (("report", f"/v0/samples/{sid}/{task}/report_triage.json", f"{task}.report.json.gz"),
                                 ("onemon", f"/v0/samples/{sid}/{task}/logs/onemon.json", f"{task}.onemon.jsonl.gz")):
            try:
                data = client.get(path)
            except urllib.error.HTTPError as e:
                files[kind] = f"http {e.code}"
                continue
            (folder / name).write_bytes(gzip.compress(data))
            files[kind] = sha(data)
        rec["tasks"][task] = files
    (folder / "done").write_text("ok", encoding="utf-8")
    return rec


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-family", type=int, default=300)
    ap.add_argument("--search-only", action="store_true")
    a = ap.parse_args(argv)
    token = os.environ.get("TRIAGE_API_KEY")
    if not token:
        print("Set TRIAGE_API_KEY first (tria.ge > account > API key).")
        return 2
    client = Client(token)
    OUT.mkdir(parents=True, exist_ok=True)
    for name, fam in FAMILIES.items():
        hits = client.search(f"family:{fam}", a.per_family)
        print(f"{name}: {len(hits)} public samples found (asked for {a.per_family})")
        if a.search_only:
            continue
        with open(OUT / "manifest.jsonl", "a", encoding="utf-8") as man:
            for i, s in enumerate(hits):
                try:
                    rec = fetch_sample(client, name, s)
                except (urllib.error.URLError, json.JSONDecodeError) as e:
                    print(f"  {s.get('id')}: {e}")
                    continue
                if rec:
                    rec["fetched"] = datetime.date.today().isoformat()
                    man.write(json.dumps(rec) + "\n")
                    man.flush()
                if (i + 1) % 25 == 0:
                    print(f"  {i + 1}/{len(hits)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
