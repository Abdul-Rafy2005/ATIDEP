"""Fetch the public data for the RQ4 prioritisation test (see data/rq4/PLAN.md).

Downloads (all public, no login):
  1. MITRE ATT&CK Enterprise STIX bundle (current master) -> data/external/attack/enterprise-attack.json
     (55 MB, ignored by git). From it, writes data/rq4/attack_ids.json: every technique ID that
     appears in the bundle mapped to its current ID (following MITRE's revoked-by links), plus the
     list of active Enterprise techniques with name and parent.
  2. CTID Mappings Explorer: CISA KEV mapped to ATT&CK (ATT&CK 15.1, KEV 2025-02-13)
     -> data/rq4/kev_attack_mappings.json
  3. CVSS base score of every CVE in that mapping, from the CVE Program's public records
     (github.com/CVEProject/cvelistV5): CVSS v3.x from the CNA, else from CISA's ADP
     (Vulnrichment) container, else v2 -> data/rq4/kev_cvss.csv (cve, version, score, source)
Writes data/rq4/SOURCES.txt with URLs, dates and SHA-256.

Usage: python tools/fetch_rq4_data.py
"""
import csv
import datetime
import hashlib
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
OUT = REPO / "data" / "rq4"
ATTACK_DIR = REPO / "data" / "external" / "attack"
ATTACK_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
              "enterprise-attack/enterprise-attack.json")
KEV_URL = ("https://ctid.mitre.org/mappings/data/kev/attack-15.1/kev-02.13.2025/enterprise/"
           "kev-02.13.2025_attack-15.1-enterprise_json.json")
CVE_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{group}xxx/{cve}.json"


def get(url, timeout=120):
    req = urllib.request.Request(url, headers={"User-Agent": "atidep-rq4-fetch"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def attack_ids(bundle):
    """{'map': {any id: current id}, 'status': {...}, 'active': {id: {name, parent}}, 'version': str}."""
    objs = bundle["objects"]
    patterns = {o["id"]: o for o in objs if o["type"] == "attack-pattern"}
    revoked_by = {r["source_ref"]: r["target_ref"] for r in objs
                  if r["type"] == "relationship" and r.get("relationship_type") == "revoked-by"}

    def ext_id(o):
        return next((r["external_id"] for r in o.get("external_references", [])
                     if r.get("source_name") == "mitre-attack"), None)

    mapping, status, active = {}, {}, {}
    for o in patterns.values():
        tid = ext_id(o)
        if not tid:
            continue
        cur, hops = o, 0
        while cur.get("revoked") and cur["id"] in revoked_by and hops < 10:
            cur, hops = patterns[revoked_by[cur["id"]]], hops + 1
        if cur.get("revoked"):
            status[tid] = "revoked_without_link"
        elif cur.get("x_mitre_deprecated"):
            status[tid] = "deprecated"
        else:
            status[tid] = "active" if hops == 0 else "revoked"
            mapping[tid] = ext_id(cur)
        if (not o.get("revoked") and not o.get("x_mitre_deprecated")
                and "enterprise-attack" in o.get("x_mitre_domains", [])):
            active[tid] = {"name": o["name"], "parent": tid.split(".")[0]}
    version = next((c.get("x_mitre_version") for c in objs if c["type"] == "x-mitre-collection"), None)
    return {"attack_version": version, "map": dict(sorted(mapping.items())),
            "status": dict(sorted(status.items())), "active": dict(sorted(active.items()))}


def cvss(record):
    """(version, score, source) from a CVE JSON 5 record, or (None, None, None)."""
    cont = record.get("containers", {})
    places = [("cna", cont.get("cna", {}))] + [("adp:" + a.get("providerMetadata", {}).get("shortName", "?"), a)
                                               for a in cont.get("adp", [])]
    for keys in (("cvssV3_1", "cvssV3_0"), ("cvssV2_0",)):
        for src, c in places:
            for m in c.get("metrics", []) or []:
                for k in keys:
                    if k in m and "baseScore" in m[k]:
                        return k.replace("cvssV", "").replace("_", "."), float(m[k]["baseScore"]), src
    return None, None, None


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    ATTACK_DIR.mkdir(parents=True, exist_ok=True)
    today = datetime.date.today().isoformat()
    sources = [f"Fetched {today} by tools/fetch_rq4_data.py"]

    print("ATT&CK STIX bundle...")
    raw = get(ATTACK_URL, timeout=600)
    (ATTACK_DIR / "enterprise-attack.json").write_bytes(raw)
    ids = attack_ids(json.loads(raw))
    (OUT / "attack_ids.json").write_text(json.dumps(ids, indent=1), encoding="utf-8")
    sources.append(f"{ATTACK_URL} (ATT&CK {ids['attack_version']}) sha256 {sha(raw)}")

    print("KEV to ATT&CK mappings...")
    raw = get(KEV_URL)
    (OUT / "kev_attack_mappings.json").write_bytes(raw)
    sources.append(f"{KEV_URL} sha256 {sha(raw)}")
    cves = sorted({m["capability_id"] for m in json.loads(raw)["mapping_objects"]})

    print(f"CVSS for {len(cves)} CVEs...")
    rows, missing = [], []
    for i, cve in enumerate(cves):
        _, year, num = cve.split("-")
        url = CVE_URL.format(year=year, group=int(num) // 1000, cve=cve)
        try:
            v, s, src = cvss(json.loads(get(url, timeout=60)))
        except urllib.error.HTTPError as e:
            v, s, src = None, None, f"http {e.code}"
        rows.append({"cve": cve, "version": v or "", "score": "" if s is None else s, "source": src or "none"})
        if s is None:
            missing.append(cve)
        if (i + 1) % 50 == 0:
            print(f"  {i + 1}/{len(cves)}")
        time.sleep(0.05)
    with open(OUT / "kev_cvss.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["cve", "version", "score", "source"])
        w.writeheader()
        w.writerows(rows)
    sources.append(f"{CVE_URL} ({len(cves)} records, {len(missing)} without CVSS: {' '.join(missing) or '-'})")
    sources.append(f"kev_cvss.csv sha256 {sha((OUT / 'kev_cvss.csv').read_bytes())}")
    sources.append(f"attack_ids.json sha256 {sha((OUT / 'attack_ids.json').read_bytes())}")
    (OUT / "SOURCES.txt").write_text("\n".join(sources) + "\n", encoding="utf-8")
    print("\n".join(sources))
    return 0


if __name__ == "__main__":
    sys.exit(main())
