"""
Build the two extra prioritisation inputs of proposal Module 6 from the ATT&CK STIX bundle:
active campaign data and engineering effort. Writes data/prioritisation_inputs.json (small,
in git), so the backlog works on machines without the 55 MB bundle.

Rubric, fixed on 2026-12-13 before any backlog or RQ4 number was computed with it:

  recent campaigns  ATT&CK campaign objects with last_seen on or after CAMPAIGN_CUTOFF
                    (2024-01-01) that 'use' the technique. Campaigns before that are
                    counted in all_campaigns only.
  effort            from ATT&CK detection strategies -> analytics -> data components:
                    low     an analytic uses a data component our gate already simulates
                            (SIMULATED: process creation, command execution, registry key
                            creation or modification, file creation, network connection)
                    medium  ATT&CK has analytics, but only on data components we do not
                            simulate (a new log type is needed first)
                    high    ATT&CK has no detection strategy for the technique
  revoked ids       old ids (for example T1562.001) map to the id that replaced them
                    (revoked-by), so older lookups still find their data.

This is a rubric, not a measurement: it says how much new work a rule needs in ATIDEP,
not how hard detection is in general.

Usage: python tools/build_prioritisation_inputs.py [--bundle data/external/attack/enterprise-attack.json]
(the bundle is fetched by tools/fetch_rq4_data.py)
"""
import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
BUNDLE = REPO / "data" / "external" / "attack" / "enterprise-attack.json"
OUT = REPO / "data" / "prioritisation_inputs.json"
CAMPAIGN_CUTOFF = "2024-01-01"
SIMULATED = {"DC0032": "process_creation", "DC0064": "process_creation", "DC0056": "registry",
             "DC0063": "registry", "DC0039": "file_event", "DC0082": "network_connection"}


def _ext(o, prefix=""):
    for r in o.get("external_references") or []:
        if r.get("source_name") == "mitre-attack" and str(r.get("external_id", "")).startswith(prefix):
            return r["external_id"]
    return None


def _live(o):
    return not o.get("revoked") and not o.get("x_mitre_deprecated")


def build(objs, cutoff=CAMPAIGN_CUTOFF):
    by_id = {o["id"]: o for o in objs}
    techs = {o["id"]: _ext(o, "T") for o in objs if o["type"] == "attack-pattern" and _ext(o, "T")}
    live_techs = {sid: tid for sid, tid in techs.items() if _live(by_id[sid])}
    rels = [o for o in objs if o["type"] == "relationship" and not o.get("revoked")]
    revoked = {}
    for r in rels:
        if r["relationship_type"] == "revoked-by" and r["source_ref"] in techs and r["target_ref"] in techs:
            revoked[techs[r["source_ref"]]] = techs[r["target_ref"]]
    out = {tid: {"recent_campaigns": [], "all_campaigns": 0, "effort": "high", "simulated_logs": [],
                 "detection_strategies": 0} for tid in live_techs.values()}
    for r in rels:
        src, dst = by_id.get(r["source_ref"]), r["target_ref"]
        if not src or dst not in live_techs:
            continue
        tid = live_techs[dst]
        if r["relationship_type"] == "uses" and src["type"] == "campaign" and _live(src):
            out[tid]["all_campaigns"] += 1
            if src.get("last_seen", "")[:10] >= cutoff:
                out[tid]["recent_campaigns"].append(src["name"])
        elif r["relationship_type"] == "detects" and src["type"] == "x-mitre-detection-strategy" and _live(src):
            out[tid]["detection_strategies"] += 1
            comps = set()
            for aref in src.get("x_mitre_analytic_refs") or []:
                an = by_id.get(aref)
                for ls in (an or {}).get("x_mitre_log_source_references") or []:
                    dc = by_id.get(ls.get("x_mitre_data_component_ref"))
                    if dc and _ext(dc, "DC"):
                        comps.add(_ext(dc, "DC"))
            sim = sorted({SIMULATED[c] for c in comps if c in SIMULATED})
            out[tid]["simulated_logs"] = sorted(set(out[tid]["simulated_logs"]) | set(sim))
            if out[tid]["effort"] != "low":
                out[tid]["effort"] = "low" if sim else "medium"
    for v in out.values():
        v["recent_campaigns"] = sorted(set(v["recent_campaigns"]))
    return out, revoked


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--bundle", default=str(BUNDLE))
    ap.add_argument("--out", default=str(OUT))
    a = ap.parse_args(argv)
    objs = json.loads(Path(a.bundle).read_text(encoding="utf-8"))["objects"]
    coll = next((o for o in objs if o["type"] == "x-mitre-collection"), {})
    techniques, revoked = build(objs)
    doc = {"attack_version": coll.get("x_mitre_version"), "campaign_cutoff": CAMPAIGN_CUTOFF,
           "simulated_data_components": SIMULATED, "revoked_by": revoked, "techniques": techniques}
    Path(a.out).write_text(json.dumps(doc, indent=1, sort_keys=True), encoding="utf-8")
    eff = {}
    for v in techniques.values():
        eff[v["effort"]] = eff.get(v["effort"], 0) + 1
    recent = sum(1 for v in techniques.values() if v["recent_campaigns"])
    print(f"ATT&CK {doc['attack_version']}: {len(techniques)} techniques, effort {eff}, "
          f"{recent} used by a campaign seen since {CAMPAIGN_CUTOFF}, {len(revoked)} revoked ids. Saved {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
