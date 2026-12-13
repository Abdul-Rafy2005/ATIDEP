"""
Turn the Sysmon registry, file and network events of the evtx-baseline logs into flat JSON lines.

Same method as tools/convert_evtx_baseline.py (which makes the process-creation file and is not
changed): each Sysmon log is copied, its stale header repaired on the copy (repair_header), and
PowerShell Get-WinEvent dumps the events as XML. The dump is read in a stream because these
event types are far more numerous than process starts.

Sysmon event id -> file
  3              network.jsonl   (network_connection)
  11             file.jsonl      (file_event)
  12, 13, 14     registry.jsonl  (registry_add / registry_set / registry_rename; registry_event)
Each event keeps every Sysmon EventData field as written, plus EventID, record and host.

Output: data/external/evtx_baseline/{registry,file,network}.jsonl (git-ignored),
        SHA-256 and counts in data/benign_fp/events_e.json (committed).

Usage: python tools/convert_evtx_baseline_events.py
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from tools.convert_evtx_baseline import BASE, NS, SEP, repair_header  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
INFO = REPO / "data" / "benign_fp" / "events_e.json"
KINDS = {3: "network", 11: "file", 12: "registry", 13: "registry", 14: "registry"}

PS = r"""
$ErrorActionPreference = 'Stop'
$w = New-Object IO.StreamWriter($env:ATIDEP_EVTX_OUT, $false, (New-Object Text.UTF8Encoding $false))
try {
  Get-WinEvent -FilterHashtable @{Path=$env:ATIDEP_EVTX_IN; Id=@(3,11,12,13,14)} -Oldest |
    Where-Object { $_.ProviderName -eq 'Microsoft-Windows-Sysmon' } |
    ForEach-Object { $w.Write($_.ToXml()); $w.Write([char]0x1e) }
} finally { $w.Close() }
"""


def parse_event(xml_text):
    """Sysmon event XML -> dict of EventData fields plus EventID and record. None for other ids."""
    root = ET.fromstring(xml_text)
    system = root.find(f"{NS}System")
    if system is None:
        return None
    try:
        eid = int(system.findtext(f"{NS}EventID") or -1)
    except ValueError:
        return None
    if eid not in KINDS:
        return None
    out = {d.get("Name"): (d.text or "") for d in root.iter(f"{NS}Data") if d.get("Name")}
    out["EventID"] = eid
    out["record"] = int(system.findtext(f"{NS}EventRecordID") or 0)
    return out


def iter_records(path, block=1 << 24):
    """Yield the text between SEP marks without reading the whole file at once."""
    rest = ""
    with open(path, encoding="utf-8") as fh:
        while True:
            data = fh.read(block)
            if not data:
                break
            parts = (rest + data).split(SEP)
            rest = parts.pop()
            for p in parts:
                if p.strip():
                    yield p
    if rest.strip():
        yield rest


def main():
    files = sorted(BASE.glob("*/**/Microsoft-Windows-Sysmon%4Operational.evtx"))
    if not files:
        print("no Sysmon logs found; run tools/download_evtx_baseline.py first")
        return 1
    outs = {k: open(BASE / f"{k}.jsonl", "w", encoding="utf-8", newline="\n") for k in set(KINDS.values())}
    counts, repairs = {k: {} for k in outs}, {}
    try:
        with tempfile.TemporaryDirectory() as td:
            for evtx in files:
                host = evtx.relative_to(BASE).parts[0]
                copy, dump = Path(td) / "sysmon.evtx", Path(td) / "dump.txt"
                shutil.copyfile(evtx, copy)
                repairs[host] = repair_header(copy)
                env = dict(os.environ, ATIDEP_EVTX_IN=str(copy), ATIDEP_EVTX_OUT=str(dump))
                subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", PS], check=True, env=env)
                copy.unlink()
                for k in outs:
                    counts[k][host] = 0
                for rec in iter_records(dump):
                    ev = parse_event(rec)
                    if ev is None:
                        continue
                    ev["host"] = host
                    kind = KINDS[ev["EventID"]]
                    outs[kind].write(json.dumps(ev, ensure_ascii=False, sort_keys=True) + "\n")
                    counts[kind][host] += 1
                dump.unlink()
                print(host, {k: v[host] for k, v in counts.items()})
    finally:
        for fh in outs.values():
            fh.close()
    info = {"source": "NextronSystems/evtx-baseline v0.8.5", "header_repairs": repairs, "files": {}}
    for k in sorted(outs):
        path = BASE / f"{k}.jsonl"
        info["files"][k] = {"file": f"data/external/evtx_baseline/{k}.jsonl",
                            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                            "events": counts[k], "total": sum(counts[k].values())}
    INFO.write_text(json.dumps(info, indent=1) + "\n", encoding="utf-8")
    for k, v in info["files"].items():
        print(f"{k}: {v['total']} events  sha256 {v['sha256']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
