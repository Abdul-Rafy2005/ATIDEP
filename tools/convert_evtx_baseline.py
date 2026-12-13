"""
Turn the Sysmon process-creation events (event id 1) of the evtx-baseline logs into flat JSON lines.

Windows reads .evtx itself: PowerShell Get-WinEvent dumps each event as XML, so nothing extra is
installed. Each event becomes one dict with every Sysmon EventData field (Image, CommandLine,
ParentImage, OriginalFileName, ...), plus "host" (the baseline folder) and "record" (EventRecordID).
Values are kept exactly as Windows wrote them.

The win10-client Sysmon log has a stale file header (it was copied before Windows last updated
it): the header says the log ends at chunk 11,893 but 298 newer chunks follow, and Windows then
returns no events at all. repair_header() fixes this on a temporary copy only: if every chunk
from 0 on holds records that continue the previous chunk with no gap, it sets the header's last
chunk, chunk count and next record number to match, clears the dirty flag and recomputes the
header checksum. Event records are not touched. Any other layout (for example a wrapped log)
is refused. What was changed is written to events.json.

Input:  data/external/evtx_baseline/<host>/**/Microsoft-Windows-Sysmon%4Operational.evtx
Output: data/external/evtx_baseline/process_creation.jsonl (git-ignored)
        and its SHA-256 and counts in data/benign_fp/events.json (committed)

Usage: python tools/convert_evtx_baseline.py
"""
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
BASE = REPO / "data" / "external" / "evtx_baseline"
OUT = BASE / "process_creation.jsonl"
INFO = REPO / "data" / "benign_fp" / "events.json"
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
SEP = "\x1e"  # record separator: command lines can hold line breaks

PS = r"""
$ErrorActionPreference = 'Stop'
$w = New-Object IO.StreamWriter($env:ATIDEP_EVTX_OUT, $false, (New-Object Text.UTF8Encoding $false))
try {
  Get-WinEvent -FilterHashtable @{Path=$env:ATIDEP_EVTX_IN; Id=1} -Oldest |
    Where-Object { $_.ProviderName -eq 'Microsoft-Windows-Sysmon' } |
    ForEach-Object { $w.Write($_.ToXml()); $w.Write([char]0x1e) }
} finally { $w.Close() }
"""


def parse_event(xml_text):
    """One Sysmon event XML -> dict of EventData fields plus record id. None if not event id 1."""
    root = ET.fromstring(xml_text)
    system = root.find(f"{NS}System")
    if system is None or system.findtext(f"{NS}EventID") != "1":
        return None
    out = {d.get("Name"): (d.text or "") for d in root.iter(f"{NS}Data") if d.get("Name")}
    out["record"] = int(system.findtext(f"{NS}EventRecordID") or 0)
    return out


HEADER, CHUNK = 4096, 65536


def chunk_runs(path):
    """[(first record, last record)] for the chunks from 0 on, stopping at the first non-chunk."""
    runs = []
    with open(path, "rb") as fh:
        for i in range((os.path.getsize(path) - HEADER) // CHUNK):
            fh.seek(HEADER + i * CHUNK)
            c = fh.read(0x28)
            if c[:8] != b"ElfChnk\x00":
                break
            runs.append(struct.unpack_from("<QQ", c, 0x18))
    return runs


def repair_header(path):
    """Make the file header match its chunks (see module notes). Edits the file in place, so call it
    on a copy. Returns None if the header already matched, else {"before": .., "after": ..}."""
    runs = chunk_runs(path)
    if not runs:
        raise ValueError(f"{path}: no chunks")
    for (_, prev_last), (first, _) in zip(runs, runs[1:]):
        if first != prev_last + 1:
            raise ValueError(f"{path}: records are not one run from chunk 0; not repairing")
    with open(path, "r+b") as fh:
        h = bytearray(fh.read(HEADER))
        if h[:8] != b"ElfFile\x00":
            raise ValueError(f"{path}: not an evtx file")
        first_chunk, last_chunk, next_rec = struct.unpack_from("<QQQ", h, 0x08)
        count = struct.unpack_from("<H", h, 0x2A)[0]
        flags = struct.unpack_from("<I", h, 0x78)[0]
        before = {"first_chunk": first_chunk, "last_chunk": last_chunk, "next_record": next_rec,
                  "chunk_count": count, "flags": flags}
        after = {"first_chunk": 0, "last_chunk": len(runs) - 1, "next_record": runs[-1][1] + 1,
                 "chunk_count": len(runs), "flags": 0}
        if first_chunk != 0:
            raise ValueError(f"{path}: header does not start at chunk 0; not repairing")
        if all(before[k] == after[k] for k in ("last_chunk", "next_record", "chunk_count")):
            return None
        struct.pack_into("<QQ", h, 0x10, after["last_chunk"], after["next_record"])
        struct.pack_into("<H", h, 0x2A, after["chunk_count"])
        struct.pack_into("<I", h, 0x78, 0)
        struct.pack_into("<I", h, 0x7C, zlib.crc32(bytes(h[:0x78])))
        fh.seek(0)
        fh.write(h)
    return {"before": before, "after": after}


def split_records(text):
    return [t for t in text.split(SEP) if t.strip()]


def dump(evtx, tmp):
    env = dict(os.environ, ATIDEP_EVTX_IN=str(evtx), ATIDEP_EVTX_OUT=str(tmp))
    subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", PS], check=True, env=env)
    return Path(tmp).read_text(encoding="utf-8")


def main():
    files = sorted(BASE.glob("*/**/Microsoft-Windows-Sysmon%4Operational.evtx"))
    if not files:
        print("no Sysmon logs found; run tools/download_evtx_baseline.py first")
        return 1
    counts, repairs = {}, {}
    with open(OUT, "w", encoding="utf-8", newline="\n") as fh, tempfile.TemporaryDirectory() as td:
        for evtx in files:
            host = evtx.relative_to(BASE).parts[0]
            copy = Path(td) / "sysmon.evtx"
            shutil.copyfile(evtx, copy)
            repairs[host] = repair_header(copy)
            if repairs[host]:
                print(f"{host}: header repaired {repairs[host]}")
            n = 0
            text = dump(copy, Path(td) / "dump.txt")
            copy.unlink()
            for rec in split_records(text):
                ev = parse_event(rec)
                if ev is None:
                    continue
                ev["host"] = host
                fh.write(json.dumps(ev, ensure_ascii=False, sort_keys=True) + "\n")
                n += 1
            counts[host] = n
            print(f"{host}: {n} process-creation events")
    digest = hashlib.sha256(OUT.read_bytes()).hexdigest()
    INFO.parent.mkdir(parents=True, exist_ok=True)
    INFO.write_text(json.dumps({"source": "NextronSystems/evtx-baseline v0.8.5",
                                "file": "data/external/evtx_baseline/process_creation.jsonl",
                                "sha256": digest, "events": counts,
                                "header_repairs": repairs, "total": sum(counts.values())},
                               indent=1) + "\n", encoding="utf-8")
    print(f"total {sum(counts.values())}  sha256 {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
