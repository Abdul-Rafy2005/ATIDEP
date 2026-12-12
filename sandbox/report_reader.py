"""
Read a sandbox behaviour report (FYP-II, proposal Module 5).

The sandbox itself (CAPE or Cuckoo running a sample in a VM) is not part of this
repo and is not run here. This module only reads the JSON report such a sandbox
writes, so the rest of ATIDEP can use it:

  - processes: pid, parent pid, image path, command line
  - api_calls: API names in call order, lower case (the same form as the
    Mal-API-2019 dataset, so the LSTM in ml/ can read them)
  - files written, registry keys written, mutexes, domains, hosts
  - to_events(): one process creation event per process, with the same fields
    as our synthetic logs (validator/runner.py FIELDS), so library Sigma rules
    can be run on it

Two report layouts are read:
  CAPE:     behavior.processes[] with process_name, module_path, parent_id,
            environ.CommandLine (or command_line), calls[].api;
            behavior.summary with write_files, write_keys, mutexes
  Cuckoo 2: behavior.processes[] with process_name, process_path, ppid,
            command_line, calls[].api; behavior.summary with file_written,
            regkey_written, mutex; behavior.generic[] as a fallback
Network: network.domains[].domain and network.hosts[] (strings or {ip: ...}).
Fields that a report lacks are left empty; nothing is guessed.
"""
import json
from pathlib import Path

PROCESS_FIELDS = ("Image", "CommandLine", "OriginalFileName", "ParentImage", "ParentCommandLine",
                  "User", "IntegrityLevel", "Description", "Product", "Company")


def _first(d, *keys, default=""):
    for k in keys:
        v = d.get(k)
        if v not in (None, "", []):
            return v
    return default


def _strings(values, key=None):
    out = []
    for v in values or []:
        if isinstance(v, dict):
            v = v.get(key) if key else None
        if isinstance(v, str) and v and v not in out:
            out.append(v)
    return out


def _process(p):
    environ = p.get("environ") or {}
    image = _first(p, "module_path", "process_path") or _first(environ, "ImagePathName")
    name = _first(p, "process_name") or (image.split("\\")[-1] if image else "")
    if not image:
        image = name
    command = _first(p, "command_line") or _first(environ, "CommandLine")
    pid = _first(p, "process_id", "pid", default=None)
    ppid = _first(p, "parent_id", "ppid", default=None)
    calls = [str(c.get("api", "")).lower() for c in p.get("calls") or [] if c.get("api")]
    return {"pid": pid, "ppid": ppid, "image": image, "name": name, "command_line": command, "api_calls": calls}


def read_sandbox_report(source):
    """Read a CAPE or Cuckoo report (path, JSON text or dict). Returns a plain dict."""
    if isinstance(source, dict):
        data = source
    else:
        text = Path(source).read_text(encoding="utf-8-sig") if Path(str(source)).suffix.lower() == ".json" \
            and Path(str(source)).exists() else str(source)
        data = json.loads(text.lstrip("﻿"))
    if not isinstance(data, dict) or "behavior" not in data:
        raise ValueError("Not a sandbox report: no 'behavior' section")
    beh = data.get("behavior") or {}
    procs = [_process(p) for p in beh.get("processes") or []]
    if not procs:
        for g in beh.get("generic") or []:
            procs.append({"pid": g.get("pid"), "ppid": g.get("ppid"), "image": g.get("process_path", ""),
                          "name": g.get("process_name", ""),
                          "command_line": (g.get("summary") or {}).get("command_line", [""])[0]
                          if isinstance((g.get("summary") or {}).get("command_line"), list) else "",
                          "api_calls": []})
    summ = beh.get("summary") or {}
    net = data.get("network") or {}
    target = (data.get("target") or {}).get("file") or {}
    return {
        "sandbox": "CAPE" if any("environ" in p or "module_path" in p for p in beh.get("processes") or [])
                   else "Cuckoo",
        "target": {"name": target.get("name", ""), "sha256": target.get("sha256", "")},
        "processes": procs,
        "api_calls": [c for p in procs for c in p["api_calls"]],
        "files_written": _strings(summ.get("write_files") or summ.get("file_written")),
        "registry_written": _strings(summ.get("write_keys") or summ.get("regkey_written")),
        "mutexes": _strings(summ.get("mutexes") or summ.get("mutex")),
        "commands": _strings(summ.get("executed_commands")) or [p["command_line"] for p in procs if p["command_line"]],
        # APIs the program looked up (CAPE summary). Weaker than calls: looking up is not calling.
        "resolved_apis": sorted({a.rsplit(".", 1)[-1].lower() for a in _strings(summ.get("resolved_apis"))
                                 if "." in a and not a.rsplit(".", 1)[-1].startswith("#")}),
        "domains": _strings(net.get("domains"), "domain"),
        "hosts": _strings(net.get("hosts"), "ip"),
    }


def to_events(report):
    """One process creation event per process, in the synthetic log format."""
    by_pid = {p["pid"]: p for p in report["processes"]}
    events = []
    for p in report["processes"]:
        if not p["command_line"] and not p["image"]:
            continue
        parent = by_pid.get(p["ppid"]) or {}
        events.append({
            "Image": p["image"], "CommandLine": p["command_line"],
            "OriginalFileName": (p["name"] or "").upper(),
            "ParentImage": parent.get("image", ""), "ParentCommandLine": parent.get("command_line", ""),
            "User": "", "IntegrityLevel": "", "Description": "", "Product": "", "Company": "",
        })
    return events


def collapse_repeats(calls):
    """Drop a call when it repeats the one before it (ldrgetprocedureaddress x40 becomes x1)."""
    out = []
    for c in calls:
        if not out or out[-1] != c:
            out.append(c)
    return out
