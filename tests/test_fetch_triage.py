"""tools/fetch_triage_reports.py: only text endpoints are reachable; parsing works offline."""
import gzip
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import fetch_triage_reports as T  # noqa: E402

SID = "241001-abcde12345"


@pytest.mark.parametrize("path", [
    f"/v1/samples/{SID}/overview.json",
    f"/v0/samples/{SID}/behavioral1/report_triage.json",
    f"/v0/samples/{SID}/behavioral2/logs/onemon.json",
    "/v0/search?query=family%3Avidar&limit=200",
    "/v0/search?query=family%3Avidar&limit=200&offset=abc123",
])
def test_text_endpoints_allowed(path):
    assert T.allowed_path(path)


@pytest.mark.parametrize("path", [
    f"/v0/samples/{SID}/sample",                      # the malware file itself
    f"/v0/samples/{SID}/archive",
    f"/v0/samples/{SID}/archive.zip",
    f"/v0/samples/{SID}/behavioral1/memory/123.dmp",
    f"/v0/samples/{SID}/behavioral1/files/dropped.exe",
    f"/v0/samples/{SID}/behavioral1/dump.pcap",
    f"/v0/samples/{SID}/behavioral1/logs/onemon.json/../../sample",
    f"/v1/samples/{SID}/overview.json?x=/sample",
])
def test_everything_else_refused_before_any_request(path):
    calls = []
    c = T.Client("k", opener=lambda req: calls.append(req) or b"{}", pause=0)
    with pytest.raises(PermissionError):
        c.get(path)
    assert calls == []


def test_fetch_sample_saves_only_text_reports(tmp_path):
    overview = {"sample": {"sha256": "aa", "submitted": "2024-10-01T00:00:00Z"},
                "analysis": {"family": ["Vidar"]},
                "tasks": [{"name": "static1", "platform": ""},
                          {"name": "behavioral1", "platform": "windows10-2004_x64", "family": ["vidar"]},
                          {"name": "behavioral2", "platform": "android"}]}
    served = []

    def opener(req):
        path = req.full_url[len(T.API):]
        served.append(path)
        if path.endswith("overview.json"):
            return json.dumps(overview).encode()
        if path.endswith("report_triage.json"):
            return b'{"processes": []}'
        return b'{"kind":"onemon.Process"}\n'

    c = T.Client("k", opener=opener, pause=0)
    rec = T.fetch_sample(c, "vidar", {"id": SID}, out=tmp_path)
    assert rec["triage_families"] == ["vidar"] and list(rec["tasks"]) == ["behavioral1"]
    assert served == [f"/v1/samples/{SID}/overview.json", f"/v0/samples/{SID}/behavioral1/report_triage.json",
                      f"/v0/samples/{SID}/behavioral1/logs/onemon.json"]
    saved = sorted(p.name for p in (tmp_path / "vidar" / SID).iterdir())
    assert saved == ["behavioral1.onemon.jsonl.gz", "behavioral1.report.json.gz", "done", "overview.json"]
    assert gzip.decompress((tmp_path / "vidar" / SID / "behavioral1.report.json.gz").read_bytes()) == b'{"processes": []}'
    assert T.fetch_sample(c, "vidar", {"id": SID}, out=tmp_path) is None  # resume skips finished samples


def test_search_follows_pages():
    pages = {None: {"data": [{"id": "a"}, {"id": "b"}], "next": "n1"}, "n1": {"data": [{"id": "c"}], "next": None}}

    def opener(req):
        off = req.full_url.split("offset=")[1] if "offset=" in req.full_url else None
        return json.dumps(pages[off]).encode()

    assert [s["id"] for s in T.Client("k", opener=opener, pause=0).search("family:vidar", 10)] == ["a", "b", "c"]
