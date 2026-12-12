"""Tests for YARA generation (export/yara_gen.py) and tools/eval_yara.py."""
import csv
import os
import sys

import pytest
import yara_x

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO)
for sub in ("validator", "generator", "tools"):
    sys.path.insert(0, os.path.join(REPO, sub))

from export.yara_gen import sigma_to_yara, iocs_to_yara, yara_matches, as_script  # noqa: E402
from export.ioc_extract import extract_iocs  # noqa: E402
from hard_cases import hard_events  # noqa: E402

REF = {1: ("sigmahq_rules", "techniques.csv"), 2: ("sigmahq_rules_set2", "techniques_set2.csv"),
       3: ("sigmahq_rules_set3", "techniques_set3.csv")}


def reference_rules():
    out = []
    for s, (folder, csv_name) in REF.items():
        for row in csv.DictReader(open(os.path.join(REPO, "results", csv_name), encoding="utf-8")):
            out.append((s, row["technique"], open(os.path.join(REPO, "data", folder, row["rule_file"]),
                                                  encoding="utf-8").read()))
    return out


def rule(detection):
    return ("title: test rule\nlogsource:\n  category: process_creation\n  product: windows\n"
            f"detection:\n{detection}level: low\ntags:\n  - attack.t1105\n")


@pytest.mark.parametrize("s,t,text", reference_rules())
def test_reference_rules_compile_and_behave(s, t, text):
    y, _ = sigma_to_yara(text, name=t)
    yara_x.compile(y)
    ev = hard_events(s, t)
    assert yara_matches(y, as_script(ev["shown"]["CommandLine"]))
    assert yara_matches(y, as_script(ev["variant"]["CommandLine"]))
    assert not yara_matches(y, as_script(ev["benign"]["CommandLine"]))
    for e in ev["extra_benign"]:
        assert not yara_matches(y, as_script(e["CommandLine"]))


def test_and_or_not_structure():
    y, dropped = sigma_to_yara(rule("  a:\n    Image|endswith: '\\certutil.exe'\n  b:\n    CommandLine|contains:\n"
                                    "      - 'urlcache'\n      - 'verifyctl'\n  f:\n    CommandLine|contains: 'hashfile'\n"
                                    "  condition: a and b and not f\n"))
    assert dropped == []
    assert '"certutil"' in y and '"urlcache"' in y and "not $" in y
    assert yara_matches(y, as_script("certutil -urlcache -f http://x/a a"))
    assert not yara_matches(y, as_script("certutil -urlcache -hashfile x"))
    assert not yara_matches(y, as_script("notepad urlcache"))


def test_windash_expands_to_alternatives():
    y, _ = sigma_to_yara(rule("  sel:\n    CommandLine|contains|windash: '-priv'\n  condition: sel\n"))
    assert yara_matches(y, as_script("whoami /priv")) and yara_matches(y, as_script("whoami -priv"))


def test_inner_wildcard_becomes_regex():
    y, _ = sigma_to_yara(rule("  sel:\n    CommandLine: '*schtasks*/create*'\n  condition: sel\n"))
    assert "/" in y.split("strings:")[1].split("\n")[1]
    assert yara_matches(y, as_script("schtasks.exe /create /tn x"))
    assert not yara_matches(y, as_script("schtasks.exe /query"))


def test_wide_strings_match_utf16():
    y, _ = sigma_to_yara(rule("  sel:\n    CommandLine|contains: 'urlcache'\n  condition: sel\n"))
    assert yara_matches(y, "certutil -urlcache".encode("utf-16-le"))


def test_unseen_fields_are_dropped_and_listed():
    y, dropped = sigma_to_yara(rule("  sel:\n    CommandLine|contains: 'urlcache'\n    User: 'SYSTEM'\n"
                                    "  condition: sel\n"))
    assert dropped == ["User"]
    assert 'dropped_fields = "User"' in y


def test_rule_without_text_is_refused():
    with pytest.raises(ValueError):
        sigma_to_yara(rule("  sel:\n    User: 'SYSTEM'\n  condition: sel\n"))


def test_quotes_and_backslashes_escaped():
    y, _ = sigma_to_yara(rule("  sel:\n    CommandLine|contains: 'say \"hi\" C:\\Temp'\n  condition: sel\n"))
    assert yara_matches(y, as_script('x say "hi" C:\\Temp y'))


def test_iocs_to_yara():
    iocs = extract_iocs("get hxxp://evil[.]com/a.exe from 203.0.113.7 md5 " + "0" * 32)
    y = iocs_to_yara(iocs, "case_42")
    assert y.startswith('import "hash"') and "rule case_42" in y
    assert yara_matches(y, b"connect http://evil.com/a.exe now")
    assert yara_matches(y, b"beacon to 203.0.113.7")
    assert not yara_matches(y, b"nothing here")
    assert iocs_to_yara({"urls": [], "ipv4": [], "domains": [], "hashes": []}) == ""


def test_hash_condition():
    import hashlib
    data = b"payload bytes"
    y = iocs_to_yara({"hashes": [{"type": "sha256", "value": hashlib.sha256(data).hexdigest()}]}, "h")
    assert yara_matches(y, data) and not yara_matches(y, b"other")


def test_eval_yara_tool(tmp_path):
    import eval_yara
    rows = eval_yara.main(["--out", str(tmp_path)])
    ref = [r for r in rows if r["group"] == "SigmaHQ reference"]
    assert len(ref) == 44 and all(r["verdict"] == "PASS" for r in ref)
    assert (tmp_path / "yara_eval.md").exists()
