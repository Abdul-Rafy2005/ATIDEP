"""ml/yara_profile.py: candidates, filters, YARA round trip, matcher and generators (offline)."""
import numpy as np
import pytest

from ml import yara_profile as Y


def test_artifacts_fixed_field_order_and_lowercase():
    rep = {"behavior": {"summary": {"mutexes": ["M1x"], "resolved_apis": ["Kernel32.CreateFileW"],
                                    "keys": ["HKLM\\Soft  Ware"], "files": [5, ""]}}}
    assert Y.artifacts(rep) == [(0, "kernel32.createfilew"), (1, "hklm\\soft ware"), (10, "m1x")]


@pytest.mark.parametrize("s,specific", [
    ("c:\\users\\comp\\appdata\\x.exe", True),       # sandbox user profile
    ("14e11e0bf783bcdb0bd10c30", True),               # machine-derived hex (Lokibot mutex)
    ("\\bf783b\\bcdb0b.lck", False),                  # 6-char runs are kept
    ("abcdefabcdef", False),                          # 12 letters, no digit: a word, not an id
    ("temp\\12345.tmp", True),                        # long digit run
    ("\\microsoft\\windows\\currentversion\\run", False),
])
def test_machine_specific_filter(s, specific):
    assert Y.machine_specific(s) is specific


def test_candidates_tails_and_limits():
    c = Y.candidates("hkey_local_machine\\software\\microsoft\\oleaut")
    assert c == {"hkey_local_machine\\software\\microsoft\\oleaut", "\\oleaut", "\\microsoft\\oleaut",
                 "\\software\\microsoft\\oleaut"}
    assert Y.candidates("c:\\users\\comp\\appdata\\roaming\\bf783b\\bcdb0b.lck") == {
        "\\bcdb0b.lck", "\\bf783b\\bcdb0b.lck", "\\roaming\\bf783b\\bcdb0b.lck"}
    assert Y.candidates("abc") == set()


def test_yara_round_trip_with_awkward_characters():
    strings = ['c:\\windows\\x "q".exe', "\\run", "naïve"]
    text = Y.to_yara([(strings, 2), (["\\oleaut"], 1)], "Lokibot", "contrast")
    parsed = Y.parse_yara(text)
    assert [p[0] for p in parsed] == ["atidep_contrast_Lokibot_1", "atidep_contrast_Lokibot_2"]
    assert parsed[0][2] == [s.lower() for s in strings] and parsed[0][3] == 2
    assert parsed[0][1]["family"] == "Lokibot"
    assert 'condition:\n        2 of them' in text


@pytest.mark.parametrize("bad", [
    'rule x { strings: $a = "y" condition: $a }',                      # condition we do not support
    'rule x { meta: a = "b" strings: $a = /re/ condition: any of them }',
    'rule x { meta: a = "b" strings: $a = "y" nocase condition: 3 of them }',
])
def test_parse_refuses_what_we_do_not_support(bad):
    with pytest.raises(ValueError):
        Y.parse_yara(bad)


def test_matcher_counts_strings_nocase():
    parsed = Y.parse_yara(Y.to_yara([(["\\oleaut", "\\run", "abcde"], 2)], "F", "contrast"))
    assert Y.matches(parsed, "HKLM\\SOFTWARE\\OLEAUT\nx\\Run") == ["atidep_contrast_F_1"]
    assert Y.matches(parsed, "hklm\\software\\oleaut") == []


def _rows():
    """Family A always has 'alpha' artifacts; B has 'beta'; one A report also has noise."""
    rows = []
    for i in range(30):
        a = [(5, "c:\\program files\\alphatool\\alpha.dll"), (10, "alpha_mutex_x")]
        if i == 0:
            a.append((5, "c:\\only\\once\\unique_thing.bin"))
        rows.append({"sha256": f"a{i}", "family": "A", "date": "2019-01-01", "a": a})
    for i in range(60):
        rows.append({"sha256": f"b{i}", "family": "B", "date": "2019-01-01",
                     "a": [(5, "c:\\program files\\betatool\\beta.dll"), (1, "hklm\\software\\microsoft\\oleaut")]})
    for i in range(3):   # A's mutex sometimes appears in B: rule must not rely on it alone at tau 0
        rows[30 + i]["a"].append((10, "alpha_mutex_x"))
    return rows


def test_contrast_rules_cover_family_without_false_positives():
    c = Y.Corpus(_rows())
    fam = np.flatnonzero(c.family == "A")
    oth = np.flatnonzero(c.family != "A")
    rules = Y.contrast_rules(c, fam, oth, tau=0.0)
    assert rules and all("alpha_mutex_x" not in s for s, _ in rules)
    parsed = Y.parse_yara(Y.to_yara(rules, "A", "contrast"))
    rows = _rows()
    hit = [bool(Y.matches(parsed, Y.document(r["a"]))) for r in rows]
    assert all(hit[:30]) and not any(hit[30:])


def test_copy_rule_uses_one_reports_own_strings():
    c = Y.Corpus(_rows())
    fam = np.flatnonzero(c.family == "A")
    oth = np.flatnonzero(c.family != "A")
    rules = Y.copy_rules(c, fam, oth)
    assert len(rules) == 1 and rules[0][1] == len(rules[0][0])
    # strings no B report has; every A report has them except the unique ones of report 0
    assert all("beta" not in s for s in rules[0][0])


def test_presence_and_doc_freq_agree():
    c = Y.Corpus(_rows())
    ids = [c.vocab["alpha_mutex_x"], c.vocab["\\beta.dll"]]
    reps = np.arange(len(c))
    m = c.presence(ids, reps)
    df = c.doc_freq(reps)
    assert m.sum(0).tolist() == [df[ids[0]], df[ids[1]]] == [33, 60]
