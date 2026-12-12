"""Our YARA subset matcher agrees with yara-x on rules we write."""
from ml import yara_profile as Y
from tools.check_rq3_yarax import compare


def test_our_matcher_agrees_with_yara_x():
    rules = [(["evil.exe", "c:\\temp\\x.dat", 'say "hi"'], 2), (["mutex_abc"], 1)]
    text = Y.to_yara(rules, "Fam-1", "contrast")
    docs = ["evil.exe\nc:\\temp\\x.dat", "only evil.exe here", "mutex_abc", 'say "hi"\nevil.exe',
            "nothing", "EVIL.EXE is upper case\nMUTEX_ABC"]
    r = compare({"contrast": text}, docs)["contrast"]
    assert r["documents_that_differ"] == 0
    assert r["fired_ours"] == r["fired_yara_x"] == 4


def test_empty_rule_file():
    r = compare({"copy": ""}, ["a", "b"])["copy"]
    assert r == {"rules": 0, "documents": 2, "fired_ours": 0, "fired_yara_x": 0,
                 "documents_that_differ": 0, "examples": []}
