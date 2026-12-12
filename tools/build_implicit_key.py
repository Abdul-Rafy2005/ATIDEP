"""
Build the implicit-TTP test (proposal Module 1, "infer implicit TTPs that are not explicitly
tagged with ATT&CK IDs") from the 8 CISA advisories already in data/report_real*/.

Key: every ATT&CK technique id CISA wrote in the advisory (inline and in its ATT&CK
tables), mapped to ATT&CK 20.1 with the revoked-by links (data/prioritisation_inputs.json).
The key is CISA's own labelling, not ours.

Model input: the advisory text with the labels removed, in two conditions:
  A  ids removed: every T/TA id and every attack.mitre.org link replaced by "[id]"
     (the proposal's definition: not tagged with an id)
  B  as A, and every ATT&CK technique or sub-technique name of two or more words
     replaced by "[name]" (so the model cannot map a printed technique name to its id;
     one-word names such as PowerShell are tool names and stay)
Writes data/report_implicit/<report>.A.txt, <report>.B.txt and key.json. Run once, before
any model sees the texts; tools/eval_implicit.py checks the text hashes.

CISA advisories are public domain (US government works).
Usage: python tools/build_implicit_key.py   (needs data/external/attack/enterprise-attack.json for names)
"""
import hashlib
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from reports.pdf_text import pdf_to_text  # noqa: E402

OUT = REPO / "data" / "report_implicit"
BUNDLE = REPO / "data" / "external" / "attack" / "enterprise-attack.json"
INPUTS = REPO / "data" / "prioritisation_inputs.json"
ID = re.compile(r"\bT\d{4}(?:\s?\.\s?\d{3})?\b")
ANY_ID = re.compile(r"\bTA?\d{4}(?:\s?\.\s?\d{3})?\b")
URL = re.compile(r"(?:https?://)?attack\.mitre\.org/\S*", re.IGNORECASE)


def normalise(tid, live, revoked):
    """ATT&CK 20.1 id for an id written in a report, or None if unknown."""
    tid = re.sub(r"\s", "", tid)
    seen = set()
    while tid not in live and tid in revoked and tid not in seen:
        seen.add(tid)
        tid = revoked[tid]
    return tid if tid in live else None


def mask_ids(text):
    return ANY_ID.sub("[id]", URL.sub("[id]", text))


def name_pattern(names):
    """One regex for all multi-word names, longest first, spaces may be line breaks."""
    multi = sorted({n for n in names if len(n.split()) >= 2}, key=len, reverse=True)
    parts = [r"\s+".join(re.escape(w) for w in n.split()) for n in multi]
    return re.compile(r"(?<![\w])(?:" + "|".join(parts) + r")(?![\w])", re.IGNORECASE)


def mask_names(text, pattern):
    return pattern.sub("[name]", text)


def sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def main():
    inputs = json.loads(INPUTS.read_text(encoding="utf-8"))
    live, revoked = set(inputs["techniques"]), inputs["revoked_by"]
    objs = json.loads(BUNDLE.read_text(encoding="utf-8"))["objects"]
    names = [o["name"] for o in objs if o["type"] == "attack-pattern" and not o.get("revoked")
             and not o.get("x_mitre_deprecated")]
    pat = name_pattern(names)
    OUT.mkdir(parents=True, exist_ok=True)
    key = {"note": "Key = technique ids CISA wrote in each advisory, mapped to ATT&CK 20.1. Built by "
                   "tools/build_implicit_key.py before any model run. Do not edit.",
           "attack_version": inputs["attack_version"], "reports": {}}
    for pdf in sorted(REPO.glob("data/report_real*/*.pdf")):
        text = pdf_to_text(pdf.read_bytes())
        raw = sorted({re.sub(r"\s", "", m) for m in ID.findall(text)})
        mapped = {r: normalise(r, live, revoked) for r in raw}
        a = mask_ids(text)
        b = mask_names(a, pat)
        assert not ID.search(a) and not ID.search(b)
        stem = pdf.stem
        (OUT / f"{stem}.A.txt").write_text(a, encoding="utf-8")
        (OUT / f"{stem}.B.txt").write_text(b, encoding="utf-8")
        key["reports"][stem] = {
            "pdf": str(pdf.relative_to(REPO)).replace("\\", "/"),
            "techniques": sorted({v for v in mapped.values() if v}),
            "dropped_unknown_ids": sorted(r for r, v in mapped.items() if not v),
            "renamed_ids": {r: v for r, v in mapped.items() if v and v != r},
            "names_masked_in_B": len(pat.findall(a)),
            "sha256_A": sha(a), "sha256_B": sha(b)}
        k = key["reports"][stem]
        print(f"{stem:30} ids {len(k['techniques']):3}  renamed {len(k['renamed_ids']):2}  "
              f"unknown {len(k['dropped_unknown_ids'])}  names masked in B {k['names_masked_in_B']}")
    (OUT / "key.json").write_text(json.dumps(key, indent=1), encoding="utf-8")
    total = sum(len(r["techniques"]) for r in key["reports"].values())
    print(f"{len(key['reports'])} reports, {total} (report, technique) pairs. Saved {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
