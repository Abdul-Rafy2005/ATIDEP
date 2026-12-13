"""
Cross-check the RQ3 rule files with a real YARA engine (yara-x, already used by sandbox/behaviour.py).

eval_rq3.py scores rules with our own matcher (ml/yara_profile.py: parse_yara + matches). This
script compiles every rules_<generator>.yar in a run folder with yara-x, scans the same
test-period behaviour documents, and counts the documents where the two disagree on which
rules fire. Zero disagreements means the reported numbers are what YARA itself gives.

Usage: python tools/check_rq3_yarax.py results/rq3/run1
"""
import json
import sys
from pathlib import Path

import yara_x

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from ml import yara_profile as Y  # noqa: E402


def compare(sources, docs):
    """sources: {generator: yar text}; docs: [str]. Returns {generator: result}."""
    out = {}
    for gen, text in sources.items():
        # eval_rq3.py starts each file with a // comment line; our parser reads only rules.
        body = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("//"))
        parsed = Y.parse_yara(body) if body.strip() else []
        scanner = yara_x.Scanner(yara_x.compile(text)) if parsed else None
        diff, fired_ours, fired_yx, examples = 0, 0, 0, []
        for k, d in enumerate(docs):
            ours = set(Y.matches(parsed, d))
            yx = {m.identifier for m in scanner.scan(d.encode("utf-8")).matching_rules} if scanner else set()
            fired_ours += bool(ours)
            fired_yx += bool(yx)
            if ours != yx:
                diff += 1
                if len(examples) < 5:
                    examples.append({"doc": k, "ours_only": sorted(ours - yx), "yara_x_only": sorted(yx - ours)})
        out[gen] = {"rules": len(parsed), "documents": len(docs), "fired_ours": fired_ours,
                    "fired_yara_x": fired_yx, "documents_that_differ": diff, "examples": examples}
    return out


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    run = Path(argv[0])
    sources = {p.stem[len("rules_"):]: p.read_text(encoding="utf-8") for p in sorted(run.glob("rules_*.yar"))}
    docs = [Y.document(r["a"]) for r in Y.stream() if r["date"] >= Y.SPLIT_DATE]
    res = compare(sources, docs)
    (run / "yara_x_check.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
    for g, r in res.items():
        print(f"{g:9} rules {r['rules']:3}  docs {r['documents']}  fired ours {r['fired_ours']}  "
              f"fired yara-x {r['fired_yara_x']}  differ {r['documents_that_differ']}")
    return 0 if all(r["documents_that_differ"] == 0 for r in res.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
