"""
Implicit TTP layer (proposal Module 1): a local LLM infers ATT&CK techniques from report
text that has no ATT&CK ids, and every answer is checked before it is kept.

infer(model, text) splits the text into chunks, asks the model (prompt implicit_v1) for
"T<id> | <evidence quote>" lines, and keeps an answer only if:
  - the id is an ATT&CK Enterprise technique (old ids are mapped to ATT&CK 20.1 with the
    revoked-by links in data/prioritisation_inputs.json), and
  - the evidence quote is found word for word in that chunk (case and spacing ignored).
Dropped answers are counted by reason, so made-up ids and made-up quotes are measured.
Kept techniques are marked "inferred": they are suggestions for review, not verified TTPs.
"""
import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
INPUTS = REPO / "data" / "prioritisation_inputs.json"
CHUNK_CHARS = 2500
LINE = re.compile(r"^\s*[-*\d.)]*\s*(T\d{4}(?:\.\d{3})?)\s*[|:\-]\s*(.+?)\s*$")


def load_ids(path=INPUTS):
    d = json.loads(Path(path).read_text(encoding="utf-8"))
    return set(d["techniques"]), d["revoked_by"]


def normalise(tid, live, revoked):
    seen = set()
    while tid not in live and tid in revoked and tid not in seen:
        seen.add(tid)
        tid = revoked[tid]
    return tid if tid in live else None


def chunks(text, size=CHUNK_CHARS):
    """Split on blank lines, then lines, into pieces of at most about `size` characters."""
    def pieces(para):
        if len(para) <= size:
            return [para]
        out_p = []
        for line in para.split("\n"):
            while len(line) > size:  # a very long line: cut at the last space before size
                cut = line.rfind(" ", 0, size)
                cut = cut if cut > 0 else size
                out_p.append(line[:cut])
                line = line[cut:]
            out_p.append(line)
        return out_p

    out, cur = [], ""
    for para in re.split(r"\n\s*\n", text):
        for piece in pieces(para):
            piece = piece.strip()
            if not piece:
                continue
            if cur and len(cur) + len(piece) + 2 > size:
                out.append(cur)
                cur = ""
            cur = (cur + "\n\n" + piece) if cur else piece
    if cur:
        out.append(cur)
    return out


def _flat(s):
    return " ".join(s.lower().replace('"', "").replace("'", "").split())


def parse(answer):
    """[(id, quote)] from the model's lines; other lines are ignored."""
    items = []
    for line in (answer or "").splitlines():
        m = LINE.match(line)
        if m:
            items.append((m.group(1), m.group(2).strip().strip('"').strip()))
    return items


def check(items, chunk, live, revoked):
    """(kept [(id, quote)], dropped {reason: n})."""
    kept, dropped = [], {"unknown_id": 0, "quote_not_in_text": 0, "quote_too_short": 0}
    flat = _flat(chunk)
    for tid, quote in items:
        nid = normalise(tid, live, revoked)
        if nid is None:
            dropped["unknown_id"] += 1
        elif len(quote.split()) < 3:
            dropped["quote_too_short"] += 1
        elif _flat(quote) not in flat:
            dropped["quote_not_in_text"] += 1
        else:
            kept.append((nid, quote))
    return kept, dropped


def infer(model, text, ids=None, log=None):
    """{'techniques': {id: [quotes]}, 'answers': n, 'dropped': {...}, 'chunks': n, 'raw': [answer per chunk]}"""
    from llm.prompts import implicit_v1
    live, revoked = ids or load_ids()
    found, total, raw = {}, 0, []
    dropped = {"unknown_id": 0, "quote_not_in_text": 0, "quote_too_short": 0}
    parts = chunks(text)
    for i, part in enumerate(parts):
        answer = model.write(implicit_v1.build_prompt(part), "", "")
        raw.append(answer)
        items = parse(answer)
        total += len(items)
        kept, d = check(items, part, live, revoked)
        for k, v in d.items():
            dropped[k] += v
        for tid, quote in kept:
            found.setdefault(tid, [])
            if quote not in found[tid]:
                found[tid].append(quote)
        if log:
            log(f"  chunk {i + 1}/{len(parts)}: {len(items)} answers, {len(kept)} kept")
    return {"techniques": found, "answers": total, "dropped": dropped, "chunks": len(parts), "raw": raw}
