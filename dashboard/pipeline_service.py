"""CTI-to-Detection pipeline used by the dashboard.

Stages: find a supported technique and its command line in the text, draft a
Sigma rule with the frozen model and prompt (FROZEN.md) through Ollama, test it
with the gate, and extract IOCs.

If Ollama or the model is not available, the stored SigmaHQ reference rule for
the technique is shown instead and the result says so (rule_source). Set the
environment variable ATIDEP_PIPELINE_LLM=0 to skip the model (used by tests).
"""
import importlib
import json
import os
import re
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from generator.generate import TECHNIQUES as T1
from generator.techniques_set2 import TECHNIQUES2 as T2, DESCRIPTIONS2
from generator.techniques_set3 import TECHNIQUES3 as T3, DESCRIPTIONS3
from llm.compare_models import DESCRIPTIONS as D1, extract_yaml
from llm.scoring import score_rule

OLLAMA_URL = os.environ.get("ATIDEP_OLLAMA_URL", "http://localhost:11434")
REFERENCE_DIRS = {1: "sigmahq_rules", 2: "sigmahq_rules_set2", 3: "sigmahq_rules_set3"}

VERDICT_TEXT = {
    "PASS": "Caught the shown attack and the hidden variant, and stayed quiet on the harmless near-miss line.",
    "TOO_NARROW": "Caught the shown attack line but missed the hidden variant.",
    "NOISY": "Fired on the harmless near-miss line.",
    "MISSED_SHOWN": "Did not fire on the shown attack line.",
    "SYNTAX_ERROR": "pySigma could not convert the rule.",
}


def _rule_files(csv_name):
    """Technique to SigmaHQ rule file map written by download_rules*.py."""
    import csv
    path = os.path.join(ROOT, "results", csv_name)
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as f:
        return {row["technique"]: row["rule_file"] for row in csv.DictReader(f)}


def get_all_supported_techniques():
    """Return dictionary of all 44 supported techniques across sets 1, 2, and 3."""
    supported = {}
    files1 = _rule_files("techniques.csv")
    files2 = _rule_files("techniques_set2.csv")

    for tid, d in T1.items():
        supported[tid] = {
            "set": 1,
            "description": D1.get(tid, tid),
            "image": d["image"],
            "malicious": d["malicious"],
            "variant": d.get("variant", ""),
            "benign": d.get("benign", ""),
            "rule_file": files1.get(tid, ""),
        }

    for tid, d in T2.items():
        supported[tid] = {
            "set": 2,
            "description": DESCRIPTIONS2.get(tid, tid),
            "image": d["image"],
            "malicious": d["malicious"],
            "variant": d.get("variant", ""),
            "benign": d.get("benign", ""),
            "rule_file": files2.get(tid, ""),
        }

    for tid, d in T3.items():
        supported[tid] = {
            "set": 3,
            "description": DESCRIPTIONS3.get(tid, tid),
            "image": d["image"],
            "malicious": d["malicious"],
            "variant": d.get("variant", ""),
            "benign": d.get("benign", ""),
            "rule_file": d.get("rule_file", ""),
        }

    return supported


_PROSE_CUT = re.compile(
    r"[.;,!?](?=\s|$)|\s+(?:to|in order to|so that|which|and then|was|were|is|are|before|after|during|while|because)\s",
    re.IGNORECASE,
)


def _program_patterns(info):
    """Regex patterns that find this technique's program in free text."""
    binary = os.path.basename(info["image"])
    stem = binary[:-4] if binary.lower().endswith(".exe") else binary
    patterns = [rf"(?<![\w.-]){re.escape(stem)}\.exe(?![\w.])"]
    if len(stem) >= 4:
        # "whoami /priv": program name without .exe, followed by a flag
        patterns.append(rf"(?<![\w.\\/-]){re.escape(stem)}(?=\s+[-/])")
    else:
        # short names such as "net" only count with the technique's sub-command: "net use"
        tokens = info["malicious"].split()
        idx = next((i for i, t in enumerate(tokens) if t.lower().endswith(binary.lower())), None)
        if idx is not None and idx + 1 < len(tokens):
            patterns.append(rf"(?<![\w.\\/-]){re.escape(stem)}\s+{re.escape(tokens[idx + 1])}(?![\w])")
    return patterns


def _clean_command(fragment):
    m = _PROSE_CUT.search(fragment)
    if m:
        fragment = fragment[:m.start()]
    fragment = fragment.strip()
    if len(fragment) >= 2 and fragment[0] == fragment[-1] and fragment[0] in "'\"`":
        fragment = fragment[1:-1].strip()
    return fragment


def _find_command(text, pattern):
    """Return the command line that starts at the program name, without the surrounding prose."""
    for quoted in re.finditer(r"[`\"']([^`\"'\r\n]{3,})[`\"']", text):
        m = re.search(pattern, quoted.group(1), re.IGNORECASE)
        if m:
            return quoted.group(1)[m.start():].strip()
    for line in text.splitlines():
        m = re.search(pattern, line, re.IGNORECASE)
        if m:
            return _clean_command(line[m.start():])
    return ""


def _overlap(text_lower, info):
    """How many words of the technique's attack line also appear in the text."""
    words = {w.lower() for w in re.split(r"[\s\"']+", info["malicious"]) if len(w) > 1}
    return sum(1 for w in words if w in text_lower)


def extract_technique_and_command(text, supported_techs):
    """Find a supported technique and its command line in the text.

    Returns (technique_id, command_line), or (None, "") if no supported
    program is mentioned. When several techniques use the same program
    (net.exe, netsh.exe), the one whose attack line shares the most words
    with the text is chosen.
    """
    text_lower = text.lower()
    best = None
    for tid, info in supported_techs.items():
        for pattern in _program_patterns(info):
            if not re.search(pattern, text, re.IGNORECASE):
                continue
            cmd = _find_command(text, pattern)
            if not cmd:
                continue
            score = _overlap(text_lower, info)
            if best is None or score > best[0]:
                best = (score, tid, cmd)
            break
    if best is None:
        return None, ""
    return best[1], best[2]


def find_reference_rule(tech_id, tech_info):
    """Return the stored SigmaHQ reference rule for a technique, or None."""
    folder = REFERENCE_DIRS.get(tech_info["set"])
    if not folder:
        return None
    rule_dir = os.path.join(ROOT, "data", folder)
    if not os.path.isdir(rule_dir):
        return None
    rule_file = tech_info.get("rule_file")
    if rule_file and os.path.exists(os.path.join(rule_dir, rule_file)):
        with open(os.path.join(rule_dir, rule_file), encoding="utf-8") as f:
            return f.read().strip()
    tag = re.compile(rf"attack\.{re.escape(tech_id.lower())}(?![\w.])")
    for fname in sorted(os.listdir(rule_dir)):
        if not fname.endswith((".yml", ".yaml")):
            continue
        with open(os.path.join(rule_dir, fname), encoding="utf-8") as f:
            content = f.read()
        if tag.search(content.lower()):
            return content.strip()
    return None


def _ollama_has_model(model, timeout=3):
    with urllib.request.urlopen(OLLAMA_URL.rstrip("/") + "/api/tags", timeout=timeout) as r:
        names = {m.get("name", "") for m in json.loads(r.read().decode("utf-8")).get("models", [])}
    return model in names or f"{model}:latest" in names


def _load_demo_module():
    """Load demo/demo.py by path, so it works whether or not demo/ is on sys.path."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("atidep_demo_cli", os.path.join(ROOT, "demo", "demo.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def draft_rule_with_llm(tech_id, tech_info, cmd):
    """Draft a rule with the frozen model and prompt. Returns (rule_yaml, model_label)."""
    demo = _load_demo_module()
    read_frozen_config, call_ollama = demo.read_frozen_config, demo.call_ollama

    config = read_frozen_config()
    model, version = config["model"], config["prompt_version"]
    if not _ollama_has_model(model):
        raise RuntimeError(f"model {model} is not in Ollama")
    prompt_module = importlib.import_module(f"llm.prompts.{version}")
    prompt = prompt_module.build_prompt(
        tech_id,
        {tech_id: {"image": tech_info["image"], "malicious": cmd}},
        {tech_id: tech_info["description"]},
    )
    raw, _ = call_ollama(
        url=OLLAMA_URL, model=model, prompt=prompt,
        temperature=config["temperature"], seed=config["seed"],
        num_ctx=config["num_ctx"], max_tokens=config["max_tokens"],
    )
    rule = extract_yaml(raw)
    if not rule:
        raise RuntimeError("the model returned no rule")
    return rule, f"{model} (prompt {version})"


def find_saved_model_rule(tech_id):
    """Return (rule_text, label) for the rule the frozen model drafted earlier, or None.

    Used when the local model is not reachable (for example a laptop without Ollama).
    The rule comes from the stored runs in results/runs/. It is chosen by configuration,
    not by verdict: qwen2.5-coder:14b with prompt v3b first, then qwen2.5-coder:7b with
    prompt v3a; the latest run folder, lowest repeat number. It is the model's first draft.
    """
    try:
        from dashboard.data_loader import load_techniques, load_rule_text
        tech = load_techniques().get(tech_id)
        if not tech:
            return None
        for model, prompt in (("qwen2.5-coder:14b", "v3b"), ("qwen2.5-coder:7b", "v3a")):
            cands = [c for c in tech["configs"].values() if c["model"] == model and c["prompt"] == prompt]
            if not cands:
                continue
            folder = max(c["run_folder"] for c in cands)
            cfg = min((c for c in cands if c["run_folder"] == folder), key=lambda c: c["repeat"])
            text = load_rule_text(folder, model, tech_id, cfg["repeat"])
            if text:
                return text, f"{model} (prompt {prompt}), stored from run {folder}, repeat {cfg['repeat']}"
    except Exception:
        return None
    return None


def _llm_enabled():
    return os.environ.get("ATIDEP_PIPELINE_LLM", "1") != "0"


def run_pipeline(text, use_llm=None):
    """Run extraction, drafting, gate validation and IOC extraction on report text."""
    from export.ioc_extract import extract_iocs

    if use_llm is None:
        use_llm = _llm_enabled()
    t0 = time.time()
    supported = get_all_supported_techniques()
    tech_id, cmd = extract_technique_and_command(text, supported)
    extract_time = round(time.time() - t0, 3)
    iocs = extract_iocs(text)

    if tech_id is None:
        explanation = ("No supported technique was found in the text, so no rule was drafted. "
                       "The pipeline supports the 44 process creation techniques in Sets 1 to 3 "
                       "and needs the program name (for example whoami.exe) in the text.")
        return _result("no_technique", "", None, "", "", "none", "", "", explanation,
                       extract_time, 0.0, iocs)

    info = supported[tech_id]
    t1 = time.time()
    rule_yaml, source, model, note = "", "", "", ""
    if use_llm:
        try:
            rule_yaml, model = draft_rule_with_llm(tech_id, info, cmd)
            source = "llm"
        except Exception as e:
            why = "Ollama is not running or not reachable" if isinstance(e, OSError) else str(e)[:120]
            note = f"Local model not available ({why}). Showing the stored SigmaHQ reference rule instead."
            saved = find_saved_model_rule(tech_id)
            if saved:
                rule_yaml, model = saved
                source = "saved_model"
                note = (f"Local model not available ({why}). Showing the rule the model drafted earlier "
                        f"(stored result, not drafted now).")
    else:
        note = "Model drafting is turned off. Showing the stored SigmaHQ reference rule."
    if not rule_yaml:
        ref = find_reference_rule(tech_id, info)
        if ref:
            rule_yaml, source, model = ref, "sigmahq_reference", "SigmaHQ reference rule (no model used)"
    gen_time = round(time.time() - t1, 2)

    if not rule_yaml:
        explanation = (note + " " if note else "") + "No reference rule is stored for this technique, so nothing was tested."
        return _result("ok", tech_id, info, cmd, "", "none", "", "ERROR", explanation,
                       extract_time, gen_time, iocs)

    try:
        res = score_rule(info["set"], tech_id, rule_yaml)
        verdict = res.verdict
        explanation = VERDICT_TEXT.get(verdict, verdict)
        if verdict == "SYNTAX_ERROR" and res.error:
            explanation += f" {res.error}"
    except Exception as e:
        verdict = "ERROR"
        explanation = f"The gate could not evaluate this rule: {str(e)[:150]}"
    explanation += f" The gate used the synthetic events of {tech_id} (Set {info['set']})."
    if note:
        explanation = note + " " + explanation
    return _result("ok", tech_id, info, cmd, rule_yaml, source, model, verdict, explanation,
                   extract_time, gen_time, iocs)


def _result(status, tech_id, info, cmd, rule_yaml, source, model, verdict, explanation,
            extract_time, gen_time, iocs):
    return {
        "status": status,
        "technique_id": tech_id,
        "technique_name": info["description"] if info else "",
        "process_image": info["image"] if info else "",
        "set": info["set"] if info else None,
        "extracted_command": cmd,
        "rule_yaml": rule_yaml,
        "rule_source": source,
        "verdict": verdict,
        "verdict_explanation": explanation,
        "extract_time": extract_time,
        "gen_time": gen_time,
        "model": model,
        "iocs": iocs,
        # Backwards-compatible aliases
        "gate_verdict": verdict,
        "gate_reason": explanation,
        "extracted_command_line": cmd,
    }
