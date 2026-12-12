"""Rule writers for the FYP-II pipeline: the local Ollama model, or a fake model for tests.

A model has .name and .write(prompt, technique, command) -> raw text.
The fake models let the whole pipeline run on a laptop without Ollama:
  fake:reference  the SigmaHQ reference rule for the technique (a good rule)
  fake:copy       the report's command line copied into a rule (too narrow)
  fake:broken     invalid YAML on the first try, the reference rule on the repair try
"""
import os
import sys

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for sub in ("", "llm", "validator", "generator"):
    p = os.path.join(REPO, sub)
    if p not in sys.path:
        sys.path.insert(0, p)

DEFAULT_URL = os.environ.get("ATIDEP_OLLAMA_URL", "http://localhost:11434")


class OllamaModel:
    def __init__(self, model, url=DEFAULT_URL, temperature=0.0, seed=100, max_tokens=800):
        self.name, self.url = model, url
        self.temperature, self.seed, self.max_tokens = temperature, seed, max_tokens

    def available(self):
        from run_experiment import tags, model_record
        try:
            return model_record(tags(self.url), self.name) is not None
        except Exception:  # noqa: BLE001
            return False

    def write(self, prompt, technique, command, repair=False):
        from run_experiment import ask
        return ask(self.url, self.name, prompt, self.max_tokens, self.temperature, self.seed)[0]


class FakeModel:
    def __init__(self, kind):
        if kind not in ("reference", "copy", "broken"):
            raise ValueError(f"unknown fake model {kind!r}")
        self.kind, self.name = kind, "fake:" + kind

    def available(self):
        return True

    def write(self, prompt, technique, command, repair=False):
        from dashboard.pipeline_service import find_reference_rule, get_all_supported_techniques
        if self.kind == "copy":
            info = get_all_supported_techniques()[technique]
            q = lambda s: "'" + s.replace("'", "''") + "'"  # noqa: E731
            text = ("title: copy\nstatus: test\nlogsource:\n  category: process_creation\n  product: windows\n"
                    "detection:\n  selection:\n"
                    f"    Image|endswith: {q(chr(92) + info['image'].split(chr(92))[-1])}\n"
                    f"    CommandLine|contains: {q(command.replace(chr(92), chr(92) * 2))}\n"
                    "  condition: selection\nlevel: low\ntags: []\n")
        elif self.kind == "broken" and not repair:
            text = "title: broken\ndetection:\n  selection:\n    CommandLine: [unterminated\n"
        else:
            text = find_reference_rule(technique, get_all_supported_techniques()[technique]) or ""
        return "```yaml\n" + text + "```\n"


def get_model(spec, url=DEFAULT_URL):
    """'fake:reference', 'fake:copy', 'fake:broken' or an Ollama model name."""
    if spec.startswith("fake:"):
        return FakeModel(spec.split(":", 1)[1])
    return OllamaModel(spec, url)
