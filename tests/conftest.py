import os

# Tests must run without a GPU or Ollama, so the dashboard pipeline uses the stored reference rule.
os.environ["ATIDEP_PIPELINE_LLM"] = "0"

# Tests must not overwrite the real saved MITRE group data in data/groups_cache.json.
import tempfile
os.environ["ATIDEP_GROUP_CACHE"] = os.path.join(tempfile.mkdtemp(prefix="atidep_tests_"), "groups_cache.json")
