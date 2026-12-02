import os

# Tests must run without a GPU or Ollama, so the dashboard pipeline uses the stored reference rule.
os.environ["ATIDEP_PIPELINE_LLM"] = "0"
