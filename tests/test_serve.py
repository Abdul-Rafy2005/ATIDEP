"""dashboard/serve.py: settings from the environment and the one-time library fill."""
import os

from dashboard import serve


def test_settings_default_and_env():
    assert serve.settings({}) == ("127.0.0.1", 5000)
    assert serve.settings({"ATIDEP_HOST": "0.0.0.0", "ATIDEP_PORT": "8080"}) == ("0.0.0.0", 8080)


def test_library_filled_once(tmp_path, monkeypatch):
    db = tmp_path / "lib.db"
    monkeypatch.setenv("ATIDEP_LIBRARY_DB", str(db))
    assert serve.ensure_library(log=lambda s: None) is True
    assert db.exists() and os.path.getsize(db) > 0
    from library.rule_library import RuleLibrary
    lib = RuleLibrary(str(db))
    n = len(lib.list_rules())
    lib.close()
    assert n > 40
    assert serve.ensure_library(log=lambda s: None) is False


def test_compose_and_dockerfile_agree():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    dockerfile = open(os.path.join(root, "Dockerfile"), encoding="utf-8").read()
    compose = open(os.path.join(root, "docker-compose.yml"), encoding="utf-8").read()
    assert 'CMD ["python", "-m", "dashboard.serve"]' in dockerfile and "ATIDEP_HOST=0.0.0.0" in dockerfile
    assert "127.0.0.1:5000:5000" in compose and "ATIDEP_OLLAMA_URL: http://ollama:11434" in compose
    ignore = open(os.path.join(root, ".dockerignore"), encoding="utf-8").read().split()
    assert "data/external" in ignore and ".git" in ignore
