"""
Start the dashboard without the debug server, for Docker Compose (docker-compose.yml).

dashboard/app.py keeps its own start block (debug, 127.0.0.1) for work on the laptop.
Here:
  ATIDEP_HOST   address to listen on (default 127.0.0.1; the container sets 0.0.0.0)
  ATIDEP_PORT   port (default 5000)
If the rule library database does not exist yet, it is filled once from the files in
the repo (library/import_saved.py, no model is called).

Usage: python -m dashboard.serve
"""
import os
import sys

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO not in sys.path:
    sys.path.insert(0, REPO)


def settings(env=None):
    env = os.environ if env is None else env
    return env.get("ATIDEP_HOST", "127.0.0.1"), int(env.get("ATIDEP_PORT", "5000"))


def ensure_library(log=print):
    """Fill a missing library from saved files. Returns True if it imported."""
    from library.rule_library import default_db_path
    path = default_db_path()
    if os.path.exists(path):
        return False
    from library import import_saved
    log(f"Rule library {path} not found; importing saved rules once.")
    import_saved.main(["--db", path])
    return True


def main():
    from dashboard.app import app, _warm_up
    host, port = settings()
    ensure_library()
    _warm_up()
    print(f"Starting ATIDEP Dashboard at http://{host}:{port}")
    app.run(host=host, port=port, debug=False, threaded=True)


if __name__ == "__main__":
    main()
