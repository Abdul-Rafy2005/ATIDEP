"""Flask routes for the FYP-II pipeline and coverage history. Registered in dashboard/app.py.

POST /api/fyp2/pipeline          {"text": ..., "pdf_base64": ..., "model": ..., "prompt": "v4"}
GET  /api/coverage/now           counts, per tactic and per technique status
GET  /api/coverage/history       all snapshots
POST /api/coverage/snapshot      {"note": ...} take a snapshot now; returns regressions since the last one
POST /api/fyp2/sandbox           {"report": <CAPE or Cuckoo JSON>, "name": ..., "write_rules": false}
                                 techniques, library hits, API hints, YARA, and the LSTM family guess
                                 when a trained model folder exists (env ATIDEP_LSTM_DIR)
The pipeline stores rules in the same library as /api/library. From the dashboard only a real
Ollama model or fake:reference (the SigmaHQ rule) can be used, so test models never fill the library.
"""
import base64
import binascii

from flask import Blueprint, jsonify, request

from dashboard.library_api import lib
from coverage_tracker import tracker
from pipeline.models import get_model
from pipeline.run_report import PROMPTS, process_report, rq2_counts

bp = Blueprint("fyp2", __name__)
_hist = None


def hist():
    global _hist
    if _hist is None:
        _hist = tracker.History()
    return _hist


def reset_history(path=None):
    """Point the API at another history database (used by tests)."""
    global _hist
    if _hist is not None:
        _hist.close()
    _hist = tracker.History(path) if path else None


@bp.route("/api/fyp2/pipeline", methods=["POST"])
def api_fyp2_pipeline():
    data = request.get_json(silent=True) or {}
    model_name = (data.get("model") or "fake:reference").strip()
    prompt = data.get("prompt") or "v4"
    if model_name.startswith("fake:") and model_name != "fake:reference":
        return jsonify({"error": "only fake:reference or a real model can be used here"}), 400
    if prompt not in PROMPTS:
        return jsonify({"error": f"unknown prompt {prompt}"}), 400
    if data.get("pdf_base64"):
        from reports.pdf_text import pdf_to_text
        try:
            text = pdf_to_text(base64.b64decode(data["pdf_base64"], validate=True))
        except (ValueError, binascii.Error) as e:
            return jsonify({"error": f"could not read the PDF: {e}"}), 400
    else:
        text = data.get("text") or ""
    if not text.strip():
        return jsonify({"error": "no report text"}), 400
    model = get_model(model_name)
    if not model.available():
        return jsonify({"error": f"model {model_name} is not available (is Ollama running?)"}), 503
    res = process_report(text, model, prompt, lib(), data.get("name") or "dashboard report")
    return jsonify({"model": model.name, "prompt": prompt, "items": res["items"], "rq2": rq2_counts(res["items"])})


def _lstm_dir():
    import os
    d = os.environ.get("ATIDEP_LSTM_DIR")
    return d if d and os.path.exists(os.path.join(d, "model.pt")) else None


def _cape_dir():
    """ATIDEP_CAPE_FAMILY_DIR, else the newest results/runs/*_cape_family_model with a model."""
    import os
    from pathlib import Path
    d = os.environ.get("ATIDEP_CAPE_FAMILY_DIR")
    if d:
        return d if (Path(d) / "model.npz").exists() else None
    runs = Path(__file__).resolve().parent.parent / "results" / "runs"
    found = sorted(p for p in runs.glob("*_cape_family_model") if (p / "model.npz").exists())
    return str(found[-1]) if found else None


@bp.route("/api/fyp2/sandbox", methods=["POST"])
def api_fyp2_sandbox():
    from sandbox.behaviour import analyse
    from sandbox.report_reader import read_sandbox_report
    data = request.get_json(silent=True) or {}
    try:
        report = read_sandbox_report(data.get("report") or {})
    except (ValueError, TypeError) as e:
        return jsonify({"error": str(e)}), 400
    model = get_model("fake:reference") if data.get("write_rules") else None
    res = analyse(report, lib(), _lstm_dir(), data.get("name") or "dashboard sandbox report", model,
                  cape_model_dir=_cape_dir(), raw=data.get("report"))
    return jsonify(res)


@bp.route("/api/coverage/now")
def api_coverage_now():
    cov = tracker.current_coverage(lib())
    return jsonify({"counts": tracker.counts(cov), "by_tactic": tracker.by_tactic(cov), "techniques": cov})


@bp.route("/api/coverage/history")
def api_coverage_history():
    return jsonify({"snapshots": hist().list()})


@bp.route("/api/coverage/snapshot", methods=["POST"])
def api_coverage_snapshot():
    note = (request.get_json(silent=True) or {}).get("note", "")
    return jsonify(tracker.take_snapshot(lib(), hist(), note))
