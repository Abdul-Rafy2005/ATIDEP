"""Flask routes for the rule library (FYP-II). Registered in dashboard/app.py."""
from flask import Blueprint, jsonify, request

from library.rule_library import RuleLibrary

bp = Blueprint("library", __name__)
_lib = None


def lib():
    global _lib
    if _lib is None:
        _lib = RuleLibrary()
    return _lib


def reset_library(path=None):
    """Point the API at another database (used by tests)."""
    global _lib
    if _lib is not None:
        _lib.close()
    _lib = RuleLibrary(path) if path else None


def _brief(r):
    return {k: r[k] for k in ("id", "technique", "version", "title", "source", "model", "prompt", "origin",
                              "created_at", "status", "verdict", "verdict_v1", "evasions_caught", "robust")}


@bp.route("/api/library")
def api_library():
    rows = lib().list_rules(request.args.get("technique"), request.args.get("status"))
    return jsonify({"summary": lib().summary(), "rules": [_brief(r) for r in rows]})


@bp.route("/api/library/rule/<int:rule_id>")
def api_library_rule(rule_id):
    r = lib().get(rule_id)
    if r is None:
        return jsonify({"error": "rule not found"}), 404
    return jsonify({"rule": r, "history": lib().history(rule_id)})


@bp.route("/api/library", methods=["POST"])
def api_library_add():
    data = request.get_json(silent=True) or {}
    try:
        r, created = lib().add_rule(data.get("technique"), data.get("rule", ""),
                                    source=data.get("source") or "manual", note=data.get("note"))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"rule": _brief(r), "created": created}), 201 if created else 200


@bp.route("/api/library/rule/<int:rule_id>/status", methods=["POST"])
def api_library_status(rule_id):
    data = request.get_json(silent=True) or {}
    try:
        r = lib().set_status(rule_id, data.get("status"), data.get("note"))
    except KeyError:
        return jsonify({"error": "rule not found"}), 404
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"rule": _brief(r)})


@bp.route("/api/library/<technique>/diff")
def api_library_diff(technique):
    try:
        a, b = int(request.args["a"]), int(request.args["b"])
        return jsonify({"diff": lib().diff(technique, a, b)})
    except (KeyError, ValueError) as e:
        return jsonify({"error": f"bad versions: {e}"}), 400


@bp.route("/api/library/<technique>/current")
def api_library_current(technique):
    r = lib().current(technique)
    if r is None:
        return jsonify({"error": "no ready rule for this technique"}), 404
    return jsonify({"rule": r})
