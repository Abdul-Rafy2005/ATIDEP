"""
RQ4: does the threat-informed backlog rank real-world techniques higher than CVSS or random order?

Follows data/rq4/PLAN.md (frozen 2026-12-12, commit 7280040, before the first run). Inputs:
data/groups_cache.json, data/rq4/attack_ids.json, kev_attack_mappings.json, kev_cvss.csv,
ground_truth.json. Writes results/rq4/<stamp>/rq4.md and rq4.json.

Usage: python tools/eval_rq4.py [--out DIR]
"""
import argparse
import csv
import datetime
import json
import os
import sys

import numpy as np

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DATA = os.path.join(REPO, "data", "rq4")
SEED = 100
N_RANDOM = 10_000
TOP_K = 20


def load_json(name, folder=DATA):
    with open(os.path.join(folder, name), encoding="utf-8") as f:
        return json.load(f)


def current_parent(tid, ids):
    """Current parent ID for any technique ID (old IDs via revoked-by), or None if dropped."""
    cur = ids["map"].get(tid)
    return cur.split(".")[0] if cur else None


def universe(ids):
    """Active Enterprise parent techniques."""
    return sorted(t for t in ids["active"] if "." not in t)


def group_scores(groups, ids):
    """{parent: distinct groups using it or a sub-technique}, and the IDs that could not be mapped."""
    users, dropped = {}, set()
    for group, techs in groups.items():
        for t in techs:
            p = current_parent(t, ids)
            if p is None:
                dropped.add(t)
            else:
                users.setdefault(p, set()).add(group)
    return {p: len(g) for p, g in users.items()}, sorted(dropped)


def cvss_scores(mappings, cvss_rows, ids):
    """{parent: highest CVSS of a KEV CVE mapped to it}, and the IDs that could not be mapped."""
    score = {r["cve"]: float(r["score"]) for r in cvss_rows if r["score"]}
    best, dropped = {}, set()
    for m in mappings:
        p = current_parent(m["attack_object_id"], ids)
        if p is None:
            dropped.add(m["attack_object_id"])
            continue
        s = score.get(m["capability_id"])
        if s is not None:
            best[p] = max(best.get(p, 0.0), s)
    return best, sorted(dropped)


def midranks(scores, techs):
    """{technique: rank}, 1 = first. Higher score first; tied techniques share the mean of their ranks."""
    order = sorted(techs, key=lambda t: -scores.get(t, 0))
    ranks, i = {}, 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and scores.get(order[j + 1], 0) == scores.get(order[i], 0):
            j += 1
        for t in order[i:j + 1]:
            ranks[t] = (i + 1 + j + 1) / 2
        i = j + 1
    return ranks


def auc(ranks, truth):
    """Share of non-truth techniques ranked below each truth technique (ties half), averaged."""
    truth = [t for t in truth if t in ranks]
    others = [r for t, r in ranks.items() if t not in truth]
    vals = [(sum(1 for r in others if r > ranks[t]) + 0.5 * sum(1 for r in others if r == ranks[t])) / len(others)
            for t in truth]
    return sum(vals) / len(vals)


def top_k(ranks, truth, k=TOP_K):
    return sum(1 for t in truth if ranks.get(t, 1e9) <= k)


def random_aucs(n_techs, n_truth, n=N_RANDOM, seed=SEED):
    """AUC of n random orders (no ties): truth items are positions 0..n_truth-1 of a permutation."""
    rng = np.random.default_rng(seed)
    n_other = n_techs - n_truth
    out = np.empty(n)
    for i in range(n):
        pos = np.sort(rng.permutation(n_techs)[:n_truth])  # 0 = first
        # others below a truth item at position p: (n_techs - 1 - p) minus truth items below it
        below = (n_techs - 1 - pos) - (n_truth - 1 - np.arange(n_truth))
        out[i] = below.sum() / (n_truth * n_other)
    return out


def shipped_ranks(groups, ids, techs):
    """Ranks under the order export/prioritisation.py ships (our coverage first, then group count),
    folded to parents by the first place a parent or any of its sub-techniques appears."""
    sys.path.insert(0, REPO)
    from export.prioritisation import _covered_techniques, _supported_technique_ids
    supported, covered = _supported_technique_ids(), _covered_techniques()
    users = {}
    for g, ts in groups.items():
        for t in ts:
            users.setdefault(ids["map"].get(t, t), set()).add(g)
    rows = []
    for t in ids["active"]:
        bucket = 0 if (t in supported and t not in covered) else (1 if t not in supported else 2)
        rows.append((bucket, -len(users.get(t, ())), t))
    rows.sort()
    first = {}
    for pos, (_, _, t) in enumerate(rows):
        first.setdefault(t.split(".")[0], pos)
    order = sorted((p for p in techs), key=lambda p: first.get(p, 10 ** 6))
    return {p: i + 1 for i, p in enumerate(order)}


def truth_sets(gt, ids):
    out, dropped = {}, []
    for name, lst in gt["lists"].items():
        parents = []
        for tid, _ in lst["ranked"]:
            p = current_parent(tid, ids)
            if p is None:
                dropped.append((name, tid))
            elif p not in parents:
                parents.append(p)
        out[name] = parents
    out["union"] = sorted({p for k, v in out.items() for p in v})
    return out, dropped


def evaluate(groups_path=os.path.join(REPO, "data", "groups_cache.json")):
    ids = load_json("attack_ids.json")
    gt = load_json("ground_truth.json")
    with open(groups_path, encoding="utf-8") as f:
        gcache = json.load(f)
    with open(os.path.join(DATA, "kev_cvss.csv"), encoding="utf-8") as f:
        cvss_rows = list(csv.DictReader(f))
    techs = universe(ids)
    g_score, g_drop = group_scores(gcache["groups"], ids)
    c_score, c_drop = cvss_scores(load_json("kev_attack_mappings.json")["mapping_objects"], cvss_rows, ids)
    orders = {"threat_informed": midranks(g_score, techs), "cvss": midranks(c_score, techs),
              "shipped_backlog": shipped_ranks(gcache["groups"], ids, techs)}
    truths, t_drop = truth_sets(gt, ids)
    res = {}
    for name, truth in truths.items():
        rnd = random_aucs(len(techs), len(truth))
        row = {"truth": truth, "random_mean_auc": round(float(rnd.mean()), 4),
               "random_auc_95": [round(float(np.percentile(rnd, 2.5)), 4), round(float(np.percentile(rnd, 97.5)), 4)],
               "random_mean_top_k": round(len(truth) * TOP_K / len(techs), 2)}
        for o, ranks in orders.items():
            a = auc(ranks, truth)
            row[o] = {"auc": round(a, 4), "top_k": top_k(ranks, truth), "mean_rank": round(
                sum(ranks[t] for t in truth) / len(truth), 1), "p_vs_random": round(float((rnd >= a).mean()), 4),
                "ranks": {t: ranks[t] for t in truth}}
        res[name] = row
    lists = [k for k in truths if k != "union"]
    ours = [res[k]["threat_informed"] for k in lists]
    decision = {
        "vs_cvss": "yes" if all(res[k]["threat_informed"]["auc"] > res[k]["cvss"]["auc"] for k in lists)
        else ("no" if all(res[k]["threat_informed"]["auc"] <= res[k]["cvss"]["auc"] for k in lists) else "mixed"),
        "vs_random": "yes" if all(o["auc"] > res[k]["random_mean_auc"] and o["p_vs_random"] < 0.05
                                  for k, o in zip(lists, ours)) else "no or mixed",
    }
    return {"date": datetime.datetime.now().isoformat(timespec="seconds"), "plan": "data/rq4/PLAN.md",
            "attack_version": ids["attack_version"], "universe": len(techs), "groups": len(gcache["groups"]),
            "groups_saved": gcache.get("saved"), "techniques_with_groups": sum(1 for t in techs if g_score.get(t)),
            "techniques_with_cvss": sum(1 for t in techs if c_score.get(t)),
            "dropped": {"groups": g_drop, "kev": c_drop, "truth": t_drop}, "k": TOP_K,
            "n_random": N_RANDOM, "results": res, "decision": decision,
            "names": {t: ids["active"][t]["name"] for t in techs}}


def to_md(r):
    L = [f"# RQ4 prioritisation test, {r['date'][:10]}", "",
         f"Plan: {r['plan']} (frozen before the run). ATT&CK {r['attack_version']}, {r['universe']} parent techniques. "
         f"Group data: {r['groups']} MITRE groups saved {r['groups_saved']}; {r['techniques_with_groups']} techniques "
         f"used by at least one group. CVSS: {r['techniques_with_cvss']} techniques with a mapped KEV CVE. "
         f"Random: {r['n_random']} orders, seed {SEED}.", "",
         f"**Decision (rule fixed in the plan): better than CVSS: {r['decision']['vs_cvss']}; "
         f"better than random: {r['decision']['vs_random']}.**", ""]
    for name, row in r["results"].items():
        L += [f"## {name} ({len(row['truth'])} techniques)", "",
              f"| Ordering | AUC | In top {r['k']} | Mean rank | p vs random |", "|---|---|---|---|---|"]
        for o in ("threat_informed", "cvss", "shipped_backlog"):
            x = row[o]
            L.append(f"| {o} | {x['auc']:.4f} | {x['top_k']} | {x['mean_rank']} | {x['p_vs_random']} |")
        lo, hi = row["random_auc_95"]
        L += [f"| random (mean of {r['n_random']}) | {row['random_mean_auc']:.4f} (95%: {lo} to {hi}) | "
              f"{row['random_mean_top_k']} | {(r['universe'] + 1) / 2} | - |", "",
              "| Technique | Name | Threat-informed rank | CVSS rank | Shipped rank |", "|---|---|---|---|---|"]
        for t in row["truth"]:
            L.append(f"| {t} | {r['names'].get(t, '')} | {row['threat_informed']['ranks'][t]} | "
                     f"{row['cvss']['ranks'][t]} | {row['shipped_backlog']['ranks'][t]} |")
        L.append("")
    d = r["dropped"]
    L += ["## IDs dropped (deprecated or unknown in this ATT&CK version)", "",
          f"- Group data: {', '.join(d['groups']) or 'none'}", f"- KEV mapping: {', '.join(d['kev']) or 'none'}",
          f"- Ground truth: {', '.join(f'{a}:{b}' for a, b in d['truth']) or 'none'}"]
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    r = evaluate()
    out = a.out or os.path.join(REPO, "results", "rq4", datetime.datetime.now().strftime("%Y%m%d_%H%M%S"))
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "rq4.json"), "w", encoding="utf-8") as f:
        json.dump({k: v for k, v in r.items() if k != "names"}, f, indent=1)
    with open(os.path.join(out, "rq4.md"), "w", encoding="utf-8") as f:
        f.write(to_md(r))
    print(to_md(r))
    print(f"Saved to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
