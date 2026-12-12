# RQ4 test plan (frozen 2026-12-12, before any ranking was computed)

RQ4 (proposal): does threat-intelligence-driven prioritisation produce a detection backlog that
aligns better with real-world attack techniques than CVSS-sorted or random-order baselines?

## What is tested
The threat-informed score that export/prioritisation.py uses: for each technique, the number of
distinct MITRE ATT&CK groups that use it (data/groups_cache.json, MITRE TAXII data saved 2026-12-03).
The shipped backlog also sorts by our own coverage first; that step is about what we have already
built, not about threat relevance, so the main test uses the group score alone. The shipped order is
reported as a second line.

## Universe and IDs
- All active Enterprise ATT&CK parent techniques in ATT&CK 20.1 (227), from data/rq4/attack_ids.json.
- Sub-techniques are folded into their parent. Old IDs are mapped to current ones with MITRE's own
  revoked-by links (for example T1562 Impair Defenses -> T1685). IDs that are deprecated or unknown
  are dropped and counted in the output.

## Orderings (higher score = earlier in the backlog)
1. Threat-informed (ours): number of distinct groups using the parent or any of its sub-techniques.
2. CVSS baseline: highest CVSS v3 base score among the CISA Known Exploited Vulnerabilities mapped to
   the technique by MITRE CTID (data/rq4/kev_attack_mappings.json, any mapping type, sub-techniques
   folded, IDs mapped to 20.1). A technique with no mapped CVE scores 0.
3. Random baseline: 10,000 uniformly random orders, seed 100.
Ties share the average of the ranks they span (mid-rank), so no ordering gains from tie order.

## Ground truth (data/rq4/ground_truth.json)
- G1 Red Canary 2026 top 10 (customer detections in 2025).
- G2 Picus Red Report 2026 top 10 (malware analysis in 2025).
- G1 and G2 are scored separately and together (union), each folded to parents.

## Metrics
- Primary: AUC. For each ground-truth technique, the share of non-ground-truth techniques ranked
  below it (ties count one half), averaged. 0.5 = no better than random, 1.0 = all ground-truth
  techniques first.
- Secondary: how many ground-truth techniques are in the top 20; mean rank of the ground truth.
- Random baseline: mean AUC of the random orders and the share of random orders with AUC at least
  as high as the ordering tested (a one-sided p-value).

## Decision rule (fixed now)
RQ4 is answered "yes" for a baseline only if, on G1 and on G2 separately, the threat-informed AUC is
higher than that baseline's AUC; for random, also p < 0.05 on both. Anything else is reported as
"no" or "mixed", with the numbers.

## Known limits (stated before the run)
- Each list has only 10 techniques, so a small difference is not meaningful.
- MITRE group mappings come from public threat reports; Red Canary and Picus use their own
  telemetry and sandboxes, but some underlying public sources may overlap.
- CVSS scores vulnerabilities, not techniques. The baseline is the closest fair version: techniques
  linked to the most severe exploited CVEs first. Only 97 of the 227 parents have a mapped CVE
  (counted from the mapping file before the run); the other 130 tie at 0.
- The group data (2026-12-03) is newer than both ground-truth years (2025): groups added in 2026 are
  included.
