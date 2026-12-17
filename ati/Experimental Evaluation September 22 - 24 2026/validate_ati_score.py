"""Validate the ATI risk score (backend/risk_score.py) against CISA KEV outcomes in evaluation_dataset.db.

The score used here is `model_score`, which IGNORES the KEV flag, so the test is not circular: can a score built only
from CVSS, EPSS, exploit availability and in-the-wild signals tell KEV CVEs from non-KEV CVEs?
Reports AUC (rank-based, ties averaged), precision/recall at top-N, and the same numbers for CVSS alone and EPSS alone.
Standard library only.   
Usage: python validate_ati_score.py [--db PATH] [--complete-only]
  --db             SQLite file with a cve_main table (default: evaluation_dataset.db next to this script;
                   ../data/cve_database.db is the live database)
  --complete-only  keep only CVEs that have BOTH a CVSS v3 score and an EPSS score. Needed because KEV rows are often
                   ingested from the CISA catalog without NVD data: a missing score then looks like "not KEV" and
                   inverts the result (the evaluation dataset has CVSS for only 10 of its 254 KEV rows).
"""
import argparse
import os
import sqlite3
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..")))
from backend import risk_score  # noqa: E402


def auc(scores, labels):
    pairs = sorted(zip(scores, labels))
    ranks, i = [0.0] * len(pairs), 0
    while i < len(pairs):
        j = i
        while j < len(pairs) and pairs[j][0] == pairs[i][0]:
            j += 1
        for k in range(i, j):
            ranks[k] = (i + j + 1) / 2.0
        i = j
    pos = sum(l for _, l in pairs)
    neg = len(pairs) - pos
    if not pos or not neg:
        return float("nan")
    return (sum(r for r, (_, l) in zip(ranks, pairs) if l) - pos * (pos + 1) / 2) / (pos * neg)


def at_top(scores, labels, n):
    order = sorted(range(len(scores)), key=lambda i: -scores[i])[:n]
    hit = sum(labels[i] for i in order)
    return hit / n, hit / max(1, sum(labels))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=os.path.join(HERE, "evaluation_dataset.db"))
    ap.add_argument("--complete-only", action="store_true")
    args = ap.parse_args()
    c = sqlite3.connect("file:" + os.path.abspath(args.db).replace("\\", "/") + "?mode=ro", uri=True)
    c.row_factory = sqlite3.Row
    where = " WHERE cvss_v3_score IS NOT NULL AND epss_score IS NOT NULL" if args.complete_only else ""
    rows = [dict(r) for r in c.execute("SELECT * FROM cve_main" + where)]
    print(f"Database: {args.db}   complete-only: {args.complete_only}")
    labels = [1 if r["is_cisa_kev"] else 0 for r in rows]
    print(f"CVEs: {len(rows)}   KEV: {sum(labels)} ({100 * sum(labels) / len(rows):.0f}%)   "
          f"with CVSS: {sum(r['cvss_v3_score'] is not None for r in rows)}   with EPSS: {sum(r['epss_score'] is not None for r in rows)}")
    cands = {
        "ATI model score (no KEV)": [risk_score.model_score(r) for r in rows],
        "CVSS alone": [r["cvss_v3_score"] or 0 for r in rows],
        "EPSS alone": [r["epss_score"] or 0 for r in rows],
        "Exploit flags alone": [risk_score.score_parts(r)["exploit"] + risk_score.score_parts(r)["wild"] for r in rows],
    }
    print(f"\n{'score':<28}{'AUC':>7}{'P@25':>8}{'P@50':>8}{'P@100':>8}{'R@100':>8}")
    for name, sc in cands.items():
        p25, _ = at_top(sc, labels, 25)
        p50, _ = at_top(sc, labels, 50)
        p100, r100 = at_top(sc, labels, 100)
        print(f"{name:<28}{auc(sc, labels):>7.3f}{p25:>8.2f}{p50:>8.2f}{p100:>8.2f}{r100:>8.2f}")
    print("\nBase rate (random ranking) precision:", f"{sum(labels) / len(rows):.2f}")


if __name__ == "__main__":
    main()
