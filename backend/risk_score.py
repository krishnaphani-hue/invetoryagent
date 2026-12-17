"""ATI risk score: one 0-100 number per CVE, comparable in spirit to a vendor "VPR" but fully transparent.

Every point comes from a documented rule below; there is no model and no hidden weight. Two values are produced:

  ati_score_model  0-100 from CVSS, EPSS, exploit availability and in-the-wild signals ONLY. It deliberately ignores
                   the CISA KEV flag, so it can be validated against KEV outcomes without circular reasoning.
  ati_score        what is published: the model score, raised to a floor of KEV_FLOOR when CISA lists the CVE as
                   exploited (a confirmed exploitation is never "medium").

Weights (maximum points):
  CVSS v3 base score      20   cvss / 10 * 20
  EPSS probability        50   log scale: 0.0001 -> 0 points, 1.0 -> 50 points (EPSS is heavily skewed, so linear is useless)
  Exploit availability    20   public PoC 8, Nuclei template 6, Metasploit module 10 (capped at 20)
  In the wild / OSINT     10   confirmed exploited in the wild 10, else any OSINT mention 4

Missing inputs score 0 for that part. `ati_score_parts` lists the points so a person can see why.
"""
from __future__ import annotations

import math

KEV_FLOOR = 85
W_CVSS, W_EPSS, W_EXPLOIT, W_WILD = 20.0, 50.0, 20.0, 10.0
EPSS_LOW, EPSS_HIGH = 1e-4, 1.0


def _num(v) -> float | None:
    try:
        return None if v is None else float(v)
    except (TypeError, ValueError):
        return None


def epss_points(epss) -> float:
    e = _num(epss)
    if e is None or e <= EPSS_LOW:
        return 0.0
    frac = (math.log10(min(e, EPSS_HIGH)) - math.log10(EPSS_LOW)) / (math.log10(EPSS_HIGH) - math.log10(EPSS_LOW))
    return W_EPSS * max(0.0, min(1.0, frac))


def score_parts(row: dict) -> dict:
    cvss = _num(row.get("cvss_v3_score"))
    cvss_pts = W_CVSS * max(0.0, min(10.0, cvss)) / 10.0 if cvss is not None else 0.0
    exploit = 0.0
    if row.get("has_public_poc"):
        exploit += 8
    if row.get("has_nuclei"):
        exploit += 6
    if row.get("has_metasploit"):
        exploit += 10
    exploit = min(W_EXPLOIT, exploit)
    if row.get("is_exploited_in_wild"):
        wild = W_WILD
    elif (row.get("osint_mention_count") or 0) > 0:
        wild = 4.0
    else:
        wild = 0.0
    return {"cvss": round(cvss_pts, 1), "epss": round(epss_points(row.get("epss_score")), 1),
            "exploit": round(exploit, 1), "wild": round(wild, 1)}


def model_score(row: dict) -> float:
    """0-100, ignores KEV (used for validation against KEV)."""
    return round(min(100.0, sum(score_parts(row).values())), 1)


def ati_score(row: dict) -> float:
    s = model_score(row)
    return float(max(s, KEV_FLOOR)) if row.get("is_cisa_kev") else s


def band(score: float) -> str:
    return "critical" if score >= 80 else "high" if score >= 60 else "medium" if score >= 35 else "low"


def enrich(row: dict) -> dict:
    """Add the score fields to an API row (in place) and return it."""
    parts = score_parts(row)
    s = ati_score(row)
    row["ati_score"] = s
    row["ati_score_band"] = band(s)
    row["ati_score_parts"] = parts
    return row
