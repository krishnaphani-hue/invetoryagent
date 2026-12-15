"""Transparent 0-100 risk score per CVE. Every point comes from a rule here; there is no model.

CVSS v3 up to 20, EPSS up to 40 on a log scale (EPSS is very skewed), exploit availability up to 25
(public PoC 10, Nuclei template 7, Metasploit module 8), and CISA KEV (confirmed exploited) 15 plus a floor of 85.
`parts` lists the points so a person can see why.
"""
import math

KEV_FLOOR = 85.0


def _f(v) -> float | None:
    try:
        return None if v is None else float(v)
    except (TypeError, ValueError):
        return None


def parts(row: dict) -> dict:
    cvss = _f(row.get("cvss_v3"))
    epss = _f(row.get("epss"))
    epss_pts = 0.0
    if epss is not None and epss > 1e-4:
        epss_pts = 40.0 * max(0.0, min(1.0, (math.log10(min(epss, 1.0)) + 4) / 4))
    exploit = min(25.0, (10 if row.get("has_public_poc") else 0) + (7 if row.get("has_nuclei") else 0)
                  + (8 if row.get("has_metasploit") else 0))
    return {"cvss": round(20.0 * max(0.0, min(10.0, cvss)) / 10.0, 1) if cvss is not None else 0.0,
            "epss": round(epss_pts, 1), "exploit": round(exploit, 1), "kev": 15.0 if row.get("is_cisa_kev") else 0.0}


def score(row: dict) -> float:
    s = min(100.0, sum(parts(row).values()))
    return round(max(s, KEV_FLOOR) if row.get("is_cisa_kev") else s, 1)
