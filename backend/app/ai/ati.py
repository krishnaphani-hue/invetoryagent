"""ATI (Advanced-Threat-Intelligence) access for the agents: a LangChain tool, live over HTTP, backed by RAG.

Same rules as services/threat_intel.py: ATI is reached only through AtiClient; its answers are risk DATA (KEV, EPSS,
exploit flags), never a verdict on whether an installed version is affected (that stays NVD ranges + code).
Every record that comes back is also kept as a RAG passage (kind "ati"), so when ATI is down the tool says so and
still returns what it saw earlier instead of failing the whole question.
"""
import json
import re
from typing import Callable

import httpx
from langchain_core.tools import tool
from sqlalchemy import func, select

from app import db
from app.ai import rag
from app.config import settings
from app.models import Machine, ThreatMatch
from app.services.threat_intel import AtiClient
from app.ti.store import LocalTiClient

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
KEEP = ("cve_id", "affected_vendor", "affected_product", "severity", "cvss_v3_score", "epss_score", "is_cisa_kev",
        "has_public_poc", "has_metasploit", "has_nuclei", "ai_summary")

# Tests replace this to use httpx.MockTransport; None = the real client from ATI_URL.
client_factory: Callable[[], AtiClient] | None = None


def _client():
    if client_factory:
        return client_factory()
    if not settings.ati_url:
        return LocalTiClient()  # the crew's own CVE store (app/ti)
    return AtiClient(settings.ati_url, timeout=min(settings.ati_timeout_seconds, 15))


def _trim(rec: dict) -> dict:
    out = {k: rec.get(k) for k in KEEP if k in rec}
    if out.get("ai_summary"):
        out["ai_summary"] = str(out["ai_summary"])[:400]
    return out


def _exposure_here(cve_id: str) -> dict:
    """How many of OUR machines the stored findings say this CVE touches (from the scan, not from ATI)."""
    with db.SessionLocal() as s:
        rows = s.execute(select(ThreatMatch.status, func.count()).where(ThreatMatch.cve_id == cve_id.upper())
                         .group_by(ThreatMatch.status)).all()
        n_machines = s.scalar(select(func.count()).select_from(Machine))
    return {"applications_by_status": {st: n for st, n in rows}, "machines_in_inventory": n_machines}


@tool
def ati_lookup(query: str) -> str:
    """Ask the threat-intelligence store (ATI when ATI_URL is set, otherwise this server's own crew data). Give a CVE id (CVE-2024-1234) for its record: severity, CVSS,
    EPSS exploit probability, CISA KEV, public exploits, plus how our own findings relate. Give a product or
    vendor word (chrome, openssl) to list its highest-CVSS CVEs. If ATI is unreachable, says so and returns
    earlier ATI records found by meaning (cache)."""
    query = (query or "").strip()
    if not query:
        return json.dumps({"error": "give a CVE id or a product/vendor word"})
    cve = CVE_RE.search(query)
    try:
        c = _client()
        try:
            if cve:
                rec = c.cve_detail(cve.group(0).upper())
                if rec is None:
                    return json.dumps({"ati": "ok", "cve": cve.group(0).upper(), "found": False})
                rag.remember_ati([rec])
                return json.dumps({"ati": "ok", "found": True, "record": _trim(rec),
                                   "our_findings": _exposure_here(rec.get("cve_id") or cve.group(0))}, default=str)
            recs = c.search_cves(query, max_pages=1)
        finally:
            c.close()
    except (httpx.HTTPError, OSError) as e:
        return json.dumps({"ati": "unavailable", "error": type(e).__name__,
                           "note": "ATI did not answer; these are earlier ATI records matching the question",
                           "cached": rag.search(query, k=5, kind="ati")})
    rag.remember_ati(recs)
    top = recs[: settings.ai_agent_max_rows]
    return json.dumps({"ati": "ok", "total_returned": len(recs), "top": [_trim(r) for r in top]}, default=str)
