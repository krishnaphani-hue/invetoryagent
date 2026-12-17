# ==============================================================================
# Description: Bridge to the Asset Inventory Server (optional). Powers the "Asset Inventory" tab of the
#              Command Center: machines, installed software and the vulnerable-software findings that the
#              inventory server computes from ATI's CVEs.
#
# Set INVENTORY_URL (for example http://127.0.0.1:8080) in .env to turn it on. The browser talks only to this
# backend; the calls below are an explicit allow-list (read-only, plus starting a scan), not an open proxy.
# ==============================================================================
import os
from typing import List, Literal, Optional

import requests
from fastapi import APIRouter, HTTPException, Query

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

router = APIRouter(prefix="/api/inventory", tags=["asset-inventory"])

TIMEOUT_SECONDS = 20


def _base_url() -> str:
    return (os.getenv("INVENTORY_URL") or "").strip().rstrip("/")


def _call(method: str, path: str, params: Optional[dict] = None, json_body: Optional[dict] = None, timeout: int = TIMEOUT_SECONDS):
    base = _base_url()
    if not base:
        raise HTTPException(
            status_code=503,
            detail="INVENTORY_URL is not set. Add INVENTORY_URL=http://127.0.0.1:8080 to .env and restart ATI.",
        )
    try:
        r = requests.request(method, f"{base}/api/v1{path}", params=params, json=json_body, timeout=timeout)
    except requests.RequestException as e:
        raise HTTPException(status_code=502, detail=f"Asset Inventory Server not reachable at {base} ({e.__class__.__name__}).")
    if r.status_code >= 400:
        try:
            detail = r.json().get("detail", r.text)
        except ValueError:
            detail = r.text
        # pass through the answers the UI handles itself; everything else is an upstream failure
        raise HTTPException(status_code=r.status_code if r.status_code in (404, 409, 503) else 502, detail=str(detail)[:300])
    return r.json()


def _optional(path: str, params: Optional[dict] = None):
    """Like _call, but None instead of an error (an older inventory server may lack the vulnerability endpoints)."""
    try:
        return _call("GET", path, params)
    except HTTPException:
        return None


@router.get("/status")
def inventory_status():
    """Is the bridge configured, and does the inventory server answer?"""
    base = _base_url()
    if not base:
        return {"configured": False, "url": None, "reachable": False, "error": None}
    try:
        _call("GET", "/stats", {"hours": 24})
        return {"configured": True, "url": base, "reachable": True, "error": None}
    except HTTPException as e:
        return {"configured": True, "url": base, "reachable": False, "error": e.detail}


@router.get("/overview")
def inventory_overview():
    """Headline numbers: inventory stats, vulnerability summary and the state of the last matching scan."""
    return {
        "stats": _call("GET", "/stats", {"hours": 24}),
        "vulnerabilities": _optional("/vulnerabilities/summary"),
        "scan": _optional("/vulnerabilities/status"),
    }


@router.get("/machines")
def inventory_machines():
    return _call("GET", "/machines", {"limit": 5000})


@router.get("/software")
def inventory_software(q: Optional[str] = None):
    return _call("GET", "/software", {"q": q or None, "limit": 2000})


@router.get("/findings")
def inventory_findings(
    status: Literal["actionable", "vulnerable", "review", "ruled_out", "all"] = "actionable",
    q: Optional[str] = None,
    kev_only: bool = False,
    exploit_only: bool = False,
    machine_id: List[str] = Query(default=[]),
    limit: int = Query(1000, ge=1, le=10000),
):
    """Installed software affected by CVEs, riskiest first, one row per machine, application and CVE."""
    return _call("GET", "/vulnerabilities", {
        "status": status,
        "q": q or None,
        "kev_only": "true" if kev_only else None,
        "exploit_only": "true" if exploit_only else None,
        "machine_id": machine_id or None,
        "limit": limit,
    })


@router.post("/scan")
def inventory_scan():
    """Ask the inventory server to match its installed software against ATI's CVEs now."""
    return _call("POST", "/vulnerabilities/scan")


# ---- AI assistant (agents + RAG on the inventory server): the same explicit allow-list, nothing else is proxied -------

@router.get("/ai/status")
def ai_status():
    """Is a language model configured on the inventory server, and what does the threat crew know?"""
    return {"assistant": _call("GET", "/ai/status"), "crew": _optional("/ai/crew/status")}


@router.post("/ai/chat")
def ai_chat(body: dict):
    """One question for the inventory server's agent team. A small local model can take a minute, so wait up to 5 minutes."""
    question = str((body or {}).get("question", "")).strip()
    if len(question) < 2 or len(question) > 2000:
        raise HTTPException(status_code=422, detail="Ask a question of 2 to 2000 characters.")
    return _call("POST", "/ai/chat", json_body={"question": question}, timeout=300)
