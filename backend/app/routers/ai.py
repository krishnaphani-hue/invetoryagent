"""AI agent endpoints: ask the agent team a question, inspect the RAG index."""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.ai import graph, rag
from app.ai.llm import model_configured
from app.deps import get_current_owner

router = APIRouter(prefix="/api/v1/ai", tags=["ai"])


class ChatIn(BaseModel):
    question: str = Field(min_length=2, max_length=2000)


@router.get("/status")
def ai_status(owner_id=Depends(get_current_owner)):
    return {"model_configured": model_configured()}


@router.post("/chat")
def chat(body: ChatIn, owner_id=Depends(get_current_owner)):
    """One question in, one answer out. The agents use read-only tools; `tools_used` shows what backed the answer."""
    try:
        return graph.ask(body.question)
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"The AI agent failed: {type(e).__name__}: {e}")


@router.post("/index/rebuild")
def rebuild_index(owner_id=Depends(get_current_owner)):
    store = rag.get_store(force=True)
    return {"passages": len(store.store)}


@router.get("/search")
def search(q: str, kind: str | None = None, owner_id=Depends(get_current_owner)):
    """Raw RAG retrieval (no model): the passages an agent would see."""
    return rag.search(q, k=8, kind=kind)


# ---------------------------------------------------------------- threat-intelligence crew (app/ti)

from app.ti import crew  # noqa: E402


@router.post("/crew/run", status_code=202)
def crew_run(owner_id=Depends(get_current_owner)):
    """Start the crew in the background: feeds -> exploit hunt -> score -> match against installed software."""
    if not crew.start_in_background():
        raise HTTPException(status_code=409, detail="The crew is already running.")
    return {"started": True}


@router.get("/crew/status")
def crew_status(owner_id=Depends(get_current_owner)):
    return crew.status()


@router.get("/crew/cves")
def crew_cves(q: str | None = None, severity: str | None = None, kev_only: bool = False, poc_only: bool = False,
              sort: str = "risk_score", limit: int = 50, offset: int = 0, owner_id=Depends(get_current_owner)):
    """CVE Explorer: the crew's CVE table, filterable and sortable (risk_score, cvss_v3, epss, published)."""
    from sqlalchemy import func, or_, select

    from app import db
    from app.models import TiCve
    from app.ti.store import to_record

    cols = {"risk_score": TiCve.risk_score, "cvss_v3": TiCve.cvss_v3, "epss": TiCve.epss, "published": TiCve.published}
    if sort not in cols:
        raise HTTPException(status_code=422, detail=f"sort must be one of {sorted(cols)}")
    stmt = select(TiCve)
    if q:
        pat = f"%{q}%"
        stmt = stmt.where(or_(TiCve.cve_id.ilike(pat), TiCve.vendor.ilike(pat), TiCve.product.ilike(pat), TiCve.description.ilike(pat)))
    if severity:
        stmt = stmt.where(func.lower(TiCve.severity) == severity.lower())
    if kev_only:
        stmt = stmt.where(TiCve.is_cisa_kev)
    if poc_only:
        stmt = stmt.where(TiCve.has_public_poc | TiCve.has_nuclei | TiCve.has_metasploit)
    with db.SessionLocal() as s:
        total = s.scalar(select(func.count()).select_from(stmt.subquery()))
        rows = s.scalars(stmt.order_by(cols[sort].desc().nulls_last(), TiCve.cve_id)
                         .limit(max(1, min(limit, 200))).offset(max(0, offset))).all()
        items = [{**to_record(r), "published": r.published, "description": (r.description or "")[:400]} for r in rows]
    return {"total": total, "items": items}
