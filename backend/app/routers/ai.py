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
