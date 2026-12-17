"""RAG: a vector index over (a) the project docs and (b) the current inventory and findings.

Documents carry metadata (kind, source, machine_id) so answers can cite where a passage came from. The index lives in
memory and is rebuilt when older than AI_RAG_TTL_SECONDS (or on demand): inventory changes every few minutes and
the whole fleet is small enough that a rebuild takes well under a second with the offline embedding.
Retrieval only supplies TEXT to read; numbers the agents state still come from the SQL tools.
"""
import re
import threading
import time
from pathlib import Path

from langchain_core.documents import Document
from langchain_core.vectorstores import InMemoryVectorStore
from sqlalchemy import select

from app import db
from app.ai.llm import get_embeddings
from app.config import REPO_ROOT, settings
from app.models import InstalledSoftware, ListeningPort, Machine, ThreatMatch
from app.services.queries import current_snapshot_ids, exposed_py

DOC_FILES = ("README.md", "docs/DESIGN.md", "docs/COLLECTOR_API.md")
CHUNK_CHARS = 1200

_ati_docs: dict[str, Document] = {}   # CVE records seen from ATI; survive index rebuilds, searchable when ATI is down
_lock = threading.Lock()
_store: InMemoryVectorStore | None = None
_built_at = 0.0


def split_markdown(text: str, source: str) -> list[Document]:
    """Split on headings, then pack paragraphs up to CHUNK_CHARS; each chunk remembers its heading."""
    docs: list[Document] = []
    heading = ""
    buf: list[str] = []

    def flush():
        body = "\n".join(buf).strip()
        buf.clear()
        if body:
            docs.append(Document(page_content=f"{heading}\n{body}".strip(),
                                 metadata={"kind": "doc", "source": source, "section": heading}))

    size = 0
    for para in re.split(r"\n\s*\n", text):
        m = re.match(r"^(#{1,4})\s+(.*)", para)
        if m:
            flush()
            size = 0
            heading = m.group(2).strip()
            para = para[m.end():].strip()
            if not para:
                continue
        if size + len(para) > CHUNK_CHARS and buf:
            flush()
            size = 0
        buf.append(para)
        size += len(para)
    flush()
    return docs


def doc_documents(root: Path = REPO_ROOT) -> list[Document]:
    out: list[Document] = []
    for rel in DOC_FILES:
        p = root / rel
        if p.is_file():
            out += split_markdown(p.read_text(encoding="utf-8", errors="replace"), rel)
    return out


def inventory_documents() -> list[Document]:
    """One passage per machine (profile, software, exposed ports) and one per vulnerable/review finding."""
    docs: list[Document] = []
    with db.SessionLocal() as s:
        sw_cur = current_snapshot_ids("software_count").subquery()
        pt_cur = current_snapshot_ids("port_count").subquery()
        software: dict = {}
        for r in s.execute(select(InstalledSoftware.machine_id, InstalledSoftware.name, InstalledSoftware.version)
                           .join(sw_cur, sw_cur.c.snapshot_id == InstalledSoftware.snapshot_id)):
            software.setdefault(r.machine_id, []).append(f"{r.name} {r.version or ''}".strip())
        ports: dict = {}
        for p in s.scalars(select(ListeningPort).join(pt_cur, pt_cur.c.snapshot_id == ListeningPort.snapshot_id)):
            if exposed_py(p.local_address):
                ports.setdefault(p.machine_id, []).append(f"{p.protocol}/{p.port} {p.process_name or ''}".strip())
        for m in s.scalars(select(Machine)):
            sw = sorted(software.get(m.id, []))
            text = (f"Machine {m.hostname}. OS: {m.os}. Criticality: {m.criticality or 'unset'}. "
                    f"Environment: {m.environment or 'unset'}. Owner: {m.asset_owner or 'unset'}. "
                    f"Installed software ({len(sw)}): {'; '.join(sw[:200])}. "
                    f"Exposed listening ports: {', '.join(sorted(set(ports.get(m.id, [])))[:60]) or 'none'}.")
            docs.append(Document(page_content=text, metadata={"kind": "machine", "source": f"machine:{m.hostname}",
                                                                "machine_id": str(m.id)}))
        for t in s.scalars(select(ThreatMatch).where(ThreatMatch.status.in_(("vulnerable", "review")))
                           .order_by(ThreatMatch.ati_score.desc().nulls_last()).limit(2000)):
            text = (f"{t.cve_id} affects {t.software_name} {t.software_version} (status {t.status}, "
                    f"severity {t.severity}, CVSS {t.cvss_v3}, KEV {t.is_cisa_kev}). Affected range: "
                    f"{t.vulnerable_range or 'unknown'}. Fixed in: {t.fixed_version or 'unknown'}. {t.reason or ''}")
            docs.append(Document(page_content=text, metadata={"kind": "finding", "source": t.cve_id}))
    return docs


def build_store(extra: list[Document] | None = None) -> InMemoryVectorStore:
    store = InMemoryVectorStore(get_embeddings())
    docs = doc_documents() + inventory_documents() + list(_ati_docs.values()) + (extra or [])
    if docs:
        store.add_documents(docs)
    return store


def get_store(force: bool = False) -> InMemoryVectorStore:
    global _store, _built_at
    with _lock:
        if force or _store is None or time.time() - _built_at > settings.ai_rag_ttl_seconds:
            _store = build_store()
            _built_at = time.time()
        return _store


def remember_ati(records: list[dict]) -> int:
    """Keep ATI CVE records as RAG passages (kind "ati"): found by description later, even if ATI is offline."""
    docs = []
    for r in records:
        cve = r.get("cve_id")
        if not cve:
            continue
        text = (f"{cve} ({r.get('affected_vendor')} {r.get('affected_product')}). Severity {r.get('severity')}, "
                f"CVSS {r.get('cvss_v3_score')}, EPSS {r.get('epss_score')}, CISA KEV {bool(r.get('is_cisa_kev'))}, "
                f"public PoC {bool(r.get('has_public_poc'))}, Metasploit {bool(r.get('has_metasploit'))}, "
                f"Nuclei {bool(r.get('has_nuclei'))}. {r.get('ai_summary') or r.get('description') or ''}")
        docs.append(Document(page_content=text, metadata={"kind": "ati", "source": f"ati:{cve}"}))
    with _lock:
        for d in docs:
            _ati_docs[d.metadata["source"]] = d
        if docs and _store is not None:
            _store.add_documents(docs)
    return len(docs)


def reset(clear_ati: bool = False) -> None:
    global _store
    with _lock:
        _store = None
        if clear_ati:
            _ati_docs.clear()


def search(query: str, k: int = 5, kind: str | None = None) -> list[dict]:
    store = get_store()
    flt = (lambda d: d.metadata.get("kind") == kind) if kind else None
    hits = store.similarity_search_with_score(query, k=k, filter=flt)
    return [{"source": d.metadata.get("source"), "kind": d.metadata.get("kind"), "score": round(float(sc), 3),
             "text": d.page_content[:900]} for d, sc in hits]
