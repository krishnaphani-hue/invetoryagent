"""Read-only LangChain tools. Every number the agents state comes from one of these (SQL / existing services).

No tool writes. Remediation state changes, scans and uploads stay with people and the existing routes.
Results are capped (AI_AGENT_MAX_ROWS) and returned as JSON text, so the model can quote them.
"""
import json
from datetime import datetime, timedelta, timezone

from langchain_core.tools import tool
from sqlalchemy import func, select

from app import db
from app.ai import rag
from app.config import settings
from app.deps import scope_machines
from app.models import InstalledSoftware, ListeningPort, Machine, Remediation
from app.routers import threat
from app.services.queries import current_snapshot_ids, exposed_py, ilike_any


def _j(obj) -> str:
    return json.dumps(obj, default=str, ensure_ascii=False)


def _cap(n: int | None = None) -> int:
    return max(1, min(n or settings.ai_agent_max_rows, settings.ai_agent_max_rows))


def _machine(s, hostname: str):
    exact = scope_machines(select(Machine).where(Machine.hostname.ilike(hostname)), None)
    return s.scalars(exact).first() or s.scalars(
        scope_machines(select(Machine).where(Machine.hostname.ilike(f"%{hostname}%")), None)).first()


@tool
def fleet_overview() -> str:
    """Headline numbers: how many machines, how many online, operating systems, and vulnerability totals."""
    with db.SessionLocal() as s:
        cutoff = datetime.now(timezone.utc) - timedelta(minutes=settings.online_minutes)
        total = s.scalar(scope_machines(select(func.count()).select_from(Machine), None))
        online = s.scalar(scope_machines(select(func.count()).select_from(Machine).where(Machine.last_seen >= cutoff), None))
        os_rows = s.execute(scope_machines(select(Machine.os, func.count()).group_by(Machine.os), None)).all()
        vulns = threat.summary(machine_id=[], session=s, owner_id=None)
    return _j({"machines": total, "online": online, "by_os": {(o or "unknown"): n for o, n in os_rows},
               "vulnerabilities": {k: vulns[k] for k in ("findings", "machines", "vulnerable", "review", "kev", "exploit")}})


@tool
def find_machines(query: str = "") -> str:
    """List machines whose hostname or OS contains the text (empty = all). Returns hostname, OS, last seen, profile."""
    with db.SessionLocal() as s:
        stmt = select(Machine).order_by(Machine.hostname)
        if query:
            stmt = stmt.where(ilike_any(query, Machine.hostname, Machine.os))
        rows = s.scalars(scope_machines(stmt, None).limit(_cap())).all()
    return _j([{"hostname": m.hostname, "os": m.os, "last_seen": m.last_seen, "criticality": m.criticality,
                "environment": m.environment, "owner": m.asset_owner} for m in rows])


@tool
def machine_software(hostname: str, name_contains: str = "") -> str:
    """Software currently installed on one machine (name, version, publisher), optionally filtered by name."""
    with db.SessionLocal() as s:
        m = _machine(s, hostname)
        if not m:
            return _j({"error": f"no machine matching '{hostname}'"})
        cur = current_snapshot_ids("software_count").subquery()
        stmt = (select(InstalledSoftware).join(cur, cur.c.snapshot_id == InstalledSoftware.snapshot_id)
                .where(InstalledSoftware.machine_id == m.id).order_by(InstalledSoftware.name))
        if name_contains:
            stmt = stmt.where(InstalledSoftware.name.ilike(f"%{name_contains}%"))
        rows = s.scalars(stmt).all()
    return _j({"hostname": m.hostname, "total_matching": len(rows),
               "software": [{"name": r.name, "version": r.version, "publisher": r.publisher} for r in rows[:_cap(50)]]})


@tool
def machine_ports(hostname: str, exposed_only: bool = True) -> str:
    """Listening ports on one machine. exposed_only keeps ports that are not bound to loopback only."""
    with db.SessionLocal() as s:
        m = _machine(s, hostname)
        if not m:
            return _j({"error": f"no machine matching '{hostname}'"})
        cur = current_snapshot_ids("port_count").subquery()
        rows = s.scalars(select(ListeningPort).join(cur, cur.c.snapshot_id == ListeningPort.snapshot_id)
                         .where(ListeningPort.machine_id == m.id).order_by(ListeningPort.port)).all()
    out = [{"protocol": p.protocol, "port": p.port, "address": p.local_address, "process": p.process_name,
            "exposed": exposed_py(p.local_address)} for p in rows]
    if exposed_only:
        out = [p for p in out if p["exposed"]]
    return _j({"hostname": m.hostname, "ports": out[:_cap(60)], "total": len(out)})


@tool
def find_software(name_contains: str) -> str:
    """Which machines have software whose name contains the text, with versions (fleet-wide)."""
    with db.SessionLocal() as s:
        cur = current_snapshot_ids("software_count").subquery()
        rows = s.execute(
            scope_machines(select(Machine.hostname, InstalledSoftware.name, InstalledSoftware.version)
                           .join(InstalledSoftware, InstalledSoftware.machine_id == Machine.id)
                           .join(cur, cur.c.snapshot_id == InstalledSoftware.snapshot_id)
                           .where(InstalledSoftware.name.ilike(f"%{name_contains}%"))
                           .order_by(InstalledSoftware.name, Machine.hostname), None)).all()
    return _j({"total": len(rows), "rows": [{"hostname": h, "name": n, "version": v} for h, n, v in rows[:_cap(60)]]})


@tool
def list_findings(status: str = "actionable", text: str = "", kev_only: bool = False, hostname: str = "") -> str:
    """Vulnerability findings, riskiest first. status: actionable | vulnerable | review | ruled_out | all.
    text filters on CVE id or software name; hostname limits to one machine."""
    if status not in ("actionable", "vulnerable", "review", "ruled_out", "all"):
        return _j({"error": "status must be actionable, vulnerable, review, ruled_out or all"})
    with db.SessionLocal() as s:
        ids = []
        if hostname:
            m = _machine(s, hostname)
            if not m:
                return _j({"error": f"no machine matching '{hostname}'"})
            ids = [m.id]
        res = threat.list_vulnerabilities(status=status, machine_id=ids, q=text or None, kev_only=kev_only,
                                          exploit_only=False, severity=[], limit=_cap(), offset=0,
                                          session=s, owner_id=None)
    keep = ("hostname", "software_name", "software_version", "cve_id", "status", "severity", "cvss_v3", "risk",
            "is_cisa_kev", "fixed_version", "vulnerable_range", "confidence", "exposed", "reason")
    return _j({"total": res["total"], "shown": [{k: i[k] for k in keep} for i in res["items"]]})


@tool
def findings_summary() -> str:
    """Totals of actionable findings: by severity, KEV, exploit availability, and the ten riskiest CVEs."""
    with db.SessionLocal() as s:
        return _j(threat.summary(machine_id=[], session=s, owner_id=None))


@tool
def remediation_items(state: str = "", hostname: str = "") -> str:
    """Tracked fixes: state (open, in_progress, fixed, verified, ...), due date and whether overdue."""
    now = datetime.now(timezone.utc)
    with db.SessionLocal() as s:
        stmt = scope_machines(select(Remediation, Machine.hostname).join(Machine, Machine.id == Remediation.machine_id), None)
        if state:
            stmt = stmt.where(Remediation.state == state)
        if hostname:
            stmt = stmt.where(Machine.hostname.ilike(f"%{hostname}%"))
        rows = s.execute(stmt.order_by(Remediation.due_at).limit(_cap())).all()
    return _j([{"hostname": h, "software": r.software_name, "cve": r.cve_id, "state": r.state, "assignee": r.assignee,
                "due_at": r.due_at,
                "overdue": r.state in ("open", "in_progress", "fixed") and r.due_at < now} for r, h in rows])


@tool
def search_knowledge(query: str, kind: str = "") -> str:
    """Semantic search (RAG) over the project docs and the inventory. kind: doc | machine | finding | empty for all.
    Use it for how-to / design / format questions, and to find machines or CVEs by description."""
    return _j(rag.search(query, k=5, kind=kind or None))


from app.ai.ati import ati_lookup  # noqa: E402  (defined beside the ATI client; listed with the other tools)

INVENTORY_TOOLS = [fleet_overview, find_machines, machine_software, machine_ports, find_software, search_knowledge]
VULNERABILITY_TOOLS = [findings_summary, list_findings, find_software, ati_lookup, search_knowledge]
THREAT_INTEL_TOOLS = [ati_lookup, list_findings, search_knowledge]
REMEDIATION_TOOLS = [remediation_items, list_findings, find_machines]
KNOWLEDGE_TOOLS = [search_knowledge]
ALL_NAMES = sorted({t.name for t in INVENTORY_TOOLS + VULNERABILITY_TOOLS + THREAT_INTEL_TOOLS + REMEDIATION_TOOLS + KNOWLEDGE_TOOLS})
