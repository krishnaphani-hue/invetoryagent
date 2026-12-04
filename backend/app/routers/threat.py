"""Vulnerable software per machine: installed applications matched against Advanced-Threat-Intelligence CVEs.

Findings are stored per application (threat_matches, see services/threat_intel.py) and joined here with each
machine's current software, so every machine that has an affected version installed gets the finding.
"""
import uuid
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import JSONResponse
from sqlalchemy import Integer, Select, and_, case, distinct, func, literal_column, or_, select
from sqlalchemy.orm import Session

from app.config import settings
from app.db import get_session
from app.deps import get_current_owner, scope_machines
from app.models import Remediation, CveRange, InstalledSoftware, ListeningPort, Machine, ProductAlias, ThreatMatch
from app.services import product_resolver, threat_intel, triage
from app.services.queries import current_snapshot_ids, exposed_py, ilike_any

router = APIRouter(prefix="/api/v1/vulnerabilities", tags=["threat-intel"])

ACTIONABLE = ("vulnerable", "review")
TM = ThreatMatch
_HAS_EXPLOIT = or_(TM.has_public_poc, TM.has_metasploit, TM.has_nuclei)

# 0-100, higher = fix first. Base = ATI's CVE score (ATI's risk_score.py); older ATI versions send none, then the
# legacy formula below (CVSS dominates; KEV, a public exploit and EPSS raise it) is used. The machine's criticality
# then scales it: critical x1.2, high x1.1, medium or not set x1.0, low x0.8 (capped at 100).
_LEGACY = (
    func.coalesce(TM.cvss_v3, 0) * 5
    + case((TM.is_cisa_kev, 30), else_=0)
    + case((_HAS_EXPLOIT, 15), else_=0)
    + func.coalesce(TM.epss, 0) * 15
)
CRIT_FACTOR = case(
    (Machine.criticality == "critical", 1.2), (Machine.criticality == "high", 1.1),
    (Machine.criticality == "low", 0.8), else_=1.0,
)
RISK = func.least(100, func.round(func.coalesce(TM.ati_score, _LEGACY) * CRIT_FACTOR).cast(Integer))


def _findings(owner_id, status: str, machine_id: list[uuid.UUID], q: str | None, kev_only: bool,
              exploit_only: bool, severity: list[str]) -> Select:
    """Matches joined with the current software of every machine, with the filters applied."""
    cur = current_snapshot_ids("software_count").subquery()
    version = func.coalesce(InstalledSoftware.version, literal_column("''"))
    stmt = (
        select(
            InstalledSoftware.machine_id, Machine.hostname,
            InstalledSoftware.name.label("software_name"), InstalledSoftware.version.label("software_version"),
            InstalledSoftware.publisher, TM, RISK.label("risk"),
            Machine.criticality, Machine.environment, Machine.asset_owner,
        )
        .join(cur, cur.c.snapshot_id == InstalledSoftware.snapshot_id)
        .join(Machine, Machine.id == InstalledSoftware.machine_id)
        .join(TM, and_(TM.software_name == InstalledSoftware.name, TM.software_version == version))
    )
    if status == "actionable":
        stmt = stmt.where(TM.status.in_(ACTIONABLE))
    elif status != "all":
        stmt = stmt.where(TM.status == status)
    if machine_id:
        stmt = stmt.where(InstalledSoftware.machine_id.in_(machine_id))
    if q:
        stmt = stmt.where(ilike_any(q, InstalledSoftware.name, TM.cve_id, Machine.hostname, TM.product))
    if kev_only:
        stmt = stmt.where(TM.is_cisa_kev)
    if exploit_only:
        stmt = stmt.where(_HAS_EXPLOIT)
    if severity:
        stmt = stmt.where(func.lower(TM.severity).in_([s.lower() for s in severity]))
    return scope_machines(stmt, owner_id)


@router.get("")
def list_vulnerabilities(
    status: Literal["actionable", "vulnerable", "review", "ruled_out", "all"] = "actionable",
    machine_id: list[uuid.UUID] = Query(default=[]),
    q: str | None = None,
    kev_only: bool = False,
    exploit_only: bool = False,
    severity: list[str] = Query(default=[], description="Critical / High / Medium / Low (repeat the parameter)"),
    limit: int = Query(1000, ge=1, le=10000),
    offset: int = Query(0, ge=0),
    session: Session = Depends(get_session),
    owner_id=Depends(get_current_owner),
):
    """Findings, riskiest first: one row per machine, application and CVE."""
    base = _findings(owner_id, status, machine_id, q, kev_only, exploit_only, severity)
    total = session.scalar(select(func.count()).select_from(base.subquery()))
    rank = case((TM.status == "vulnerable", 0), (TM.status == "review", 1), else_=2)
    rows = session.execute(
        base.order_by(rank, RISK.desc(), TM.cve_id, Machine.hostname).limit(limit).offset(offset)
    ).all()

    # Listening ports of the same machines whose program path / name contains the application's product word.
    ports: dict[uuid.UUID, list[tuple]] = {}
    machine_ids = {r.machine_id for r in rows}
    if machine_ids:
        pcur = current_snapshot_ids("port_count").subquery()
        for p in session.execute(
            select(ListeningPort).join(pcur, pcur.c.snapshot_id == ListeningPort.snapshot_id)
            .where(ListeningPort.machine_id.in_(machine_ids))
        ).scalars():
            ports.setdefault(p.machine_id, []).append(
                (p.protocol, p.port, exposed_py(p.local_address), f"{p.path or ''} {p.process_name or ''}".lower())
            )

    tracked = {}
    if rows:
        for it in session.execute(select(Remediation).where(Remediation.machine_id.in_(machine_ids))).scalars():
            tracked[(it.machine_id, it.software_name, it.cve_id)] = it
    now = datetime.now(timezone.utc)
    items = []
    for r in rows:
        m: ThreatMatch = r.ThreatMatch
        t = tracked.get((r.machine_id, r.software_name, m.cve_id))
        tied = []
        for proto, port, exposed, hay in ports.get(r.machine_id, []):
            if m.match_token and m.match_token in hay and (proto, port) not in {(t["protocol"], t["port"]) for t in tied}:
                tied.append({"protocol": proto, "port": port, "exposed": exposed})
        tied.sort(key=lambda t: (not t["exposed"], t["port"]))
        items.append({
            "machine_id": str(r.machine_id), "hostname": r.hostname,
            "software_name": r.software_name, "software_version": r.software_version, "publisher": r.publisher,
            "cve_id": m.cve_id, "status": m.status, "reason": m.reason, "risk": r.risk,
            "severity": m.severity, "cvss_v3": m.cvss_v3, "epss": m.epss,
            "is_cisa_kev": m.is_cisa_kev, "has_public_poc": m.has_public_poc,
            "has_metasploit": m.has_metasploit, "has_nuclei": m.has_nuclei,
            "vulnerable_range": m.vulnerable_range, "fixed_version": m.fixed_version,
            "matched_vendor": m.vendor, "matched_product": m.product, "ai_summary": m.ai_summary,
            "match_source": m.match_source, "confidence": m.confidence, "fix_check": m.fix_check,
            "ati_score": m.ati_score, "criticality": r.criticality, "environment": r.environment,
            "asset_owner": r.asset_owner,
            "remediation": None if t is None else {"id": str(t.id), "state": t.state, "due_at": t.due_at,
                                                    "overdue": t.state in ("open", "in_progress", "fixed") and t.due_at < now},
            "exposed": any(t["exposed"] for t in tied), "ports": tied[:8],
        })
    return {"total": total, "items": items}


@router.get("/summary")
def summary(
    machine_id: list[uuid.UUID] = Query(default=[]),
    session: Session = Depends(get_session),
    owner_id=Depends(get_current_owner),
):
    """Headline numbers for findings that need action (status vulnerable or review)."""
    sub = _findings(owner_id, "actionable", machine_id, None, False, False, []).subquery()
    t = sub.c
    agg = session.execute(
        select(
            func.count().label("findings"),
            func.count(distinct(t.machine_id)).label("machines"),
            func.count(distinct(t.software_name)).label("applications"),
            func.count(distinct(t.cve_id)).label("cves"),
            func.count().filter(t.status == "vulnerable").label("vulnerable"),
            func.count().filter(t.status == "review").label("review"),
            func.count().filter(t.is_cisa_kev).label("kev"),
            func.count().filter(or_(t.has_public_poc, t.has_metasploit, t.has_nuclei)).label("exploit"),
        )
    ).one()
    by_severity = {
        (sev or "Unknown"): n
        for sev, n in session.execute(select(t.severity, func.count()).group_by(t.severity))
    }
    top = session.execute(
        select(t.cve_id, func.max(t.severity).label("severity"), func.max(t.cvss_v3).label("cvss_v3"),
               func.bool_or(t.is_cisa_kev).label("is_cisa_kev"), func.max(t.risk).label("risk"),
               func.count(distinct(t.machine_id)).label("machines"), func.min(t.software_name).label("software"))
        .group_by(t.cve_id).order_by(func.max(t.risk).desc(), t.cve_id).limit(10)
    ).all()
    return {
        "findings": agg.findings, "machines": agg.machines, "applications": agg.applications, "cves": agg.cves,
        "vulnerable": agg.vulnerable, "review": agg.review, "kev": agg.kev, "exploit": agg.exploit,
        "by_severity": by_severity,
        "top_cves": [dict(r._mapping) for r in top],
    }


@router.get("/triage")
def triage_findings(
    limit: int = Query(8, ge=1, le=50),
    session: Session = Depends(get_session),
    owner_id=Depends(get_current_owner),
):
    """What to fix first: findings that need action, grouped by installed program version and ordered.

    The grouping and every number come from the database; with the AI model on, it only reorders the groups and
    writes a short reason (services/triage.py). Without it, or while it works, the order comes from a formula."""
    sub = _findings(owner_id, "actionable", [], None, False, False, []).subquery()
    t = sub.c
    rows = session.execute(
        select(
            t.software_name, t.software_version,
            func.count(distinct(t.machine_id)).label("machines"),
            func.count(distinct(t.cve_id)).label("cves"),
            func.count(distinct(t.cve_id)).filter(t.status == "vulnerable").label("vulnerable"),
            func.count(distinct(t.cve_id)).filter(t.status == "review").label("review"),
            func.count(distinct(t.cve_id)).filter(t.reason.like("Affected versions not fetched%")).label("unchecked"),
            func.count(distinct(t.cve_id)).filter(t.is_cisa_kev).label("kev"),
            func.count(distinct(t.cve_id)).filter(or_(t.has_public_poc, t.has_metasploit, t.has_nuclei)).label("exploit"),
            func.max(t.risk).label("max_risk"),
        ).group_by(t.software_name, t.software_version)
    ).all()
    return triage.triage([dict(r._mapping) for r in rows], limit)


@router.get("/status")
def threat_status(session: Session = Depends(get_session)):
    """Is the ATI integration on, when did it last run, what did it find."""
    return {
        "enabled": bool(settings.ati_url),
        "ati_url": settings.ati_url or None,
        "poll_minutes": settings.ati_poll_minutes,
        "max_range_lookups": settings.nvd_max_lookups,
        "name_translator": product_resolver.enabled(),
        "translated_applications": session.scalar(
            select(func.count()).select_from(ProductAlias).where(ProductAlias.vendor.is_not(None))),
        "cached_ranges": session.scalar(select(func.count()).select_from(CveRange)),
        "stored_findings": session.scalar(select(func.count()).select_from(ThreatMatch)),
        **threat_intel.status,
    }


@router.post("/scan", status_code=202)
def start_scan():
    """Match the installed software against ATI now (runs in the background; poll /status)."""
    if not settings.ati_url:
        raise HTTPException(status_code=503, detail="ATI_URL is not set. Point it at a running Advanced-Threat-Intelligence server.")
    if not threat_intel.start_scan_in_background():
        return JSONResponse(status_code=409, content={"detail": "A scan is already running."})
    return {"status": "started"}
