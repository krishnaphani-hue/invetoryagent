"""Remediation workflow: turn findings into tracked work items with an SLA, export them as tickets, verify by rescan."""
import csv
import io
import uuid
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import get_session
from app.deps import get_current_owner, scope_machines
from app.models import ACTIVE_STATES, REMEDIATION_STATES, Machine, Remediation, RemediationEvent, ThreatMatch
from app.routers.threat import TM, _findings
from app.services import remediation as rem

router = APIRouter(prefix="/api/v1/remediations", tags=["remediation"])

State = Literal["open", "in_progress", "fixed", "verified", "accepted_risk", "false_positive"]


class CreateIn(BaseModel):
    machine_id: uuid.UUID
    software_name: str = Field(min_length=1, max_length=500)
    cve_id: str = Field(min_length=5, max_length=40)
    assignee: str | None = Field(None, max_length=200)
    note: str | None = Field(None, max_length=2000)


class PatchIn(BaseModel):
    """Only the fields you send change. `state` follows the allowed moves (verified is set only by a rescan)."""
    state: State | None = None
    assignee: str | None = Field(None, max_length=200)
    note: str | None = Field(None, max_length=2000)


def _out(it: Remediation, hostname: str | None) -> dict:
    return {
        "id": str(it.id), "machine_id": str(it.machine_id), "hostname": hostname,
        "software_name": it.software_name, "software_version": it.software_version, "cve_id": it.cve_id,
        "state": it.state, "priority": it.priority, "sla_days": it.sla_days, "due_at": it.due_at,
        "assignee": it.assignee, "note": it.note, "created_at": it.created_at, "updated_at": it.updated_at,
        "fixed_at": it.fixed_at, "verified_at": it.verified_at, **rem.due_status(it),
    }


def _get(session: Session, rid: uuid.UUID, owner_id) -> tuple[Remediation, str | None]:
    row = session.execute(
        scope_machines(select(Remediation, Machine.hostname).join(Machine, Machine.id == Remediation.machine_id)
                       .where(Remediation.id == rid), owner_id)
    ).first()
    if not row:
        raise HTTPException(404, "Remediation item not found")
    return row[0], row[1]


@router.post("", status_code=201)
def create(body: CreateIn, session: Session = Depends(get_session), owner_id=Depends(get_current_owner)):
    """Start tracking a finding. If the item already exists it is returned unchanged (200-style idempotence, still 201)."""
    cve = body.cve_id.strip().upper()
    rows = session.execute(
        _findings(owner_id, "actionable", [body.machine_id], None, False, False, [])
        .where(TM.cve_id == cve, TM.software_name == body.software_name)
    ).all()
    if not rows:
        raise HTTPException(404, "No open finding for that machine, software and CVE (it may be ruled out or gone).")
    r = rows[0]
    existing = session.execute(select(Remediation).where(
        Remediation.machine_id == body.machine_id, Remediation.software_name == body.software_name,
        Remediation.cve_id == cve)).scalar_one_or_none()
    if existing:
        if existing.state not in ACTIVE_STATES:  # tracking again after it was closed
            existing.state, existing.verified_at, existing.fixed_at = "open", None, None
            rem.log_event(session, existing, "user", "Reopened: tracked again from a current finding.")
            session.commit()
        return _out(existing, r.hostname)
    m: ThreatMatch = r.ThreatMatch
    days = rem.sla_days(r.risk, bool(m.is_cisa_kev))
    now = datetime.now(timezone.utc)
    it = Remediation(
        id=uuid.uuid4(), machine_id=body.machine_id, software_name=body.software_name,
        software_version=r.software_version, cve_id=cve, state="open", priority=r.risk, sla_days=days,
        due_at=now + timedelta(days=days), assignee=(body.assignee or "").strip() or None,
        note=(body.note or "").strip() or None,
    )
    session.add(it)
    session.flush()
    rem.log_event(session, it, "user", f"Created with priority {r.risk}; due in {days} days.")
    session.commit()
    return _out(it, r.hostname)


@router.get("")
def list_items(
    state: list[State] = Query(default=[]),
    machine_id: list[uuid.UUID] = Query(default=[]),
    overdue_only: bool = False,
    limit: int = Query(500, ge=1, le=5000),
    offset: int = Query(0, ge=0),
    session: Session = Depends(get_session),
    owner_id=Depends(get_current_owner),
):
    stmt = select(Remediation, Machine.hostname).join(Machine, Machine.id == Remediation.machine_id)
    if state:
        stmt = stmt.where(Remediation.state.in_(state))
    if machine_id:
        stmt = stmt.where(Remediation.machine_id.in_(machine_id))
    if overdue_only:
        stmt = stmt.where(Remediation.state.in_(ACTIVE_STATES), Remediation.due_at < func.now())
    stmt = scope_machines(stmt, owner_id)
    total = session.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = session.execute(stmt.order_by(Remediation.due_at, Remediation.cve_id).limit(limit).offset(offset)).all()
    counts = dict(session.execute(scope_machines(
        select(Remediation.state, func.count()).join(Machine, Machine.id == Remediation.machine_id)
        .group_by(Remediation.state), owner_id)).all())
    overdue = session.scalar(scope_machines(
        select(func.count()).select_from(Remediation).join(Machine, Machine.id == Remediation.machine_id)
        .where(Remediation.state.in_(ACTIVE_STATES), Remediation.due_at < func.now()), owner_id))
    return {"total": total, "overdue": overdue, "by_state": {s: counts.get(s, 0) for s in REMEDIATION_STATES},
            "items": [_out(it, h) for it, h in rows]}


@router.get("/export.csv")
def export_csv(
    state: list[State] = Query(default=["open", "in_progress", "fixed"]),
    session: Session = Depends(get_session),
    owner_id=Depends(get_current_owner),
):
    """Tickets as CSV (Jira / ServiceNow / Excel import): one row per item."""
    rows = session.execute(scope_machines(
        select(Remediation, Machine.hostname).join(Machine, Machine.id == Remediation.machine_id)
        .where(Remediation.state.in_(state)), owner_id).order_by(Remediation.due_at, Remediation.cve_id)).all()
    matches = {(m.software_name, m.software_version or "", m.cve_id): m for m in session.execute(select(ThreatMatch)).scalars()}

    def safe(v) -> str:  # spreadsheet formula injection guard
        t = "" if v is None else str(v)
        return "'" + t if t[:1] in ("=", "+", "-", "@", "\t", "\r") else t

    def jira_priority(p: int) -> str:
        return "Highest" if p >= 85 else "High" if p >= 70 else "Medium" if p >= 40 else "Low"

    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Summary", "Description", "Priority", "Assignee", "Due date", "Labels", "Status",
                "Machine", "Software", "Installed version", "CVE", "Fixed in"])
    for it, host in rows:
        m = matches.get((it.software_name, it.software_version or "", it.cve_id))
        desc = (f"{it.cve_id} affects {it.software_name} {it.software_version or ''} on {host}. "
                f"{(m.reason if m else '') or ''} Fixed in: {(m.fixed_version if m else None) or 'unknown'}. "
                f"Priority {it.priority}/100, SLA {it.sla_days} days. {it.note or ''}").strip()
        w.writerow([safe(f"Fix {it.cve_id} in {it.software_name} on {host}"), safe(desc), jira_priority(it.priority),
                    safe(it.assignee), it.due_at.date().isoformat(), "vulnerability,asset-inventory", it.state,
                    safe(host), safe(it.software_name), safe(it.software_version), it.cve_id,
                    safe(m.fixed_version if m else None)])
    return Response(out.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="remediation-tickets.csv"'})


@router.get("/{rid}")
def get_item(rid: uuid.UUID, session: Session = Depends(get_session), owner_id=Depends(get_current_owner)):
    it, host = _get(session, rid, owner_id)
    events = session.execute(select(RemediationEvent).where(RemediationEvent.remediation_id == rid)
                             .order_by(RemediationEvent.id)).scalars()
    return {**_out(it, host), "events": [{"at": e.at, "actor": e.actor, "event": e.event} for e in events]}


@router.patch("/{rid}")
def update_item(rid: uuid.UUID, body: PatchIn, session: Session = Depends(get_session),
                owner_id=Depends(get_current_owner)):
    it, host = _get(session, rid, owner_id)
    sent = body.model_fields_set
    if "state" in sent and body.state is not None and body.state != it.state:
        if body.state == "verified":
            raise HTTPException(409, "Only a rescan can mark an item verified.")
        if body.state not in rem.TRANSITIONS[it.state]:
            raise HTTPException(409, f"Cannot move from {it.state} to {body.state}.")
        rem.log_event(session, it, "user", f"State {it.state} -> {body.state}")
        it.state = body.state
        it.fixed_at = datetime.now(timezone.utc) if body.state == "fixed" else None
        if body.state == "open":
            it.verified_at = None
    for k in ("assignee", "note"):
        if k in sent:
            v = (getattr(body, k) or "").strip() or None
            if v != getattr(it, k):
                rem.log_event(session, it, "user", f"{k} changed")
                setattr(it, k, v)
    session.commit()
    return _out(it, host)
