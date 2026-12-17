"""Remediation workflow: track a finding to closure, with an SLA and rescan verification.

A person creates an item from a finding and moves it along (open -> in_progress -> fixed). Code, not the person, decides
that it is really fixed: after a rescan, an item whose finding is gone from the machine's CURRENT software becomes
`verified`; a `fixed` item whose finding is still there (on data newer than the claim) goes back to `open`. Items are
never deleted and every change is written to remediation_events.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone

from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session

from app import db
from app.models import ACTIVE_STATES, InstalledSoftware, Remediation, RemediationEvent, Snapshot, ThreatMatch
from app.services.queries import current_snapshot_ids

log = logging.getLogger("remediation")

ACTIONABLE = ("vulnerable", "review")

# (minimum priority, days). KEV findings are always 7 days.
SLA_TABLE = ((85, 7), (70, 14), (50, 30), (30, 60), (0, 90))

# What a person may do from each state. 'verified' is set only by a rescan.
TRANSITIONS = {
    "open": {"in_progress", "fixed", "accepted_risk", "false_positive"},
    "in_progress": {"open", "fixed", "accepted_risk", "false_positive"},
    "fixed": {"open", "in_progress"},
    "verified": {"open"},
    "accepted_risk": {"open"},
    "false_positive": {"open"},
}


def sla_days(priority: int, is_kev: bool) -> int:
    if is_kev:
        return 7
    return next(d for floor, d in SLA_TABLE if priority >= floor)


def log_event(session: Session, item: Remediation, actor: str, event: str) -> None:
    session.add(RemediationEvent(remediation_id=item.id, actor=actor, event=event))
    item.updated_at = datetime.now(timezone.utc)


def _active_keys(session: Session, items: list[Remediation]) -> set[tuple]:
    """(machine_id, software_name, cve_id) of items whose finding exists now on the machine's current software."""
    cur = current_snapshot_ids("software_count").subquery()
    keys: set[tuple] = set()
    for machine_id in {i.machine_id for i in items}:
        version = func.coalesce(InstalledSoftware.version, "")
        rows = session.execute(
            select(InstalledSoftware.name, ThreatMatch.cve_id)
            .join(cur, cur.c.snapshot_id == InstalledSoftware.snapshot_id)
            .join(ThreatMatch, and_(ThreatMatch.software_name == InstalledSoftware.name,
                                    ThreatMatch.software_version == version))
            .where(InstalledSoftware.machine_id == machine_id, ThreatMatch.status.in_(ACTIONABLE))
        ).all()
        keys |= {(machine_id, n, c) for n, c in rows}
    return keys


def _latest_software_at(session: Session, machine_ids: set) -> dict:
    rows = session.execute(
        select(Snapshot.machine_id, func.max(Snapshot.collected_at))
        .where(Snapshot.machine_id.in_(machine_ids), Snapshot.software_count.is_not(None))
        .group_by(Snapshot.machine_id)
    ).all()
    return dict(rows)


def verify_all(session: Session | None = None) -> dict:
    """Apply the rescan rules to every tracked item. Call after a scan. Returns counts."""
    own = session is None
    session = session or db.SessionLocal()
    out = {"verified": 0, "reopened": 0}
    try:
        items = list(session.execute(
            select(Remediation).where(Remediation.state.in_(ACTIVE_STATES + ("verified",)))).scalars())
        if not items:
            return out
        active = _active_keys(session, items)
        latest = _latest_software_at(session, {i.machine_id for i in items})
        for it in items:
            present = (it.machine_id, it.software_name, it.cve_id) in active
            data_at = latest.get(it.machine_id)
            if it.state in ACTIVE_STATES and not present:
                it.state, it.verified_at = "verified", datetime.now(timezone.utc)
                log_event(session, it, "rescan", "Verified: the finding is no longer present on this machine's current software.")
                out["verified"] += 1
            elif present and it.state == "fixed" and data_at and it.fixed_at and data_at > it.fixed_at:
                it.state = "open"
                log_event(session, it, "rescan", "Reopened: the finding is still present in data collected after it was marked fixed.")
                out["reopened"] += 1
            elif present and it.state == "verified" and data_at and it.verified_at and data_at > it.verified_at:
                it.state, it.verified_at = "open", None
                log_event(session, it, "rescan", "Reopened: the finding reappeared after it was verified.")
                out["reopened"] += 1
        session.commit()
        return out
    finally:
        if own:
            session.close()


def due_status(it: Remediation, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    active = it.state in ACTIVE_STATES
    return {"overdue": bool(active and it.due_at < now),
            "days_left": (it.due_at - now).days if active else None}
