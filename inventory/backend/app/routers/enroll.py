"""Machine enrollment: a new machine reports what it is, a person approves, the machine downloads the agent package.

See services/enroll.py for the rules. Nothing here installs anything on a machine.
`/diagnose` is called by the bootstrap script on the new machine (so it needs X-API-Key when INGEST_API_KEY is set);
approving, rejecting and listing are for the dashboard. There is no login yet, so anyone who can open the dashboard
can approve, and an approved package contains the agent database password: see enroll_agent_connection_string.
"""
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import PlainTextResponse, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.db import get_session
from app.deps import require_ingest_key
from app.models import Enrollment
from app.services import enroll, product_resolver

router = APIRouter(prefix="/api/v1/enroll", tags=["enroll"])

_LOOPBACK = ("127.0.0.1", "localhost", "::1")


def _out(e: Enrollment) -> dict:
    return {
        "id": str(e.id), "created_at": e.created_at, "hostname": e.hostname, "remote_addr": e.remote_addr,
        "status": e.status, "variant": e.variant, "decided_at": e.decided_at,
        "package_sha256": e.package_sha256, "package_bytes": e.package_bytes, "downloads": e.downloads,
        "facts": e.facts, **{k: e.plan.get(k) for k in ("os_family", "arch", "supported", "emulated", "source", "scheduler", "pkg_manager")},
        "notes": e.plan.get("notes", []), "warnings": e.plan.get("warnings", []), "ai": e.plan.get("ai"),
    }


def _get(session: Session, enrollment_id: uuid.UUID) -> Enrollment:
    e = session.get(Enrollment, enrollment_id)
    if e is None:
        raise HTTPException(status_code=404, detail="No such enrollment request.")
    return e


@router.get("/status")
def status():
    """Whether packages can be built, and what is in the way. The dashboard shows this above the list."""
    problems = enroll.package_problems()
    local_only = settings.host in _LOOPBACK
    return {
        "can_build": not problems, "problems": problems, "ai_enabled": product_resolver.enabled(),
        "agent_dir": str(enroll.agent_dir()), "local_only": local_only,
        "variants": [v.model_dump() for v in enroll.VARIANTS.values()],
        "unix_can_build": not enroll.package_problems("linux-x64"),
        "warning": ("The server listens on this computer only (HOST=127.0.0.1), so other computers cannot reach it yet."
                    if local_only else
                    "The server is reachable from the network and has no login: anyone who can open the dashboard can "
                    "approve a package, and a package contains the agent database password."),
    }


@router.get("/bootstrap.ps1", response_class=PlainTextResponse)
def bootstrap(request: Request):
    """The script to run on the new machine; this server's address is filled in as its default."""
    return PlainTextResponse(enroll.bootstrap_script(str(request.base_url)), media_type="text/plain; charset=utf-8")


@router.get("/bootstrap.sh", response_class=PlainTextResponse)
def bootstrap_sh(request: Request):
    """The script for Linux and macOS (POSIX sh); this server's address is filled in as its default."""
    return PlainTextResponse(enroll.bootstrap_script(str(request.base_url), "sh"), media_type="text/plain; charset=utf-8")


@router.post("/diagnose", status_code=201, dependencies=[Depends(require_ingest_key)])
def diagnose(facts: enroll.Facts, request: Request, session: Session = Depends(get_session)):
    """Called by the bootstrap script. Stores the request with the decision; a person still has to approve it."""
    pending = session.scalar(select(func.count()).select_from(Enrollment).where(Enrollment.status == "pending"))
    if pending >= settings.enroll_max_pending:
        raise HTTPException(status_code=429, detail="Too many requests are waiting for a decision.")
    plan = enroll.diagnose(facts)
    plan["server_url"] = str(request.base_url).rstrip("/")     # the address this machine used: written into its package
    row = Enrollment(
        hostname=facts.hostname, remote_addr=request.client.host if request.client else None,
        facts=facts.model_dump(), plan=plan, variant=plan["variant"],
        status="pending" if plan["supported"] else "unsupported",
    )
    session.add(row)
    session.commit()
    return _out(row)


@router.get("")
def list_enrollments(session: Session = Depends(get_session)):
    rows = session.scalars(select(Enrollment).order_by(Enrollment.created_at.desc()).limit(200)).all()
    return {"items": [_out(r) for r in rows]}


@router.get("/{enrollment_id}")
def get_enrollment(enrollment_id: uuid.UUID, session: Session = Depends(get_session)):
    """The bootstrap script polls this until the status is approved or rejected."""
    return _out(_get(session, enrollment_id))


@router.post("/{enrollment_id}/approve")
def approve(enrollment_id: uuid.UUID, session: Session = Depends(get_session)):
    """Approve a supported request: builds the package now and fixes its SHA-256. Approving an approved request again
    rebuilds the package and takes the new hash (use it after the agent or the settings changed)."""
    e = _get(session, enrollment_id)
    if e.status == "unsupported" or not e.variant:
        raise HTTPException(status_code=409, detail="No agent package fits this machine, so there is nothing to approve.")
    if e.status == "rejected":
        raise HTTPException(status_code=409, detail="This request was rejected. Ask the machine to run the script again.")
    try:
        data = enroll.build_package(e.variant, e.plan.get("server_url"), e.plan.get("scheduler"))
    except enroll.PackageError as exc:
        raise HTTPException(status_code=409, detail="The package cannot be built: " + "; ".join(exc.problems)) from exc
    e.status = "approved"
    e.decided_at = datetime.now(timezone.utc)
    e.package_sha256 = enroll.sha256_hex(data)
    e.package_bytes = len(data)
    session.commit()
    return _out(e)


@router.post("/{enrollment_id}/reject")
def reject(enrollment_id: uuid.UUID, session: Session = Depends(get_session)):
    """Reject a request, or revoke an approval (the package can no longer be downloaded)."""
    e = _get(session, enrollment_id)
    if e.status == "unsupported":
        raise HTTPException(status_code=409, detail="This request was already marked unsupported.")
    e.status = "rejected"
    e.decided_at = datetime.now(timezone.utc)
    session.commit()
    return _out(e)


@router.get("/{enrollment_id}/package")
def package(enrollment_id: uuid.UUID, session: Session = Depends(get_session)):
    """The approved package. Refused unless approved, and refused if the rebuilt ZIP differs from the approved hash."""
    e = _get(session, enrollment_id)
    if e.status != "approved" or not e.variant:
        raise HTTPException(status_code=409, detail="This request is not approved.")
    try:
        data = enroll.build_package(e.variant, e.plan.get("server_url"), e.plan.get("scheduler"))
    except enroll.PackageError as exc:
        raise HTTPException(status_code=409, detail="The package cannot be built: " + "; ".join(exc.problems)) from exc
    digest = enroll.sha256_hex(data)
    if digest != e.package_sha256:
        raise HTTPException(status_code=409, detail="The agent or its settings changed after approval. Approve again.")
    e.downloads += 1
    session.commit()
    ext, media = enroll.package_kind(e.variant)
    return Response(content=data, media_type=media, headers={
        "Content-Disposition": f'attachment; filename="InventoryAgent-{e.variant}{ext}"',
        "X-Package-SHA256": digest,
    })
