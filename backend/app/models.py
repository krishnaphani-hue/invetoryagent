"""Database tables.

machines 1─N snapshots 1─N {installed_software, listening_ports, processes, services}

Every collector run or Excel upload creates one snapshot per machine. Rows are never
overwritten; "current state" is the latest snapshot (by collected_at) that included a section.
"""
import uuid
from datetime import datetime

from sqlalchemy import BigInteger, Boolean, DateTime, Float, ForeignKey, Index, Integer, Text, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class Machine(Base):
    __tablename__ = "machines"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    hostname: Mapped[str | None] = mapped_column(Text)
    os: Mapped[str | None] = mapped_column(Text)
    owner_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), index=True)  # future: login / API key owner
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    extra: Mapped[dict | None] = mapped_column(JSONB)
    # Asset profile, set by a person (PATCH /machines/{id}/profile); NULL = not set. Raises or lowers finding priority.
    criticality: Mapped[str | None] = mapped_column(Text)  # critical | high | medium | low
    environment: Mapped[str | None] = mapped_column(Text)  # production | staging | development | test
    asset_owner: Mapped[str | None] = mapped_column(Text)  # free text: person or team to contact


class Snapshot(Base):
    __tablename__ = "snapshots"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    machine_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("machines.id", ondelete="CASCADE"), nullable=False
    )
    source: Mapped[str] = mapped_column(Text, nullable=False)  # 'agent' | 'upload_excel'
    filename: Mapped[str | None] = mapped_column(Text)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    # NULL = that section was not part of this delivery (so it does not replace the current state)
    software_count: Mapped[int | None] = mapped_column(Integer)
    port_count: Mapped[int | None] = mapped_column(Integer)
    process_count: Mapped[int | None] = mapped_column(Integer)
    service_count: Mapped[int | None] = mapped_column(Integer)
    extra: Mapped[dict | None] = mapped_column(JSONB)

    __table_args__ = (Index("ix_snapshots_machine_collected", "machine_id", collected_at.desc()),)


def _snapshot_fk() -> Mapped[uuid.UUID]:
    return mapped_column(UUID(as_uuid=True), ForeignKey("snapshots.id", ondelete="CASCADE"), nullable=False, index=True)


def _machine_fk() -> Mapped[uuid.UUID]:
    return mapped_column(UUID(as_uuid=True), ForeignKey("machines.id", ondelete="CASCADE"), nullable=False, index=True)


class InstalledSoftware(Base):
    __tablename__ = "installed_software"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    snapshot_id: Mapped[uuid.UUID] = _snapshot_fk()
    machine_id: Mapped[uuid.UUID] = _machine_fk()
    name: Mapped[str] = mapped_column(Text, nullable=False)
    version: Mapped[str | None] = mapped_column(Text)
    publisher: Mapped[str | None] = mapped_column(Text)
    extra: Mapped[dict | None] = mapped_column(JSONB)


class ListeningPort(Base):
    __tablename__ = "listening_ports"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    snapshot_id: Mapped[uuid.UUID] = _snapshot_fk()
    machine_id: Mapped[uuid.UUID] = _machine_fk()
    protocol: Mapped[str | None] = mapped_column(Text)
    local_address: Mapped[str | None] = mapped_column(Text)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    pid: Mapped[int | None] = mapped_column(Integer)
    process_name: Mapped[str | None] = mapped_column(Text)
    path: Mapped[str | None] = mapped_column(Text)
    version: Mapped[str | None] = mapped_column(Text)
    extra: Mapped[dict | None] = mapped_column(JSONB)


class Process(Base):
    __tablename__ = "processes"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    snapshot_id: Mapped[uuid.UUID] = _snapshot_fk()
    machine_id: Mapped[uuid.UUID] = _machine_fk()
    name: Mapped[str] = mapped_column(Text, nullable=False)
    pid: Mapped[int | None] = mapped_column(Integer)
    path: Mapped[str | None] = mapped_column(Text)
    version: Mapped[str | None] = mapped_column(Text)
    extra: Mapped[dict | None] = mapped_column(JSONB)


class Service(Base):
    __tablename__ = "services"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    snapshot_id: Mapped[uuid.UUID] = _snapshot_fk()
    machine_id: Mapped[uuid.UUID] = _machine_fk()
    name: Mapped[str] = mapped_column(Text, nullable=False)
    display_name: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str | None] = mapped_column(Text)
    start_type: Mapped[str | None] = mapped_column(Text)
    extra: Mapped[dict | None] = mapped_column(JSONB)


class ThreatMatch(Base):
    """A CVE from Advanced-Threat-Intelligence that applies to an installed application.

    Keyed by the application (name + version), not by machine: the API joins it with each machine's current
    software, so the same finding shows up on every machine that has that version installed.
    """
    __tablename__ = "threat_matches"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    software_name: Mapped[str] = mapped_column(Text, nullable=False)
    software_version: Mapped[str] = mapped_column(Text, nullable=False, default="")  # '' = version unknown
    cve_id: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False)  # 'vulnerable' | 'review' | 'ruled_out'
    reason: Mapped[str | None] = mapped_column(Text)
    match_token: Mapped[str | None] = mapped_column(Text)  # product word used to tie the finding to listening ports
    vendor: Mapped[str | None] = mapped_column(Text)
    product: Mapped[str | None] = mapped_column(Text)
    vulnerable_range: Mapped[str | None] = mapped_column(Text)
    fixed_version: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[str | None] = mapped_column(Text)
    cvss_v3: Mapped[float | None] = mapped_column(Float)
    epss: Mapped[float | None] = mapped_column(Float)
    is_cisa_kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    has_public_poc: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    has_metasploit: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    has_nuclei: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    ai_summary: Mapped[str | None] = mapped_column(Text)
    # 'name' = the application name matched the CVE's product; 'ai' = only found through an AI-suggested vendor:product.
    match_source: Mapped[str] = mapped_column(Text, nullable=False, default="name", server_default="name")
    # How sure the match is: 'high' | 'medium' | 'low' (set by code from the evidence, see threat_intel.confidence_of).
    confidence: Mapped[str] = mapped_column(Text, nullable=False, default="low", server_default="low")
    # Installed version against the fixed version: 'below_fixed' | 'at_or_above_fixed' | 'no_fixed_version' | 'unknown'.
    fix_check: Mapped[str] = mapped_column(Text, nullable=False, default="unknown", server_default="unknown")
    ati_score: Mapped[float | None] = mapped_column(Float)  # ATI's 0-100 CVE risk score (NULL if ATI is an older version)
    matched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    __table_args__ = (
        UniqueConstraint("software_name", "software_version", "cve_id", name="uq_threat_matches_software_cve"),
        Index("ix_threat_matches_software", "software_name", "software_version"),
        Index("ix_threat_matches_cve", "cve_id"),
    )


class CveRange(Base):
    """Cache of the affected products and version ranges NVD lists for a CVE (one NVD request per CVE).

    ranges is a list of {vendor, product, version, start_incl, start_excl, end_incl, end_excl}, one per vulnerable
    CPE match; [] means NVD has not attached product data to the CVE yet.
    """
    __tablename__ = "threat_cve_ranges"

    cve_id: Mapped[str] = mapped_column(Text, primary_key=True)
    ranges: Mapped[list] = mapped_column(JSONB, nullable=False)
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class ProductAlias(Base):
    """Cache of the AI name translator: which NVD vendor:product an installed application name is.

    One row per application name (not per version). vendor/product NULL = the model was asked and could not tell,
    which is cached too so the application is not asked about again.
    """
    __tablename__ = "threat_product_aliases"

    software_name: Mapped[str] = mapped_column(Text, primary_key=True)
    vendor: Mapped[str | None] = mapped_column(Text)
    product: Mapped[str | None] = mapped_column(Text)
    confidence: Mapped[float | None] = mapped_column(Float)
    model: Mapped[str | None] = mapped_column(Text)
    resolved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class Enrollment(Base):
    """One new machine asking for the agent (services/enroll.py): what it reported, what was decided, who approved.

    status: pending (supported, waiting for a person) | approved | rejected | unsupported (no package fits).
    package_sha256 is the hash of the ZIP at approval time; a download is refused if the rebuilt ZIP differs.
    """
    __tablename__ = "enrollments"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    hostname: Mapped[str | None] = mapped_column(Text)
    remote_addr: Mapped[str | None] = mapped_column(Text)
    facts: Mapped[dict] = mapped_column(JSONB, nullable=False)       # as reported by the bootstrap script
    plan: Mapped[dict] = mapped_column(JSONB, nullable=False)        # the decision, with notes and the AI's opinion
    variant: Mapped[str | None] = mapped_column(Text)                # None when unsupported
    status: Mapped[str] = mapped_column(Text, nullable=False)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    package_sha256: Mapped[str | None] = mapped_column(Text)
    package_bytes: Mapped[int | None] = mapped_column(Integer)
    downloads: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")


# Section name (as used in payloads / Excel sheets) -> (model, snapshot count column)
SECTIONS: dict[str, tuple[type[Base], str]] = {
    "installed_software": (InstalledSoftware, "software_count"),
    "listening_ports": (ListeningPort, "port_count"),
    "processes": (Process, "process_count"),
    "services": (Service, "service_count"),
}


REMEDIATION_STATES = ("open", "in_progress", "fixed", "verified", "accepted_risk", "false_positive")
ACTIVE_STATES = ("open", "in_progress", "fixed")  # still tracked against the rescans


class Remediation(Base):
    """Work item for one finding on one machine: who fixes it, by when, and whether a rescan confirmed it.

    Keyed by machine + application name + CVE (not version): after an upgrade the same item is verified, not recreated.
    Never deleted; every change is also written to remediation_events.
    """
    __tablename__ = "remediations"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    machine_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("machines.id", ondelete="CASCADE"), nullable=False)
    software_name: Mapped[str] = mapped_column(Text, nullable=False)
    software_version: Mapped[str | None] = mapped_column(Text)  # version when the item was created
    cve_id: Mapped[str] = mapped_column(Text, nullable=False)
    state: Mapped[str] = mapped_column(Text, nullable=False, default="open")
    priority: Mapped[int] = mapped_column(Integer, nullable=False)  # finding risk 0-100 when created
    sla_days: Mapped[int] = mapped_column(Integer, nullable=False)
    due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    assignee: Mapped[str | None] = mapped_column(Text)
    note: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    fixed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))     # a person said "fixed"
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))  # a rescan confirmed it

    __table_args__ = (
        UniqueConstraint("machine_id", "software_name", "cve_id", name="uq_remediation_item"),
        Index("ix_remediations_state", "state"),
    )


class RemediationEvent(Base):
    """Append-only history of a remediation item."""
    __tablename__ = "remediation_events"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    remediation_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("remediations.id", ondelete="CASCADE"), nullable=False, index=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    actor: Mapped[str] = mapped_column(Text, nullable=False)  # 'user' | 'rescan'
    event: Mapped[str] = mapped_column(Text, nullable=False)


class TiCve(Base):
    """One CVE as the threat-intelligence crew knows it (merged from NVD, CISA KEV, EPSS and the exploit hunter)."""
    __tablename__ = "ti_cves"

    cve_id: Mapped[str] = mapped_column(Text, primary_key=True)
    vendor: Mapped[str | None] = mapped_column(Text)
    product: Mapped[str | None] = mapped_column(Text)
    description: Mapped[str | None] = mapped_column(Text)
    published: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cvss_v3: Mapped[float | None] = mapped_column(Float)
    severity: Mapped[str | None] = mapped_column(Text)
    epss: Mapped[float | None] = mapped_column(Float)
    is_cisa_kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    kev_added: Mapped[str | None] = mapped_column(Text)
    has_public_poc: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    has_nuclei: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    has_metasploit: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    exploit_links: Mapped[list | None] = mapped_column(JSONB)
    risk_score: Mapped[float | None] = mapped_column(Float)
    score_parts: Mapped[dict | None] = mapped_column(JSONB)
    sources: Mapped[list | None] = mapped_column(JSONB)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class TiProduct(Base):
    """A search term the collector already asked NVD about, and when (so each run only fetches what is stale)."""
    __tablename__ = "ti_products"

    term: Mapped[str] = mapped_column(Text, primary_key=True)
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    cve_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class TiRun(Base):
    __tablename__ = "ti_runs"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    state: Mapped[str] = mapped_column(Text, nullable=False)  # running | done | failed
    steps: Mapped[list | None] = mapped_column(JSONB)


class TiOsint(Base):
    """One public-chatter item: a Hacker News story that mentions a CVE, or a recent ransomware victim."""
    __tablename__ = "ti_osint"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    kind: Mapped[str] = mapped_column(Text, nullable=False)  # 'hn' | 'ransomware'
    cve_id: Mapped[str | None] = mapped_column(Text)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    url: Mapped[str] = mapped_column(Text, nullable=False)
    detail: Mapped[str | None] = mapped_column(Text)
    score: Mapped[int | None] = mapped_column(Integer)
    seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    __table_args__ = (UniqueConstraint("kind", "url", name="uq_ti_osint_url"),)
