"""Reading and writing the crew's CVE table, and LocalTiClient: the same two calls the matcher makes on ATI
(`search_cves`, `cve_detail`), answered from our own table. run_scan(client=LocalTiClient()) therefore needs no ATI."""
from datetime import datetime, timezone

from sqlalchemy import select

from app import db
from app.models import TiCve


def to_record(c: TiCve) -> dict:
    """A CVE row in the shape the matcher (and ati_lookup) expects from ATI."""
    return {"cve_id": c.cve_id, "affected_vendor": c.vendor, "affected_product": c.product, "severity": c.severity,
            "cvss_v3_score": c.cvss_v3, "epss_score": c.epss, "is_cisa_kev": c.is_cisa_kev,
            "has_public_poc": c.has_public_poc, "has_nuclei": c.has_nuclei, "has_metasploit": c.has_metasploit,
            "ati_score": c.risk_score, "ai_summary": (c.description or "")[:300] or None,
            "score_parts": c.score_parts, "exploit_links": c.exploit_links, "sources": c.sources,
            # only CISA's catalog knows this CVE: its vendor/product is a broad label, not NVD application data
            "kev_only": "nvd" not in (c.sources or [])}


def upsert(session, cve_id: str, source: str, **fields) -> TiCve:
    """Merge facts from one feed: a feed fills what it knows and never blanks what another feed supplied."""
    row = session.get(TiCve, cve_id)
    if row is None:
        row = TiCve(cve_id=cve_id, sources=[])
        session.add(row)
    for k, v in fields.items():
        if v is None or v == "":
            continue
        if k in ("vendor", "product", "description") and getattr(row, k) and source != "nvd":
            continue  # NVD's spelling of vendor/product wins; other feeds only fill gaps
        if k in ("is_cisa_kev", "has_public_poc", "has_nuclei", "has_metasploit"):
            setattr(row, k, bool(getattr(row, k)) or bool(v))
        else:
            setattr(row, k, v)
    row.sources = sorted(set(row.sources or []) | {source})
    row.updated_at = datetime.now(timezone.utc)
    return row


class LocalTiClient:
    """Drop-in for threat_intel.AtiClient backed by ti_cves."""

    def close(self) -> None:
        pass

    def search_cves(self, term: str, max_pages: int = 3) -> list[dict]:
        pat = f"%{term}%"
        with db.SessionLocal() as s:
            rows = s.scalars(select(TiCve).where(TiCve.vendor.ilike(pat) | TiCve.product.ilike(pat) | TiCve.description.ilike(pat))
                             .order_by(TiCve.cvss_v3.desc().nulls_last()).limit(100 * max_pages)).all()
            return [to_record(r) for r in rows]

    def cve_detail(self, cve_id: str) -> dict | None:
        with db.SessionLocal() as s:
            row = s.get(TiCve, cve_id.upper())
            return to_record(row) if row else None
