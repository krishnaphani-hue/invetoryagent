"""Reports & export, IoT/OT filter and the LLM gateway check. Everything shown is built by code from the database;
the optional narrative is written by the model from a short fact list and is printed in its own labelled box, never
next to or instead of the numbers."""
import csv
import html
import io
import re
import time
from datetime import datetime, timedelta, timezone

from langchain_core.messages import HumanMessage
from sqlalchemy import func, or_, select

from app import db
from app.ai.llm import get_chat_model, model_configured
from app.config import settings
from app.models import Machine, Remediation, TiCve, TiOsint
from app.routers import threat
from app.ti.store import to_record

ICS_VENDORS = ("siemens", "schneider", "rockwell", "honeywell", "abb", "mitsubishi", "omron", "moxa", "yokogawa", "emerson",
               "advantech", "phoenix_contact", "wago", "beckhoff", "fanuc", "hirschmann", "ge", "hitachi", "delta", "festo",
               "codesys", "inductive_automation", "axis", "hikvision", "dahua")
ICS_TEXT = re.compile(r"\b(scada|plc|hmi|modbus|industrial control|programmable logic|iec 61850|opc ua|rtu|ics|iot|"
                      r"camera|firmware|router|embedded)\b", re.I)
DEVICE_HINTS = (("PLC", r"\bplc|programmable logic"), ("HMI", r"\bhmi\b"), ("SCADA", r"scada|rtu|modbus|iec 61850|opc ua"),
                ("Camera", r"camera|nvr|dvr"), ("Network device", r"router|switch|gateway|firewall"))


def is_iot_ot(vendor: str | None, product: str | None, description: str | None) -> bool:
    v = (vendor or "").lower()
    return v in ICS_VENDORS or bool(ICS_TEXT.search(f"{product or ''} {description or ''}"))


def device_type(description: str | None, product: str | None) -> str:
    text = f"{product or ''} {description or ''}"
    for name, pat in DEVICE_HINTS:
        if re.search(pat, text, re.I):
            return name
    return "Embedded / industrial"


def iot_items(limit: int = 100) -> dict:
    vend = [TiCve.vendor == v for v in ICS_VENDORS]
    with db.SessionLocal() as s:
        rows = s.scalars(select(TiCve).where(or_(*vend, TiCve.description.op("~*")(ICS_TEXT.pattern)))
                         .order_by(TiCve.is_cisa_kev.desc(), TiCve.risk_score.desc().nulls_last()).limit(2000)).all()
    keep = [r for r in rows if is_iot_ot(r.vendor, r.product, r.description)][:limit]
    return {"total": len(keep), "items": [{**to_record(r), "device_type": device_type(r.description, r.product),
                                           "description": (r.description or "")[:300]} for r in keep]}


# ---------------------------------------------------------------- reports

def facts() -> dict:
    now = datetime.now(timezone.utc)
    with db.SessionLocal() as s:
        f = {
            "generated": now.strftime("%Y-%m-%d %H:%M UTC"),
            "machines": s.scalar(select(func.count()).select_from(Machine)),
            "cves": s.scalar(select(func.count()).select_from(TiCve)),
            "kev": s.scalar(select(func.count()).select_from(TiCve).where(TiCve.is_cisa_kev)),
            "critical": s.scalar(select(func.count()).select_from(TiCve).where(TiCve.cvss_v3 >= 9.0)),
            "overdue": s.scalar(select(func.count()).select_from(Remediation).where(
                Remediation.state.in_(("open", "in_progress", "fixed")), Remediation.due_at < now)),
            "open_items": s.scalar(select(func.count()).select_from(Remediation).where(Remediation.state.in_(("open", "in_progress")))),
            "hn_week": s.scalar(select(func.count()).select_from(TiOsint).where(TiOsint.kind == "hn", TiOsint.fetched_at > now - timedelta(days=7))),
        }
        f["summary"] = threat.summary(machine_id=[], session=s, owner_id=None)
        f["top"] = threat.list_vulnerabilities(status="actionable", machine_id=[], q=None, kev_only=False, exploit_only=False,
                                               severity=[], limit=10, offset=0, session=s, owner_id=None)["items"]
        f["osint"] = [{"cve_id": o.cve_id, "title": o.title, "url": o.url, "score": o.score} for o in s.scalars(
            select(TiOsint).where(TiOsint.kind == "hn").order_by(TiOsint.seen_at.desc().nulls_last()).limit(8))]
    return f


def narrate(f: dict) -> str | None:
    """Optional model-written summary from the fact list. None if no model or it fails (the report stays complete)."""
    if not model_configured():
        return None
    lines = (f"{f['machines']} machines; {f['summary']['findings']} findings to act on "
             f"({f['summary']['vulnerable']} confirmed vulnerable, {f['summary']['review']} to review); "
             f"{f['summary']['kev']} on the CISA KEV list; {f['overdue']} remediation items overdue.")
    try:
        out = get_chat_model().invoke([HumanMessage(
            "Write three plain sentences for a manager summarising ONLY these facts. Do not add numbers or names that "
            "are not here.\n" + lines)])
        return str(out.content).strip()[:700]
    except Exception:
        return None


def e(x) -> str:
    return html.escape("" if x is None else str(x))


def briefing_html(with_narrative: bool = False) -> str:
    f = facts()
    sm = f["summary"]
    note = narrate(f) if with_narrative else None
    rows = "".join(
        f"<tr><td>{e(t['cve_id'])}</td><td>{e(t['hostname'])}</td><td>{e(t['software_name'])} {e(t['software_version'])}</td>"
        f"<td>{e(t['status'])}</td><td>{e(t['severity'])}</td><td>{e(t['risk'])}</td><td>{'KEV' if t['is_cisa_kev'] else ''}</td></tr>"
        for t in f["top"]) or "<tr><td colspan=7>No actionable findings.</td></tr>"
    osint = "".join(f"<li>{e(o['cve_id'])}: <a href=\"{e(o['url'])}\">{e(o['title'])}</a> ({e(o['score'])} points)</li>" for o in f["osint"]) \
        or "<li>No stories collected yet.</li>"
    narrative = (f"<div class=ai><b>AI-written summary (model output; the numbers above are from the database)</b><p>{e(note)}</p></div>"
                 if note else "")
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>Threat briefing {e(f['generated'])}</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;margin:2rem;color:#111}}h1{{margin-bottom:0}}.k{{display:flex;gap:1rem;flex-wrap:wrap;margin:1rem 0}}
.k div{{border:1px solid #bbb;border-radius:8px;padding:.6rem 1rem;min-width:130px}}.k b{{font-size:1.6rem;display:block}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ccc;padding:.3rem .5rem;text-align:left;font-size:.9rem}}th{{background:#eee}}
.ai{{background:#f3f0ff;border:1px solid #c7b9ff;padding:.5rem 1rem;margin:1rem 0}}</style></head><body>
<h1>Threat intelligence briefing</h1><div>Generated {e(f['generated'])}</div>
<div class=k><div><b>{e(f['machines'])}</b>machines</div><div><b>{e(sm['vulnerable'])}</b>confirmed vulnerable</div>
<div><b>{e(sm['review'])}</b>to review</div><div><b>{e(sm['kev'])}</b>known exploited (KEV)</div>
<div><b>{e(sm['exploit'])}</b>with public exploit</div><div><b>{e(f['overdue'])}</b>fixes overdue</div>
<div><b>{e(f['cves'])}</b>CVEs tracked</div></div>{narrative}
<h2>Top actionable findings on your machines</h2>
<table><tr><th>CVE</th><th>Machine</th><th>Software</th><th>Status</th><th>Severity</th><th>Risk</th><th>KEV</th></tr>{rows}</table>
<h2>Recent public discussion (Hacker News)</h2><ul>{osint}</ul>
<p style="color:#666;font-size:.8rem">Counts come from the database. "To review" means the version could not yet be confirmed against NVD ranges.</p>
</body></html>"""


def cves_csv(kev_only: bool = False) -> str:
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["cve_id", "vendor", "product", "severity", "cvss_v3", "epss", "kev", "public_poc", "nuclei", "metasploit", "risk_score"])
    with db.SessionLocal() as s:
        stmt = select(TiCve).order_by(TiCve.risk_score.desc().nulls_last(), TiCve.cve_id)
        if kev_only:
            stmt = stmt.where(TiCve.is_cisa_kev)
        for c in s.scalars(stmt):
            w.writerow([c.cve_id, c.vendor, c.product, c.severity, c.cvss_v3, c.epss, c.is_cisa_kev, c.has_public_poc,
                        c.has_nuclei, c.has_metasploit, c.risk_score])
    # spreadsheet apps run text starting with = + - @ as a formula: prefix such cells
    return re.sub(r'(^|,)([=+@-][^,\r\n]*)', lambda m: f"{m.group(1)}'{m.group(2)}" if not re.fullmatch(r"-?\d+(\.\d+)?", m.group(2)) else m.group(0),
                  out.getvalue(), flags=re.M)


# ---------------------------------------------------------------- gateway

def gateway_info() -> dict:
    from urllib.parse import urlparse

    from app.ai import rag
    from app.ai.tools import ALL_NAMES
    host = urlparse(settings.ai_resolver_url).netloc if settings.ai_resolver_url else None
    store = rag.get_store()
    kinds: dict[str, int] = {}
    for d in store.store.values():
        k = d["metadata"].get("kind", "?")
        kinds[k] = kinds.get(k, 0) + 1
    return {"model_configured": model_configured(), "model": settings.ai_resolver_model or None, "host": host,
            "embedding": settings.ai_embedding_model or "local hashing (offline)", "rag_passages": kinds,
            "tools": ALL_NAMES, "ati_url": settings.ati_url or None, "threat_source": "ATI" if settings.ati_url else "own crew data",
            "limits": {"max_steps": settings.ai_agent_max_steps, "max_rows": settings.ai_agent_max_rows,
                       "timeout_seconds": settings.ai_resolver_timeout_seconds}}


def gateway_ping() -> dict:
    if not model_configured():
        return {"ok": False, "error": "no model configured"}
    t = time.monotonic()
    try:
        out = get_chat_model().invoke([HumanMessage("Reply with the single word OK.")])
        return {"ok": True, "seconds": round(time.monotonic() - t, 2), "reply": str(out.content).strip()[:40]}
    except Exception as ex:
        return {"ok": False, "seconds": round(time.monotonic() - t, 2), "error": f"{type(ex).__name__}: {str(ex)[:160]}"}
