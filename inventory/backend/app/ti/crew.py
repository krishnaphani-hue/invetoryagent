"""The threat-intelligence crew: a LangGraph pipeline of specialist agents that keeps ti_cves current and then runs the
existing matcher against it.

    plan -> kev -> collect -> epss -> hunt -> osint -> classify -> score -> correlate -> finish

* plan       (code)  which installed products still need CVE data: most machines first, skipping fresh ones.
* kev        (feed)  CISA's list of confirmed-exploited CVEs.
* collect    (feed)  NVD keyword search per planned product; vendor/product pairs come from NVD's own CPE data.
* epss       (feed)  FIRST exploit-probability scores.
* hunt       (feed)  public exploit check (Nuclei templates, Trickest PoC lists), riskiest CVEs first.
* osint      (feed)  Hacker News stories that name the riskiest CVEs, and recent ransomware victims (OSINT Radar).
* classify   (model) labels reference links POC / VENDOR_FIX / INFO from a FIXED list; a POC label counts only for a
                     known exploit-hosting site, otherwise it is INFO (the model never sets a flag alone).
* score      (code)  transparent risk score (ti/scoring.py).
* correlate  (code)  threat_intel.run_scan over LocalTiClient: NVD version ranges decide vulnerable / review / ruled out.
* finish     (code)  writes the run log.

A failing step is recorded and the pipeline continues, so stored data is never lost and the matcher still runs on what
exists. The model is optional: without one, classify is skipped and every other step is identical.
"""
import logging
import threading
from datetime import datetime, timedelta, timezone
from typing import Callable, TypedDict

import httpx
from langchain_core.messages import HumanMessage
from langgraph.graph import END, START, StateGraph
from sqlalchemy import func, select

from app import db
from app.ai.llm import get_chat_model, model_configured
from app.config import settings
from app.models import InstalledSoftware, TiCve, TiOsint, TiProduct, TiRun
from app.services import os_packages, threat_intel
from app.services.queries import current_snapshot_ids
from app.ti import feeds, scoring, store

log = logging.getLogger("uvicorn.error.ti_crew")
LABELS = ("POC", "VENDOR_FIX", "INFO")
KERNEL_TERM = "cpe:linux_kernel"
_run_lock = threading.Lock()
_status: dict = {"running": False, "last": None, "live": []}


class CrewState(TypedDict, total=False):
    terms: list[str]
    kernel: bool        # collect the Linux kernel by CPE too
    touched: list[str]
    refs: dict          # cve_id -> reference urls not yet classified (in memory only)
    steps: list[dict]


class Feeds:
    """The outside world, injectable for tests."""

    def __init__(self, nvd=None, kev=None, epss=None, hunter=None, nvd_ranges=None, hn=None, ransom=None):
        self.nvd, self.kev, self.epss, self.hunter = nvd, kev, epss, hunter
        self.hn, self.ransom = hn, ransom
        self.nvd_ranges = nvd_ranges  # threat_intel.NvdClient for the matcher (None = default from settings)

    def open(self):
        self.nvd = self.nvd or feeds.NvdFeed()
        self.kev = self.kev or feeds.KevFeed()
        self.epss = self.epss or feeds.EpssFeed()
        self.hunter = self.hunter or feeds.ExploitHunter()
        self.hn = self.hn or feeds.HnFeed()
        self.ransom = self.ransom or feeds.RansomFeed()
        return self


def parse_label(text: str) -> str:
    t = (text or "").upper().replace("-", "_")
    hits = [lab for lab in LABELS if lab in t]
    return hits[0] if len(hits) == 1 else "INFO"


def _step(state: CrewState, name: str, status: str, detail: str = "") -> CrewState:
    entry = {"step": name, "status": status, "detail": detail}
    _status["live"] = _status.get("live", []) + [{**entry, "at": datetime.now(timezone.utc).isoformat()}]  # shown while running
    return {"steps": (state.get("steps") or []) + [entry]}


def guarded(name: str):
    """A step that fails is logged and skipped, never fatal."""
    def deco(fn: Callable):
        def run(state: CrewState) -> CrewState:
            try:
                out = fn(state)
                detail, update = out if isinstance(out, tuple) else (str(out or ""), {})
                return {**update, **_step(state, name, "ok" if not detail.startswith("skipped") else "skipped", detail)}
            except Exception as e:  # one step failing must not take the others down
                log.warning("crew step %s failed: %s", name, e)
                return _step(state, name, "error", f"{type(e).__name__}: {e}"[:300])
        return run
    return deco


def build_crew(f: Feeds, model=None, correlate: Callable | None = None):
    """Compile the pipeline. `model` None = use the configured one if any; `correlate` replaces the matcher in tests."""
    if model is None and model_configured():
        model = get_chat_model()

    @guarded("plan")
    def plan(state):
        ttl = datetime.now(timezone.utc) - timedelta(days=settings.ti_product_ttl_days)
        with db.SessionLocal() as s:
            cur = current_snapshot_ids("software_count").subquery()
            rows = s.execute(select(InstalledSoftware.name, func.max(InstalledSoftware.publisher),
                                    func.count(func.distinct(InstalledSoftware.machine_id)))
                             .join(cur, cur.c.snapshot_id == InstalledSoftware.snapshot_id)
                             .group_by(InstalledSoftware.name)).all()
            fresh = {t for t in s.scalars(select(TiProduct.term).where(TiProduct.fetched_at > ttl))}
        weight: dict[str, int] = {}
        kernel = False
        for name, publisher, machines in rows:
            pkg = os_packages.identify(name)   # 'libssl3' is searched as 'openssl', the kernel by CPE (below)
            if pkg is not None and pkg.product == "linux_kernel":
                kernel = True
                continue
            lead = pkg.product if pkg is not None else threat_intel.lead_token(name, publisher)
            if lead and lead not in fresh:
                weight[lead] = weight.get(lead, 0) + machines
        terms = [t for t, _ in sorted(weight.items(), key=lambda kv: (-kv[1], kv[0]))][: settings.ti_max_products]
        kernel = kernel and KERNEL_TERM not in fresh
        return (f"{len(terms)} products to fetch ({len(weight)} stale, {len(fresh)} fresh)"
                + ("; Linux kernel CVEs too" if kernel else ""), {"terms": terms, "kernel": kernel})

    @guarded("kev")
    def kev(state):
        items = f.kev.catalog()
        with db.SessionLocal() as s:
            for k in items:
                store.upsert(s, k["cve_id"], "kev", vendor=(k["vendor"] or "").lower().replace(" ", "_") or None,
                             product=(k["product"] or "").lower().replace(" ", "_") or None,
                             description=k["description"], is_cisa_kev=True, kev_added=k["added"])
            s.commit()
        return f"{len(items)} known-exploited CVEs", {"touched": (state.get("touched") or []) + [k["cve_id"] for k in items]}

    @guarded("collect")
    def collect(state):
        touched, refs, n = list(state.get("touched") or []), {}, 0
        done = []
        try:
            jobs = [(t, lambda t=t: f.nvd.search(t)) for t in state.get("terms") or []]
            if state.get("kernel"):  # critical Linux kernel CVEs (CISA's kernel entries already came with the KEV step)
                jobs.append((KERNEL_TERM, lambda: f.nvd.search_cpe(feeds.KERNEL_CPE, severity="CRITICAL")))
            for term, fetch in jobs:
                found = fetch()
                with db.SessionLocal() as s:
                    for c in found:
                        tagged = any("Exploit" in r["tags"] for r in c["refs"])
                        store.upsert(s, c["cve_id"], "nvd", vendor=c["vendor"], product=c["product"],
                                     description=c["description"], published=c["published"], cvss_v3=c["cvss_v3"],
                                     severity=c["severity"], has_public_poc=tagged)
                        urls = [r["url"] for r in c["refs"] if "Exploit" not in r["tags"] and feeds.is_poc_host(r["url"])]
                        if urls:
                            refs[c["cve_id"]] = urls[:5]
                    prod = s.get(TiProduct, term) or TiProduct(term=term, cve_count=0)
                    prod.fetched_at, prod.cve_count = datetime.now(timezone.utc), len(found)
                    s.add(prod)
                    s.commit()
                touched += [c["cve_id"] for c in found]
                n += len(found)
                done.append(term)
        except httpx.HTTPError as e:
            return f"stopped after {len(done)} of {len(jobs)} products ({type(e).__name__}); rest next run", \
                {"touched": touched, "refs": refs}
        return f"{n} CVEs for {len(done)} products", {"touched": touched, "refs": refs}

    @guarded("epss")
    def epss(state):
        with db.SessionLocal() as s:
            ids = list(s.scalars(select(TiCve.cve_id).where(TiCve.epss.is_(None))
                                 .order_by(TiCve.is_cisa_kev.desc(), TiCve.cvss_v3.desc().nulls_last()).limit(500)))
            scores = f.epss.scores(ids) if ids else {}
            for cid, v in scores.items():
                store.upsert(s, cid, "epss", epss=v)
            s.commit()
        return f"{len(scores)} of {len(ids)} scores"

    @guarded("hunt")
    def hunt(state):
        with db.SessionLocal() as s:
            ids = list(s.scalars(select(TiCve.cve_id).where(TiCve.exploit_links.is_(None))
                                 .order_by(TiCve.is_cisa_kev.desc(), TiCve.cvss_v3.desc().nulls_last())
                                 .limit(settings.ti_max_hunt)))
            hits = 0
            for cid in ids:
                r = f.hunter.hunt(cid)
                row = store.upsert(s, cid, "hunt", has_nuclei=r["has_nuclei"], has_public_poc=bool(r["links"]))
                row.exploit_links = r["links"]  # [] = hunted, nothing found (so it is not hunted again)
                hits += bool(r["links"] or r["has_nuclei"])
            s.commit()
        return f"{len(ids)} CVEs checked, {hits} with a public exploit"

    @guarded("osint")
    def osint(state):
        n_hn = n_rw = 0
        with db.SessionLocal() as s:
            ids = list(s.scalars(select(TiCve.cve_id).order_by(TiCve.is_cisa_kev.desc(), TiCve.risk_score.desc().nulls_last(),
                                                               TiCve.cvss_v3.desc().nulls_last()).limit(settings.ti_max_osint)))
        try:
            for cid in ids:
                found = f.hn.mentions(cid)
                with db.SessionLocal() as s:
                    for m in found:
                        if not s.scalar(select(TiOsint.id).where(TiOsint.kind == "hn", TiOsint.url == m["url"])):
                            s.add(TiOsint(kind="hn", cve_id=cid, title=m["title"][:300], url=m["url"], detail=m["detail"],
                                          score=m["score"], seen_at=m["seen_at"]))
                            n_hn += 1
                    s.commit()
            victims = f.ransom.recent()
            with db.SessionLocal() as s:
                for v in victims:
                    if not s.scalar(select(TiOsint.id).where(TiOsint.kind == "ransomware", TiOsint.url == v["url"])):
                        s.add(TiOsint(kind="ransomware", title=v["title"][:300], url=v["url"], detail=v["detail"], seen_at=v["seen_at"]))
                        n_rw += 1
                s.commit()
        except httpx.HTTPError as e:
            return f"stopped ({type(e).__name__}); {n_hn} new stories, {n_rw} new victims so far"
        return f"{n_hn} new Hacker News stories for {len(ids)} CVEs, {n_rw} new ransomware victims"

    @guarded("classify")
    def classify(state):
        if model is None:
            return "skipped: no language model configured"
        todo = list((state.get("refs") or {}).items())[: settings.ti_max_classify]
        flagged = 0
        with db.SessionLocal() as s:
            for cid, urls in todo:
                row = s.get(TiCve, cid)
                for url in urls[:2]:
                    prompt = ("Classify this reference link of a vulnerability advisory. Answer exactly one word: "
                              "POC (working exploit or proof-of-concept code), VENDOR_FIX (patch or vendor advisory), "
                              f"or INFO (anything else).\nCVE: {cid}\nSummary: {(row.description or '')[:300]}\nLink: {url}")
                    try:
                        label = parse_label(model.invoke([HumanMessage(prompt)]).content)
                    except Exception as e:  # a model failure never stops the crew
                        return f"model failed after {flagged} flags ({type(e).__name__})"
                    if label == "POC" and feeds.is_poc_host(url):  # corroborated by code, not by the model alone
                        store.upsert(s, cid, "classify", has_public_poc=True)
                        row.exploit_links = sorted(set((row.exploit_links or []) + [url]))
                        flagged += 1
                        break
            s.commit()
        return f"{len(todo)} CVEs' links labelled, {flagged} confirmed as exploit code"

    @guarded("score")
    def score(state):
        with db.SessionLocal() as s:
            rows = s.scalars(select(TiCve)).all()
            for c in rows:
                d = {"cvss_v3": c.cvss_v3, "epss": c.epss, "is_cisa_kev": c.is_cisa_kev, "has_public_poc": c.has_public_poc,
                     "has_nuclei": c.has_nuclei, "has_metasploit": c.has_metasploit}
                c.score_parts, c.risk_score = scoring.parts(d), scoring.score(d)
            s.commit()
        return f"{len(rows)} CVEs scored"

    @guarded("correlate")
    def corr(state):
        with db.SessionLocal() as s:
            if not s.scalar(select(func.count()).select_from(TiCve)):
                return "skipped: no CVE data yet"
        res = (correlate or (lambda: threat_intel.run_scan(client=store.LocalTiClient(), nvd=f.nvd_ranges)))()
        return f"matcher: {res}"

    g = StateGraph(CrewState)
    order = [("plan", plan), ("kev", kev), ("collect", collect), ("epss", epss), ("hunt", hunt), ("osint", osint),
             ("classify", classify), ("score", score), ("correlate", corr)]
    for name, fn in order:
        g.add_node(name, fn)
    g.add_edge(START, "plan")
    for (a, _), (b, _) in zip(order, order[1:]):
        g.add_edge(a, b)
    g.add_edge("correlate", END)
    return g.compile()


def run_crew(f: Feeds | None = None, model=None, correlate: Callable | None = None) -> dict:
    """One full run (blocking). Logged in ti_runs; only one at a time."""
    if not _run_lock.acquire(blocking=False):
        return {"state": "already_running"}
    own = f is None
    f = (f or Feeds()).open()
    _status.update(running=True, live=[])
    with db.SessionLocal() as s:
        run = TiRun(state="running")
        s.add(run)
        s.commit()
        run_id = run.id
    try:
        out = build_crew(f, model, correlate).invoke({"steps": []})
        steps = out.get("steps", [])
        state = "done" if all(x["status"] != "error" for x in steps) else "done_with_errors"
    except Exception as e:  # the crew itself broke: record it, never crash the server thread
        log.exception("crew failed")
        steps, state = [{"step": "crew", "status": "error", "detail": f"{type(e).__name__}: {e}"[:300]}], "failed"
    finally:
        if own:
            for c in (f.nvd, f.kev, f.epss, f.hunter, f.hn, f.ransom):
                getattr(c, "close", lambda: None)()
        with db.SessionLocal() as s:
            run = s.get(TiRun, run_id)
            run.state, run.steps, run.finished_at = state, steps, datetime.now(timezone.utc)
            s.commit()
        _status.update(running=False, last={"id": run_id, "state": state, "steps": steps})
        _run_lock.release()
    return {"id": run_id, "state": state, "steps": steps}


def start_in_background() -> bool:
    if _run_lock.locked():
        return False
    threading.Thread(target=run_crew, name="ti-crew", daemon=True).start()
    return True


def status() -> dict:
    with db.SessionLocal() as s:
        run = s.scalars(select(TiRun).order_by(TiRun.id.desc()).limit(1)).first()
        cves = s.scalar(select(func.count()).select_from(TiCve))
        kev = s.scalar(select(func.count()).select_from(TiCve).where(TiCve.is_cisa_kev))
    with db.SessionLocal() as s2:
        critical = s2.scalar(select(func.count()).select_from(TiCve).where(TiCve.cvss_v3 >= 9.0))
        pocs = s2.scalar(select(func.count()).select_from(TiCve).where(TiCve.has_public_poc | TiCve.has_nuclei | TiCve.has_metasploit))
    last = None if run is None else {"id": run.id, "state": run.state, "started_at": run.started_at,
                                     "finished_at": run.finished_at, "steps": run.steps}
    return {"running": _run_lock.locked(), "live": _status.get("live", []) if _run_lock.locked() else [], "cves": cves, "kev": kev, "critical": critical, "pocs": pocs,
            "last_run": last}
