"""Try the asset-first mapping (services/asset_first.py) on real software. Read-only: nothing is stored.

    backend\\.venv\\Scripts\\python.exe tools\\asset_first_probe.py --app "7-Zip 23.01 (x64)|23.01|Igor Pavlov"
    backend\\.venv\\Scripts\\python.exe tools\\asset_first_probe.py --from-db 10 --no-ai --json out.json

What leaves this PC: the application NAMES go to NVD (a keyword search) and, with a model configured, the name,
publisher and NVD's candidate names go to AI_RESOLVER_URL (a local Ollama keeps that on this PC). CVE ids go to ATI
(ATI_URL). Host names, users and paths are never sent. Settings come from backend\\.env like the server.
Without an NVD_API_KEY NVD allows 5 requests / 30 s, so each application takes about 10-20 seconds.
"""
import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from sqlalchemy import func, literal_column, select  # noqa: E402

from app import db  # noqa: E402
from app.config import settings  # noqa: E402
from app.models import InstalledSoftware  # noqa: E402
from app.services import product_resolver  # noqa: E402
from app.services.asset_first import NvdAssetClient, map_assets  # noqa: E402
from app.services.queries import current_snapshot_ids  # noqa: E402
from app.services.threat_intel import AtiClient  # noqa: E402


def apps_from_db(limit: int) -> list[tuple[str, str | None, str | None]]:
    db.configure(settings.database_url)
    version = func.coalesce(InstalledSoftware.version, literal_column("''"))
    with db.SessionLocal() as s:
        cur = current_snapshot_ids("software_count").subquery()
        rows = s.execute(
            select(InstalledSoftware.name, version, func.max(InstalledSoftware.publisher), func.count().label("n"))
            .join(cur, cur.c.snapshot_id == InstalledSoftware.snapshot_id)
            .group_by(InstalledSoftware.name, version).order_by(func.count().desc(), InstalledSoftware.name).limit(limit)
        ).all()
    return [(n, v or None, p) for n, v, p, _ in rows]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--app", action="append", default=[], metavar="NAME|VERSION|PUBLISHER", help="repeatable")
    ap.add_argument("--from-db", type=int, metavar="N", help="the N most common applications in the current inventory")
    ap.add_argument("--no-ai", action="store_true", help="code-only pick (no model)")
    ap.add_argument("--no-ati", action="store_true", help="skip ATI enrichment")
    ap.add_argument("--json", metavar="FILE", help="also write the full result as JSON")
    a = ap.parse_args()

    apps = [tuple((p.strip() or None) for p in (x.split("|") + ["", ""])[:3]) for x in a.app]
    if a.from_db:
        apps += apps_from_db(a.from_db)
    if not apps:
        ap.error("give --app and/or --from-db")

    model = None if a.no_ai or not product_resolver.enabled() else product_resolver.ModelClient()
    ati = AtiClient(settings.ati_url, settings.ati_timeout_seconds) if settings.ati_url and not a.no_ati else None
    nvd = NvdAssetClient()
    print(f"{len(apps)} application(s) | model: {model.model if model else 'none (code-only rule)'} | "
          f"ATI: {'on' if ati else 'off'} | NVD key: {'yes' if settings.nvd_api_key else 'no (5 requests / 30 s)'}\n")
    t0 = time.monotonic()
    try:
        results, limited = map_assets(apps, nvd, ati, model)
    finally:
        for c in (nvd, ati, model):
            if c is not None:
                c.close()

    for m in results:
        print(f"== {m.name}  {m.version or '(no version)'}  [{m.publisher or 'unknown publisher'}]")
        print(f"   search: {m.phrase!r}   candidates: {', '.join(f'{v}:{p}' for v, p in m.candidates[:6]) or 'none'}")
        if m.pick:
            agree = "" if m.rule is None else (" (code rule agrees)" if m.rule == (m.pick.vendor, m.pick.product)
                                               else f" (code rule would pick {m.rule[0]}:{m.rule[1]})")
            conf = f" {m.pick.confidence:.2f}" if m.pick.confidence is not None else ""
            print(f"   pick: {m.pick.vendor}:{m.pick.product} by {m.pick.source}{conf}{agree}")
        for n in m.notes:
            print(f"   note: {n}")
        if m.cpe:
            c = m.counts()
            print(f"   cpe: {m.cpe}\n   CVEs: {len(m.findings)} (vulnerable {c['vulnerable']}, review {c['review']}, "
                  f"NVD-vs-code disagreements {sum(not f.nvd_confirmed for f in m.findings)})")
            for f in m.findings[:5]:
                tags = "".join([" KEV" if f.kev else "", " exploit" if f.exploit else "", "" if f.in_ati else " (not in ATI)"])
                print(f"     {f.cve_id:<16}{f.status:<11}risk {f.risk:>5}  {f.range or '-':<24}{tags}")
        print()
    done = len(results)
    print(f"{done}/{len(apps)} mapped in {time.monotonic() - t0:.0f} s, {nvd.requests} NVD request(s)"
          + ("  -- STOPPED: NVD rate limit (set NVD_API_KEY, or wait and re-run)" if limited else ""))
    if a.json:
        Path(a.json).write_text(json.dumps([m.to_dict() for m in results], indent=2), encoding="utf-8")
        print(f"full result: {a.json}")
    return 1 if limited else 0


if __name__ == "__main__":
    raise SystemExit(main())
