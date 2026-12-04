"""Load real CVEs into an Advanced-Threat-Intelligence (ATI) database, using ATI's own collectors.

ATI starts with an empty database. This script fills it with:
  1. the CISA Known Exploited Vulnerabilities (KEV) catalog,
  2. the CVEs NVD published in the last --days days (ATI keeps only network-attack CVEs),
  3. EPSS exploit-probability scores for everything stored.
It runs no AI analysis and no scraping. ATI's code is imported from its own folder, never copied.

Run it with ATI's Python (the virtual environment ATI's requirements are installed in):

    <ATI folder>\\.venv\\Scripts\\python.exe scripts\\load_ati_cves.py --ati-dir <ATI folder> [--days 90] [--no-nvd]

It calls public sites (CISA, NVD, FIRST). Without an NIST_API_KEY in ATI's .env, NVD allows 5 requests per 30 s, so
90 days (about 48,000 records on 2026-11-26) can take 10 minutes or more. The ATI server can keep running: ATI's SQLite
database is opened in WAL mode.
"""
import argparse
import os
import sys
from datetime import datetime, timedelta


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--ati-dir", required=True, help="folder of the ATI clone (contains main.py and backend/)")
    p.add_argument("--days", type=int, default=90, help="how many days of NVD CVEs to load (default 90)")
    p.add_argument("--no-nvd", action="store_true", help="only the CISA KEV catalog and EPSS (much faster)")
    args = p.parse_args()

    root = os.path.abspath(args.ati_dir)
    if not os.path.isfile(os.path.join(root, "backend", "collect.py")):
        sys.exit(f"{root} does not look like an ATI folder (backend/collect.py not found)")
    sys.path.insert(0, root)
    os.chdir(root)
    from backend import collect, db_manager  # ATI's own modules

    db_manager.init_db()
    print("== 1/3 CISA KEV catalog ==", flush=True)
    collect.fetch_cisa_kev()

    if not args.no_nvd:
        print(f"== 2/3 NVD, last {args.days} days ==", flush=True)
        end = datetime.now()
        collect.fetch_nist_cves(end - timedelta(days=args.days), end)

    print("== 3/3 EPSS scores ==", flush=True)
    conn = db_manager.get_db_connection()
    ids = [r[0] for r in conn.execute("SELECT cve_id FROM cve_main")]
    conn.close()
    collect.enrich_epss_parallel(ids, run_in_background=False)

    conn = db_manager.get_db_connection()
    count = lambda sql: conn.execute(sql).fetchone()[0]
    unknown_vendor_sql = "SELECT COUNT(*) FROM cve_main WHERE affected_vendor IS NULL OR affected_vendor = 'Unknown'"
    print(f"Done. CVEs: {count('SELECT COUNT(*) FROM cve_main')}, "
          f"known exploited: {count('SELECT COUNT(*) FROM cve_main WHERE is_cisa_kev = 1')}, "
          f"with EPSS: {count('SELECT COUNT(*) FROM cve_main WHERE epss_score IS NOT NULL')}, "
          f"vendor unknown: {count(unknown_vendor_sql)}")
    conn.close()


if __name__ == "__main__":
    main()
