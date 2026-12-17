"""Feed clients: NVD (CVE facts), CISA KEV (confirmed exploited), FIRST EPSS (exploit probability), and the exploit
hunter (Nuclei templates, Trickest PoC lists). Plain HTTP with an injectable transport; no model, no database.
Every method returns normalised dicts and raises httpx errors to the caller, which decides what a failure means.
"""
import re
import time
from datetime import datetime

import httpx

from app.config import settings

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
NUCLEI_RAW = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/http/cves/{year}/{cve}.yaml"
TRICKEST_RAW = "https://raw.githubusercontent.com/trickest/cve/main/{year}/{cve}.md"
KERNEL_CPE = "cpe:2.3:o:linux:linux_kernel"   # operating-system part: the only non-application CPE the crew keeps
CPE_RE = re.compile(r"^cpe:2\.3:[aoh]:([^:]+):([^:]+):")
POC_HOSTS = ("github.com", "gitlab.com", "exploit-db.com", "packetstormsecurity.com", "gist.github.com")


def _dt(text: str | None):
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")) if text else None
    except ValueError:
        return None


def parse_nvd(data: dict) -> list[dict]:
    """NVD 2.0 response -> one dict per CVE (vendor/product from the first vulnerable application CPE)."""
    out = []
    for item in data.get("vulnerabilities", []):
        c = item.get("cve", {})
        if not c.get("id"):
            continue
        desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
        cvss = sev = None
        for key in ("cvssMetricV31", "cvssMetricV30"):
            if c.get("metrics", {}).get(key):
                d = c["metrics"][key][0].get("cvssData", {})
                cvss, sev = d.get("baseScore"), d.get("baseSeverity")
                break
        vendor = product = None
        for cfg in c.get("configurations", []):
            for node in cfg.get("nodes", []):
                for m in node.get("cpeMatch", []):
                    mm = CPE_RE.match(m.get("criteria", ""))
                    if m.get("vulnerable") and mm and (m["criteria"].startswith("cpe:2.3:a:")
                                                        or m["criteria"].startswith(KERNEL_CPE + ":")):
                        vendor, product = mm.group(1), mm.group(2)
                        break
                if product:
                    break
            if product:
                break
        refs = [{"url": r.get("url"), "tags": r.get("tags", [])} for r in c.get("references", []) if r.get("url")]
        out.append({"cve_id": c["id"], "vendor": vendor, "product": product, "description": desc[:2000],
                    "published": _dt(c.get("published")), "cvss_v3": cvss, "severity": sev.title() if sev else None,
                    "refs": refs})
    return out


class NvdFeed:
    """CVE search by keyword. NVD allows 5 requests / 30 s without a key, 50 with one: requests are spaced."""

    def __init__(self, transport: httpx.BaseTransport | None = None, min_interval: float | None = None):
        key = settings.nvd_api_key
        self._http = httpx.Client(timeout=40, transport=transport, headers={"apiKey": key} if key else {})
        self._gap = (0.7 if key else 6.5) if min_interval is None else min_interval
        self._last = 0.0

    def close(self) -> None:
        self._http.close()

    def search(self, keyword: str, limit: int = 200) -> list[dict]:
        wait = self._last + self._gap - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        try:
            r = self._http.get(settings.nvd_url, params={"keywordSearch": keyword, "resultsPerPage": min(limit, 500)})
        finally:
            self._last = time.monotonic()
        if r.status_code in (403, 429):
            raise httpx.HTTPStatusError("NVD rate limit", request=r.request, response=r)
        r.raise_for_status()
        return parse_nvd(r.json())


    def search_cpe(self, virtual_match: str, severity: str | None = None, limit: int = 200) -> list[dict]:
        """CVEs whose affected configuration matches a CPE prefix (for products whose name is not searchable by keyword)."""
        wait = self._last + self._gap - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        params = {"virtualMatchString": virtual_match, "resultsPerPage": min(limit, 500)}
        if severity:
            params["cvssV3Severity"] = severity
        try:
            r = self._http.get(settings.nvd_url, params=params)
        finally:
            self._last = time.monotonic()
        if r.status_code in (403, 429):
            raise httpx.HTTPStatusError("NVD rate limit", request=r.request, response=r)
        r.raise_for_status()
        return parse_nvd(r.json())


class KevFeed:
    def __init__(self, transport: httpx.BaseTransport | None = None, url: str = KEV_URL):
        self._http, self._url = httpx.Client(timeout=60, transport=transport), url

    def close(self) -> None:
        self._http.close()

    def catalog(self) -> list[dict]:
        r = self._http.get(self._url)
        r.raise_for_status()
        return [{"cve_id": v["cveID"], "vendor": v.get("vendorProject"), "product": v.get("product"),
                 "added": v.get("dateAdded"), "description": v.get("shortDescription")}
                for v in r.json().get("vulnerabilities", []) if v.get("cveID")]


class EpssFeed:
    def __init__(self, transport: httpx.BaseTransport | None = None, url: str = EPSS_URL):
        self._http, self._url = httpx.Client(timeout=60, transport=transport), url

    def close(self) -> None:
        self._http.close()

    def scores(self, cve_ids: list[str]) -> dict[str, float]:
        out: dict[str, float] = {}
        for i in range(0, len(cve_ids), 100):
            r = self._http.get(self._url, params={"cve": ",".join(cve_ids[i:i + 100])})
            r.raise_for_status()
            for d in r.json().get("data", []):
                try:
                    out[d["cve"]] = float(d["epss"])
                except (KeyError, TypeError, ValueError):
                    pass
        return out


class ExploitHunter:
    """Does a public exploit exist? Nuclei template (HEAD on the template path) and Trickest's PoC list (links)."""

    def __init__(self, transport: httpx.BaseTransport | None = None):
        self._http = httpx.Client(timeout=20, transport=transport, follow_redirects=True)

    def close(self) -> None:
        self._http.close()

    def hunt(self, cve_id: str) -> dict:
        year = cve_id.split("-")[1]
        found = {"has_nuclei": False, "links": []}
        r = self._http.head(NUCLEI_RAW.format(year=year, cve=cve_id))
        found["has_nuclei"] = r.status_code == 200
        r = self._http.get(TRICKEST_RAW.format(year=year, cve=cve_id))
        if r.status_code == 200:
            found["links"] = sorted(set(re.findall(r"https://(?:gist\.)?github\.com/[^\s)\]>\"']+", r.text)))[:20]
        return found


def is_poc_host(url: str) -> bool:
    m = re.match(r"https?://([^/]+)/", url + "/")
    return bool(m) and any(m.group(1).lower() == h or m.group(1).lower().endswith("." + h) for h in POC_HOSTS)


HN_URL = "https://hn.algolia.com/api/v1/search"
RANSOM_URL = "https://api.ransomware.live/v2/recentvictims"


class HnFeed:
    """Hacker News stories that mention a CVE id (Algolia search). Only the public CVE id is sent."""

    def __init__(self, transport: httpx.BaseTransport | None = None, url: str = HN_URL):
        self._http, self._url = httpx.Client(timeout=20, transport=transport), url

    def close(self) -> None:
        self._http.close()

    def mentions(self, cve_id: str) -> list[dict]:
        r = self._http.get(self._url, params={"query": cve_id, "tags": "story", "hitsPerPage": 5})
        r.raise_for_status()
        out = []
        for h in r.json().get("hits", []):
            if cve_id.lower() not in f"{h.get('title') or ''} {h.get('url') or ''}".lower():
                continue  # Algolia is fuzzy; keep stories that really name the id
            out.append({"title": h.get("title") or cve_id, "url": f"https://news.ycombinator.com/item?id={h['objectID']}",
                        "detail": h.get("author"), "score": h.get("points"), "seen_at": _dt(h.get("created_at"))})
        return out


class RansomFeed:
    """Recent ransomware victims (ransomware.live, clear web)."""

    def __init__(self, transport: httpx.BaseTransport | None = None, url: str = RANSOM_URL):
        self._http, self._url = httpx.Client(timeout=30, transport=transport), url

    def close(self) -> None:
        self._http.close()

    def recent(self, limit: int = 100) -> list[dict]:
        r = self._http.get(self._url)
        r.raise_for_status()
        out = []
        for v in r.json()[:limit]:
            if not v.get("url"):
                continue
            detail = " | ".join(x for x in (v.get("group"), v.get("activity"), v.get("country")) if x and x != "Not Found")
            out.append({"title": v.get("victim") or "undisclosed", "url": v["url"], "detail": detail,
                        "seen_at": _dt(v.get("discovered"))})
        return out
