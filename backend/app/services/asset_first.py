"""Asset-first mapping (PROTOTYPE): installed application -> CPE -> CVEs, instead of a pile of CVEs -> applications.

threat_intel.py starts from ATI's collected CVEs and searches them by name, so a CVE whose vendor/product ATI stored as
"Unknown" (about 72% of them) can never be found. This module starts from the asset instead:

    1. CANDIDATES  code asks the NVD CPE dictionary for products matching the application's name and collapses the
                   answer (one row per version) into distinct REAL vendor:product pairs.
    2. PICK        a language model PICKS one pair from that numbered list (or none). It never recalls a name. If no
                   model is available, code picks only an exact, unique, corroborated candidate.
    3. CVES        code asks NVD for the CVEs of that product AT THE INSTALLED VERSION (`cpeName` query: NVD itself
                   evaluates the version ranges, so there is no need to know a CVE beforehand).
    4. VERIFY      code re-reads every returned CVE's ranges and checks the installed version against them itself. NVD
                   returning a CVE that code cannot confirm is reported as a disagreement and stays `review`.
    5. ENRICH      ATI is asked about each CVE id (KEV, EPSS, public exploit, summary). ATI being down or not knowing
                   the CVE only means less risk data; NVD's CVSS is used instead.
    6. STATUS      code only. `vulnerable` needs a bounded version range that contains the installed version AND a
                   product identity that the application's own name/publisher corroborates (so an AI pick alone, or an
                   "all versions" range, is at most `review`).

The model only proposes; code verifies. Nothing here writes to the database or changes `threat_matches`; it is a
probe to learn how NVD and the model behave (see tools/asset_first_probe.py). Known limits: NVD analyses new CVEs
late, so a CVE without CPE data yet cannot be found this way; each application costs 1-2 CPE requests plus 1 CVE
request, and NVD allows 5 requests / 30 s without an API key (50 with one).
"""
import logging
import re
import time
from dataclasses import asdict, dataclass, field

import httpx

from app.config import settings
from app.services.product_resolver import ModelClient, norm
from app.services.threat_intel import (
    NOISE, AtiClient, NvdClient, NvdRateLimited, describe_range, in_range, is_bounded, lead_token, name_tokens,
    parse_nvd_ranges, parse_version, tokens, vendor_agrees,
)

log = logging.getLogger("uvicorn.error.asset_first")

Pair = tuple[str, str]  # (vendor, product) exactly as NVD's CPE dictionary spells them
_CPE_SPLIT = re.compile(r"(?<!\\):")
_VERSIONISH = re.compile(r"^(v?\d+(?:[._-]\d+)*[a-z]?|x?(?:64|86)|x86_64|amd64|arm64|64-bit|32-bit)$", re.I)


def plain(text: str | None) -> str:
    """NVD's CPE spelling without escapes: `notepad\\+\\+` -> `notepad++`. Pairs keep NVD's spelling for queries."""
    return re.sub(r"\\(.)", r"\1", text or "")


# ---------------------------------------------------------------- NVD (CPE dictionary and CVE-by-CPE)

class NvdAssetClient(NvdClient):
    """NvdClient plus the two asset-first queries. Same pacing; also retries NVD's transient 5xx answers."""

    def __init__(self, *args, retries: int = 2, **kwargs):
        kwargs.setdefault("timeout", 90)  # a popular product's CVE list (Firefox: 1,200+) is a large, slow answer
        super().__init__(*args, **kwargs)
        self._cpe_url = self._url.replace("/cves/", "/cpes/")
        self._retries = retries
        self.requests = 0  # NVD requests made by this client (the scarce resource)

    def _get(self, url: str, params: dict) -> dict:
        for attempt in range(self._retries + 1):
            wait = self._last + self._gap - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            try:
                r = self._http.get(url, params=params, headers=self._headers)
            except httpx.TransportError:  # timeout, connection reset: NVD is often slow or flaky
                if attempt < self._retries:
                    continue
                raise
            finally:
                self._last = time.monotonic()
                self.requests += 1
            if r.status_code in (403, 429):
                raise NvdRateLimited(f"NVD refused the request ({r.status_code}); try again later or set NVD_API_KEY")
            if r.status_code >= 500 and attempt < self._retries:
                continue
            r.raise_for_status()
            return r.json()
        raise AssertionError("unreachable")

    def cpe_pairs(self, keyword: str) -> list[dict]:
        """Distinct vendor:product pairs (applications only, not deprecated) whose CPE entries match the keyword.

        NVD answers with one row per version (7-zip: 358 rows), so only the first 500 rows are read and collapsed.
        Each result: {"vendor", "product", "rows", "title"}.
        """
        data = self._get(self._cpe_url, {"keywordSearch": keyword, "resultsPerPage": 500})
        found: dict[Pair, dict] = {}
        for item in data.get("products", []):
            cpe = item.get("cpe", {})
            parts = _CPE_SPLIT.split(cpe.get("cpeName") or "")
            if cpe.get("deprecated") or len(parts) < 6 or parts[2] != "a":
                continue
            entry = found.setdefault((parts[3], parts[4]), {"vendor": parts[3], "product": parts[4], "rows": 0, "title": ""})
            entry["rows"] += 1
            if not entry["title"]:
                entry["title"] = next((t["title"] for t in cpe.get("titles", []) if t.get("lang") == "en"), "")
        return list(found.values())

    def cves_for_cpe(self, vendor: str, product: str, version: str, max_pages: int = 3) -> tuple[list[dict], bool]:
        """(NVD CVE objects whose affected configurations include this product at this version, truncated?)."""
        cpe_name = f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"
        out: list[dict] = []
        total = 0
        for page in range(max_pages):
            # isVulnerable: only CVEs where this product is itself vulnerable, not merely listed as the platform
            # something else runs on (without it Firefox returned ~25 such CVEs that code rightly refused).
            data = self._get(self._url, {"cpeName": cpe_name, "isVulnerable": "", "resultsPerPage": 2000,
                                         "startIndex": page * 2000})
            total = data.get("totalResults", 0)
            out += [v["cve"] for v in data.get("vulnerabilities", []) if v.get("cve")]
            if (page + 1) * 2000 >= total:
                break
        out = [c for c in out if c.get("vulnStatus") != "Rejected"]
        return out, total > max_pages * 2000


# ---------------------------------------------------------------- names -> candidates -> pick

def search_phrase(name: str) -> str:
    """The words of a display name worth searching NVD for: no versions, bitness or bracketed notes, at most three.

    'Mozilla Firefox (x64 en-US)' -> 'Mozilla Firefox';  '7-Zip 23.01 (x64)' -> '7-Zip'.
    """
    text = re.sub(r"\([^)]*\)|\[[^]]*\]", " ", name or "")
    words = [w.strip(".,;:") for w in re.split(r"[\s,]+", text)]
    return " ".join([w for w in words if w and not _VERSIONISH.match(w)][:3])


def rank_candidates(name: str, publisher: str | None, found: list[dict]) -> list[Pair]:
    """Real pairs that could be this application, best first (word overlap, then how many CPE rows NVD has)."""
    words = set(name_tokens(name))
    pub = {t for t in tokens(publisher) if t not in NOISE}
    scored = []
    for f in found:
        score = 2 * len(set(tokens(plain(f["product"]))) & words) + len(set(tokens(plain(f["vendor"]))) & (words | pub))
        if score > 0:
            scored.append((-score, -f["rows"], f["vendor"].lower(), f["product"].lower(), (f["vendor"], f["product"])))
    scored.sort()
    return [s[4] for s in scored]


def corroborated(vendor: str, product: str, name: str, publisher: str | None) -> bool:
    """The application's OWN name and publisher support this vendor:product (not just a model's say-so).

    Besides the lead word being in the product and the vendor agreeing, EVERY meaningful word of the name must be
    accounted for by the vendor, product or publisher. 'Java(TM) SE Development Kit' has the word 'SE', which neither
    NVD's ancient sun-era `java:java` nor `oracle:jdk` explains, so neither is corroborated and findings stay `review`.
    """
    vendor, product = plain(vendor), plain(product)
    lead = lead_token(name, publisher)
    words = set(name_tokens(search_phrase(name)))
    known = set(tokens(vendor)) | set(tokens(product)) | {t for t in tokens(publisher) if t not in NOISE}
    return (lead is not None and bool(words) and words <= known and lead in set(tokens(product))
            and vendor_agrees(set(tokens(vendor)), lead, publisher, set(name_tokens(name))))


def rule_pick(name: str, publisher: str | None, candidates: list[Pair]) -> Pair | None:
    """Code-only pick: the single candidate that is corroborated and IS the name (no model needed for these)."""
    lead = lead_token(name, publisher)
    sure = {norm(search_phrase(name)), norm(lead)} - {""}
    hits = [c for c in candidates if corroborated(c[0], c[1], name, publisher) and norm(plain(c[1])) in sure]
    return hits[0] if len(hits) == 1 else None


@dataclass
class Pick:
    vendor: str
    product: str
    source: str            # 'ai' or 'rule'
    confidence: float | None = None


# ---------------------------------------------------------------- CVE verification and status

def _nvd_score(cve: dict) -> tuple[float | None, str | None]:
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in cve.get("metrics", {}).get(key, [])[:1]:
            data = m.get("cvssData", {})
            return data.get("baseScore"), data.get("baseSeverity") or m.get("baseSeverity")
    return None, None


def risk_score(cvss: float | None, kev: bool, exploit: bool, epss: float | None) -> float:
    """The same formula as the Vulnerabilities page: min(100, CVSS*5 + 30 KEV + 15 exploit + EPSS*15)."""
    return round(min(100.0, (cvss or 0) * 5 + (30 if kev else 0) + (15 if exploit else 0) + (epss or 0) * 15), 1)


@dataclass
class CveFinding:
    cve_id: str
    status: str            # vulnerable | review
    reason: str
    range: str | None
    fixed: str | None
    nvd_confirmed: bool    # code's own range check agrees with NVD's answer
    cvss: float | None = None
    severity: str | None = None
    kev: bool = False
    epss: float | None = None
    exploit: bool = False
    in_ati: bool = False
    risk: float = 0.0
    summary: str | None = None


def verify_cve(cve: dict, vendor: str, product: str, version: str | None, corroborated_pick: bool) -> dict:
    """Code's own judgement of one NVD-returned CVE: {"status", "reason", "range", "fixed", "confirmed"}."""
    mine = [r for r in parse_nvd_ranges({"vulnerabilities": [{"cve": cve}]})
            if norm(plain(r["vendor"])) == norm(plain(vendor)) and norm(plain(r["product"])) == norm(plain(product))]
    have = parse_version(version)
    results = [(in_range(have, r), r) for r in mine] if have else []
    hits = [r for ok, r in results if ok]
    if hits:
        bounded = [r for r in hits if is_bounded(r)]
        hit = (bounded or hits)[0]
        base = {"range": describe_range(hit), "fixed": hit.get("end_excl"), "confirmed": True}
        if not bounded:
            return {**base, "status": "review", "reason": (
                "NVD lists this product with no version limit, which cannot confirm that this version is affected.")}
        if not corroborated_pick:
            return {**base, "status": "review", "reason": (
                f"Installed {version} is inside the affected range {base['range']} (NVD), but the product "
                "identity rests on the AI pick alone: the application's name/publisher do not confirm it.")}
        fixed = f" Fixed in {hit['end_excl']}." if hit.get("end_excl") else ""
        return {**base, "status": "vulnerable", "reason": (
            f"Installed {version} is inside the affected range {base['range']} (NVD).{fixed}")}
    if any(ok is None for ok, _ in results):
        return {"status": "review", "reason": "A version bound in NVD could not be read.", "range": None,
                "fixed": None, "confirmed": False}
    return {"status": "review", "confirmed": False, "range": None, "fixed": None, "reason": (
        "NVD returned this CVE for the product and version, but code could not confirm the range itself "
        "(NVD and code disagree): check it by hand.")}


# ---------------------------------------------------------------- one application

@dataclass
class AssetMapping:
    name: str
    version: str | None
    publisher: str | None
    phrase: str = ""
    candidates: list[Pair] = field(default_factory=list)
    pick: Pick | None = None
    rule: Pair | None = None          # what code alone would have picked (to measure AI vs rule)
    cpe: str | None = None
    findings: list[CveFinding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    truncated: bool = False

    def counts(self) -> dict[str, int]:
        return {s: sum(f.status == s for f in self.findings) for s in ("vulnerable", "review")}

    def to_dict(self) -> dict:
        return {**asdict(self), "counts": self.counts()}


def _enrich(ati: AtiClient | None, cache: dict, cve_id: str) -> dict | None:
    if ati is None:
        return None
    if cve_id not in cache:
        try:
            cache[cve_id] = ati.cve_detail(cve_id)
        except httpx.HTTPError as e:
            log.warning("asset-first: ATI lookup for %s failed: %s", cve_id, e)
            cache[cve_id] = None
    return cache[cve_id]


def map_asset(name: str, version: str | None, publisher: str | None, nvd: NvdAssetClient,
              ati: AtiClient | None = None, model: ModelClient | None = None,
              cache: dict | None = None) -> AssetMapping:
    """Map one installed application to CVEs, asset first. Raises NvdRateLimited if NVD refuses (callers stop)."""
    cache = {} if cache is None else cache
    m = AssetMapping(name=name, version=version, publisher=publisher, phrase=search_phrase(name))
    lead = lead_token(name, publisher)

    # 1. candidates: real pairs from NVD's CPE dictionary
    # NVD's keyword search ignores or mishandles symbols ('Notepad++' finds nothing, 'Notepad' does): try the phrase,
    # the phrase without symbols, then the lead word. Keep widening (and merging) until some candidate is
    # corroborated by the name itself: for 'Java(TM) SE Development Kit' the phrase finds only Oracle side products
    # and `oracle:jdk` turns up under the lead word.
    bare = re.sub(r"[^\w\s.-]", "", m.phrase).strip()
    merged: dict[Pair, dict] = {}
    for term in dict.fromkeys(t for t in (m.phrase, bare, lead) if t):
        if term not in cache.setdefault("cpe", {}):
            cache["cpe"][term] = nvd.cpe_pairs(term)
        for f in cache["cpe"][term]:
            merged.setdefault((f["vendor"], f["product"]), f)
        m.candidates = rank_candidates(name, publisher, list(merged.values()))[: settings.ai_resolver_max_candidates]
        if any(corroborated(v, p, name, publisher) for v, p in m.candidates):
            break
    if not m.candidates:
        m.notes.append("No NVD CPE product resembles this application's name.")
        return m
    m.rule = rule_pick(name, publisher, m.candidates)

    # 2. pick: the model chooses from the list; without one, only an exact unique corroborated candidate is used
    if model is not None:
        try:
            shown = [(plain(v), plain(p)) for v, p in m.candidates]  # the model sees readable names, not CPE escapes
            vendor, product, conf = model.ask(name, publisher, shown)
            if vendor and conf >= settings.ai_resolver_min_confidence:
                v, p = m.candidates[shown.index((vendor, product))]  # back to NVD's spelling for the query
                m.pick = Pick(v, p, "ai", conf)
            else:
                m.notes.append("The model chose no candidate (or was not sure enough).")
        except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError) as e:  # ValueError: bad reply / not in list
            log.warning("asset-first: model failed for %r: %s", name, e)
            m.notes.append(f"The model could not be used ({type(e).__name__}); using the code-only rule.")
            model = None
    if model is None and m.rule:
        m.pick = Pick(m.rule[0], m.rule[1], "rule")
    if m.pick is None:
        if not m.notes:
            m.notes.append("No candidate is clearly this product; nothing mapped.")
        return m

    # 3. CVEs of that product at the installed version
    parsed = parse_version(version)
    if parsed is None:
        m.notes.append("The installed version is unknown or unreadable, so CVEs cannot be looked up for it.")
        return m
    ver = ".".join(map(str, parsed))
    m.cpe = f"cpe:2.3:a:{m.pick.vendor}:{m.pick.product}:{ver}:*:*:*:*:*:*:*"
    cves, m.truncated = nvd.cves_for_cpe(m.pick.vendor, m.pick.product, ver)
    if m.truncated:
        m.notes.append("NVD has more CVEs for this product than were read (first 6000 only).")

    # 4-6. verify, enrich, decide
    sure = corroborated(m.pick.vendor, m.pick.product, name, publisher)
    for cve in cves:
        v = verify_cve(cve, m.pick.vendor, m.pick.product, version, sure)
        cvss, severity = _nvd_score(cve)
        detail = _enrich(ati, cache.setdefault("ati", {}), cve["id"])
        kev = exploit = False
        epss = summary = None
        if detail:
            cvss = detail.get("cvss_v3_score") or cvss
            severity = detail.get("severity") or severity
            kev, epss = bool(detail.get("is_cisa_kev")), detail.get("epss_score")
            exploit = bool(detail.get("has_public_poc") or detail.get("has_metasploit") or detail.get("has_nuclei"))
            summary = (detail.get("ai_summary") or "")[:600] or None
        m.findings.append(CveFinding(
            cve_id=cve["id"], status=v["status"], reason=v["reason"], range=v["range"], fixed=v["fixed"],
            nvd_confirmed=v["confirmed"], cvss=cvss, severity=severity, kev=kev, epss=epss, exploit=exploit,
            in_ati=detail is not None, risk=risk_score(cvss, kev, exploit, epss), summary=summary))
    m.findings.sort(key=lambda f: (f.status != "vulnerable", -f.risk, f.cve_id))
    return m


def map_assets(apps: list[tuple[str, str | None, str | None]], nvd: NvdAssetClient, ati: AtiClient | None = None,
               model: ModelClient | None = None) -> tuple[list[AssetMapping], bool]:
    """Map (name, version, publisher) applications one after another. (results, stopped because NVD rate-limited)."""
    cache: dict = {}
    out: list[AssetMapping] = []
    for name, version, publisher in apps:
        try:
            out.append(map_asset(name, version, publisher, nvd, ati, model, cache))
        except NvdRateLimited as e:
            log.warning("asset-first: %s", e)
            return out, True
        except httpx.HTTPError as e:
            r = AssetMapping(name=name, version=version, publisher=publisher, phrase=search_phrase(name))
            r.notes.append(f"NVD request failed ({type(e).__name__}): {e}")
            out.append(r)
    return out, False
