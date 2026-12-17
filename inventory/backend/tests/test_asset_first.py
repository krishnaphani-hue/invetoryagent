"""Asset-first mapping prototype (services/asset_first.py). NVD (CPE dictionary + CVE-by-CPE), ATI and the language
model are all httpx MockTransports: no network, no real model."""
import httpx
import pytest

from app.config import settings
from app.services.asset_first import (
    NvdAssetClient, corroborated, map_asset, map_assets, rank_candidates, risk_score, rule_pick, search_phrase,
    verify_cve,
)
from app.services.product_resolver import ModelClient
from app.services.threat_intel import AtiClient, NvdRateLimited


def cpe_row(vendor, product, version="1.0", part="a", deprecated=False):
    return {"cpe": {"cpeName": f"cpe:2.3:{part}:{vendor}:{product}:{version}:*:*:*:*:*:*:*", "deprecated": deprecated,
                    "titles": [{"title": f"{vendor} {product} {version}", "lang": "en"}]}}


def cve(cve_id, vendor, product, status="Analyzed", **bounds):
    m = {"vulnerable": True, "criteria": f"cpe:2.3:a:{vendor}:{product}:{bounds.pop('version', '*')}:*:*:*:*:*:*:*"}
    m.update({k: v for k, v in {"versionStartIncluding": bounds.get("si"), "versionEndExcluding": bounds.get("ee"),
                                "versionEndIncluding": bounds.get("ei")}.items() if v})
    return {"id": cve_id, "vulnStatus": status, "configurations": [{"nodes": [{"cpeMatch": [m]}]}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}]}}


# keyword -> CPE rows NVD's dictionary would return
CPES = {
    "7-Zip": [cpe_row("7-zip", "7-zip", "22.01"), cpe_row("7-zip", "7-zip", "23.01"), cpe_row("7-zip", "p7zip", "16.02"),
              cpe_row("mcmilk", "7-zip-zstd", "22.01"), cpe_row("akky", "7-zip32.dll", "9.20")],
    "Java SE Development": [cpe_row("oracle", "java_db", "10.0")],  # a side product: found, but not the JDK
    "java": [cpe_row("oracle", "jdk", "17.0.1"), cpe_row("oracle", "jre", "17.0.1"), cpe_row("java", "java", "1.0"),
             cpe_row("oracle", "java_se", "17", deprecated=True)],
    "Google Chrome": [cpe_row("google", "chrome", "120.0"), cpe_row("google", "chrome", "121.0"),
                      cpe_row("google", "chrome_remote_desktop", "1"), cpe_row("microsoft", "windows_10", "1", part="o")],
    # NVD's keyword search finds nothing for 'Notepad++' but does for 'Notepad'; its CPE name escapes the plus signs
    "Notepad++": [],
    "Notepad": [cpe_row("notepad-plus-plus", "notepad\\+\\+", "8.4.0"), cpe_row("microsoft", "notepad", "1.0", part="o")],
}
# (vendor, product) -> the CVEs NVD lists for it (it applies the version itself; the fake returns them all)
CVES = {
    ("7-zip", "7-zip"): [cve("CVE-2025-0001", "7-zip", "7-zip", ee="24.09"), cve("CVE-2025-0002", "7-zip", "7-zip", ee="22.00")],
    ("oracle", "jdk"): [cve("CVE-2025-0100", "oracle", "jdk", si="17.0.0", ee="17.0.9")],
    ("notepad-plus-plus", "notepad\\+\\+"): [cve("CVE-2025-0300", "notepad-plus-plus", "notepad\\+\\+", ee="8.5.0")],
    ("google", "chrome"): [cve("CVE-2025-0200", "google", "chrome"),               # no version limit at all
                           cve("CVE-2025-0201", "google", "chrome", ee="130.0", status="Analyzed"),
                           cve("CVE-2025-0202", "google", "chrome", ee="130.0", status="Rejected")],
}
ATI = {"CVE-2025-0001": {"cvss_v3_score": 8.1, "severity": "High", "is_cisa_kev": 1, "epss_score": 0.5,
                         "has_public_poc": 1, "ai_summary": "Heap overflow."}}


class Fakes:
    """Fake NVD + fake ATI + fake model behind one handler; records what was asked."""

    def __init__(self):
        self.cpe_calls: list[str] = []
        self.cve_calls: list[str] = []
        self.ati_calls: list[str] = []
        self.model_calls = 0
        self.nvd_status: list[int] = []      # statuses to answer with first (then normal answers)
        self.nvd_timeouts = 0                # NVD requests that time out first
        self.cve_params: list[dict] = []
        self.ati_down = False
        self.model_status = 200
        self.model_pick = lambda lines: None  # lines of the candidate list -> 1-based number or None

    def __call__(self, request: httpx.Request) -> httpx.Response:
        host, path = request.url.host, request.url.path
        if host == "nvd.test":
            if self.nvd_timeouts:
                self.nvd_timeouts -= 1
                raise httpx.ReadTimeout("slow", request=request)
            if self.nvd_status:
                return httpx.Response(self.nvd_status.pop(0))
            if path.endswith("/cpes/2.0"):
                kw = request.url.params["keywordSearch"]
                self.cpe_calls.append(kw)
                return httpx.Response(200, json={"products": CPES.get(kw, [])})
            parts = request.url.params["cpeName"].split(":")
            self.cve_calls.append(request.url.params["cpeName"])
            self.cve_params.append(dict(request.url.params))
            vulns = [{"cve": c} for c in CVES.get((parts[3], parts[4]), [])]
            return httpx.Response(200, json={"totalResults": len(vulns), "vulnerabilities": vulns})
        if host == "ati.test":
            if self.ati_down:
                raise httpx.ConnectError("down", request=request)
            cve_id = path.rsplit("/", 1)[1]
            self.ati_calls.append(cve_id)
            return httpx.Response(200, json={"cve_id": cve_id, **ATI[cve_id]}) if cve_id in ATI else httpx.Response(404)
        # model
        self.model_calls += 1
        if self.model_status != 200:
            return httpx.Response(self.model_status)
        import json
        text = json.loads(request.content)["messages"][1]["content"]
        lines = [ln for ln in text.splitlines() if ln[:1].isdigit()]
        n = self.model_pick(lines)
        reply = json.dumps({"choice": n, "confidence": 0.9 if n else 0.0})
        return httpx.Response(200, json={"choices": [{"message": {"content": reply}}]})

    def nvd(self) -> NvdAssetClient:
        return NvdAssetClient(url="https://nvd.test/rest/json/cves/2.0", api_key="", min_interval=0, transport=httpx.MockTransport(self))

    def ati(self) -> AtiClient:
        return AtiClient("http://ati.test", transport=httpx.MockTransport(self))

    def model(self) -> ModelClient:
        return ModelClient(url="http://model.test/v1", model="m", api_key="", transport=httpx.MockTransport(self))


def choose(product: str):
    """A fake model that picks the candidate whose line contains `product=<product>`."""
    return lambda lines: next((int(ln.split(".")[0]) for ln in lines if ln.endswith(f"product={product}")), None)


@pytest.fixture
def fakes():
    return Fakes()


@pytest.fixture(autouse=True)
def _settings(monkeypatch):
    monkeypatch.setattr(settings, "ai_resolver_min_confidence", 0.6)
    monkeypatch.setattr(settings, "ai_resolver_max_candidates", 12)


# ---------------------------------------------------------------- pure functions

@pytest.mark.parametrize("name,phrase", [
    ("Mozilla Firefox (x64 en-US)", "Mozilla Firefox"),
    ("7-Zip 23.01 (x64)", "7-Zip"),
    ("Python 3.12.4 (64-bit)", "Python"),
    ("Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.38", "Microsoft Visual C++"),
    ("Notepad++", "Notepad++"),
    ("", ""),
])
def test_search_phrase(name, phrase):
    assert search_phrase(name) == phrase


def test_candidates_are_ranked_and_look_alikes_are_not_corroborated():
    found = [{"vendor": "7-zip", "product": "p7zip", "rows": 45, "title": ""},
             {"vendor": "mcmilk", "product": "7-zip-zstd", "rows": 61, "title": ""},
             {"vendor": "7-zip", "product": "7-zip", "rows": 204, "title": ""},
             {"vendor": "other", "product": "unrelated", "rows": 999, "title": ""}]
    ranked = rank_candidates("7-Zip 23.01 (x64)", "Igor Pavlov", found)
    assert ranked[0] == ("7-zip", "7-zip") and ("other", "unrelated") not in ranked
    assert corroborated("7-zip", "7-zip", "7-Zip 23.01 (x64)", "Igor Pavlov")
    assert not corroborated("mcmilk", "7-zip-zstd", "7-Zip 23.01 (x64)", "Igor Pavlov")  # vendor not in name/publisher
    assert not corroborated("7-zip", "p7zip", "7-Zip 23.01 (x64)", "Igor Pavlov")        # product is not the name
    assert rule_pick("7-Zip 23.01 (x64)", "Igor Pavlov", ranked) == ("7-zip", "7-zip")
    assert rule_pick("Java(TM) SE Development Kit 17", "Oracle", [("oracle", "jdk")]) is None  # name != product
    # the old sun-era java:java must not be 'corroborated' for the JDK: the word 'SE' is unexplained
    assert not corroborated("java", "java", "Java(TM) SE Development Kit 17.0.5", "Oracle Corporation")
    assert rule_pick("Java(TM) SE Development Kit 17.0.5", "Oracle Corporation", [("java", "java")]) is None
    assert corroborated("mozilla", "firefox", "Mozilla Firefox (x64 en-US)", "Mozilla")  # 'en', 'us' are in brackets


def test_risk_score_matches_the_dashboard_formula():
    assert risk_score(7.5, False, False, None) == 37.5
    assert risk_score(9.8, True, True, 0.5) == 100.0
    assert risk_score(None, False, False, None) == 0.0


def test_verify_cve_needs_a_bounded_range_and_a_corroborated_product():
    c = cve("CVE-1", "acme", "tool", si="1.0", ee="2.0")
    assert verify_cve(c, "acme", "tool", "1.5", True)["status"] == "vulnerable"
    assert verify_cve(c, "acme", "tool", "1.5", False)["status"] == "review"      # AI pick alone
    out = verify_cve(c, "acme", "tool", "2.5", True)                              # outside: code disagrees with NVD
    assert out["status"] == "review" and out["confirmed"] is False
    assert verify_cve(cve("CVE-2", "acme", "tool"), "acme", "tool", "1.5", True)["status"] == "review"  # all versions
    assert verify_cve(c, "acme", "other", "1.5", True)["confirmed"] is False       # other product's ranges ignored
    assert verify_cve(c, "acme", "tool", None, True)["status"] == "review"         # unknown version


# ---------------------------------------------------------------- NVD client

def test_cpe_pairs_collapse_versions_and_drop_deprecated_and_non_applications(fakes):
    nvd = fakes.nvd()
    pairs = {(p["vendor"], p["product"]): p["rows"] for p in nvd.cpe_pairs("java")}
    assert pairs == {("oracle", "jdk"): 1, ("oracle", "jre"): 1, ("java", "java"): 1}  # java_se is deprecated
    assert {(p["vendor"], p["product"]) for p in nvd.cpe_pairs("Google Chrome")} == {
        ("google", "chrome"), ("google", "chrome_remote_desktop")}  # the windows_10 'o' entry is dropped
    assert nvd.requests == 2


def test_cve_query_asks_for_products_that_are_themselves_vulnerable(fakes):
    fakes.nvd().cves_for_cpe("7-zip", "7-zip", "22.1")
    assert "isVulnerable" in fakes.cve_params[0]          # not CVEs that merely list the product as a platform


def test_nvd_timeout_is_retried(fakes):
    fakes.nvd_timeouts = 2
    nvd = fakes.nvd()
    assert nvd.cpe_pairs("java")
    assert nvd.requests == 3
    fakes.nvd_timeouts = 3
    with pytest.raises(httpx.ReadTimeout):               # gives up after the retries; map_assets records it per app
        fakes.nvd().cpe_pairs("java")
    fakes.nvd_timeouts = 3
    results, limited = map_assets([("Java SE", "17.0.5", "Oracle")], fakes.nvd())
    assert not limited and "NVD request failed (ReadTimeout)" in results[0].notes[0] and results[0].phrase == "Java SE"


def test_escaped_cpe_names_are_found_ranked_and_queried_in_nvd_spelling(fakes):
    fakes.model_pick = choose("notepad++")                # the model sees 'notepad++', not NVD's 'notepad\+\+'
    m = map_asset("Notepad++ (64-bit x64)", "8.4.0", "Notepad++ Team", fakes.nvd(), None, fakes.model())
    # symbols dropped on the second try; vendor 'notepad-plus-plus' is never corroborated by the name, so it also
    # tries the lead word (one extra request, and the finding stays capped at review)
    assert fakes.cpe_calls == ["Notepad++", "Notepad", "notepadpp"]
    assert m.candidates == [("notepad-plus-plus", "notepad\\+\\+")]  # the 'o' Microsoft entry is not an application
    assert m.pick.product == "notepad\\+\\+" and "notepad\\+\\+:8.4.0" in m.cpe
    assert [f.cve_id for f in m.findings] == ["CVE-2025-0300"] and m.findings[0].nvd_confirmed


def test_nvd_retries_a_transient_5xx_and_stops_on_rate_limit(fakes):
    fakes.nvd_status = [502, 503]
    nvd = fakes.nvd()
    assert nvd.cpe_pairs("java")            # third attempt succeeds
    assert nvd.requests == 3
    fakes.nvd_status = [429]
    with pytest.raises(NvdRateLimited):
        fakes.nvd().cpe_pairs("java")


# ---------------------------------------------------------------- mapping one application

def test_ai_pick_verified_by_code_and_enriched_by_ati(fakes):
    fakes.model_pick = choose("7-zip")
    m = map_asset("7-Zip 23.01 (x64)", "23.01", "Igor Pavlov", fakes.nvd(), fakes.ati(), fakes.model())
    assert m.pick.source == "ai" and (m.pick.vendor, m.pick.product) == ("7-zip", "7-zip")
    assert m.rule == ("7-zip", "7-zip")                                  # code alone would have agreed
    assert m.cpe == "cpe:2.3:a:7-zip:7-zip:23.1:*:*:*:*:*:*:*"        # version parsed the same way as the ranges
    # CVE-2025-0001 (< 24.09) contains 23.01; CVE-2025-0002 (< 22.00) does not, so code and NVD disagree on it
    by_id = {f.cve_id: f for f in m.findings}
    assert by_id["CVE-2025-0001"].status == "vulnerable" and by_id["CVE-2025-0001"].nvd_confirmed
    assert by_id["CVE-2025-0001"].kev and by_id["CVE-2025-0001"].exploit and by_id["CVE-2025-0001"].cvss == 8.1
    assert by_id["CVE-2025-0001"].risk == 93.0 and by_id["CVE-2025-0001"].fixed == "24.09"
    assert by_id["CVE-2025-0002"].status == "review" and not by_id["CVE-2025-0002"].nvd_confirmed
    assert by_id["CVE-2025-0002"].cvss == 7.5 and not by_id["CVE-2025-0002"].in_ati  # NVD CVSS when ATI doesn't know it
    assert m.findings[0].cve_id == "CVE-2025-0001"                        # vulnerable first
    assert m.counts() == {"vulnerable": 1, "review": 1}


def test_an_ai_pick_the_name_does_not_corroborate_is_capped_at_review(fakes):
    fakes.model_pick = choose("jdk")
    m = map_asset("Java(TM) SE Development Kit 17.0.5", "17.0.5", "Oracle Corporation", fakes.nvd(), fakes.ati(), fakes.model())
    assert fakes.cpe_calls == ["Java SE Development", "java"]            # nothing corroborated yet: widen to the lead word
    assert ("oracle", "java_db") in m.candidates and ("oracle", "jdk") in m.candidates  # candidates are merged
    assert (m.pick.vendor, m.pick.product) == ("oracle", "jdk")
    assert [f.status for f in m.findings] == ["review"]                    # in range, but only the model says it is jdk
    assert "AI pick alone" in m.findings[0].reason and m.findings[0].nvd_confirmed


def test_search_stops_widening_once_a_candidate_is_corroborated(fakes):
    fakes.model_pick = choose("7-zip")
    map_asset("7-Zip 23.01 (x64)", "23.01", "Igor Pavlov", fakes.nvd(), None, fakes.model())
    assert fakes.cpe_calls == ["7-Zip"]                                   # one CPE request is enough here


def test_unbounded_range_and_rejected_cves(fakes):
    fakes.model_pick = choose("chrome")
    m = map_asset("Google Chrome", "125.0.1", "Google LLC", fakes.nvd(), None, fakes.model())
    by_id = {f.cve_id: f for f in m.findings}
    assert "CVE-2025-0202" not in by_id                                   # rejected CVEs are dropped
    assert by_id["CVE-2025-0200"].status == "review" and "no version limit" in by_id["CVE-2025-0200"].reason
    assert by_id["CVE-2025-0201"].status == "vulnerable"                   # 125 < 130, bounded, corroborated


def test_model_down_falls_back_to_the_code_rule(fakes):
    fakes.model_status = 500
    m = map_asset("7-Zip 23.01 (x64)", "23.01", "Igor Pavlov", fakes.nvd(), None, fakes.model())
    assert m.pick.source == "rule" and any("code-only rule" in n for n in m.notes)
    assert m.counts()["vulnerable"] == 1


def test_no_model_and_no_unique_rule_match_maps_nothing(fakes):
    m = map_asset("Java(TM) SE Development Kit 17.0.5", "17.0.5", "Oracle Corporation", fakes.nvd(), None, None)
    assert m.pick is None and m.findings == [] and fakes.cve_calls == []


def test_model_answering_none_means_no_cve_query(fakes):
    fakes.model_pick = lambda lines: None
    m = map_asset("7-Zip 23.01 (x64)", "23.01", "Igor Pavlov", fakes.nvd(), None, fakes.model())
    assert m.pick is None and fakes.cve_calls == [] and m.rule == ("7-zip", "7-zip")


def test_unreadable_version_makes_no_cve_query(fakes):
    fakes.model_pick = choose("7-zip")
    m = map_asset("7-Zip", "latest", "Igor Pavlov", fakes.nvd(), None, fakes.model())
    assert m.pick and m.cpe is None and fakes.cve_calls == [] and any("version" in n for n in m.notes)


def test_no_candidates(fakes):
    m = map_asset("Totally Unknown Tool", "1.0", None, fakes.nvd())
    assert m.candidates == [] and m.pick is None and m.notes


def test_ati_down_still_yields_findings_from_nvd_alone(fakes):
    fakes.ati_down = True
    fakes.model_pick = choose("7-zip")
    m = map_asset("7-Zip 23.01 (x64)", "23.01", "Igor Pavlov", fakes.nvd(), fakes.ati(), fakes.model())
    assert m.counts()["vulnerable"] == 1 and not any(f.in_ati for f in m.findings)
    assert m.findings[0].cvss == 7.5 and m.findings[0].kev is False


# ---------------------------------------------------------------- many applications

def test_map_assets_shares_lookups_and_stops_when_nvd_rate_limits(fakes):
    fakes.model_pick = choose("7-zip")
    apps = [("7-Zip 23.01 (x64)", "23.01", "Igor Pavlov"), ("7-Zip 22.01", "22.01", "Igor Pavlov")]
    results, limited = map_assets(apps, fakes.nvd(), fakes.ati(), fakes.model())
    assert len(results) == 2 and not limited
    assert fakes.cpe_calls == ["7-Zip"]                                    # one CPE lookup for the same phrase
    assert fakes.ati_calls.count("CVE-2025-0001") == 1                    # ATI asked once per CVE id

    fakes2 = Fakes()
    fakes2.nvd_status = [429]
    results, limited = map_assets(apps, fakes2.nvd(), None, None)
    assert results == [] and limited
