"""Threat-intelligence crew (app/ti): feeds are httpx MockTransports, the model is scripted. No network."""
import httpx
import pytest
from sqlalchemy import select

from app import db
from app.models import TiCve, TiProduct, TiRun
from app.ti import crew, feeds, scoring, store
from tests.test_ai_agents import FakeToolModel
from tests.test_threat_intel import ACROBAT, CHROME, M1, send

NVD = {"vulnerabilities": [
    {"cve": {"id": "CVE-2026-0001", "published": "2026-01-02T00:00:00.000Z",
             "descriptions": [{"lang": "en", "value": "Use-after-free in Acrobat."}],
             "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
             "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:adobe:acrobat_reader:*:*:*:*:*:*:*:*"}]}]}],
             "references": [{"url": "https://github.com/x/poc-0001", "tags": []}, {"url": "https://adobe.com/fix", "tags": ["Vendor Advisory"]}]}},
    {"cve": {"id": "CVE-2026-0002", "descriptions": [{"lang": "en", "value": "Other."}],
             "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 5.0, "baseSeverity": "MEDIUM"}}]},
             "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:adobe:acrobat:*:*:*:*:*:*:*:*"}]}]}],
             "references": [{"url": "https://example.com/x", "tags": ["Exploit"]}]}},
]}
KEV = {"vulnerabilities": [{"cveID": "CVE-2026-0001", "vendorProject": "Adobe", "product": "Acrobat", "dateAdded": "2026-02-01",
                            "shortDescription": "KEV text"},
                           {"cveID": "CVE-2025-1111", "vendorProject": "Zed Corp", "product": "Thing", "dateAdded": "2025-05-05"}]}


def handler(state):
    def h(req: httpx.Request) -> httpx.Response:
        u = str(req.url)
        state.setdefault("urls", []).append(u)
        if state.get("down") and "nvd.test" in u:
            return httpx.Response(503)
        if "nvd.test" in u:
            return httpx.Response(200, json=NVD)
        if "kev.test" in u:
            return httpx.Response(200, json=KEV)
        if "epss.test" in u:
            return httpx.Response(200, json={"data": [{"cve": "CVE-2026-0001", "epss": "0.5"}]})
        if "hn.test" in u:
            return httpx.Response(200, json={"hits": [
                {"objectID": "42", "title": "Acrobat CVE-2026-0001 exploited", "url": "https://x.example/a", "author": "bob", "points": 120,
                 "created_at": "2026-02-02T10:00:00Z"},
                {"objectID": "43", "title": "Unrelated story", "url": "https://x.example/b", "author": "al", "points": 5,
                 "created_at": "2026-02-02T10:00:00Z"}]})
        if "ransom.test" in u:
            return httpx.Response(200, json=[{"victim": "ac*** corp", "group": "Gorgona", "activity": "Services", "country": "US",
                                              "url": "https://ransom.test/id/1", "discovered": "2026-12-14T23:00:00+00:00"},
                                             {"victim": "no url", "group": "X"}])
        if "nuclei-templates" in u:
            return httpx.Response(200 if "CVE-2026-0001" in u else 404)
        if "trickest" in u:
            return httpx.Response(200, text="- https://github.com/a/poc-1\n- https://github.com/a/poc-2") if "CVE-2026-0001" in u else httpx.Response(404)
        return httpx.Response(404)
    return h


@pytest.fixture
def feed_set(monkeypatch):
    state = {}
    t = httpx.MockTransport(handler(state))
    monkeypatch.setattr("app.config.settings.nvd_url", "https://nvd.test/cves")
    f = crew.Feeds(nvd=feeds.NvdFeed(transport=t, min_interval=0), kev=feeds.KevFeed(t, "https://kev.test/k.json"),
                   epss=feeds.EpssFeed(t, "https://epss.test/e"), hunter=feeds.ExploitHunter(t),
                   hn=feeds.HnFeed(t, "https://hn.test/s"), ransom=feeds.RansomFeed(t, "https://ransom.test/r"))
    return f, state


def test_score_is_transparent_and_kev_has_a_floor():
    p = scoring.parts({"cvss_v3": 10, "epss": 1.0, "has_public_poc": True, "has_nuclei": True, "has_metasploit": True})
    assert p == {"cvss": 20.0, "epss": 40.0, "exploit": 25.0, "kev": 0.0}
    assert scoring.score({"cvss_v3": 2.0, "is_cisa_kev": True}) == 85.0
    assert scoring.score({"cvss_v3": None}) == 0.0


def test_parse_nvd_takes_vendor_product_from_cpe():
    c = feeds.parse_nvd(NVD)[0]
    assert (c["vendor"], c["product"], c["cvss_v3"], c["severity"]) == ("adobe", "acrobat_reader", 9.8, "Critical")
    assert feeds.is_poc_host("https://github.com/a/b") and not feeds.is_poc_host("https://evilgithub.com/a")


def test_parse_label_needs_one_clear_label():
    assert crew.parse_label("POC") == "POC" and crew.parse_label("vendor-fix") == "VENDOR_FIX"
    assert crew.parse_label("POC or INFO?") == "INFO" and crew.parse_label("") == "INFO"


def test_full_run_collects_hunts_scores_and_matches(client, feed_set):
    f, state = feed_set
    send(client, M1, "PC-ONE", [ACROBAT, CHROME])
    res = crew.run_crew(f, model=FakeToolModel(script=["POC"]), correlate=lambda: {"fake": "matcher"})
    assert res["state"] == "done", res
    steps = {s["step"]: s for s in res["steps"]}
    assert steps["kev"]["detail"].startswith("2 known-exploited")
    with db.SessionLocal() as s:
        c = s.get(TiCve, "CVE-2026-0001")
        assert c.vendor == "adobe" and c.product == "acrobat_reader"   # NVD's spelling beat KEV's
        assert c.is_cisa_kev and c.epss == 0.5 and c.has_nuclei and c.has_public_poc
        assert c.risk_score == 85.0 or c.risk_score > 85.0
        assert s.get(TiCve, "CVE-2026-0002").has_public_poc       # NVD 'Exploit' tag
        assert s.get(TiCve, "CVE-2025-1111").is_cisa_kev
        assert s.scalars(select(TiProduct)).all()
        assert s.scalars(select(TiRun)).one().state == "done"


def test_failed_feed_is_recorded_and_the_run_continues(client, feed_set):
    f, state = feed_set
    state["down"] = True
    send(client, M1, "PC-ONE", [ACROBAT])
    res = crew.run_crew(f, model=None, correlate=lambda: {})
    steps = {s["step"]: s["status"] for s in res["steps"]}
    assert steps["kev"] == "ok" and steps["classify"] == "skipped"
    assert "stopped after 0" in next(s["detail"] for s in res["steps"] if s["step"] == "collect")
    assert res["state"] == "done"


def test_second_run_skips_fresh_products(client, feed_set):
    f, state = feed_set
    send(client, M1, "PC-ONE", [ACROBAT])
    crew.run_crew(f, model=None, correlate=lambda: {})
    n = sum("nvd.test" in u for u in state["urls"])
    res = crew.run_crew(f, model=None, correlate=lambda: {})
    assert sum("nvd.test" in u for u in state["urls"]) == n
    assert "0 products to fetch" in next(s["detail"] for s in res["steps"] if s["step"] == "plan")


def test_local_client_feeds_the_real_matcher(client, feed_set):
    from app.services import threat_intel
    f, state = feed_set
    send(client, M1, "PC-ONE", [ACROBAT])
    crew.run_crew(f, model=None, correlate=lambda: {})
    rec = store.LocalTiClient().cve_detail("cve-2026-0001")
    assert rec["ati_score"] >= 85 and rec["is_cisa_kev"]
    assert [r["cve_id"] for r in store.LocalTiClient().search_cves("acrobat")][0] == "CVE-2026-0001"


def test_crew_end_to_end_with_the_real_matcher(client, feed_set):
    """No ATI anywhere: crew data -> LocalTiClient -> the real matcher -> a confirmed finding on the machine."""
    from tests.test_threat_intel import FakeServers, findings
    f, state = feed_set
    f.nvd_ranges = FakeServers().nvd()
    send(client, M1, "PC-ONE", [ACROBAT])
    res = crew.run_crew(f, model=None)
    assert {s["step"]: s["status"] for s in res["steps"]}["correlate"] == "ok", res
    hit = [i for i in findings(client, status="vulnerable") if i["cve_id"] == "CVE-2026-0001"]
    assert hit and hit[0]["hostname"] == "PC-ONE" and hit[0]["is_cisa_kev"] and hit[0]["ati_score"] >= 85


def test_crew_endpoints(client, feed_set):
    assert client.get("/api/v1/ai/crew/status").json()["cves"] == 0


def test_cve_explorer_filters_and_status_kpis(client, feed_set):
    f, _ = feed_set
    send(client, M1, "PC-ONE", [ACROBAT])
    crew.run_crew(f, model=None, correlate=lambda: {})
    all_ = client.get("/api/v1/ai/crew/cves").json()
    assert all_["total"] == 3 and all_["items"][0]["is_cisa_kev"]
    assert client.get("/api/v1/ai/crew/cves", params={"kev_only": True}).json()["total"] == 2
    assert client.get("/api/v1/ai/crew/cves", params={"q": "acrobat_reader", "severity": "critical"}).json()["total"] == 1
    assert client.get("/api/v1/ai/crew/cves", params={"sort": "nope"}).status_code == 422
    st = client.get("/api/v1/ai/crew/status").json()
    assert st["cves"] == 3 and st["critical"] == 1 and st["pocs"] >= 2


def test_osint_step_stores_only_stories_that_name_the_cve(client, feed_set):
    f, _ = feed_set
    send(client, M1, "PC-ONE", [ACROBAT])
    res = crew.run_crew(f, model=None, correlate=lambda: {})
    assert "new Hacker News stories" in next(s["detail"] for s in res["steps"] if s["step"] == "osint")
    body = client.get("/api/v1/ai/crew/osint").json()
    assert body["counts"]["hn"] >= 1 and all("CVE-" in s["title"] for s in body["stories"])
    assert [r["title"] for r in body["ransomware"]] == ["ac*** corp"]      # the entry without a url is dropped
    crew.run_crew(f, model=None, correlate=lambda: {})                       # second run adds nothing twice
    assert client.get("/api/v1/ai/crew/osint").json()["counts"] == body["counts"]


def test_iot_filter_reports_and_gateway(client, feed_set):
    from app.ti import reports
    assert reports.is_iot_ot("siemens", "simatic", "") and not reports.is_iot_ot("adobe", "acrobat", "Use-after-free in PDF")
    assert reports.device_type("Buffer overflow in the PLC firmware", "s7") == "PLC"
    f, _ = feed_set
    send(client, M1, "PC-ONE", [ACROBAT])
    crew.run_crew(f, model=None, correlate=lambda: {})
    html_ = client.get("/api/v1/ai/reports/briefing").text
    assert "Threat intelligence briefing" in html_
    csv_ = client.get("/api/v1/ai/reports/cves.csv", params={"kev_only": True})
    assert csv_.headers["content-type"].startswith("text/csv") and csv_.text.count("\n") == 3   # header + 2 KEV rows
    g = client.get("/api/v1/ai/gateway").json()
    assert g["model_configured"] is False and "ati_lookup" in g["tools"] and g["threat_source"]
    assert client.post("/api/v1/ai/gateway/test").json()["ok"] is False


def test_html_report_escapes_untrusted_text(client):
    assert reports_e("<script>x</script>") == "&lt;script&gt;x&lt;/script&gt;"


def reports_e(x):
    from app.ti import reports
    return reports.e(x)


def test_live_steps_are_exposed_while_running(client, feed_set):
    f, _ = feed_set
    send(client, M1, "PC-ONE", [ACROBAT])
    crew.run_crew(f, model=None, correlate=lambda: {})
    assert crew._status["live"] and crew._status["live"][0]["step"] == "plan"


def test_kev_only_cves_do_not_match_components_that_merely_contain_the_product_word(client):
    """CISA's catalog labels a CVE 'microsoft windows'. That must not hit 'Windows Desktop Targeting Pack', neither by
    name nor through an AI-suggested microsoft:windows, while 'adobe acrobat' still hits 'Adobe Acrobat (64-bit)'.
    A CVE that NVD also describes keeps the normal matching."""
    from app.services import threat_intel
    from app.services.product_resolver import Alias
    with db.SessionLocal() as s:
        store.upsert(s, "CVE-2026-0100", "kev", vendor="microsoft", product="windows", is_cisa_kev=True)
        store.upsert(s, "CVE-2026-0002", "kev", vendor="adobe", product="acrobat", is_cisa_kev=True)
        store.upsert(s, "CVE-2026-0101", "nvd", vendor="microsoft", product="windows")
        store.upsert(s, "CVE-2026-0102", "kev", vendor="microsoft", product="office", is_cisa_kev=True)
        s.commit()
    c = store.LocalTiClient()
    pack = "Microsoft Windows Desktop Targeting Pack - 8.0.34 (x64)"
    ids = lambda res: {row["cve_id"] for row, _, _ in res[1]}  # noqa: E731
    alias = Alias("microsoft", "windows", 0.9)
    assert ids(threat_intel._candidates(c, "Microsoft Office", "Microsoft Corporation", {})) == {"CVE-2026-0102"}  # the app IS office
    assert ids(threat_intel._candidates(c, "Office 16 Click-to-Run Extensibility Component", "Microsoft Corporation", {})) == set()
    assert ids(threat_intel._candidates(c, pack, "Microsoft Corporation", {}, alias)) == {"CVE-2026-0101"}  # KEV-only 0100 is dropped
    assert ids(threat_intel._candidates(c, "Adobe Acrobat (64-bit)", "Adobe", {})) == {"CVE-2026-0002"}


# ---------------------------------------------------------------- OS packages and the Linux kernel

def test_os_package_table_and_upstream_versions():
    from app.services import os_packages as o
    assert o.identify("linux-image-6.8.0-45-generic").product == "linux_kernel"
    assert o.identify("libssl3").product == "openssl" and o.identify("firefox") is None
    assert o.identify("linux-libc-dev") is None and o.identify("linux-headers-6.8.0-45") is None
    assert o.upstream_version("1:3.0.13-0ubuntu3.4") == "3.0.13" and o.upstream_version("6.8.0-45.45~24.04.1") == "6.8.0"
    pkg = o.identify("linux-image-6.8.0-45-generic")
    assert o.row_is_product(pkg, "linux", "linux_kernel") and o.row_is_product(pkg, "Linux", "Kernel")   # NVD's and CISA's spelling
    assert not o.row_is_product(pkg, "linux", "lynx") and not o.row_is_product(pkg, "microsoft", "kernel")


def test_kernel_package_matches_kernel_cves_but_never_confirms_them(client):
    """Kernel package -> upstream linux kernel CVEs (NVD's and CISA's spelling). Inside a range = review (distros
    backport fixes), outside = ruled out, and other 'linux' packages are not mistaken for the kernel."""
    from app.services import threat_intel
    from tests import test_threat_intel as tt
    kernel_cpe = lambda **b: {"vulnerable": True, "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", **b}  # noqa: E731
    tt.NVD["CVE-2026-0200"] = [kernel_cpe(versionStartIncluding="6.1", versionEndExcluding="6.8.5")]
    tt.NVD["CVE-2026-0201"] = [kernel_cpe(versionStartIncluding="6.9", versionEndExcluding="6.10")]
    try:
        with db.SessionLocal() as s:
            store.upsert(s, "CVE-2026-0200", "kev", vendor="linux", product="kernel", is_cisa_kev=True)   # CISA's spelling
            store.upsert(s, "CVE-2026-0201", "nvd", vendor="linux", product="linux_kernel", cvss_v3=9.8)
            store.upsert(s, "CVE-2026-0202", "nvd", vendor="linux", product="lynx")
            s.commit()
        pkgs = [{"name": "linux-image-6.8.0-45-generic", "version": "6.8.0-45.45~24.04.1", "publisher": "Ubuntu"},
                {"name": "linux-libc-dev", "version": "6.8.0-45.45", "publisher": "Ubuntu"}]
        send(client, M1, "PC-ONE", pkgs)
        res = threat_intel.run_scan(store.LocalTiClient(), nvd=tt.FakeServers().nvd())
        got = {(f["software_name"], f["cve_id"]): f for f in tt.findings(client, status="all")}
        hit = got[("linux-image-6.8.0-45-generic", "CVE-2026-0200")]
        assert hit["status"] == "review" and "Distribution package" in hit["reason"] and "6.8.0" in hit["reason"]
        assert got[("linux-image-6.8.0-45-generic", "CVE-2026-0201")]["status"] == "ruled_out"
        assert not [k for k in got if k[0] == "linux-libc-dev" or k[1] == "CVE-2026-0202"]
        assert res["vulnerable"] == 0
    finally:
        tt.NVD.pop("CVE-2026-0200", None)
        tt.NVD.pop("CVE-2026-0201", None)


def test_crew_collects_kernel_cves_by_cpe_and_openssl_by_its_upstream_name(client, feed_set):
    f, state = feed_set
    send(client, M1, "PC-ONE", [{"name": "linux-image-6.8.0-45-generic", "version": "6.8.0-45.45", "publisher": "Ubuntu"},
                                {"name": "libssl3", "version": "3.0.13-0ubuntu3", "publisher": "Ubuntu"}])
    res = crew.run_crew(f, model=None, correlate=lambda: {})
    plan = next(s["detail"] for s in res["steps"] if s["step"] == "plan")
    assert "Linux kernel CVEs too" in plan
    urls = " ".join(state["urls"])
    assert "virtualMatchString=cpe%3A2.3%3Ao%3Alinux%3Alinux_kernel" in urls and "cvssV3Severity=CRITICAL" in urls
    assert "keywordSearch=openssl" in urls and "libssl3" not in urls
