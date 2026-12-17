"""AI name translator (services/product_resolver.py) and its use in the matcher (services/threat_intel.py).

The model picks one of a list of REAL vendor:product pairs taken from ATI; it never invents a name.
The language model, ATI and NVD are replaced by httpx MockTransports: no network, no real model."""
import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select

from app import db
from app.config import settings
from app.models import ProductAlias
from app.services import product_resolver as pr
from app.services import threat_intel as ti
from app.services.product_resolver import Alias, ModelClient, build_question, parse_choice
from tests import test_threat_intel as base
from tests.test_threat_intel import M1, FakeServers, cpe, findings, send

# Installed as 'Java(TM) SE Development Kit 17'; the database calls it Oracle / JDK, so the name alone never matches.
JAVA = {"name": "Java(TM) SE Development Kit 17.0.5 (64-bit)", "version": "17.0.5", "publisher": "Oracle Corporation"}
JDK_CVE = {"cve_id": "CVE-2026-0100", "affected_vendor": "Oracle", "affected_product": "JDK", "severity": "High",
           "cvss_v3_score": 8.1, "epss_score": 0.2}
MYSQL_CVE = {"cve_id": "CVE-2026-0102", "affected_vendor": "Oracle", "affected_product": "MySQL", "severity": "High",
             "cvss_v3_score": 7.5}
OTHER_JDK = {"cve_id": "CVE-2026-0101", "affected_vendor": "Notoracle", "affected_product": "jdk", "severity": "High",
             "cvss_v3_score": 7.0}


@pytest.fixture(autouse=True)
def _jdk_data(monkeypatch):
    # ATI's search for the application's words, and for the picked product (its name is the search term)
    monkeypatch.setitem(base.CVES, "java", [JDK_CVE, MYSQL_CVE, OTHER_JDK])
    monkeypatch.setitem(base.CVES, "JDK", [JDK_CVE])
    monkeypatch.setitem(base.NVD, "CVE-2026-0100", [cpe("oracle", "jdk", si="17.0.0", ee="17.0.9")])
    monkeypatch.setitem(base.NVD, "CVE-2026-0102", [cpe("oracle", "mysql", ee="8.0")])
    monkeypatch.setitem(base.NVD, "CVE-2026-0101", [cpe("notoracle", "jdk", ee="99")])


@pytest.fixture
def fake():
    return FakeServers()


class FakeModel:
    """Answers the translator's chat requests. picks = {application name: (vendor, product) | None}.

    The answer is the candidate NUMBER in the prompt, like a real model would give."""

    def __init__(self, picks: dict, confidence: float = 0.9):
        self.picks, self.confidence, self.asked, self.status, self.raw = picks, confidence, [], 200, None

    def __call__(self, request: httpx.Request) -> httpx.Response:
        question = json.loads(request.content)["messages"][-1]["content"]
        self.asked.append(question)
        if self.status != 200:
            return httpx.Response(self.status)
        if self.raw is not None:
            return httpx.Response(200, json={"choices": [{"message": {"content": self.raw}}]})
        name = question.split("\n")[0].removeprefix("Application name: ")
        pick = self.picks.get(name)
        number = None
        if pick:
            for line in question.splitlines():
                if line.endswith(f"vendor={pick[0]} product={pick[1]}"):
                    number = int(line.split(".")[0])
        text = json.dumps({"choice": number, "confidence": self.confidence})
        return httpx.Response(200, json={"choices": [{"message": {"content": text}}]})

    def client(self) -> ModelClient:
        return ModelClient("http://model.test/v1", "test-model", "", transport=httpx.MockTransport(self))


def java_model(**kw) -> FakeModel:
    return FakeModel({JAVA["name"]: ("Oracle", "JDK")}, **kw)


def candidates_of(options: list[tuple[str, str]]):
    return lambda name, publisher: options


JAVA_OPTIONS = [("Oracle", "JDK"), ("Oracle", "MySQL")]


# ---------------------------------------------------------------- the model's answer

@pytest.mark.parametrize("text,n,expected", [
    ('{"choice": 2, "confidence": 0.9}', 3, (1, 0.9)),
    ('Sure! ```json\n{"choice": "1", "confidence": 1}\n```', 3, (0, 1.0)),
    ('{"choice": null, "confidence": 0.9}', 3, (None, 0.0)),
    ('{"choice": 4, "confidence": 0.9}', 3, (None, 0.0)),    # not in the list: never a guess
    ('{"choice": 0, "confidence": 0.9}', 3, (None, 0.0)),
    ('{"choice": -1, "confidence": 0.9}', 3, (None, 0.0)),
    ('{"choice": "oracle:jdk", "confidence": 0.9}', 3, (None, 0.0)),  # a name instead of a number: ignored
    ('{"choice": true, "confidence": 0.9}', 3, (None, 0.0)),
    ('{"choice": 1}', 3, (0, 0.0)),
    ('{"choice": 1, "confidence": 7}', 3, (0, 1.0)),
])
def test_parse_choice(text, n, expected):
    assert parse_choice(text, n) == expected


def test_parse_choice_rejects_non_json():
    with pytest.raises(ValueError):
        parse_choice("I think it is Oracle's JDK.", 3)


def test_question_has_only_name_publisher_and_candidates():
    q = build_question("Foo 1.2", None, [("Acme", "Foo"), ("Other", "Bar")])
    assert q == ("Application name: Foo 1.2\nPublisher: unknown\nCandidates:\n"
                 "1. vendor=Acme product=Foo\n2. vendor=Other product=Bar")


def test_norm_ignores_spelling():
    assert pr.norm("Notepad_Plus-Plus") == pr.norm("notepad plus plus") != pr.norm("notepad")


def test_is_alias():
    a = Alias("Microsoft", "Edge and Internet Explorer", 0.9)
    assert ti.is_alias("microsoft", "edge", a)                    # NVD's finer name inside ATI's combined name
    assert ti.is_alias("Microsoft", "Edge_and_Internet_Explorer", a)
    assert not ti.is_alias("microsoft", "edge_chromium", a)       # a different product
    assert not ti.is_alias("notmicrosoft", "edge", a)             # same product word, other vendor
    assert not ti.is_alias("microsoft", "edge", None)


# ---------------------------------------------------------------- candidates come from ATI's data

def test_candidates_are_real_pairs_that_resemble_the_application(fake):
    got = ti._alias_candidates(fake.ati(), JAVA["name"], JAVA["publisher"], {})
    assert got == [("Oracle", "JDK"), ("Oracle", "MySQL")]  # the publisher's products; Notoracle is left out


def test_candidates_skip_unknown_and_unrelated(fake, monkeypatch):
    monkeypatch.setitem(base.CVES, "foo", [
        {"cve_id": "CVE-1", "affected_vendor": "Unknown", "affected_product": "Unknown"},
        {"cve_id": "CVE-2", "affected_vendor": "Acme", "affected_product": "Bar"},        # no shared word
        {"cve_id": "CVE-3", "affected_vendor": "Acme", "affected_product": "Foo"},
        {"cve_id": "CVE-4", "affected_vendor": "Acme", "affected_product": "Foo"},
    ])
    assert ti._alias_candidates(fake.ati(), "Foo 2.0", "Someone", {}) == [("Acme", "Foo")]


# ---------------------------------------------------------------- resolve(): cache, budget, failures

def test_resolve_asks_once_and_caches(client):
    model = java_model()
    apps = [(JAVA["name"], "Oracle Corporation"), ("Some Driver Pack", None)]
    got = pr.resolve(apps, model.client(), candidates=candidates_of(JAVA_OPTIONS))
    assert got == {JAVA["name"]: Alias("Oracle", "JDK", 0.9)}   # the model said "none" for the driver pack
    assert len(model.asked) == 2 and "vendor=Oracle product=JDK" in model.asked[0]

    again = pr.resolve(apps, model.client(), candidates=candidates_of(JAVA_OPTIONS))  # both come from the cache
    assert again == got and len(model.asked) == 2
    with db.SessionLocal() as s:
        rows = {a.software_name: a for a in s.execute(select(ProductAlias)).scalars()}
    assert rows["Some Driver Pack"].vendor is None and rows[JAVA["name"]].model == "test-model"


def test_nothing_to_choose_from_means_no_model_call_and_no_cache(client):
    model = java_model()
    assert pr.resolve([("Mystery", None)], model.client(), candidates=candidates_of([])) == {}
    assert model.asked == []
    with db.SessionLocal() as s:
        assert s.scalar(select(ProductAlias).limit(1)) is None  # asked again once ATI knows more


def test_without_candidates_only_the_cache_is_used(client):
    model = java_model()
    assert pr.resolve([(JAVA["name"], None)], model.client()) == {} and model.asked == []


def test_model_cannot_invent_a_candidate(client):
    model = java_model()
    model.raw = '{"choice": 9, "confidence": 1}'
    assert pr.resolve([(JAVA["name"], None)], model.client(), candidates=candidates_of(JAVA_OPTIONS)) == {}


def test_low_confidence_is_remembered_as_none(client):
    model = java_model(confidence=0.3)
    run = lambda: pr.resolve([(JAVA["name"], None)], model.client(), candidates=candidates_of(JAVA_OPTIONS))
    assert run() == {} and run() == {} and len(model.asked) == 1


def test_candidates_are_capped(client, monkeypatch):
    monkeypatch.setattr(settings, "ai_resolver_max_candidates", 2)
    model = FakeModel({})
    pr.resolve([("X", None)], model.client(), candidates=candidates_of([("a", str(i)) for i in range(9)]))
    assert model.asked[0].count("vendor=") == 2


def test_budget_limits_new_questions(client):
    model = FakeModel({})
    run = lambda: pr.resolve([(f"App {i}", None) for i in range(5)], model.client(), max_new=2,
                             candidates=candidates_of(JAVA_OPTIONS))
    run()
    assert len(model.asked) == 2
    run()
    assert len(model.asked) == 4  # the next scan continues where this one stopped


def test_answers_expire(client):
    model = java_model()
    run = lambda: pr.resolve([(JAVA["name"], None)], model.client(), candidates=candidates_of(JAVA_OPTIONS))
    run()
    with db.SessionLocal() as s:
        s.get(ProductAlias, JAVA["name"]).resolved_at = datetime.now(timezone.utc) - timedelta(days=15)
        s.commit()
    run()
    assert len(model.asked) == 2


def test_failures_are_not_cached(client):
    model = java_model()
    model.status = 500
    run = lambda: pr.resolve([(JAVA["name"], None)], model.client(), candidates=candidates_of(JAVA_OPTIONS))
    assert run() == {}
    model.status = 200
    assert run() == {JAVA["name"]: Alias("Oracle", "JDK", 0.9)}


def test_candidate_lookup_failure_skips_the_application(client):
    def broken(name, publisher):
        raise httpx.ConnectError("ATI down")
    model = java_model()
    assert pr.resolve([(JAVA["name"], None)], model.client(), candidates=broken) == {} and model.asked == []


def test_unreachable_model_stops_after_first_failure(client):
    calls = []

    def down(request):
        calls.append(1)
        raise httpx.ConnectError("no model", request=request)
    c = ModelClient("http://model.test/v1", "m", "", transport=httpx.MockTransport(down))
    assert pr.resolve([("A", None), ("B", None), ("C", None)], c, candidates=candidates_of(JAVA_OPTIONS)) == {}
    assert len(calls) == 1


def test_disabled_without_url_and_model(client, monkeypatch):
    monkeypatch.setattr(settings, "ai_resolver_url", "")
    assert not pr.enabled() and pr.resolve([("A", None)], candidates=candidates_of(JAVA_OPTIONS)) == {}


# ---------------------------------------------------------------- the matcher

def scan_with(fake: FakeServers, model: FakeModel, monkeypatch) -> dict:
    """A full scan with the translator switched on and talking to the fake model."""
    monkeypatch.setattr(settings, "ai_resolver_url", "http://model.test/v1")
    monkeypatch.setattr(settings, "ai_resolver_model", "test-model")
    monkeypatch.setattr(pr, "ModelClient", model.client)
    return fake.scan()


def test_name_only_matching_misses_the_java_cve(client, fake):
    send(client, M1, "PC-ONE", [JAVA])
    fake.scan()
    assert findings(client, status="all") == []


def test_ai_pick_finds_it_but_only_as_review(client, fake, monkeypatch):
    send(client, M1, "PC-ONE", [JAVA])
    result = scan_with(fake, java_model(), monkeypatch)
    rows = findings(client, status="all")
    assert [(f["cve_id"], f["status"], f["match_source"]) for f in rows] == [("CVE-2026-0100", "review", "ai")]
    f = rows[0]
    assert f["fixed_version"] == "17.0.9" and f["vulnerable_range"] == ">= 17.0.0, < 17.0.9"
    assert "AI-suggested match (Oracle:JDK)" in f["reason"] and "Confirm" in f["reason"]
    assert result["ai_aliases"] == 1 and result["ai_matches"] == 1 and result["vulnerable"] == 0
    # the other vendor's 'jdk' and Oracle's MySQL are not matched: only the picked vendor:product counts
    assert {x["cve_id"] for x in findings(client, status="all")} == {"CVE-2026-0100"}


def test_ai_pick_outside_the_range_is_ruled_out(client, fake, monkeypatch):
    send(client, M1, "PC-ONE", [{**JAVA, "version": "17.0.12"}])
    scan_with(fake, java_model(), monkeypatch)
    assert [(f["cve_id"], f["status"]) for f in findings(client, status="all")] == [("CVE-2026-0100", "ruled_out")]


def test_a_model_that_picks_none_changes_nothing(client, fake, monkeypatch):
    send(client, M1, "PC-ONE", [JAVA])
    result = scan_with(fake, FakeModel({}), monkeypatch)
    assert findings(client, status="all") == [] and result["ai_matches"] == 0


def test_name_matches_stay_vulnerable_and_marked_name(client, fake):
    send(client, M1, "PC-ONE", [base.ACROBAT])
    fake.scan()
    top = findings(client)[0]
    assert top["status"] == "vulnerable" and top["match_source"] == "name"


def test_a_scan_survives_a_broken_translator(client, fake, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("model exploded")
    monkeypatch.setattr(pr, "resolve", boom)  # threat_intel calls product_resolver.resolve at scan time
    send(client, M1, "PC-ONE", [base.ACROBAT, JAVA])
    result = fake.scan()
    assert result["vulnerable"] == 1 and result["ai_aliases"] == 0


def test_status_reports_the_translator(client, monkeypatch):
    s = client.get("/api/v1/vulnerabilities/status").json()
    assert s["name_translator"] is False and s["translated_applications"] == 0
    monkeypatch.setattr(settings, "ai_resolver_url", "http://model.test/v1")
    monkeypatch.setattr(settings, "ai_resolver_model", "m")
    with db.SessionLocal() as sess:
        sess.add(ProductAlias(software_name="X", vendor="a", product="b", confidence=0.9))
        sess.commit()
    s = client.get("/api/v1/vulnerabilities/status").json()
    assert s["name_translator"] is True and s["translated_applications"] == 1


# ---------------------------------------------------------------- "all versions" is not proof

EDGE = {"name": "Microsoft Edge", "version": "158.0.4370.45", "publisher": "Microsoft Corporation"}


def test_judge_flags_an_unbounded_range():
    r = {"vendor": "microsoft", "product": "edge", "version": "*", "start_incl": None, "start_excl": None,
         "end_incl": None, "end_excl": None}
    j = ti.judge("158.0.4370.45", [r], "edge", "Microsoft Corporation", {"microsoft", "edge"})
    assert j["verdict"] == "in" and j["unbounded"] is True and j["range"] == "all versions"


def test_a_real_version_limit_beats_all_versions():
    unbounded = {"vendor": "microsoft", "product": "edge", "version": "*"}
    bounded = {"vendor": "microsoft", "product": "edge", "version": "*", "end_excl": "200.0"}
    j = ti.judge("158.0", [unbounded, bounded], "edge", "Microsoft", {"microsoft", "edge"})
    assert j["unbounded"] is False and j["fixed"] == "200.0" and j["range"] == "< 200.0"


def test_all_versions_is_review_not_vulnerable(client, fake, monkeypatch):
    monkeypatch.setitem(base.CVES, "edge", [{"cve_id": "CVE-2017-0037", "affected_vendor": "Microsoft",
                                             "affected_product": "Edge", "severity": "High", "cvss_v3_score": 7.5}])
    monkeypatch.setitem(base.NVD, "CVE-2017-0037", [cpe("microsoft", "edge")])  # no version limit at all
    send(client, M1, "PC-ONE", [EDGE])
    fake.scan()
    [f] = findings(client, status="all")
    assert f["status"] == "review" and "no version limit" in f["reason"] and f["fixed_version"] is None
    assert findings(client, status="vulnerable") == []
