"""Smart triage (services/triage.py, GET /api/v1/vulnerabilities/triage): grouping and ordering of findings.

The language model is replaced by an httpx MockTransport: no network, no real model."""
import json

import httpx
import pytest

from app.services import triage as tr
from app.services.product_resolver import ModelClient
from tests.test_threat_intel import ACROBAT, CHROME, M1, FakeServers, findings, send


@pytest.fixture(autouse=True)
def _fresh_state():
    tr._cache.clear(), tr._running.clear(), tr._failed.clear()


def group(name, *, vuln=0, review=0, unchecked=0, kev=0, exploit=0, risk=10, machines=1, cves=None, version="1.0"):
    return {"software_name": name, "software_version": version, "machines": machines,
            "cves": cves if cves is not None else vuln + review, "vulnerable": vuln, "review": review,
            "unchecked": unchecked, "kev": kev, "exploit": exploit, "max_risk": risk}


class Model:
    """Fake chat model: replies with `text` (or a status error) and counts the questions."""

    def __init__(self, text: str | None = None, status: int = 200):
        self.text, self.status, self.questions = text, status, []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.questions.append(json.loads(request.content)["messages"][-1]["content"])
        if self.status != 200:
            return httpx.Response(self.status)
        return httpx.Response(200, json={"choices": [{"message": {"content": self.text}}]})

    def client(self) -> ModelClient:
        return ModelClient("http://model.test/v1", "test-model", "", transport=httpx.MockTransport(self))


GROUPS = [
    group("Quiet Tool", review=2, risk=20),
    group("Chrome", review=300, unchecked=300, risk=49, machines=1),
    group("Acrobat", vuln=1, kev=1, exploit=1, risk=100),
    group("Edge", review=35, kev=1, risk=63, machines=3),
]


# ---------------------------------------------------------------- formula and facts

def test_formula_puts_confirmed_vulnerable_first_then_risk():
    ordered = tr.formula_sort(GROUPS)
    assert [g["software_name"] for g in ordered] == ["Acrobat", "Edge", "Chrome", "Quiet Tool"]
    assert [g["id"] for g in ordered] == ["g1", "g2", "g3", "g4"]


def test_facts_line_is_built_from_the_numbers():
    assert tr.facts_line(GROUPS[2]) == "1 machine, 1 CVE, 1 confirmed vulnerable, 1 known exploited, 1 with a public exploit, highest risk 100"
    assert tr.facts_line(GROUPS[1]) == "1 machine, 300 CVEs, 300 to review (300 not checked yet), highest risk 49"


# ---------------------------------------------------------------- checking the model's answer

def test_parse_ranking_keeps_only_known_ids_and_known_reason_codes():
    order, reasons = tr.parse_ranking(
        'Here: {"order": ["g2", "g9", 3, "g1"], "reasons": {"g2": ["known_exploited", "made_up", "known_exploited"], '
        '"g9": ["high_risk"], "g1": "high_risk", "g3": ["many_cves", "high_risk", "unverified"]}}',
        {"g1", "g2", "g3"})
    assert order == ["g2", "g1"]
    assert reasons == {"g2": ["known_exploited"], "g3": ["many_cves", "high_risk"]}  # unknown codes/ids dropped, max 2


@pytest.mark.parametrize("text", ["no json here", '{"reasons": {}}', '{"order": "g1"}'])
def test_parse_ranking_rejects_unusable_answers(text):
    with pytest.raises(ValueError):
        tr.parse_ranking(text, {"g1"})


def test_apply_ranking_fills_gaps_and_ignores_unknown_ids():
    top = tr.formula_sort(GROUPS)
    ranked = tr.apply_ranking(top, ["g4", "g4", "zzz", "g2"], {"g2": ["many_machines"]})
    assert [g["id"] for g in ranked] == ["g1", "g4", "g2", "g3"]  # g1 is confirmed vulnerable: on top; g3 left out
    assert ranked[2]["note"] == "3 machines affected." and ranked[0]["note"] is None


def test_a_reason_that_does_not_hold_is_never_shown():
    top = tr.formula_sort(GROUPS)  # g3 = Chrome: 300 unchecked, no KEV, no exploit, 1 machine
    chrome = next(g for g in tr.apply_ranking(top, [], {"g3": ["known_exploited", "many_machines", "unverified"]})
                  if g["software_name"] == "Chrome")
    assert chrome["note"] == "300 not verified yet, so less certain."
    nothing = next(g for g in tr.apply_ranking(top, [], {"g3": ["known_exploited", "public_exploit"]})
                   if g["software_name"] == "Chrome")
    assert nothing["note"] is None


def test_notes_are_worded_from_the_numbers():
    acrobat = tr.formula_sort(GROUPS)[0]
    assert tr.render_note(acrobat, ["confirmed_vulnerable", "known_exploited"]) == \
        "1 confirmed vulnerable; 1 known-exploited CVE."
    edge = next(g for g in tr.formula_sort(GROUPS) if g["software_name"] == "Edge")
    assert tr.render_note(edge, ["many_cves", "many_machines", "high_risk"]) == \
        "35 CVEs on this one install; 3 machines affected; risk up to 63."
    assert tr.render_note(edge, ["known_exploited", "public_exploit"]) == "1 known-exploited CVE."  # no exploit: dropped


def test_a_confirmed_vulnerable_group_is_never_ranked_below_one_without():
    top = tr.formula_sort(GROUPS)
    ranked = tr.apply_ranking(top, ["g4", "g3", "g2", "g1"], {})  # the model tries to bury Acrobat
    assert ranked[0]["software_name"] == "Acrobat"


# ---------------------------------------------------------------- triage()

def test_without_the_model_the_formula_order_is_used():
    out = tr.triage(GROUPS, limit=3)
    assert out["ai"] == "off" and out["model"] is None and out["total_groups"] == 4
    assert [i["software_name"] for i in out["items"]] == ["Acrobat", "Edge", "Chrome"]
    assert [i["rank"] for i in out["items"]] == [1, 2, 3] and out["items"][0]["note"] is None


def test_the_model_reorders_and_annotates_and_the_answer_is_cached():
    model = Model('{"order": ["g1", "g3", "g2", "g4"], "reasons": {"g3": ["unverified"], "g2": ["known_exploited"]}}')
    out = tr.triage(GROUPS, limit=4, client=model.client(), wait=True)
    assert out["ai"] == "ready" and out["model"] == "test-model"
    assert [i["software_name"] for i in out["items"]] == ["Acrobat", "Chrome", "Edge", "Quiet Tool"]
    chrome = out["items"][1]
    assert chrome["note"] == "300 not verified yet, so less certain." and "300 to review" in chrome["facts"]
    assert out["items"][2]["note"] == "1 known-exploited CVE."
    assert "g1: Acrobat 1.0 | machines=1" in model.questions[0]  # the model sees the group facts

    again = tr.triage(GROUPS, limit=4, client=model.client(), wait=True)
    assert again["items"] == out["items"] and len(model.questions) == 1  # same facts: no new question


def test_a_failing_model_falls_back_to_the_formula_and_is_not_asked_again_at_once():
    model = Model(status=500)
    out = tr.triage(GROUPS, client=model.client(), wait=True)
    assert out["ai"] == "failed" and [i["software_name"] for i in out["items"]][0] == "Acrobat"
    tr.triage(GROUPS, client=model.client(), wait=True)
    assert len(model.questions) == 1


def test_a_reply_that_is_not_json_counts_as_a_failure():
    out = tr.triage(GROUPS, client=Model("I would fix Chrome first.").client(), wait=True)
    assert out["ai"] == "failed" and out["items"][0]["software_name"] == "Acrobat"


def test_the_number_of_groups_sent_to_the_model_is_capped():
    many = [group(f"App {i}", review=1, risk=i % 90) for i in range(40)]
    model = Model('{"order": [], "reasons": {}}')
    out = tr.triage(many, limit=50, client=model.client(), wait=True)
    assert model.questions[0].count("\n") + 1 == tr.MAX_GROUPS and len(out["items"]) == 40


def test_no_groups_means_nothing_to_rank():
    model = Model('{"order": []}')
    assert tr.triage([], client=model.client(), wait=True) == {"ai": "off", "model": None, "total_groups": 0, "items": []}
    assert model.questions == []


# ---------------------------------------------------------------- the endpoint

def test_endpoint_groups_findings_by_program_version(client):
    fake = FakeServers()
    send(client, M1, "PC-ONE", [ACROBAT, CHROME])
    send(client, "aaaaaaaa-0000-0000-0000-000000000002", "PC-TWO", [ACROBAT])
    fake.scan()
    assert len(findings(client)) == 3  # Acrobat on two PCs + Chrome review on one

    body = client.get("/api/v1/vulnerabilities/triage").json()
    assert body["ai"] == "off" and body["total_groups"] == 2
    first, second = body["items"]
    assert (first["software_name"], first["machines"], first["cves"], first["vulnerable"], first["kev"]) == \
        ("Adobe Acrobat (64-bit)", 2, 1, 1, 1)
    assert "2 machines" in first["facts"] and "1 confirmed vulnerable" in first["facts"]
    assert (second["software_name"], second["review"], second["vulnerable"]) == ("Google Chrome", 1, 0)
    assert client.get("/api/v1/vulnerabilities/triage", params={"limit": 1}).json()["items"][0]["rank"] == 1


def test_endpoint_with_no_findings(client):
    assert client.get("/api/v1/vulnerabilities/triage").json() == {"ai": "off", "model": None, "total_groups": 0, "items": []}
