"""AI agent layer (app/ai): RAG, read-only tools and the LangGraph team. The model is a scripted fake: no network."""
import json

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, ChatResult

from app.ai import graph, rag, tools
from app.ai.llm import HashEmbeddings
from tests.test_threat_intel import ACRO_PORT, ACROBAT, CHROME, M1, send


class FakeToolModel(BaseChatModel):
    """Replies from a script: each item is a string (final answer) or (tool_name, args) (a tool call)."""
    script: list = []
    pos: int = 0

    @property
    def _llm_type(self) -> str:
        return "fake"

    def bind_tools(self, *a, **k):
        return self

    def _generate(self, messages, stop=None, run_manager=None, **kw):
        item = self.script[min(self.pos, len(self.script) - 1)]
        self.pos += 1
        if isinstance(item, tuple):
            msg = AIMessage(content="", tool_calls=[{"name": item[0], "args": item[1], "id": f"c{self.pos}"}])
        else:
            msg = AIMessage(content=item)
        return ChatResult(generations=[ChatGeneration(message=msg)])


def _fleet(client):
    send(client, M1, "PC-ONE", [ACROBAT, CHROME], [ACRO_PORT])


def test_hash_embeddings_rank_shared_words_higher():
    e = HashEmbeddings()
    q = e.embed_query("agent config ServerUrl ApiKey")
    near = e.embed_query("config.ini has ServerUrl and ApiKey for the agent")
    far = e.embed_query("quarterly retention of snapshots in postgres")
    dot = lambda a, b: sum(x * y for x, y in zip(a, b))
    assert dot(q, near) > dot(q, far)


def test_split_markdown_keeps_headings():
    docs = rag.split_markdown("# T\n\nintro\n\n## Auth\n\nsend X-API-Key header\n\n## Other\n\nzzz", "x.md")
    assert [d.metadata["section"] for d in docs] == ["T", "Auth", "Other"]
    assert "X-API-Key" in docs[1].page_content


def test_rag_finds_machine_and_docs(client):
    _fleet(client)
    rag.reset()
    hits = rag.search("which machine has Adobe Acrobat", k=3, kind="machine")
    assert hits and hits[0]["source"] == "machine:PC-ONE"
    assert rag.search("INGEST_API_KEY X-API-Key header", kind="doc")


def test_tools_read_current_state(client):
    _fleet(client)
    assert json.loads(tools.fleet_overview.invoke({}))["machines"] == 1
    sw = json.loads(tools.machine_software.invoke({"hostname": "pc-one", "name_contains": "chrome"}))
    assert sw["software"][0]["version"] == "131.0.1"
    ports = json.loads(tools.machine_ports.invoke({"hostname": "PC-ONE"}))
    assert ports["ports"][0]["port"] == 8080
    assert "error" in json.loads(tools.machine_ports.invoke({"hostname": "nope"}))
    assert json.loads(tools.find_software.invoke({"name_contains": "acrobat"}))["total"] == 1


def test_team_routes_calls_tool_and_is_grounded(client):
    _fleet(client)
    model = FakeToolModel(script=["inventory", ("fleet_overview", {}), "You have 1 machine."])
    out = graph.ask("how many machines do we have?", model=model)
    assert out["route"] == "inventory" and out["tools_used"] == ["fleet_overview"] and out["grounded"]
    assert out["answer"] == "You have 1 machine."


def test_ungrounded_answer_is_flagged(client):
    model = FakeToolModel(script=["inventory", "I think about 40."])
    out = graph.ask("how many machines?", model=model)
    assert not out["grounded"] and out["answer"].startswith("(No data lookup")


def test_bad_router_reply_falls_back_to_keywords(client):
    model = FakeToolModel(script=["banana", "ok"])
    assert graph.ask("show CVE-2026-0001 exposure", model=model)["route"] == "vulnerability"
    assert graph.keyword_route("which tasks are overdue") == "remediation"
    assert graph.keyword_route("list ports on pc") == "inventory"


def test_endpoint_without_model_returns_passages(client):
    _fleet(client)
    rag.reset()
    r = client.post("/api/v1/ai/chat", json={"question": "which machine has Chrome"})
    assert r.status_code == 200
    body = r.json()
    assert body["agent"] is False and body["passages"]
    assert client.get("/api/v1/ai/status").json() == {"model_configured": False}


# ---------------------------------------------------------------- ATI tool (fake ATI over MockTransport)

import httpx  # noqa: E402
import pytest  # noqa: E402

from app.ai import ati  # noqa: E402
from app.services.threat_intel import AtiClient  # noqa: E402

REC = {"cve_id": "CVE-2026-0001", "affected_vendor": "Adobe", "affected_product": "Acrobat_reader", "severity": "Critical",
       "cvss_v3_score": 9.8, "epss_score": 0.4, "is_cisa_kev": 1, "has_public_poc": 1, "ai_summary": "Use-after-free in the PDF parser."}


@pytest.fixture
def fake_ati(monkeypatch):
    state = {"down": False, "calls": 0}

    def handler(req: httpx.Request) -> httpx.Response:
        state["calls"] += 1
        if state["down"]:
            raise httpx.ConnectError("ATI is down")
        if req.url.path == "/api/cves/CVE-2026-0001":
            return httpx.Response(200, json=REC)
        if req.url.path.startswith("/api/cves/"):
            return httpx.Response(404)
        return httpx.Response(200, json={"items": [REC], "total_pages": 1})

    monkeypatch.setattr(ati, "client_factory", lambda: AtiClient("http://ati.test", transport=httpx.MockTransport(handler)))
    rag.reset(clear_ati=True)
    yield state
    rag.reset(clear_ati=True)


def test_ati_lookup_cve_adds_our_findings_and_remembers_it(client, fake_ati):
    out = json.loads(ati.ati_lookup.invoke({"query": "what does ATI say about cve-2026-0001?"}))
    assert out["found"] and out["record"]["epss_score"] == 0.4 and out["record"]["is_cisa_kev"] == 1
    assert out["our_findings"]["applications_by_status"] == {}
    assert "ati:CVE-2026-0001" in rag._ati_docs


def test_ati_lookup_unknown_cve_and_product_search(client, fake_ati):
    assert json.loads(ati.ati_lookup.invoke({"query": "CVE-2000-9999"}))["found"] is False
    out = json.loads(ati.ati_lookup.invoke({"query": "acrobat"}))
    assert out["top"][0]["cve_id"] == "CVE-2026-0001"


def test_ati_down_falls_back_to_rag_cache(client, fake_ati):
    ati.ati_lookup.invoke({"query": "acrobat"})          # ATI answers once: records go into the RAG cache
    fake_ati["down"] = True
    out = json.loads(ati.ati_lookup.invoke({"query": "PDF parser use-after-free"}))
    assert out["ati"] == "unavailable" and out["cached"][0]["source"] == "ati:CVE-2026-0001"


def test_team_routes_ati_question_to_threat_intel(client, fake_ati):
    assert graph.keyword_route("what is the EPSS of CVE-2026-0001") == "threat_intel"
    model = FakeToolModel(script=["threat_intel", ("ati_lookup", {"query": "CVE-2026-0001"}), "EPSS is 0.4, in CISA KEV."])
    out = graph.ask("is CVE-2026-0001 exploited in the wild?", model=model)
    assert out["route"] == "threat_intel" and out["tools_used"] == ["ati_lookup"] and out["grounded"]
