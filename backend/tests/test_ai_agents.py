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
