"""The agent team, as a LangGraph state graph.

    router -> one specialist (inventory | vulnerability | remediation | knowledge) -> finalize

* router: the model picks ONE name from a fixed list (keyword rules if its reply is not on the list or it fails).
* specialists: tool-calling ReAct agents (langgraph.prebuilt.create_react_agent), each with only the read-only tools
  of its area, and a prompt that forbids stating numbers a tool did not return.
* finalize (code): records which tools ran. An answer that used no tool is marked ungrounded, so the caller can show a
  warning instead of presenting model memory as inventory fact.

The model is injected, so tests run the whole graph with a scripted fake model and no network.
"""
import logging
import re
from typing import TypedDict

from langchain_core.messages import HumanMessage, ToolMessage
from langgraph.graph import END, START, StateGraph
from langgraph.prebuilt import create_react_agent

from app.ai import rag, tools
from app.ai.llm import get_chat_model, model_configured
from app.config import settings

log = logging.getLogger("uvicorn.error.ai_agents")

SPECIALISTS = {
    "inventory": (tools.INVENTORY_TOOLS,
                  "You answer questions about machines, installed software and listening ports."),
    "vulnerability": (tools.VULNERABILITY_TOOLS,
                      "You answer questions about CVEs and vulnerability findings: what is affected, how risky, what fixes it."),
    "threat_intel": (tools.THREAT_INTEL_TOOLS,
                     "You answer questions about threat intelligence from ATI: exploit probability (EPSS), CISA KEV, "
                     "public exploits, CVSS for a CVE or a product, and how that relates to our own findings. ATI gives "
                     "risk data only; whether an installed version is affected comes from list_findings, never from you."),
    "remediation": (tools.REMEDIATION_TOOLS,
                    "You answer questions about the fix-tracking workflow: open items, owners, deadlines, overdue work."),
    "knowledge": (tools.KNOWLEDGE_TOOLS,
                  "You answer questions about how this system works, its API, the agent and the Excel format, "
                  "using the documentation passages the search tool returns."),
}
RULES = (
    " Use the tools to look things up; never answer from memory. State only numbers, versions and names that appear "
    "in tool results, and quote them exactly. If the tools return nothing or an error, say so plainly. You are "
    "read-only: you cannot change findings, trigger scans or edit data; if asked to, explain where a person does it. "
    "Keep the answer short and name the machines/CVEs it is about."
)
KEYWORDS = (
    ("threat_intel", r"\bati\b|threat intel|epss|in the wild|public (poc|exploit)|metasploit"),
    ("remediation", r"remediat|sla\b|overdue|assignee|due date|fix tracking|work item|verified"),
    ("vulnerab", r"cve-|vulnerab|kev|exploit|epss|cvss|patch|severity|risk"),
    ("knowledge", r"how (do|does|to)|document|api\b|format|excel|config|install the agent|enroll|what is this"),
)


class TeamState(TypedDict, total=False):
    question: str
    route: str
    answer: str
    tools_used: list[str]
    grounded: bool


def keyword_route(question: str) -> str:
    q = question.lower()
    for name, pattern in KEYWORDS:
        if re.search(pattern, q):
            return "vulnerability" if name == "vulnerab" else name
    return "inventory"


def parse_route(text: str) -> str | None:
    t = (text or "").lower()
    found = [n for n in SPECIALISTS if re.search(rf"\b{n}\b", t)]
    return found[0] if len(found) == 1 else None


def build_graph(model=None):
    """Compile the team graph. `model` is any LangChain chat model that supports tool calling."""
    model = model or get_chat_model()
    agents = {name: create_react_agent(model, list(t), prompt=desc + RULES) for name, (t, desc) in SPECIALISTS.items()}

    def route(state: TeamState) -> TeamState:
        prompt = ("Pick which specialist should answer the question. Reply with exactly one word from: "
                  + ", ".join(SPECIALISTS) + ".\ninventory = machines, software, ports; vulnerability = CVEs and "
                  "findings; threat_intel = ATI risk data (EPSS, KEV, exploits); remediation = tracked fixes and deadlines; knowledge = how the system works.\n"
                  f"Question: {state['question']}")
        try:
            pick = parse_route(model.invoke([HumanMessage(prompt)]).content)
        except Exception as e:  # a model failure must not stop the answer: rules route instead
            log.warning("router model failed (%s); using keywords", e)
            pick = None
        return {"route": pick or keyword_route(state["question"])}

    def make_specialist(name: str):
        def run(state: TeamState) -> TeamState:
            out = agents[name].invoke({"messages": [HumanMessage(state["question"])]},
                                      {"recursion_limit": settings.ai_agent_max_steps * 2 + 1})
            msgs = out["messages"]
            used = [m.name for m in msgs if isinstance(m, ToolMessage) and m.name]
            return {"answer": str(msgs[-1].content), "tools_used": used}
        return run

    def finalize(state: TeamState) -> TeamState:
        used = state.get("tools_used") or []
        return {"grounded": bool(used), "tools_used": used}

    g = StateGraph(TeamState)
    g.add_node("route", route)
    for name in SPECIALISTS:
        g.add_node(name, make_specialist(name))
        g.add_edge(name, "finalize")
    g.add_node("finalize", finalize)
    g.add_edge(START, "route")
    g.add_conditional_edges("route", lambda s: s["route"], {n: n for n in SPECIALISTS})
    g.add_edge("finalize", END)
    return g.compile()


def ask(question: str, model=None) -> dict:
    """Answer one question. Without a model, return the closest documentation / inventory passages (RAG only)."""
    question = (question or "").strip()
    if model is None and not model_configured():
        return {"answer": "No language model is configured (AI_RESOLVER_URL / AI_RESOLVER_MODEL), so no agent ran. "
                          "These are the closest passages from the docs and inventory.",
                "route": None, "tools_used": [], "grounded": False, "agent": False,
                "passages": rag.search(question, k=5)}
    out = build_graph(model).invoke({"question": question})
    answer = out.get("answer", "")
    if not out.get("grounded"):
        answer = "(No data lookup backed this answer; treat it as unverified.)\n" + answer
    return {"answer": answer, "route": out.get("route"), "tools_used": out.get("tools_used", []),
            "grounded": bool(out.get("grounded")), "agent": True, "passages": []}
