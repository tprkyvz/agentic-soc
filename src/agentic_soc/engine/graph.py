"""
engine/graph.py – LangGraph ajan grafı tanımı (KB destekli).

Akış:
  START → triage → investigator → verifier → kb_query → reporter → kb_save → END
              ↓
    (benign ise discard)
"""

from langgraph.graph import StateGraph, START, END

from .models import AgentState
from ..agents.triage_agent import triage_node, triage_router
from ..agents.investigator_agent import investigator_node
from ..agents.verifier_agent import verifier_node
from ..agents.reporter_agent import reporter_node
from ..agents.kb_agent import kb_query_node, kb_save_node


def _discard_node(state: AgentState) -> AgentState:
    """Benign olaylar için terminal düğüm."""
    state.processing_completed = True
    return state


def _wrap(fn):
    """AgentState ↔ dict dönüşümü için wrapper fabrikası."""
    def wrapper(state: dict) -> dict:
        agent_state = AgentState(**state)
        result = fn(agent_state)
        return result.model_dump()
    return wrapper


def build_graph():
    """
    Agentic SOC LangGraph grafını oluştur ve derle.

    Düğümler:
        triage     – Kural tabanlı ilk filtre
        investigator – LLM searches the log with tools and cites evidence
        verifier   – Confirms the accusation or marks it for human review
        kb_query   – Benzer geçmiş vakaları KB'den çek (RAG)
        reporter   – Final report: LLM summary, everything else from code and playbooks
        kb_save    – Doğrulanan vakayı KB'ye kaydet (öğrenme)
        discard    – Benign olaylar için erken çıkış

    Akış:
        START → triage → (benign) discard → END
                       → (suspicious/malicious) investigator → verifier → kb_query → reporter → kb_save → END
    """
    graph = StateGraph(dict)

    graph.add_node("triage", _wrap(triage_node))
    graph.add_node("investigator", _wrap(investigator_node))
    graph.add_node("verifier", _wrap(verifier_node))
    graph.add_node("kb_query", _wrap(kb_query_node))
    graph.add_node("reporter", _wrap(reporter_node))
    graph.add_node("kb_save", _wrap(kb_save_node))
    graph.add_node("discard", _wrap(_discard_node))

    graph.add_edge(START, "triage")

    graph.add_conditional_edges(
        "triage",
        lambda state: triage_router(AgentState(**state)),
        {
            "analyze": "investigator",
            "discard": "discard",
        },
    )

    graph.add_edge("investigator", "verifier")
    graph.add_edge("verifier", "kb_query")
    graph.add_edge("kb_query", "reporter")
    graph.add_edge("reporter", "kb_save")
    graph.add_edge("kb_save", END)
    graph.add_edge("discard", END)

    return graph.compile()


soc_graph = build_graph()
