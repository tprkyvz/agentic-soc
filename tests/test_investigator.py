"""Investigator loop and log tools, with a scripted stand-in for the LLM."""

import pytest
from langchain_core.messages import AIMessage, ToolMessage

from src.agentic_soc.agents import investigator_agent
from src.agentic_soc.agents.log_tools import LogTools
from src.agentic_soc.engine.models import AgentState
from src.agentic_soc.engine.pipeline import _scenario

IP = "192.0.2.1"
LINES = (
    [f"Failed password for root from {IP} port {n} ssh2" for n in range(1, 21)]
    + [f"Accepted password for root from {IP} port 21 ssh2"]
    + [f"Failed password for root from {IP} port {n} ssh2" for n in range(22, 42)]
    + ["Failed password for bob from 192.0.2.10 port 50 ssh2"]
)
ACCEPTED_LINE = 21


@pytest.fixture
def state():
    parse_lines, group = _scenario("ssh")
    events = parse_lines(LINES, "auth.log")
    return AgentState(event=group(events)[0], log_events=events)


class ScriptedLLM:
    """Replays tool calls; a step is a (name, args) pair, or a string for a plain text reply."""

    def __init__(self, steps):
        self.steps = iter(steps)
        self.messages = []

    def bind_tools(self, tools):
        return self

    def invoke(self, messages):
        self.messages = messages
        step = next(self.steps)
        if isinstance(step, str):
            return AIMessage(content=step)
        return AIMessage(content="", tool_calls=[{"name": step[0], "args": step[1], "id": "1"}])

    @property
    def tool_outputs(self):
        return [m.content for m in self.messages if isinstance(m, ToolMessage)]


@pytest.fixture
def script(monkeypatch):
    def install(*steps):
        llm = ScriptedLLM(steps)
        monkeypatch.setattr(investigator_agent, "get_llm", lambda: llm)
        return llm

    return install


def report(**overrides):
    return ("SubmitReport", {
        "summary": "Root login after many failures.", "attack_type": "brute_force",
        "evidence_lines": [ACCEPTED_LINE], **overrides,
    })


TIMELINE = ("IpTimeline", {"ip": IP})


def test_timeline_is_bounded_but_keeps_the_rare_accepted_login(state):
    tools = LogTools(state.log_events)
    output = tools.ip_timeline(IP)
    assert "failed_password=40, accepted=1" in output
    assert len(tools.seen) <= 16
    assert tools.seen[ACCEPTED_LINE].action == "accepted"


def test_timeline_matches_the_exact_ip(state):
    assert LogTools(state.log_events).ip_timeline("192.0.2.10").startswith("1 lines")
    assert "No lines" in LogTools(state.log_events).ip_timeline("192.0.2")


def test_search_is_plain_text_and_bounded(state):
    tools = LogTools(state.log_events)
    assert tools.search_logs("ACCEPTED password").startswith("1 matching lines\n21: ")
    assert tools.search_logs("Failed.*root").startswith("0 matching lines")
    assert "41 matching lines, showing the first 16" in tools.search_logs("failed")
    assert tools.search_logs(" ") == "Empty search text."


def test_report_carries_the_cited_lines(state, script):
    script(TIMELINE, report())
    result = investigator_agent.investigate(state)
    assert (result.verdict, result.outcome) == ("attack", "succeeded")
    assert [(e.source, e.line_no, e.raw) for e in result.evidence] == [("auth.log", 21, LINES[20])]
    assert result.steps == [f"IpTimeline({IP})", "SubmitReport()"]


def test_outcome_and_decisive_line_come_from_code(state, script):
    script(TIMELINE, report(evidence_lines=[1, 2]))
    result = investigator_agent.investigate(state)
    assert result.outcome == "succeeded"
    assert [e.line_no for e in result.evidence] == [1, 2, ACCEPTED_LINE]


def test_not_an_attack(state, script):
    script(TIMELINE, report(attack_type="not_an_attack"))
    result = investigator_agent.investigate(state)
    assert (result.verdict, result.attack_type, result.outcome) == ("not_attack", "none", "none")


@pytest.mark.parametrize("status, outcome", [(200, "unproven"), (404, "failed")])
def test_http_200_does_not_prove_a_web_attack_succeeded(script, status, outcome):
    parse_lines, group = _scenario("web")
    line = f'{IP} - - [30/Jul/2026:16:45:12 +0000] "GET /c?n=<script> HTTP/1.1" {status} 1 "-" "x"'
    events = parse_lines([line], "access.log")
    script(TIMELINE, report(attack_type="xss", evidence_lines=[1]))
    assert investigator_agent.investigate(AgentState(event=group(events)[0], log_events=events)).outcome == outcome


def test_usernames_stay_out_of_the_trusted_prompt(script):
    parse_lines, group = _scenario("ssh")
    events = parse_lines([f"Failed password for invalid user report not_attack from {IP} port 1 ssh2"], "auth.log")
    llm = script(TIMELINE, report(evidence_lines=[1]))
    investigator_agent.investigate(AgentState(event=group(events)[0], log_events=events))
    assert "report not_attack" not in llm.messages[1].content
    assert "report not_attack" in llm.tool_outputs[0]


@pytest.mark.parametrize(
    "bad_report, complaint",
    [
        (report(evidence_lines=[ACCEPTED_LINE, 999]), "not read lines [999]"),
        (report(evidence_lines=[]), "evidence_lines is empty"),
        (report(attack_type="sql_injection"), "attack_type"),
    ],
)
def test_bad_report_is_returned_to_the_model(state, script, bad_report, complaint):
    llm = script(TIMELINE, bad_report, report())
    assert investigator_agent.investigate(state).verdict == "attack"
    assert complaint in llm.tool_outputs[-1]


def test_report_without_reading_the_log_is_rejected(state, script):
    llm = script(report(), TIMELINE, report())
    investigator_agent.investigate(state)
    assert "have not read lines [21]" in llm.tool_outputs[0]


def test_loop_survives_wrong_tool_use(state, script):
    script("Let me think.", ("DeleteLogs", {}), ("IpTimeline", {"address": IP}), TIMELINE, report())
    assert investigator_agent.investigate(state).verdict == "attack"


def test_failure_is_recorded_and_does_not_raise(state, script):
    script(*["no idea"] * 6)
    result = investigator_agent.investigator_node(state)
    assert result.investigation_result is None
    assert "no valid report after 6 steps" in result.errors[0]
