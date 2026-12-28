"""Verifier decisions, with a stand-in for the LLM where one is needed."""

import pytest

from src.agentic_soc.agents import kb_agent, verifier_agent
from src.agentic_soc.agents.verifier_agent import TextReview, verifier_node
from src.agentic_soc.engine.models import (
    AgentState, AnalysisResult, InvestigationResult, ThreatLevel, TriageResult, VerificationResult,
)
from src.agentic_soc.engine.pipeline import _scenario

IP = "192.0.2.1"


def accused(log_type, lines, verdict="attack", related_ips=()):
    parse_lines, group = _scenario(log_type)
    events = parse_lines(lines, "x.log")
    event = group(events)[0]
    event.related_ips = list(related_ips)
    return AgentState(
        event=event,
        log_events=events,
        investigation_result=InvestigationResult(
            verdict=verdict, attack_type="brute_force", outcome="failed", summary="", evidence=[]
        ),
    )


def ssh_lines(*attempts, gap, ip=IP):
    """attempts: (username, number of failures, logs in afterwards)"""
    lines, second = [], 0
    for user, failures, accepted in attempts:
        for word in ["Failed"] * failures + ["Accepted"] * accepted:
            clock = f"{second // 3600:02}:{second // 60 % 60:02}:{second % 60:02}"
            lines.append(f"Dec 07 {clock} srv sshd[1]: {word} password for {user} from {ip} port 1 ssh2")
            second += gap
    return lines


@pytest.fixture
def llm(monkeypatch):
    """Makes the LLM answer `is_code`; records the prompt. Without it, an LLM call fails the test."""

    class Fake:
        is_code = True
        prompt = None

        def with_structured_output(self, schema):
            return self

        def invoke(self, messages):
            self.prompt = messages[-1].content
            return TextReview(explanation="because", is_code=self.is_code)

    fake = Fake()
    monkeypatch.setattr(verifier_agent, "get_llm", lambda temperature: fake)
    return fake


@pytest.fixture(autouse=True)
def no_real_llm(monkeypatch):
    monkeypatch.setattr(verifier_agent, "get_llm", lambda temperature: pytest.fail("unexpected LLM call"))


@pytest.mark.parametrize(
    "case, attempts, gap, status",
    [
        ("forgotten password", [("ayse", 6, 1)], 10, "disputed"),
        ("gave up", [("ayse", 7, 0)], 10, "disputed"),
        ("office behind one IP", [("ali", 2, 1), ("can", 2, 1), ("elif", 2, 1)], 10, "disputed"),
        ("service with an old password", [("backup", 60, 0)], 300, "disputed"),
        ("unsure of the username", [("ozan", 4, 0), ("ozan.k", 3, 0), ("okaya", 0, 1)], 10, "disputed"),
        ("too fast for a person", [("root", 9, 1)], 1, "confirmed"),
        ("too many failures", [("admin", 15, 1)], 10, "confirmed"),
        ("several guessed usernames", [("root", 4, 0), ("oracle", 4, 0)], 10, "confirmed"),
        ("one of two usernames got in", [("root", 14, 0), ("backup", 9, 1)], 10, "confirmed"),
    ],
)
def test_ssh(case, attempts, gap, status):
    result = verifier_node(accused("ssh", ssh_lines(*attempts, gap=gap)))
    assert result.errors == []
    assert result.verification_result.status == status, case


@pytest.mark.parametrize(
    "ip, related, attempts, status",
    [
        ("10.0.0.1", ["10.0.0.2", "10.0.0.3"], [("svc", 2, 0)], "disputed"),
        ("10.0.0.1", ["10.0.0.2", "203.0.113.3"], [("svc", 2, 0)], "confirmed"),
        ("203.0.113.1", ["203.0.113.2", "203.0.113.3"], [("root", 2, 0)], "confirmed"),
        ("10.0.0.1", [], [("deploy", 12, 1)], "disputed"),
        ("10.0.0.1", [], [("root", 8, 0), ("admin", 8, 0)], "confirmed"),
    ],
    ids=["servers with an old password", "partly external", "botnet", "fast automation", "infected machine"],
)
def test_ssh_networks(ip, related, attempts, status):
    state = accused("ssh", ssh_lines(*attempts, gap=1, ip=ip), related_ips=related)
    assert verifier_node(state).verification_result.status == status


@pytest.mark.parametrize(
    "attempts, gap, status",
    [
        ([("root", 500, 1)], 1, "confirmed"),
        ([("root", 500, 0)], 1, "disputed"),
        ([("svc", 60, 1)], 60, "disputed"),
        ([("svc", 60, 0), ("ayse", 0, 1)], 1, "disputed"),
    ],
    ids=["guessed the password", "never got in", "slow job, password corrected", "somebody else logged in"],
)
def test_many_failures_from_the_internal_network(attempts, gap, status):
    state = accused("ssh", ssh_lines(*attempts, gap=gap, ip="10.0.0.1"))
    assert verifier_node(state).verification_result.status == status


@pytest.mark.parametrize("repeats, seconds, status", [(5, 50, "disputed"), (5, 5, "confirmed"), (40, 400, "confirmed")])
def test_shortened_lines_keep_their_number_and_speed(repeats, seconds, status):
    failure = f"Failed password for ayse from {IP} port 1 ssh2"
    lines = [
        f"Dec 07 12:00:00 srv sshd[1]: {failure}",
        f"Dec 07 12:{seconds // 60:02}:{seconds % 60:02} srv sshd[1]: message repeated {repeats} times: [ {failure}]",
    ]
    assert verifier_node(accused("ssh", lines)).verification_result.status == status


def web_line(path, status=200):
    return f'{IP} - - [07/Dec/2026:12:00:00 +0000] "GET {path} HTTP/1.1" {status} 1 "-" "x"'


def test_many_signatures_need_no_llm():
    state = accused("web", [web_line("/c?n=<script>alert(document.cookie)</script>")])
    assert verifier_node(state).verification_result.status == "confirmed"


@pytest.mark.parametrize("is_code, status", [(True, "confirmed"), (False, "disputed")])
def test_web_follows_the_language_check(llm, is_code, status):
    llm.is_code = is_code
    state = accused("web", [web_line("/search?lang=en&q=credit+union+select+committee")])
    assert verifier_node(state).verification_result.status == status
    assert llm.prompt == "- 'credit union select committee'"


def test_disagreement_with_the_rules_needs_a_human():
    state = accused("ssh", ssh_lines(("root", 30, 0), gap=1), verdict="not_attack")
    assert verifier_node(state).verification_result.status == "disputed"


def test_llm_failure_leaves_the_case_unverified(monkeypatch):
    def broken(temperature):
        raise RuntimeError("ollama is down")

    monkeypatch.setattr(verifier_agent, "get_llm", broken)
    result = verifier_node(accused("web", [web_line("/a?q=union+select")]))
    assert result.verification_result is None
    assert result.errors == ["Verifier: ollama is down"]


@pytest.mark.parametrize("status, saved", [("confirmed", 1), ("disputed", 0), (None, 0)])
def test_only_confirmed_cases_are_learned(monkeypatch, status, saved):
    cases = []
    monkeypatch.setattr(kb_agent, "save_case", cases.append)
    state = accused("ssh", ssh_lines(("root", 30, 0), gap=1))
    state.triage_result = TriageResult(threat_level=ThreatLevel.MALICIOUS, reason="", confidence=1)
    state.analysis_result = AnalysisResult(
        mitre_technique_id="T1110", mitre_technique_name="Brute Force",
        attack_description="", attacker_intent="", potential_impact="",
    )
    if status:
        state.verification_result = VerificationResult(status=status, reason="", reason_en="")
    kb_agent.kb_save_node(state)
    assert [case.attack_type.value for case in cases] == ["brute_force"] * saved


def test_learned_case_uses_the_type_chosen_by_the_investigator():
    state = accused("ssh", ssh_lines(("root", 30, 0), gap=1))
    state.analysis_result = AnalysisResult(
        mitre_technique_id="T1190", mitre_technique_name="Exploit Public-Facing Application",
        attack_description="Possible SQL injection or XSS.", attacker_intent="", potential_impact="",
    )
    state.investigation_result.attack_type = "xss"
    assert kb_agent._attack_type(state).value == "xss"
    state.investigation_result.attack_type = "other_attack"
    assert kb_agent._attack_type(state).value == "sql_injection"
