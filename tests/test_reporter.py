"""Report contents and playbooks, with a stand-in for the LLM."""

import pytest

from src.agentic_soc.agents import playbooks, reporter_agent
from src.agentic_soc.agents.investigator_agent import _decisive_events, _outcome
from src.agentic_soc.agents.reporter_agent import reporter_node
from src.agentic_soc.engine.models import AgentState, InvestigationResult, VerificationResult
from src.agentic_soc.engine.pipeline import _scenario

ATTACKER = "203.0.113.7"
SUMMARY = "The attacker logged in after several failures."


def case(status="confirmed", ip=ATTACKER, log_type="ssh", attack_type="brute_force", lines=None):
    if lines is None:
        lines = [f"Dec 07 12:00:0{i} srv sshd[1]: Failed password for root from {ip} port 1 ssh2" for i in range(6)]
        lines.insert(4, f"Dec 07 12:00:04 srv sshd[1]: Accepted password for root from {ip} port 1 ssh2")
    parse_lines, group = _scenario(log_type)
    events = parse_lines(lines, "x.log")
    state = AgentState(event=group(events)[0], log_events=events)
    if status:
        outcome = _outcome(state.event, _decisive_events(state.event, events))
        state.investigation_result = InvestigationResult(
            verdict="attack", attack_type=attack_type, outcome=outcome, summary="", evidence=[]
        )
        state.verification_result = VerificationResult(status=status, reason="çünkü", reason_en="because")
    return state


@pytest.fixture(autouse=True)
def llm(monkeypatch):
    class Fake:
        reply = SUMMARY
        facts = None

        def __call__(self, system_prompt, user_message, temperature):
            self.facts = user_message
            return self.reply

    fake = Fake()
    monkeypatch.setattr(reporter_agent, "quick_invoke", fake)
    return fake


def commands(state):
    return state.mitigation_result.example_commands


def test_confirmed_attack():
    state = reporter_node(case())
    assert state.errors == []
    assert state.analysis_result.mitre_technique_id == "T1110.001"
    assert state.analysis_result.attack_description == SUMMARY
    assert state.analysis_result.timeline == [
        "07.12 12:00:00, satır 1: İlk deneme",
        "07.12 12:00:04, satır 5: Kabul edilen ilk giriş",
        "07.12 12:00:05, satır 7: Son kayıt",
    ]
    assert any("ele geçirilmiş" in action for action in state.mitigation_result.immediate_actions)
    assert commands(state)[-1] == f"sudo ufw prepend deny from {ATTACKER}"


@pytest.mark.parametrize("status", ["disputed", None])
def test_unconfirmed_case_never_suggests_blocking(llm, status):
    state = reporter_node(case(status))
    assert not any("ufw" in command for command in commands(state))
    assert any("engelleme" in action for action in state.mitigation_result.immediate_actions)
    assert state.analysis_result.potential_impact.startswith("Saldırıysa:")
    assert "needs human review" in llm.facts
    assert "Outcome" not in llm.facts


@pytest.mark.parametrize(
    "reply", ["There were 5000 failed logins.", "", "word " * 300], ids=["invented number", "empty", "too long"]
)
def test_bad_summary_is_replaced(llm, reply):
    llm.reply = reply
    state = reporter_node(case())
    assert state.analysis_result.attack_description.startswith(f"{ATTACKER} adresinden 6 başarısız")
    assert state.errors[0].startswith("Reporter: summary")


def test_report_without_a_working_model(monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("ollama is down")

    monkeypatch.setattr(reporter_agent, "quick_invoke", broken)
    state = reporter_node(case(status=None))
    assert "doğrulanmadı" in state.analysis_result.attack_description
    assert state.mitigation_result.immediate_actions


def test_web_attack_answered_with_200_is_not_called_successful(llm):
    line = f'{ATTACKER} - - [07/Dec/2026:12:00:00 +0000] "GET /c?n=<script> HTTP/1.1" 200 1 "-" "x"'
    state = reporter_node(case(log_type="web", attack_type="xss", lines=[line]))
    assert "does not prove" in llm.facts
    assert state.analysis_result.timeline == ["07.12 12:00:00, satır 1: İlk şüpheli istek"]


def test_internal_address_gets_a_note():
    actions = playbooks.actions("ssh", "brute_force", "failed", True, "192.168.1.100").immediate_actions
    assert any("iç ağ" in action for action in actions)


@pytest.mark.parametrize("source_ip", ["1.2.3.4;reboot", "$(reboot)", "fe80::1%$(reboot)", "UNKNOWN", "", None])
def test_only_real_addresses_reach_a_command(source_ip):
    result = playbooks.actions("ssh", "brute_force", "failed", True, source_ip)
    assert result.example_commands == []
    assert "reboot" not in " ".join(result.immediate_actions)


@pytest.mark.parametrize("service", ["ssh", "web"])
@pytest.mark.parametrize("attack_type", ["brute_force", "credential_stuffing", "sql_injection", "xss", "other_attack"])
def test_every_attack_type_has_a_complete_playbook(service, attack_type):
    result = playbooks.actions(service, attack_type, "failed", True, "2001:db8::1")
    assert result.immediate_actions and result.short_term_actions and result.long_term_actions
    assert all(playbooks.mitre(attack_type, service)) and all(playbooks.motive(attack_type))
    allowed = ("sudo journalctl", "last -i", "sudo grep", "sudo ufw prepend deny from")
    assert all(command.startswith(allowed) for command in result.example_commands)
