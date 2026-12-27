"""Grouping and triage on the bundled sample logs. Needs neither Ollama nor the KB."""

from pathlib import Path

import pytest

from src.agentic_soc.agents.triage_agent import triage_node
from src.agentic_soc.engine.models import AgentState
from src.agentic_soc.engine.pipeline import _scenario, analyze_log_text

LOGS = Path(__file__).resolve().parents[1] / "lab" / "logs"


def security_events(log_type: str, relative_path: str):
    parse_lines, group = _scenario(log_type)
    lines = (LOGS / relative_path).read_text().splitlines()
    return lines, group(parse_lines(lines, relative_path))


@pytest.mark.parametrize(
    "log_type, path, expected",
    [
        ("ssh", "ssh_bruteforce/sample_auth.log", {
            "192.168.1.100": (20, 1, "malicious"),
            "10.0.0.55": (3, 0, "benign"),
            "172.16.0.1": (0, 1, "benign"),
        }),
        ("web", "web_sqli_xss/sample_access.log", {
            "203.0.113.77": (7, 1, "malicious"),
            "198.51.100.20": (4, 1, "malicious"),
        }),
    ],
)
def test_sample_logs(log_type, path, expected):
    _, events = security_events(log_type, path)
    got = {
        e.source_ip: (
            e.failed_attempts,
            e.successful_attempts,
            triage_node(AgentState(event=e)).triage_result.threat_level.value,
        )
        for e in events
    }
    assert got == expected


@pytest.mark.parametrize(
    "log_type, path",
    [("ssh", "ssh_bruteforce/sample_auth.log"), ("web", "web_sqli_xss/sample_access.log")],
)
def test_log_entries_point_to_their_own_line(log_type, path):
    lines, events = security_events(log_type, path)
    for event in events:
        for entry in event.raw_log_entries:
            assert entry.raw_log == lines[entry.line_no - 1].strip()
            assert event.source_ip in entry.raw_log.split()


def test_similar_ips_are_not_mixed():
    text = "\n".join(
        f"Failed password for root from {ip} port 22 ssh2" for ip in ("10.0.0.5", "10.0.0.55", "10.0.0.5")
    )
    results = analyze_log_text(text)  # all below the threshold, so no LLM call
    assert {r["event"]["source_ip"]: len(r["event"]["raw_log_entries"]) for r in results} == {
        "10.0.0.5": 2,
        "10.0.0.55": 1,
    }


def ssh_events(*attempts):
    """attempts: (clock, ip, username, accepted)"""
    lines = [
        f"Dec 07 {clock} srv sshd[1]: {'Accepted' if accepted else 'Failed'} password for {user} from {ip} port 1 ssh2"
        for clock, ip, user, accepted in attempts
    ]
    parse_lines, group = _scenario("ssh")
    return {e.source_ip: e for e in group(parse_lines(lines))}


def threat(event):
    return triage_node(AgentState(event=event)).triage_result.threat_level.value


def test_distributed_attack_is_suspicious():
    events = ssh_events(*[(f"12:0{i}:00", f"203.0.113.{i}", "root", False) for i in range(1, 5)])
    assert events["203.0.113.1"].related_ips == ["203.0.113.2", "203.0.113.3", "203.0.113.4"]
    assert {threat(e) for e in events.values()} == {"suspicious"}


@pytest.mark.parametrize(
    "attempts",
    [
        [("12:00:00", "203.0.113.1", "root", False), ("12:01:00", "203.0.113.2", "root", False)],
        [(f"1{i}:00:00", f"203.0.113.{i}", "root", False) for i in range(0, 6, 2)],
        [(f"12:0{i}:00", f"203.0.113.{i}", f"user{i}", False) for i in range(5)],
        [(f"12:0{i}:{s}", f"203.0.113.{i}", "shared", s == "30") for i in range(4) for s in ("00", "30")],
    ],
    ids=["too few addresses", "hours apart", "different usernames", "all of them logged in"],
)
def test_not_a_distributed_attack(attempts):
    events = ssh_events(*attempts)
    assert all(e.related_ips == [] and threat(e) == "benign" for e in events.values())


@pytest.mark.parametrize(
    "ip, failures, level",
    [("203.0.113.1", 3, "suspicious"), ("203.0.113.1", 2, "benign"), ("10.0.0.1", 3, "benign")],
)
def test_login_after_a_few_failures(ip, failures, level):
    events = ssh_events(*[(f"12:00:0{i}", ip, "root", i == failures) for i in range(failures + 1)])
    assert threat(events[ip]) == level


@pytest.mark.parametrize("log_type", ["ssh", "web"])
def test_no_relevant_lines(log_type):
    assert analyze_log_text("nothing to see here", log_type=log_type) == []
