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


@pytest.mark.parametrize("log_type", ["ssh", "web"])
def test_no_relevant_lines(log_type):
    assert analyze_log_text("nothing to see here", log_type=log_type) == []
