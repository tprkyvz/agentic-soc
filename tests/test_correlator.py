"""Joining cases into incidents. The verdicts and the summary are stand-ins."""

from datetime import datetime

import pytest

from src.agentic_soc.agents import correlator_agent
from src.agentic_soc.agents.correlator_agent import find_incidents
from src.agentic_soc.agents.triage_agent import triage_node
from src.agentic_soc.agents.verifier_agent import verifier_node
from src.agentic_soc.engine.models import AgentState, InvestigationResult, ThreatLevel
from src.agentic_soc.engine.pipeline import _scenario
from src.agentic_soc.utils import parsers

ATTACKER, ADMIN = "203.0.113.9", "10.0.0.5"


@pytest.fixture(autouse=True)
def summary(monkeypatch):
    calls = []
    monkeypatch.setattr(correlator_agent, "checked_summary", lambda prompt, facts: calls.append(facts) or "A story.")
    return calls


def scan(clock, ip=ATTACKER, ports=12):
    return [f"Dec 14 {clock} srv kernel: [1.1] [UFW BLOCK] IN=eth0 SRC={ip} DST=198.51.100.1 PROTO=TCP SPT=40000 DPT={p}"
            for p in range(1, ports + 1)]


def login(clock, user, ip=ATTACKER, failures=0):
    return [f"Dec 14 {clock} srv sshd[1]: Failed password for {user} from {ip} port 1 ssh2"] * failures + [
        f"Dec 14 {clock} srv sshd[1]: Accepted password for {user} from {ip} port 1 ssh2"]


def sudo(clock, user, command):
    return [f"Dec 14 {clock} srv sudo: {user} : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND={command}"]


ROOT_SHELL = "/usr/bin/vim -c :!/bin/sh"


def incidents(*parts):
    """Investigate the lines; the stand-in Investigator accuses everyone, the Verifier is real."""
    parse, group = _scenario("auto")
    events = parse([line for part in parts for line in part], "syslog")
    results = []
    for event in group(events):
        state = triage_node(AgentState(event=event, log_events=events))
        if state.triage_result.threat_level != ThreatLevel.BENIGN:
            state.investigation_result = InvestigationResult(
                verdict="attack", attack_type="x", outcome="failed", summary="", evidence=[])
            state = verifier_node(state)
        results.append(state.model_dump())
    return find_incidents(results)


def test_whole_attack(summary):
    (incident,) = incidents(
        scan("02:00:00"), login("02:10:00", "deploy", failures=12),
        sudo("02:12:00", "deploy", "/bin/cat /etc/shadow"), sudo("02:13:00", "deploy", "/bin/rm /var/log/auth.log"),
    )
    assert (incident.source_ips, incident.accounts, incident.unclear_alone) == ([ATTACKER], ["deploy"], [])
    assert [(s.phase, s.technique, s.line_no) for s in incident.steps] == [
        ("Keşif", "T1046", 1), ("İlk erişim", "T1110.001", 13), ("İlk erişim", "T1078", 25),
        ("Kimlik bilgisi çalma", "T1003.008", 26), ("İz silme", "T1685.006", 27),
    ]
    assert incident.summary == "A story."
    assert "Step 5: deploy: deleted security logs\nResult: the attacker logged in and ran commands as root" in summary[0]
    assert any("deploy" in action for action in incident.actions)


def test_failed_attack_is_not_told_as_a_break_in(summary):
    failures = login("02:10:00", "deploy", failures=12)[:-1]
    assert len(incidents(scan("02:00:00"), failures)) == 1
    assert summary[0].endswith("Result: there is no proof that the attacker gained access")


def test_refused_commands_are_not_told_as_root_access(summary):
    refused = sudo("02:12:00", "deploy", ROOT_SHELL)[0].replace("TTY=", "user NOT in sudoers ; TTY=")
    assert len(incidents(login("02:10:00", "deploy", failures=12), [refused])) == 1
    assert summary[0].endswith("the attempts to become root were refused")


def test_quiet_login_gains_meaning_from_what_follows():
    (incident,) = incidents(login("02:10:00", "deploy"), sudo("02:12:00", "deploy", ROOT_SHELL))
    assert incident.unclear_alone == [ATTACKER]


def test_ordinary_commands_after_a_break_in_are_part_of_it():
    (incident,) = incidents(login("02:10:00", "deploy", failures=12), sudo("02:12:00", "deploy", "/usr/bin/id"))
    assert incident.steps[-1].text == "deploy: sudo ile 1 komut çalıştırdı"
    assert incident.unclear_alone == ["deploy"]


@pytest.mark.parametrize(
    "parts",
    [
        [login("09:00:00", "aylin", ADMIN), sudo("09:01:00", "aylin", "/usr/sbin/useradd ali")],
        [scan("02:00:00")],
        [scan("02:00:00"), login("09:00:00", "aylin", ADMIN), sudo("09:01:00", "aylin", "/usr/bin/id")],
        [sudo("09:01:00", "aylin", ROOT_SHELL), login("09:05:00", "aylin", ADMIN)],
        [scan("02:09:00", ports=1), login("02:10:00", "deploy", failures=12)],
    ],
    ids=["administrator", "scan only", "unrelated", "login after the command", "ordinary connection is not a scan"],
)
def test_no_incident(parts):
    assert incidents(*parts) == []


def test_commands_belong_to_the_latest_login():
    result = incidents(
        login("02:10:00", "backup", failures=12), sudo("02:12:00", "backup", ROOT_SHELL),
        login("08:00:00", "backup", ADMIN), sudo("08:01:00", "backup", "/usr/bin/id"),
    )
    assert [i.source_ips for i in result] == [[ATTACKER]]
    assert "sudo ile 1 komut" not in " ".join(s.text for s in result[0].steps)


def session(clock_in, user, ip, pid, clock_out=None):
    lines = [f"Dec 14 {clock_in} srv sshd[{pid}]: Accepted password for {user} from {ip} port 1 ssh2"]
    if clock_out:
        lines.append(f"Dec 14 {clock_out} srv sshd[{pid}]: pam_unix(sshd:session): session closed for user {user}")
    return lines


def test_known_attacker_is_blamed_not_the_colleague_who_logged_in_later():
    (incident,) = incidents(
        login("02:00:00", "ops", failures=12), session("02:05:00", "ops", ADMIN, 7), sudo("02:06:00", "ops", ROOT_SHELL),
    )
    assert (incident.source_ips, incident.other_logins) == ([ATTACKER], [ADMIN])


def test_nobody_is_picked_if_the_source_is_unclear(summary):
    (incident,) = incidents(
        session("02:00:00", "ops", "198.51.100.4", 5), session("02:05:00", "ops", ADMIN, 7),
        sudo("02:06:00", "ops", ROOT_SHELL),
    )
    assert incident.source_ips == ["198.51.100.4", ADMIN]
    assert "henüz engelleme" in incident.actions[0]
    assert "unclear, one of" in summary[0]


@pytest.mark.parametrize(
    "colleague",
    [session("01:00:00", "ops", ADMIN, 5, "01:30:00"), session("02:05:00", "ops", ADMIN, 5, "02:05:30")],
    ids=["logged out before", "logged out in between"],
)
def test_closed_sessions_are_ruled_out(colleague):
    (incident,) = incidents(
        colleague[:1], session("02:00:00", "ops", ATTACKER, 7), colleague[1:], sudo("02:06:00", "ops", ROOT_SHELL),
    )
    assert (incident.source_ips, incident.other_logins) == ([ATTACKER], [])


def test_failed_summary_keeps_the_incident(monkeypatch):
    def broken(prompt, facts):
        raise RuntimeError("ollama is down")

    monkeypatch.setattr(correlator_agent, "checked_summary", broken)
    (incident,) = incidents(scan("02:00:00"), login("02:10:00", "deploy", failures=12))
    assert "3 adımda" in incident.summary
    assert incident.errors == ["Correlator: ollama is down"]


def test_december_log_read_in_january(monkeypatch):
    class January(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2027, 1, 5)

    monkeypatch.setattr(parsers, "datetime", January)
    line = f"Dec 14 02:00:00 srv sshd[1]: Accepted password for a from {ATTACKER} port 1 ssh2"
    assert parsers.parse_ssh_line(line).timestamp.year == 2026
    assert parsers.parse_ssh_line(line.replace("Dec 14", "Jan  4")).timestamp.year == 2027
