"""The whole pipeline as the dashboard sees it, with stand-ins for the model and the KB."""

import json
import threading

import pytest
from fastapi import HTTPException
from langchain_core.messages import AIMessage

from src.agentic_soc.agents import correlator_agent, investigator_agent, kb_agent, reporter_agent
from src.agentic_soc.engine import pipeline
from src.agentic_soc.utils import progress
from src.agentic_soc.webapp import app

IP = "203.0.113.9"
LOG = "\n".join(
    [f"Dec 14 02:00:{i:02} srv sshd[1]: Failed password for deploy from {IP} port 1 ssh2" for i in range(12)]
    + [f"Dec 14 02:00:20 srv sshd[1]: Accepted password for deploy from {IP} port 1 ssh2",
       "Dec 14 02:01:00 srv sudo: deploy : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/vim -c :!/bin/sh"]
)


class FakeInvestigatorLLM:
    """Reads the timeline of the suspect, cites a line it was not shown, then reports line 1 or 14."""

    def bind_tools(self, tools):
        self.by_ip = tools[0].__name__ == "IpTimeline"
        return self

    def invoke(self, messages):
        turn = sum(isinstance(m, AIMessage) for m in messages)
        report = {"summary": "s", "attack_type": "brute_force", "evidence_lines": [99 if turn == 1 else 1 if self.by_ip else 14]}
        name, args = ("SubmitReport", report) if turn else (
            ("IpTimeline", {"ip": IP}) if self.by_ip else ("UserTimeline", {"username": "deploy"}))
        return AIMessage(content="", tool_calls=[{"name": name, "args": args, "id": "1"}])


@pytest.fixture(autouse=True)
def stand_ins(monkeypatch):
    monkeypatch.setattr(investigator_agent, "get_llm", FakeInvestigatorLLM)
    monkeypatch.setattr(reporter_agent, "quick_invoke", lambda *args, **kwargs: "A summary.")
    monkeypatch.setattr(kb_agent, "count_cases", lambda: 0)
    monkeypatch.setattr(kb_agent, "save_case", lambda case: None)
    monkeypatch.setattr(app, "_recent_events", [])


def messages(text):
    security_events, parsed = pipeline.load_events(text, "x.log")
    return [json.loads(line) for line in app._messages(security_events, parsed)]


def test_a_run_arrives_step_by_step():
    received = messages(LOG)
    assert [m["type"] for m in received if m["type"] != "step"] == [
        "queue", "suspect", "case", "suspect", "case", "incident",
    ]
    assert received[0]["data"] == [{"suspect": IP, "service": "ssh"}, {"suspect": "deploy", "service": "sudo"}]
    assert received[1]["data"] == {"suspect": IP, "service": "ssh", "number": 1, "total": 2}

    first_case = [m["type"] for m in received].index("case")
    steps = [(m["data"]["agent"], m["data"]["text"]) for m in received[2:first_case]]
    assert [agent for agent, _ in steps] == [
        "Triage", *["Investigator"] * 4, "Verifier", "Verifier", "Reporter", "Knowledge base",
    ]
    assert [text for agent, text in steps if agent == "Investigator"] == [
        f"{IP} için araştırmaya başladı", f"{IP} adresinin zaman çizelgesini okuyor",
        "raporu geçersiz bulundu, düzeltiyor", "kararını verdi: brute_force",
    ]
    assert received[first_case]["data"]["verification"]["status"] == "confirmed"
    assert received[-1]["data"]["accounts"] == ["deploy"]
    assert [e["suspect"] for e in app._recent_events] == ["deploy", IP]


def test_every_claim_comes_with_its_log_line():
    received = messages(LOG)
    lines = LOG.splitlines()
    case = next(m["data"] for m in received if m["type"] == "case")
    assert [(e["line_no"], e["raw"]) for e in case["log_lines"]] == list(enumerate(lines[:13], 1))
    assert (case["logins"], case["line_count"]) == (["deploy"], 13)
    assert case["first_seen"].endswith("02:00:00") and case["last_seen"].endswith("02:00:20")

    steps = received[-1]["data"]["steps"]
    assert [s["event"]["raw"] for s in steps] == [lines[s["line_no"] - 1] for s in steps]


def test_a_long_log_is_shortened_to_its_first_and_last_lines():
    log = "\n".join(f"Failed password for a from {IP} port {n} ssh2" for n in range(1, 101))
    case = next(m["data"] for m in messages(log) if m["type"] == "case")
    assert [e["line_no"] for e in case["log_lines"]] == [*range(1, 41), *range(91, 101)]
    assert (case["line_count"], case["first_seen"]) == (100, None)


def test_a_crash_is_reported_and_ends_the_stream(monkeypatch):
    def broken(event, parsed):
        raise RuntimeError("out of memory")

    monkeypatch.setattr(pipeline, "_investigate", broken)
    assert messages(LOG)[-1] == {"type": "error", "data": "out of memory"}


def test_work_stops_when_nobody_reads_anymore(monkeypatch):
    started, release = [], threading.Event()

    def slow(event, parsed):
        started.append(event)
        release.wait(5)
        return {}

    monkeypatch.setattr(pipeline, "_investigate", slow)
    lines = "\n".join(f"Failed password for a from 192.0.2.{i} port 1 ssh2" for i in range(1, 20))
    stream = pipeline.stream_analysis(*pipeline.load_events(lines, "x"))
    next(stream)
    stream.close()
    release.set()
    for thread in threading.enumerate():
        if thread.name == "analysis":
            thread.join(5)
    assert len(started) <= 1


def test_nothing_to_analyze_is_an_error_before_the_stream():
    with pytest.raises(HTTPException) as error:
        app.api_analyze(app.AnalyzeRequest(log_text="nothing here"))
    assert error.value.status_code == 422


def test_progress_without_a_listener_is_silent():
    progress.emit("Triage", "nobody listens")
    seen = []
    with progress.listener(lambda agent, text: seen.append((agent, text))):
        progress.emit("Triage", "hello")
    progress.emit("Triage", "too late")
    assert seen == [("Triage", "hello")]
