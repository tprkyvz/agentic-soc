"""
webapp/app.py – Agentic SOC için localde çalışan FastAPI dashboard.

Mevcut pipeline/knowledge_base koduna doğrudan import ile bağlanır; ayrı bir
sunucu süreci veya kalıcı katman eklemez. İşlenen olayların geçmişi (recent
events) sadece bellekte tutulur, sunucu yeniden başlayınca sıfırlanır.

Çalıştır:
    python -m src.agentic_soc.webapp
Sonra tarayıcıda: http://127.0.0.1:8000
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel

from ..engine.models import AgentState, Event, SecurityEvent
from ..engine.pipeline import LOG_TYPES, load_events, stream_analysis
from ..knowledge_base.storage import count_cases, list_cases
from ..utils.config import settings
from ..utils.llm_client import check_ollama_connection

app = FastAPI(title="Agentic SOC Dashboard")

# webapp/ -> agentic_soc/ -> src/ -> proje kökü
_REPO_ROOT = Path(__file__).resolve().parents[3]
_LAB_LOGS_DIR = _REPO_ROOT / "lab" / "logs"
_TEMPLATE_PATH = Path(__file__).parent / "templates" / "dashboard.html"

# Oturum boyunca bellekte tutulan analiz geçmişi – kalıcı değil.
_recent_events: list[dict] = []
_MAX_RECENT = 50

# Log lines sent along with a case: the first ones and the last ones.
_FIRST_LINES, _LAST_LINES = 40, 10


class AnalyzeRequest(BaseModel):
    log_file: str | None = None
    log_text: str | None = None
    log_type: str = "auto"


def _summarize(result: dict) -> dict:
    """AgentState dict'inden dashboard'a gönderilecek küçük JSON özeti çıkar."""
    state = AgentState(**result)
    triage = state.triage_result
    investigation = state.investigation_result
    analysis = state.analysis_result
    mitigation = state.mitigation_result
    own = state.own_events()
    times = [e.timestamp for e in own if e.timestamp]
    shown = own if len(own) <= _FIRST_LINES + _LAST_LINES else own[:_FIRST_LINES] + own[-_LAST_LINES:]

    return {
        "event_id": state.event.event_id,
        "suspect": state.event.suspect,
        "target_service": state.event.target_service,
        "failed_attempts": state.event.failed_attempts,
        "successful_attempts": state.event.successful_attempts,
        "indicators": state.event.indicators,
        "logins": list(dict.fromkeys(e.username for e in own if e.log_type == "ssh" and e.action == "accepted")),
        "first_seen": min(times).isoformat() if times else None,
        "last_seen": max(times).isoformat() if times else None,
        "line_count": len(own),
        "log_lines": [{"line_no": e.line_no, "raw": e.raw} for e in shown],
        "threat_level": triage.threat_level.value if triage else None,
        "confidence": triage.confidence if triage else None,
        "triage_reason": triage.reason if triage else None,
        "investigation": investigation.model_dump(mode="json") if investigation else None,
        "verification": state.verification_result.model_dump() if state.verification_result else None,
        "mitre_technique_id": analysis.mitre_technique_id if analysis else None,
        "mitre_technique_name": analysis.mitre_technique_name if analysis else None,
        "attack_description": analysis.attack_description if analysis else None,
        "attacker_intent": analysis.attacker_intent if analysis else None,
        "potential_impact": analysis.potential_impact if analysis else None,
        "timeline": analysis.timeline if analysis else [],
        "similar_cases": [case["title"] for case in state.kb_results],
        "immediate_actions": mitigation.immediate_actions if mitigation else [],
        "short_term_actions": mitigation.short_term_actions if mitigation else [],
        "long_term_actions": mitigation.long_term_actions if mitigation else [],
        "example_commands": mitigation.example_commands if mitigation else [],
        "errors": state.errors,
    }


@app.get("/", response_class=HTMLResponse)
def dashboard() -> str:
    return _TEMPLATE_PATH.read_text(encoding="utf-8")


@app.get("/api/status")
def api_status() -> dict:
    connected, message = check_ollama_connection()
    return {
        "ollama_connected": connected,
        "ollama_message": message,
        "ollama_model": settings.ollama_model,
        "kb_case_count": count_cases(),
    }


@app.get("/api/kb/cases")
def api_kb_cases() -> list[dict]:
    return [case.model_dump() for case in list_cases()]


@app.get("/api/kb/stats")
def api_kb_stats() -> dict:
    cases = list_cases()
    by_severity: dict[str, int] = {}
    by_attack_type: dict[str, int] = {}
    for case in cases:
        by_severity[case.severity.value] = by_severity.get(case.severity.value, 0) + 1
        by_attack_type[case.attack_type.value] = by_attack_type.get(case.attack_type.value, 0) + 1
    return {"total": len(cases), "by_severity": by_severity, "by_attack_type": by_attack_type}


@app.get("/api/logs/samples")
def api_log_samples() -> list[str]:
    if not _LAB_LOGS_DIR.exists():
        return []
    return sorted(
        str(p.relative_to(_REPO_ROOT)) for p in _LAB_LOGS_DIR.rglob("*.log")
    )


@app.get("/api/events/recent")
def api_recent_events() -> list[dict]:
    return _recent_events


@app.post("/api/analyze")
def api_analyze(req: AnalyzeRequest) -> StreamingResponse:
    if req.log_type not in LOG_TYPES:
        raise HTTPException(status_code=400, detail=f"Bilinmeyen log türü: {req.log_type}")
    if req.log_file:
        path = (_REPO_ROOT / req.log_file) if not Path(req.log_file).is_absolute() else Path(req.log_file)
        try:
            path = path.resolve()
            path.relative_to(_REPO_ROOT)  # proje dışına çıkışı engelle
        except ValueError:
            raise HTTPException(status_code=400, detail="log_file proje dizini dışında olamaz")
        if not path.exists():
            raise HTTPException(status_code=404, detail=f"Log dosyası bulunamadı: {req.log_file}")
        text = path.read_text(encoding="utf-8", errors="ignore")
        source = req.log_file
    elif req.log_text:
        text = req.log_text
        source = "manual-input"
    else:
        raise HTTPException(status_code=400, detail="log_file veya log_text belirtilmeli")

    security_events, parsed = load_events(text, source, req.log_type)
    if not security_events:
        raise HTTPException(status_code=422, detail="İlgili log satırı bulunamadı")
    return StreamingResponse(_messages(security_events, parsed), media_type="application/x-ndjson")


def _messages(security_events: list[SecurityEvent], parsed: list[Event]) -> Iterator[str]:
    """
    The run as one JSON object per line: {"type": ..., "data": ...}, see stream_analysis.
    The first one, "queue", lists every suspect, so that the page can show who is still waiting.
    """
    yield _message("queue", [{"suspect": e.suspect, "service": e.target_service} for e in security_events])
    by_line = {e.line_no: e for e in parsed}
    for kind, data in stream_analysis(security_events, parsed):
        if kind == "case":
            data = _summarize(data)
            _recent_events.insert(0, data)
            del _recent_events[_MAX_RECENT:]
        elif kind == "incident":
            data = data.model_dump(mode="json")
            for step in data["steps"]:
                step["event"] = by_line[step["line_no"]].model_dump(mode="json")
        yield _message(kind, data)


def _message(kind: str, data: object) -> str:
    return json.dumps({"type": kind, "data": data}, ensure_ascii=False, default=str) + "\n"
