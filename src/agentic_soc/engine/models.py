"""
engine/models.py – Agentic SOC temel veri modelleri.

Pydantic v2 kullanılmaktadır.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Annotated

from pydantic import BaseModel, Field
from typing import Any


# ---------------------------------------------------------------------------
# Enum'lar
# ---------------------------------------------------------------------------

class ThreatLevel(str, Enum):
    """Bir olayın tehdit seviyesi."""
    BENIGN = "benign"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"


class LogSource(str, Enum):
    """Log kaynağı türü."""
    DOCKER_STREAM = "docker_stream"
    FILE = "file"
    STDIN = "stdin"


# ---------------------------------------------------------------------------
# Ham log
# ---------------------------------------------------------------------------

class LogEntry(BaseModel):
    """Tek bir ham log satırı – ingestor'dan çıkan ilk yapı."""
    timestamp: datetime = Field(default_factory=datetime.now)
    source: str = Field(description="Log kaynağı (container adı, dosya yolu vs.)")
    raw_log: str = Field(description="Ham log satırı")
    log_source_type: LogSource = Field(default=LogSource.DOCKER_STREAM)
    line_no: int | None = Field(default=None, description="1-based line number in the source file")


# ---------------------------------------------------------------------------
# Parsed log line, common to every log type
# ---------------------------------------------------------------------------

class Event(BaseModel):
    """
    One parsed log line. Every parser returns this shape, so later stages do
    not depend on the log type. `source` and `line_no` point back to the
    original line, which is what evidence is checked against.
    """
    source: str = Field(default="", description="File path or container name")
    line_no: int | None = Field(default=None, description="1-based position in the file or live stream")
    raw: str
    timestamp: datetime | None = Field(default=None, description="None if the line carries no timestamp")
    log_type: str = Field(description='"ssh" | "web" | "sudo" | "firewall"')
    action: str = Field(description='e.g. "failed_password", "accepted", "sqli_attempt", "benign"')
    source_ip: str | None = None
    username: str | None = None
    signatures: list[str] = Field(default_factory=list, description="Matched attack signatures")
    details: dict[str, Any] = Field(default_factory=dict, description="Fields specific to the log type")

    @property
    def attempts(self) -> int:
        """How many attempts this line stands for."""
        return self.details.get("attempts", 1)


# ---------------------------------------------------------------------------
# Normalize edilmiş güvenlik olayı
# ---------------------------------------------------------------------------

class SecurityEvent(BaseModel):
    """
    Birden fazla ham log satırının birleştirilip normalize edilmesiyle oluşan
    tek bir güvenlik olayı. Pipeline boyunca taşınan ana nesne.
    """
    event_id: str = Field(description="Olayın benzersiz kimliği (UUID)")
    detected_at: datetime = Field(default_factory=datetime.now)
    source_ip: str | None = Field(default=None, description="Saldırgan IP adresi")
    username: str | None = Field(default=None, description="The suspect if there is no source IP (sudo)")
    target_service: str = Field(default="ssh", description="Hedef servis; log_type of its events")
    failed_attempts: int = Field(default=0, description="Başarısız/engellenen deneme sayısı")
    successful_attempts: int = Field(default=0, description="Başarılı (etkili olmuş) deneme sayısı")
    indicators: list[str] = Field(
        default_factory=list,
        description="Senaryoya göre değişen gösterge listesi (SSH: denenen kullanıcı adları, web ve sudo: eşleşen saldırı imzaları, firewall: hedefler)",
    )
    related_ips: list[str] = Field(
        default_factory=list,
        description="Other addresses that failed to log in with the same username within the same hour",
    )
    time_window_seconds: int = Field(default=60, description="Gözlem zaman penceresi")
    raw_log_entries: list[LogEntry] = Field(default_factory=list, description="Kaynak ham loglar")
    summary: str = Field(default="", description="İnsan okunabilir kısa özet")

    @property
    def suspect(self) -> str:
        """The address or local account that is under suspicion."""
        return self.source_ip or self.username or "unknown"


# ---------------------------------------------------------------------------
# Ajan çıktıları
# ---------------------------------------------------------------------------

class TriageResult(BaseModel):
    """Triage Agent'ın çıktısı."""
    threat_level: ThreatLevel
    reason: str = Field(description="Karar gerekçesi")
    confidence: float = Field(ge=0.0, le=1.0, description="0-1 arası güven skoru")


class InvestigationResult(BaseModel):
    """Output of the Investigator Agent."""
    verdict: str = Field(description='"attack" | "not_attack"')
    attack_type: str = Field(description='e.g. "brute_force", "sql_injection", "none"')
    outcome: str = Field(description='Set by code: "succeeded" | "failed" | "unproven" | "none"')
    summary: str
    evidence: list[Event] = Field(description="Lines the agent read and cited, plus the lines that decide the outcome")
    steps: list[str] = Field(default_factory=list, description="Tool calls in order")


class VerificationResult(BaseModel):
    """Output of the Verifier Agent."""
    status: str = Field(description='"confirmed" | "disputed" (a human should review the case)')
    reason: str = Field(description="Shown to the user")
    reason_en: str = Field(description="For prompts: small models distort the meaning when they translate `reason`")


class AnalysisResult(BaseModel):
    """First half of the Reporter's output: what happened."""
    mitre_technique_id: str = Field(description="MITRE ATT&CK teknik ID'si, örn: T1110.001")
    mitre_technique_name: str = Field(description="Teknik adı")
    attack_description: str = Field(description="Olayın LLM tarafından yazılan özeti")
    attacker_intent: str = Field(description="Tahmin edilen saldırgan niyeti")
    potential_impact: str = Field(description="Başarılı saldırının potansiyel etkisi")
    timeline: list[str] = Field(default_factory=list, description="Key moments with their log lines")


class MitigationResult(BaseModel):
    """Second half of the Reporter's output: what to do. Filled from playbooks, not by the model."""
    immediate_actions: list[str] = Field(description="Acil alınacak önlemler")
    short_term_actions: list[str] = Field(description="Kısa vadeli güvenlik iyileştirmeleri")
    long_term_actions: list[str] = Field(description="Uzun vadeli öneriler")
    example_commands: list[str] = Field(default_factory=list, description="Uygulanabilir komutlar")


class IncidentStep(BaseModel):
    """One step of an attack, with the log line where it began."""
    timestamp: datetime | None
    source: str
    line_no: int
    phase: str
    text: str
    text_en: str = Field(description="For prompts, see VerificationResult.reason_en")
    technique: str = Field(description="MITRE ATT&CK technique ID")


class Incident(BaseModel):
    """Output of the Correlator Agent: several cases that belong to one attacker."""
    source_ips: list[str] = Field(description="Address of the attacker; several if it is unclear which one it was")
    other_logins: list[str] = Field(
        default_factory=list, description="Addresses that were logged in to the same account at the same time"
    )
    accounts: list[str] = Field(description="Local accounts the attacker used after logging in")
    steps: list[IncidentStep]
    unclear_alone: list[str] = Field(description="Suspects that were not confirmed as an attack on their own")
    summary: str
    actions: list[str]
    errors: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# LangGraph State – graph boyunca taşınan durum
# ---------------------------------------------------------------------------

class AgentState(BaseModel):
    """
    LangGraph graph'ı boyunca her düğümden geçen durum nesnesi.
    Her ajan bu nesneyi okur, kendi sonucunu ekler ve iletir.
    """
    # Girdi
    event: SecurityEvent

    # Every parsed line of the log, not only those of this event's IP
    log_events: list[Event] = Field(default_factory=list)

    # Knowledge Base çıktısı (Verifier sonrası, Reporter öncesi)
    kb_results: list[Any] = Field(default_factory=list, description="Benzer geçmiş vakalar (AttackCase nesneleri)")

    # Triage çıktısı
    triage_result: TriageResult | None = None

    # Investigator output; None if the investigation failed
    investigation_result: InvestigationResult | None = None

    # Verifier output; None means the case is unverified
    verification_result: VerificationResult | None = None

    # Reporter çıktısı
    analysis_result: AnalysisResult | None = None

    mitigation_result: MitigationResult | None = None

    def own_events(self) -> list[Event]:
        """The suspect's lines in the log of the affected service."""
        key = "source_ip" if self.event.source_ip else "username"
        return [
            e for e in self.log_events
            if e.log_type == self.event.target_service and getattr(e, key) == self.event.suspect
        ]

    # Meta
    errors: list[str] = Field(default_factory=list)
    processing_completed: bool = False
