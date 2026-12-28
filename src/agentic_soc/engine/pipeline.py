"""
engine/pipeline.py – Ana pipeline: log ingestor + graph orkestrasyonu + çıktı.

İki mod:
  - file:   Statik log dosyası okuma (test için)
  - docker: Docker container stream (canlı lab)
"""

import queue
import threading
import uuid
from collections import defaultdict
from collections.abc import Iterator
from datetime import datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich import box
from rich.text import Text

from .models import AgentState, Event, Incident, LogEntry, LogSource, SecurityEvent, ThreatLevel
from .graph import soc_graph
from ..agents.correlator_agent import find_incidents
from ..utils.config import settings
from ..utils.progress import listener
from ..utils.parsers import (
    parse_any_line, parse_firewall_line, parse_lines, parse_ssh_line, parse_sudo_line, parse_web_line,
)

console = Console()

_CAMPAIGN_WINDOW = timedelta(hours=1)


# ---------------------------------------------------------------------------
# Olay oluşturma: Birden fazla ham log → tek SecurityEvent
# ---------------------------------------------------------------------------

def _to_log_entries(events: list[Event], source_type: LogSource) -> list[LogEntry]:
    return [
        LogEntry(source=e.source, raw_log=e.raw, log_source_type=source_type, line_no=e.line_no)
        for e in events
    ]


def _campaigns(events: list[Event]) -> dict[str, list[str]]:
    """
    Distributed attacks: source IP → the other addresses that failed with the same
    username within an hour. Addresses that did log in with that username are left
    out, so colleagues who share an account are not reported.
    """
    accepted = {(e.source_ip, e.username) for e in events if e.action == "accepted"}
    by_username: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.action == "failed_password" and e.source_ip and (e.source_ip, e.username) not in accepted:
            by_username[e.username].append(e)

    related: dict[str, set[str]] = defaultdict(set)
    for failures in by_username.values():
        for e in failures:
            # Lines without a timestamp come from a live stream and are recent.
            related[e.source_ip] |= {
                other.source_ip for other in failures
                if not (e.timestamp and other.timestamp)
                or abs(e.timestamp - other.timestamp) <= _CAMPAIGN_WINDOW
            }
    return {ip: sorted(ips - {ip}) for ip, ips in related.items() if len(ips) >= settings.triage_campaign_ips}


def _group_ssh_events(
    parsed_events: list[Event], source_type: LogSource = LogSource.FILE
) -> list[SecurityEvent]:
    """Parse edilmiş SSH olaylarını IP bazında grupla ve SecurityEvent listesi döndür."""
    # OpenSSH, olmayan bir kullanıcı için hem "Invalid user" hem de
    # "Failed password for invalid user" satırı basar – aynı deneme için iki
    # ayrı Event üretilir. Sadece "failed_password" sayılmalı, yoksa
    # başarısız giriş sayısı gerçek değerin ~2 katına çıkar (bkz. triage eşiği).
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for ev in parsed_events:
        if ev.action != "other":
            by_ip[ev.source_ip or "unknown"].append(ev)
    campaigns = _campaigns(parsed_events)

    security_events = []
    for ip, events in by_ip.items():
        failed = sum(e.attempts for e in events if e.action == "failed_password")
        success = sum(1 for e in events if e.action == "accepted")
        usernames = list(dict.fromkeys(e.username for e in events if e.username))  # sıralı unique

        summary = (
            f"{failed} başarısız, {success} başarılı giriş – "
            f"IP: {ip} – kullanıcılar: {', '.join(usernames[:3])}"
        )

        security_events.append(
            SecurityEvent(
                event_id=str(uuid.uuid4()),
                source_ip=ip if ip != "unknown" else None,
                target_service="ssh",
                failed_attempts=failed,
                successful_attempts=success,
                indicators=usernames,
                related_ips=campaigns.get(ip, []),
                time_window_seconds=settings.triage_time_window_seconds,
                raw_log_entries=_to_log_entries(events, source_type),
                summary=summary,
            )
        )

    return security_events


def _group_web_events(
    parsed_events: list[Event], source_type: LogSource = LogSource.FILE
) -> list[SecurityEvent]:
    """
    Parse edilmiş web (SQLi/XSS) olaylarını IP bazında grupla ve SecurityEvent listesi döndür.

    SSH grubu ile aynı prensip: failed/success ayrık kategoriler (toplamı
    tüm kötü niyetli isteklere eşit). "success" burada SSH'teki gibi masum
    değil – bir SQLi/XSS payload'ının HTTP 200 ile (yani engellenmeden)
    sonuçlanması demektir. Hiç kötü niyetli imza taşımayan (tamamen temiz
    trafik üreten) IP'ler için hiçbir SecurityEvent oluşturulmaz.
    """
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for ev in parsed_events:
        if ev.action != "benign":
            by_ip[ev.source_ip or "unknown"].append(ev)

    security_events = []
    for ip, events in by_ip.items():
        failed = sum(1 for e in events if e.details["status_code"] != 200)
        success = sum(1 for e in events if e.details["status_code"] == 200)
        indicators = list(dict.fromkeys(
            f"{e.action.replace('_attempt', '')}: {sig}"
            for e in events for sig in e.signatures
        ))

        summary = (
            f"{failed} engellenen, {success} başarılı (200) kötü niyetli istek – "
            f"IP: {ip} – göstergeler: {', '.join(indicators[:3])}"
        )

        security_events.append(
            SecurityEvent(
                event_id=str(uuid.uuid4()),
                source_ip=ip if ip != "unknown" else None,
                target_service="web",
                failed_attempts=failed,
                successful_attempts=success,
                indicators=indicators,
                time_window_seconds=settings.triage_time_window_seconds,
                raw_log_entries=_to_log_entries(events, source_type),
                summary=summary,
            )
        )

    return security_events


def _group_sudo_events(
    parsed_events: list[Event], source_type: LogSource = LogSource.FILE
) -> list[SecurityEvent]:
    """One SecurityEvent per local account that used sudo or su."""
    by_user: dict[str, list[Event]] = defaultdict(list)
    for ev in parsed_events:
        if ev.username:
            by_user[ev.username].append(ev)

    security_events = []
    for user, events in by_user.items():
        refused = sum(e.details["attempts"] for e in events if e.action in ("sudo_failed", "sudo_denied"))
        flagged = [e for e in events if e.action == "sudo_command" and e.signatures]
        signatures = list(dict.fromkeys(sig for e in events for sig in e.signatures))
        security_events.append(SecurityEvent(
            event_id=str(uuid.uuid4()),
            username=user,
            target_service="sudo",
            failed_attempts=refused,
            successful_attempts=len(flagged),
            indicators=signatures,
            raw_log_entries=_to_log_entries(events, source_type),
            summary=f"{user}: {refused} reddedilen deneme, {len(flagged)} şüpheli komut",
        ))
    return security_events


def _group_firewall_events(
    parsed_events: list[Event], source_type: LogSource = LogSource.FILE
) -> list[SecurityEvent]:
    """One SecurityEvent per source IP. `indicators` are the different targets it tried to reach."""
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for ev in parsed_events:
        by_ip[ev.source_ip].append(ev)

    security_events = []
    for ip, events in by_ip.items():
        blocked = sum(e.action == "blocked" for e in events)
        targets = list(dict.fromkeys(f"{e.details['target']}:{e.details['port'] or e.details['protocol']}" for e in events))
        security_events.append(SecurityEvent(
            event_id=str(uuid.uuid4()),
            source_ip=ip,
            target_service="firewall",
            failed_attempts=blocked,
            successful_attempts=len(events) - blocked,
            indicators=targets,
            raw_log_entries=_to_log_entries(events, source_type),
            summary=f"{ip}: {len(targets)} farklı hedef, {blocked} engellenen bağlantı",
        ))
    return security_events


_GROUPERS = {
    "ssh": _group_ssh_events,
    "web": _group_web_events,
    "sudo": _group_sudo_events,
    "firewall": _group_firewall_events,
}
_LINE_PARSERS = {
    "ssh": parse_ssh_line,
    "web": parse_web_line,
    "sudo": parse_sudo_line,
    "firewall": parse_firewall_line,
    "auto": parse_any_line,
}
LOG_TYPES = list(_LINE_PARSERS)


def _group_events(parsed_events: list[Event], source_type: LogSource = LogSource.FILE) -> list[SecurityEvent]:
    """Group the events of every log type found in the file."""
    return [
        security_event
        for log_type, group in _GROUPERS.items()
        for security_event in group([e for e in parsed_events if e.log_type == log_type], source_type)
    ]


# ---------------------------------------------------------------------------
# Çıktı formatlama
# ---------------------------------------------------------------------------

def _threat_color(level: ThreatLevel) -> str:
    return {"benign": "green", "suspicious": "yellow", "malicious": "red"}.get(level.value, "white")


def _print_report(state_dict: dict) -> None:
    """AgentState dict'ini güzel bir rapor olarak terminale bas."""
    state = AgentState(**state_dict)
    triage = state.triage_result
    investigation = state.investigation_result
    analysis = state.analysis_result
    mitigation = state.mitigation_result

    if triage is None:
        console.print("[dim]Triage sonucu yok.[/dim]")
        return

    color = _threat_color(triage.threat_level)
    level_str = triage.threat_level.value.upper()

    # Başlık
    console.print()
    console.rule(f"[bold {color}]🛡️  AGENTIC SOC – {level_str}[/bold {color}]")

    # Triage tablosu
    t = Table(box=box.ROUNDED, show_header=False, padding=(0, 1))
    t.add_column("Alan", style="bold cyan", width=22)
    t.add_column("Değer")
    t.add_row("Tehdit Seviyesi", f"[bold {color}]{level_str}[/bold {color}]")
    t.add_row("Güven Skoru", f"%{int(triage.confidence * 100)}")
    t.add_row("Şüpheli", escape(state.event.suspect))
    t.add_row("Hedef Servis", state.event.target_service)
    t.add_row("Başarısız/Engellenen", str(state.event.failed_attempts))
    t.add_row("Başarılı", str(state.event.successful_attempts))
    t.add_row("Göstergeler", escape(", ".join(state.event.indicators[:5])) or "—")
    t.add_row("Triage Gerekçesi", escape(triage.reason))
    console.print(t)

    if investigation:
        inv_text = Text()
        inv_text.append(f"{investigation.verdict} / {investigation.attack_type} / {investigation.outcome}\n", style="bold")
        inv_text.append(f"{investigation.summary}\n\nKanıt satırları:\n")
        for e in investigation.evidence:
            inv_text.append(f"  {e.line_no}: {e.raw}\n", style="dim")
        inv_text.append(f"\nAdımlar: {' → '.join(investigation.steps)}", style="dim")
        console.print()
        console.print(Panel(inv_text, title="[bold magenta]🕵️  Araştırma[/bold magenta]", border_style="magenta"))

    verification = state.verification_result
    if verification:
        if verification.status == "confirmed":
            console.print(f"[bold red]✔ Doğrulandı:[/bold red] {escape(verification.reason)}")
        else:
            console.print(f"[bold yellow]⚠ İnsan incelemesi gerekli:[/bold yellow] {escape(verification.reason)}")

    # MALICIOUS/SUSPICIOUS ise detaylar
    if triage.threat_level != ThreatLevel.BENIGN and analysis:
        console.print()
        moments = "\n".join(f"  • {moment}" for moment in analysis.timeline)
        similar = "\n".join(f"  • {case['title']}" for case in state.kb_results)
        console.print(Panel(
            f"[bold]{analysis.mitre_technique_id}[/bold] – {analysis.mitre_technique_name}\n\n"
            f"[italic]{escape(analysis.attack_description)}[/italic]\n\n"
            f"🎯 [bold]Niyet:[/bold] {analysis.attacker_intent}\n"
            f"💥 [bold]Etki:[/bold] {analysis.potential_impact}\n\n"
            f"🕒 [bold]Zaman çizelgesi:[/bold]\n{moments}"
            + (f"\n\n📚 [bold]Benzer geçmiş vakalar:[/bold]\n{escape(similar)}" if similar else ""),
            title="[bold yellow]📄 Olay Raporu[/bold yellow]",
            border_style="yellow",
        ))

    if mitigation:
        console.print()
        mit_text = Text()
        mit_text.append("⚡ ACİL ÖNLEMLER\n", style="bold red")
        for a in mitigation.immediate_actions:
            mit_text.append(f"  • {a}\n")
        mit_text.append("\n🔧 KISA VADELİ\n", style="bold yellow")
        for a in mitigation.short_term_actions:
            mit_text.append(f"  • {a}\n")
        if mitigation.long_term_actions:
            mit_text.append("\n🏗️  UZUN VADELİ\n", style="bold blue")
        for a in mitigation.long_term_actions:
            mit_text.append(f"  • {a}\n")
        if mitigation.example_commands:
            mit_text.append("\n💻 ÖRNEK KOMUTLAR\n", style="bold green")
            for cmd in mitigation.example_commands:
                mit_text.append(f"  $ {cmd}\n", style="dim green")
        console.print(Panel(mit_text, title="[bold green]🛠️  Önerilen Adımlar[/bold green]", border_style="green"))

    if state.errors:
        console.print(f"\n[dim yellow]⚠ Uyarılar: {escape('; '.join(state.errors))}[/dim yellow]")

    console.rule()


def _print_incident(incident: Incident) -> None:
    text = Text()
    text.append(f"{incident.summary}\n\n", style="italic")
    for step in incident.steps:
        clock = f"{step.timestamp:%d.%m %H:%M:%S}  " if step.timestamp else ""
        text.append(f"  {clock}", style="dim")
        text.append(f"{step.phase}: ", style="bold")
        text.append(f"{step.text}  ")
        text.append(f"[{step.technique}, satır {step.line_no}]\n", style="dim")
    if incident.unclear_alone:
        text.append(f"\nTek başına kesin olmayan, zincirle anlam kazanan: {', '.join(incident.unclear_alone)}\n")
    if incident.other_logins:
        text.append(f"\nAynı hesapta o sırada açık olan başka oturumlar: {', '.join(incident.other_logins)}\n")
    text.append("\nÖnce yapılacaklar:\n", style="bold red")
    for n, action in enumerate(incident.actions, 1):
        text.append(f"  {n}. {action}\n")
    if incident.errors:
        text.append(f"\n⚠ {'; '.join(incident.errors)}", style="dim yellow")
    console.print()
    console.print(Panel(text, title=f"[bold red]🔗 Birleşik Saldırı – {escape(' veya '.join(incident.source_ips))}[/bold red]", border_style="red"))


# ---------------------------------------------------------------------------
# Log kaynakları
# ---------------------------------------------------------------------------

def load_events(text: str, source: str, log_type: str = "auto") -> tuple[list[SecurityEvent], list[Event]]:
    """Parse a log: the suspects, and every parsed line."""
    parse, group = _scenario(log_type)
    parsed = parse(text.splitlines(), source)
    return group(parsed), parsed


def _scenario(log_type: str):
    """Return the (parse_lines, group) functions for a log type. Raises KeyError if it is unknown."""
    return partial(parse_lines, _LINE_PARSERS[log_type]), _group_events


def analyze_log_text(text: str, source: str = "upload", log_type: str = "auto") -> list[dict]:
    """
    Ham log metnini parse edip graph'tan geçir, AgentState dict listesi döndür.

    Konsola basmaz – CLI dışı çağıranlar için kullanılır.
    """
    security_events, parsed = load_events(text, source, log_type)
    return [_investigate(event, parsed) for event in security_events]


def _investigate(event: SecurityEvent, parsed: list[Event]) -> dict:
    """Run the graph for one suspect."""
    return soc_graph.invoke(AgentState(event=event, log_events=parsed).model_dump())


def stream_analysis(security_events: list[SecurityEvent], parsed: list[Event]) -> Iterator[tuple[str, Any]]:
    """
    Analyze the suspects one by one and yield what happens as (kind, data):

        ("suspect", {...})   the next suspect, with its number and the total
        ("step", {...})      an agent did something
        ("case", state)      a suspect is finished
        ("incident", Incident)
        ("error", message)   the run stopped early

    The work runs in its own thread, so steps arrive while the model is still busy.
    It stops after the current suspect if the caller stops reading.
    """
    items: queue.Queue = queue.Queue()
    stopped = threading.Event()

    def work() -> None:
        with listener(lambda agent, text: items.put(("step", {"agent": agent, "text": text}))):
            try:
                results = []
                for number, event in enumerate(security_events, 1):
                    if stopped.is_set():
                        return
                    items.put(("suspect", {
                        "suspect": event.suspect, "service": event.target_service,
                        "number": number, "total": len(security_events),
                    }))
                    results.append(_investigate(event, parsed))
                    items.put(("case", results[-1]))
                for incident in find_incidents(results):
                    items.put(("incident", incident))
            except Exception as e:
                items.put(("error", str(e)))
            finally:
                items.put(None)

    threading.Thread(target=work, name="analysis", daemon=True).start()
    try:
        while (item := items.get()) is not None:
            yield item
    finally:
        stopped.set()


def _run_on_events(security_events: list[SecurityEvent], parsed: list[Event]) -> None:
    """SecurityEvent listesini graph'tan geçir ve raporları bas."""
    results = []
    for event in security_events:
        console.print(f"\n[dim]▶ Olay işleniyor: {event.event_id[:8]}... | Şüpheli: {escape(event.suspect)} | Başarısız: {event.failed_attempts}[/dim]")
        result = _investigate(event, parsed)
        _print_report(result)
        results.append(result)
    for incident in find_incidents(results):
        _print_incident(incident)


def run_file_mode(log_file: str, log_type: str = "auto") -> None:
    """Statik log dosyasını okuyup analiz et."""
    path = Path(log_file)
    if not path.exists():
        console.print(f"[red]Hata: Dosya bulunamadı: {log_file}[/red]")
        return

    console.print(f"[cyan]📂 Dosya modu ({log_type}): {path}[/cyan]")
    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    console.print(f"[dim]{len(lines)} satır okundu.[/dim]")

    parse, group = _scenario(log_type)
    parsed = parse(lines, str(path))

    if not parsed:
        console.print("[yellow]İlgili log satırı bulunamadı.[/yellow]")
        return

    console.print(f"[dim]{len(parsed)} olay parse edildi.[/dim]")
    _run_on_events(group(parsed), parsed)


def run_docker_mode(container_name: str | None = None, log_type: str = "ssh") -> None:
    """Docker container'dan canlı log stream oku."""
    import docker as docker_sdk

    is_web = log_type == "web"
    container_name = container_name or (settings.web_container_name if is_web else settings.ssh_container_name)
    keywords = settings.ssh_keywords

    try:
        client = docker_sdk.from_env()
        container = client.containers.get(container_name)
    except Exception as e:
        console.print(f"[red]Docker hatası: {e}[/red]")
        console.print("[yellow]Docker çalışıyor mu? Container başlatıldı mı?[/yellow]")
        return

    console.print(f"[cyan]🐳 Docker modu ({log_type}): {container_name} dinleniyor...[/cyan]")
    console.print("[dim]Durdurmak için Ctrl+C[/dim]\n")

    # Pencere bazlı gruplama için buffer
    window_buffer: list[Event] = []
    window_start = datetime.now()
    window_seconds = settings.triage_time_window_seconds
    parse_line = parse_web_line if is_web else parse_ssh_line
    _, group = _scenario(log_type)

    def _flush() -> None:
        _run_on_events(group(window_buffer, LogSource.DOCKER_STREAM), window_buffer)
        window_buffer.clear()

    try:
        for line_no, line_bytes in enumerate(container.logs(stream=True, follow=True, tail=0), 1):
            line = line_bytes.decode("utf-8", errors="ignore").strip()
            if not line:
                continue
            # Web access log'unda her satır gerçek bir istektir; SSH'in aksine
            # gürültü filtrelemeye gerek yok – parse_web_line'ın kendi
            # sınıflandırması (sqli/xss/benign) zaten filtre görevi görüyor.
            if not is_web and not any(kw in line.lower() for kw in keywords):
                continue

            ev = parse_line(line, container_name, line_no)
            if ev:
                window_buffer.append(ev)

            # Zaman penceresi dolduğunda işle
            if (datetime.now() - window_start).seconds >= window_seconds and window_buffer:
                _flush()
                window_start = datetime.now()

    except KeyboardInterrupt:
        console.print("\n[yellow]Durduruldu.[/yellow]")
        if window_buffer:
            _flush()
