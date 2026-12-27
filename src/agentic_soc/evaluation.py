"""
evaluation.py – Measures the agents on the labeled logs in lab/logs/eval/labels.json.

    python -m src.agentic_soc.evaluation --split dev
    python -m src.agentic_soc.evaluation --split test

Tune only on `dev`. Once a failure in `test` has influenced a change, that case
belongs in `dev` and `test` needs a new one; otherwise the result means nothing.

Runs triage, Investigator and Verifier. The knowledge base is not used, so a run
neither depends on past cases nor adds new ones.
"""

import argparse
import json
import time
from collections import Counter
from pathlib import Path

from pydantic import BaseModel
from rich.console import Console
from rich.table import Table

from .agents.correlator_agent import find_incidents
from .agents.investigator_agent import investigator_node
from .agents.triage_agent import triage_node
from .agents.verifier_agent import verifier_node
from .engine.models import AgentState, ThreatLevel
from .engine.pipeline import _scenario
from .utils.config import settings

_LOGS = Path(__file__).resolve().parents[2] / "lab" / "logs"
_LABELS = _LOGS / "eval" / "labels.json"

console = Console()


class Label(BaseModel):
    label: str                      # "attack" | "innocent"
    types: list[str] = []           # accepted attack types
    outcome: str | None = None
    note: str


class Result(BaseModel):
    log: str
    suspect: str                    # source IP or local account
    label: Label
    flagged: bool                   # by the rules alone
    decision: str                   # "attack" | "review" | "cleared"
    attack_type: str | None = None
    outcome: str | None = None
    seconds: float = 0
    errors: list[str] = []

    @property
    def correct(self) -> bool:
        """A review is acceptable for an innocent, but an attack should be confirmed."""
        return self.decision == "attack" if self.label.label == "attack" else self.decision != "attack"


def load_labels(split: str) -> dict[str, dict]:
    logs = json.loads(_LABELS.read_text(encoding="utf-8"))
    return {name: log for name, log in logs.items() if log["split"] == split}


def _run_agents(state: AgentState) -> AgentState:
    state = triage_node(state)
    if state.triage_result.threat_level != ThreatLevel.BENIGN:
        state = verifier_node(investigator_node(state))
    return state


def _decide(state: AgentState) -> Result:
    """Run the agents on one event. The caller fills in the label."""
    start = time.time()
    state = _run_agents(state)
    flagged = state.triage_result.threat_level != ThreatLevel.BENIGN
    confirmed = state.verification_result is not None and state.verification_result.status == "confirmed"
    investigation = state.investigation_result
    return Result.model_construct(
        flagged=flagged,
        decision="attack" if confirmed else "review" if flagged else "cleared",
        attack_type=investigation.attack_type if investigation else None,
        outcome=investigation.outcome if investigation else None,
        seconds=time.time() - start,
        errors=state.errors,
    )


def evaluate(split: str, log_type: str | None = None, on_result=lambda result: None) -> list[Result]:
    results = []
    for name, log in load_labels(split).items():
        if "suspects" not in log or (log_type and log["type"] != log_type):
            continue
        parse_lines, group = _scenario(log["type"])
        events = parse_lines((_LOGS / name).read_text(encoding="utf-8").splitlines(), name)
        by_suspect = {e.suspect: e for e in group(events)}
        for suspect, label in log["suspects"].items():
            if suspect in by_suspect:
                partial = _decide(AgentState(event=by_suspect[suspect], log_events=events))
            else:  # nothing suspicious, so no event was created
                partial = Result.model_construct(flagged=False, decision="cleared")
            result = Result(log=name, suspect=suspect, label=Label(**label), **partial.model_dump(exclude_unset=True))
            results.append(result)
            on_result(result)
    return results


def evaluate_incidents(split: str) -> list[dict]:
    """Compare the joined incidents of the logs that contain whole attacks with the expected ones."""
    results = []
    for name, log in load_labels(split).items():
        if "incidents" not in log:
            continue
        parse, group = _scenario(log["type"])
        events = parse((_LOGS / name).read_text(encoding="utf-8").splitlines(), name)
        states = [_run_agents(AgentState(event=e, log_events=events)) for e in group(events)]
        found = {tuple(sorted(i.source_ips)): sorted(i.accounts) for i in find_incidents([s.model_dump() for s in states])}
        for expected in log["incidents"]:
            accounts = found.pop(tuple(sorted(expected["sources"])), None)
            results.append({
                "log": name, "sources": expected["sources"], "note": expected["note"],
                "result": "missed" if accounts is None
                else "correct" if accounts == sorted(expected["accounts"]) else "wrong accounts",
            })
        results += [
            {"log": name, "sources": list(sources), "note": f"accounts: {accounts}", "result": "invented"}
            for sources, accounts in found.items()
        ]
    return results


def summarize(results: list[Result]) -> dict:
    attacks = [r for r in results if r.label.label == "attack"]
    innocents = [r for r in results if r.label.label == "innocent"]
    confirmed = [r for r in attacks if r.decision == "attack"]

    def rate(part: int, whole: int) -> float | None:
        return round(part / whole, 3) if whole else None

    return {
        "attacks": len(attacks),
        "innocents": len(innocents),
        "attack_decisions": dict(Counter(r.decision for r in attacks)),
        "innocent_decisions": dict(Counter(r.decision for r in innocents)),
        "rules_only": {
            "attacks_flagged": sum(r.flagged for r in attacks),
            "innocents_accused": sum(r.flagged for r in innocents),
        },
        "type_accuracy": rate(sum(r.attack_type in r.label.types for r in confirmed), len(confirmed)),
        "outcome_accuracy": rate(sum(r.outcome == r.label.outcome for r in confirmed), len(confirmed)),
        "errors": sum(bool(r.errors) for r in results),
        "median_seconds": sorted(r.seconds for r in results if r.flagged)[sum(r.flagged for r in results) // 2]
        if any(r.flagged for r in results) else 0,
    }


def _print_result(r: Result) -> None:
    mark = "[green]✓[/green]" if r.correct else "[red]✗[/red]"
    details = f"{r.attack_type}/{r.outcome}" if r.decision == "attack" else ""
    console.print(
        f"{mark} {r.suspect:16} {r.label.label:9} → {r.decision:8} {r.seconds:5.1f}s  {details}  [dim]{r.label.note}[/dim]"
        + (f" [red]{r.errors}[/red]" if r.errors else ""),
        highlight=False,
    )


def _print_summary(summary: dict) -> None:
    table = Table(title="Evaluation")
    for column in ("", "Total", "Confirmed as attack", "Human review", "Not flagged"):
        table.add_column(column, justify="left" if not column else "right")
    for name, total, decisions in (
        ("Attacks", summary["attacks"], summary["attack_decisions"]),
        ("Innocent", summary["innocents"], summary["innocent_decisions"]),
    ):
        table.add_row(name, str(total), *(str(decisions.get(d, 0)) for d in ("attack", "review", "cleared")))
    console.print(table)
    rules = summary["rules_only"]
    console.print(
        f"Rules alone would accuse {rules['attacks_flagged']} of {summary['attacks']} attackers "
        f"and {rules['innocents_accused']} of {summary['innocents']} innocents."
    )
    console.print(
        f"Of the confirmed attacks: type correct {summary['type_accuracy']}, outcome correct "
        f"{summary['outcome_accuracy']}. Median time {summary['median_seconds']:.1f}s. "
        f"Cases with errors: {summary['errors']}."
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Measure the agents on labeled logs")
    parser.add_argument("--split", choices=["dev", "test"], default="dev")
    parser.add_argument("--type", help="Only logs of this type, for example sudo; \"chain\" for whole attacks")
    parser.add_argument("--model", help=f"Ollama model (default: {settings.ollama_model})")
    parser.add_argument("--json", type=Path, help="Also write the results to this file")
    args = parser.parse_args()
    if args.model:
        settings.ollama_model = args.model

    results = evaluate(args.split, args.type, _print_result) if args.type != "chain" else []
    summary = summarize(results)
    if results:
        _print_summary(summary)

    incidents = evaluate_incidents(args.split) if args.type in (None, "chain") else []
    for i in incidents:
        mark = "[green]✓[/green]" if i["result"] == "correct" else "[red]✗[/red]"
        console.print(f"{mark} incident {' or '.join(i['sources']):30} {i['result']:15} [dim]{i['note']}[/dim]", highlight=False)
    if incidents:
        summary["incidents"] = dict(Counter(i["result"] for i in incidents))
        console.print(f"Incidents: {summary['incidents']}")
    if args.json:
        args.json.write_text(json.dumps(
            {"split": args.split, "model": settings.ollama_model, "summary": summary,
             "results": [r.model_dump() for r in results], "incidents": incidents},
            indent=2, ensure_ascii=False,
        ), encoding="utf-8")


if __name__ == "__main__":
    main()
