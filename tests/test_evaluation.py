"""Consistency of the labeled data, and the scoring. Does not run a model."""

import json

import pytest

from src.agentic_soc import evaluation
from src.agentic_soc.engine.models import InvestigationResult, VerificationResult
from src.agentic_soc.engine.pipeline import _scenario
from src.agentic_soc.evaluation import Label, Result

LABELS = json.loads(evaluation._LABELS.read_text(encoding="utf-8"))


SUSPECT_LOGS = [name for name, log in LABELS.items() if "suspects" in log]


@pytest.mark.parametrize("name", SUSPECT_LOGS)
def test_labels_match_the_log(name):
    log = LABELS[name]
    parse_lines, _ = _scenario(log["type"])
    events = parse_lines((evaluation._LOGS / name).read_text(encoding="utf-8").splitlines(), name)
    assert {e.source_ip or e.username for e in events if e.source_ip or e.username} == set(log["suspects"])
    for label in map(Label.model_validate, log["suspects"].values()):
        assert label.label in ("attack", "innocent")
        assert bool(label.types) == bool(label.outcome) == (label.label == "attack")


def result(label, decision, flagged=True, **fields):
    kind = {"types": ["xss"], "outcome": "failed"} if label == "attack" else {}
    return Result(log="x", suspect="192.0.2.1", label=Label(label=label, note="", **kind),
                  decision=decision, flagged=flagged, **fields)


def test_summary():
    summary = evaluation.summarize([
        result("attack", "attack", attack_type="xss", outcome="failed", seconds=3),
        result("attack", "attack", attack_type="sql_injection", outcome="failed", seconds=5),
        result("attack", "review", seconds=4, errors=["Verifier: down"]),
        result("attack", "cleared", flagged=False),
        result("innocent", "review", seconds=4),
        result("innocent", "cleared", flagged=False),
    ])
    assert summary["attack_decisions"] == {"attack": 2, "review": 1, "cleared": 1}
    assert summary["innocent_decisions"] == {"review": 1, "cleared": 1}
    assert summary["rules_only"] == {"attacks_flagged": 3, "innocents_accused": 1}
    assert (summary["type_accuracy"], summary["outcome_accuracy"]) == (0.5, 1.0)
    assert (summary["errors"], summary["median_seconds"]) == (1, 4)


@pytest.mark.parametrize(
    "label, decision, correct",
    [("attack", "attack", True), ("attack", "review", False), ("attack", "cleared", False),
     ("innocent", "attack", False), ("innocent", "review", True), ("innocent", "cleared", True)],
)
def test_correct(label, decision, correct):
    assert result(label, decision).correct is correct


def test_evaluate_covers_every_labeled_address(monkeypatch):
    """With agents that confirm everything, only what the rules let through is not an attack."""
    def investigate(state):
        state.investigation_result = InvestigationResult(
            verdict="attack", attack_type="xss", outcome="failed", summary="", evidence=[])
        return state

    def confirm(state):
        state.verification_result = VerificationResult(status="confirmed", reason="", reason_en="")
        return state

    monkeypatch.setattr(evaluation, "investigator_node", investigate)
    monkeypatch.setattr(evaluation, "verifier_node", confirm)
    results = evaluation.evaluate("dev")
    assert len(results) == sum(len(LABELS[n]["suspects"]) for n in SUSPECT_LOGS if LABELS[n]["split"] == "dev")
    assert all((r.decision == "attack") == r.flagged for r in results)
