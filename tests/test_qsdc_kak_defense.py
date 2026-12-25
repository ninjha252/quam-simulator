"""``with_defense("qsdc_kak")`` must send the priority action over Kak's three-stage protocol."""

import pytest

import quam
from quam.scenarios.runner import PriorityActionTransportProvider


@pytest.fixture
def transports(monkeypatch):
    """Transport results published during a run (they are not part of ``Result``)."""
    captured = []
    step = PriorityActionTransportProvider.step

    def spy(self, world):
        step(self, world)
        result = world.extra.get("priority_action_transport_result")
        if result is not None and not captured:
            captured.append(result)

    monkeypatch.setattr(PriorityActionTransportProvider, "step", spy)
    return captured


def _scenario():
    # Seed 7 keeps the link error rate low enough for the keyless path; a noisier link
    # falls back to the classical one.
    return quam.Scenario(seed=7, horizon_s=20)


def test_defense_uses_the_kak_transport(transports):
    _scenario().with_defense("qsdc_kak", at_s=10).run()
    assert [t["protocol_used"] for t in transports] == ["kak_three_stage"]


def test_priority_action_without_the_defense_stays_classical(transports):
    _scenario().with_params(legit_priority_action_at_s=10).run()
    assert [t["protocol_used"] for t in transports] == ["classical"]


def test_defense_is_detected():
    assert "qsdc_kak" in _scenario().with_defense("qsdc_kak", at_s=10).armed()
    assert "qsdc_kak" not in _scenario().armed()
