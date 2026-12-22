"""Fast unit tests for the public API — no full-chain runs, so these stay sub-second.

The behavioural equivalence checks (facade == run_scenario, catalog builders really
arm their providers) live in ``quam._selftest_api``, which the regression gate runs.
"""
from __future__ import annotations

from pathlib import Path
import subprocess
import sys

import pytest

import quam
from quam.api import Scenario, ValidationError
from quam.catalog import ComponentSpec, Option
from quam.registry import reset


@pytest.fixture(autouse=True)
def _clean_registry():
    reset()
    yield
    reset()


def test_import_is_lazy_and_versioned():
    assert quam.__version__
    assert "Scenario" in dir(quam)


def test_scenario_is_immutable():
    base = Scenario(name="a")
    derived = base.with_defense("qds")
    assert base.params == {}
    assert derived.params == {"command_signing": "qds"}


def test_roundtrip_is_exact():
    overrides = {"name": "x", "horizon_s": 60.0,
                 "params": {"comms_backend": "ns3", "qkd_protocol": "e91"}}
    assert Scenario.from_dict(overrides).to_dict() == overrides


def test_unknown_top_level_field_is_rejected():
    with pytest.raises(TypeError, match="unexpected field"):
        Scenario(power_backend="solver")  # a param, not a scenario field


def test_unknown_option_is_rejected():
    with pytest.raises(TypeError, match="unknown option"):
        Scenario().with_attack("industroyer", moode="iec104")


def test_unknown_component_is_rejected():
    with pytest.raises(KeyError, match="unknown attack"):
        Scenario().with_attack("no_such_attack")


def test_empty_block_would_be_inert_so_builders_write_the_enable_key():
    assert Scenario().with_attack("triton").params == {"triton": {"enabled": True}}
    # SIS is presence-gated and spells its provider gate differently
    assert Scenario().with_defense("sis").params == {"sis": {"enabled_provider": True}}


def test_validator_blocks_silently_inert_components():
    with pytest.raises(ValidationError, match="power_backend"):
        Scenario().with_attack("fdi").run()


def test_validator_distinguishes_hard_and_soft_requirements():
    levels = {i.level for i in Scenario().with_attack("industroyer").validate()}
    assert levels == {"warning"}          # runs, lower fidelity
    levels = {i.level for i in Scenario().with_attack("fdi").validate()}
    assert levels == {"error"}            # would not run at all


def test_conflicting_attacks_are_rejected():
    scenario = Scenario().with_power("solver").with_attack("fdi").with_attack("gps_spoof")
    assert any("cannot be armed together" in i.message for i in scenario.validate())


def test_custom_component_registration():
    quam.register_attack(ComponentSpec(
        name="t_attack", kind="attack", params_key="t_attack", summary="test",
        options=(Option("rate", 1.0, "rate"),)))
    assert Scenario().with_attack("t_attack", rate=3).params == {
        "t_attack": {"enabled": True, "rate": 3}}


def test_builtins_cannot_be_shadowed_silently():
    with pytest.raises(ValueError, match="built-in"):
        quam.register_attack(ComponentSpec(name="fdi", kind="attack", params_key="fdi",
                                           summary="shadow"))


def test_chain_slots_match_the_chain():
    from quam.scenarios.runner import CHAIN_SLOTS, build_providers

    assert len(CHAIN_SLOTS) == len(build_providers())


@pytest.mark.parametrize("command", [["info"], ["list", "attacks"]])
def test_module_entry_point(command):
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run(
        [sys.executable, "-m", "quam", *command], cwd=root, capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr


