"""Behavioral checks for power."""
import pytest
from quam.power.authority_model import authority_reach
from quam.power.energy import EnergyBalance, EnergyParams

def balance(**kw):
    return EnergyBalance(EnergyParams(base_load_kw=100, ai_load_kw=0,
        critical_load_kw=40, battery_capacity_kwh=0, import_cap_kw=0, **kw))

def step(b, gen=0):
    return b.step(t_s=0, dt_s=1, dispatchable_kw=gen, control_quality=1)


def test_centralized_authority():
    assert authority_reach('centralized', 0, .67) == 1


def test_decentralized_authority():
    assert authority_reach('decentralized', 1, .67) == 0


def test_quorum_boundary():
    assert authority_reach('consensus', .67, .67) == 1


def test_below_quorum():
    assert authority_reach('consensus', .66, .67) == 0


def test_no_supply_unserved():
    r = step(balance())
    assert r.served_kw == 0 and r.unserved_kw == 100


def test_adequate_generation():
    r = step(balance(), 100)
    assert r.served_kw == 100 and r.unserved_kw == 0


def test_critical_first():
    r = step(balance(), 50)
    assert r.unserved_critical_kw == 0 and r.unserved_noncritical_kw == 50


def test_energy_partition():
    for gen in (0, 25, 50, 100):
        r = step(balance(), gen)
        assert r.served_kw + r.unserved_kw == r.total_load_kw


def test_excess_generation_no_negative_deficit():
    assert step(balance(), 200).unserved_kw == 0


def test_battery_disabled():
    r = step(balance())
    assert r.battery_discharge_kw == r.battery_charge_kw == 0


