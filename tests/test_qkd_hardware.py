"""QKD hardware knob: resolution order, ideal path unchanged, detector efficiency in the rate."""
from __future__ import annotations

import pytest

from quam.quantum.analytic import (HARDWARE_PRESETS, QKD_HARDWARE_ENV, QKDLinkParameters,
                                   resolve_hardware)


def test_resolution_order(monkeypatch):
    monkeypatch.delenv(QKD_HARDWARE_ENV, raising=False)
    assert resolve_hardware().name == "realistic"                 # default
    monkeypatch.setenv(QKD_HARDWARE_ENV, "ideal")
    assert resolve_hardware().name == "ideal"                     # env
    assert resolve_hardware("realistic").name == "realistic"      # parameter beats env
    with pytest.raises(ValueError):
        resolve_hardware("nonsense")


def test_gys_values_and_overrides(monkeypatch):
    monkeypatch.delenv(QKD_HARDWARE_ENV, raising=False)
    hw = resolve_hardware("realistic")
    assert (hw.detector_efficiency, hw.dark_count_yield, hw.e_detector, hw.fiber_loss_db_per_km) == \
        (0.045, 1.7e-6, 0.033, 0.21)
    assert resolve_hardware("realistic", {"quantum_dark_count_yield": 1e-5}).dark_count_yield == 1e-5


def test_ideal_is_legacy():
    lp = QKDLinkParameters.from_hardware(HARDWARE_PRESETS["ideal"], 37.0)
    assert lp == QKDLinkParameters(distance_km=37.0)
    assert lp.distance_factor() == lp.channel_transmittance()
    assert lp.effective_qber(0.02) == 0.02


def test_detector_efficiency_enters_through_dark_counts_not_raw_rate():
    # base_refill_bps is a delivered rate (already contains eta_Bob): no second factor.
    r = QKDLinkParameters.from_hardware(HARDWARE_PRESETS["realistic"], 37.0)
    assert r.distance_factor() == r.channel_transmittance()
    # eta_Bob enters via Y0 / (eta_Bob T): a better detector lowers the effective QBER.
    import dataclasses
    hi = dataclasses.replace(r, detector_efficiency=0.45)
    assert hi.effective_qber(0.033) < r.effective_qber(0.033)
    far = QKDLinkParameters.from_hardware(HARDWARE_PRESETS["realistic"], 140.0)
    assert far.effective_qber(0.033) > r.effective_qber(0.033) > 0.033 * 0.99


def test_provider_ideal_vs_realistic():
    import random
    from types import SimpleNamespace
    from quam.quantum.provider import AnalyticQuantumLinkProvider

    def rate(hw):
        sc = SimpleNamespace(n_microgrids=3, params={"quantum_hardware": hw})
        p = AnalyticQuantumLinkProvider()
        p.setup(sc, random.Random(1))
        return p
    ri, rr = rate("ideal"), rate("realistic")
    assert ri.hardware.name == "ideal" and rr.hardware.name == "realistic"
    link = ri.links[0]
    a, b = rr.pools[link].distance_adjusted_refill_rate(), ri.pools[link].distance_adjusted_refill_rate()
    assert 0.9 < a / b <= 1.0          # delivered-rate reading: only alpha 0.21 vs 0.2 differs


def test_effective_qber_inversion_round_trip():
    # quantum_channel.py inverts the effective QBER so Y0 is counted once in the PNS path.
    r = QKDLinkParameters.from_hardware(HARDWARE_PRESETS["realistic"], 60.0)
    eta, y0 = r.total_efficiency(), r.background_yield_y0
    e_eff = r.effective_qber(0.033)
    assert (e_eff * (y0 + eta) - 0.5 * y0) / eta == pytest.approx(0.033)
