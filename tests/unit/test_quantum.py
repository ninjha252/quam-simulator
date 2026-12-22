"""Focused behavioral checks for quantum."""
import random
import pytest
from quam.quantum.analytic import (h2, secret_fraction_bb84, QKDLinkParameters,
    FiniteKeyParameters, fidelity_to_qber, qber_to_fidelity, QuantumLinkHealth,
    QKDKeyPool, get_finite_key_params, resolve_noise_model, NoiseModel)


def test_entropy_midpoint():
    assert h2(.5) == 1


def test_entropy_symmetry():
    for q in (.01, .1, .2, .4):
        assert h2(q) == pytest.approx(h2(1-q))


def test_secret_fraction_zero_above_threshold():
    assert secret_fraction_bb84(.11) == 0


def test_secret_fraction_positive_below_threshold():
    assert secret_fraction_bb84(.01) > .8


def test_secret_fraction_decreases():
    rates = [secret_fraction_bb84(q) for q in (0, .01, .03, .06, .1)]
    assert all(a > b for a, b in zip(rates, rates[1:]))


def test_distance_reduces_rate():
    rates = [QKDLinkParameters(distance_km=d).distance_factor() for d in (0, 10, 50, 100)]
    assert all(a > b for a, b in zip(rates, rates[1:]))


def test_fiber_loss_reference():
    assert QKDLinkParameters(distance_km=50).channel_transmittance() == pytest.approx(.1)


def test_detector_efficiency():
    p = QKDLinkParameters(detector_efficiency=.2)
    assert p.total_efficiency() == pytest.approx(.2 * p.channel_transmittance())


def test_finite_key_penalty():
    assert secret_fraction_bb84(.01, FiniteKeyParameters()) < secret_fraction_bb84(.01)


def test_larger_blocks_improve_rate():
    assert FiniteKeyParameters(block_size_bits=1000000).finite_key_factor() < FiniteKeyParameters(block_size_bits=100000000).finite_key_factor()


def test_disabled_penalty():
    assert FiniteKeyParameters(enabled=False).finite_key_factor() == 1


def test_finite_presets_isolated():
    a = get_finite_key_params('large_block')
    a.block_size_bits = 1
    assert get_finite_key_params('large_block').block_size_bits == 100000000


def test_fidelity_round_trip():
    for q in (0, .01, .1, .5):
        assert fidelity_to_qber(qber_to_fidelity(q)) == pytest.approx(q)


def test_noise_fallback():
    assert resolve_noise_model('missing') == NoiseModel.DEPOLARIZING


def test_health_repeatability():
    for seed in range(5):
        a = QuantumLinkHealth(rng=random.Random(seed))
        b = QuantumLinkHealth(rng=random.Random(seed))
        assert [a.qber_at(t) for t in range(5)] == [b.qber_at(t) for t in range(5)]


def test_health_same_time_cached():
    a = QuantumLinkHealth(rng=random.Random(2))
    assert a.qber_at(1) == a.qber_at(1)


def test_abort_threshold():
    a = QuantumLinkHealth(baseline_qber=.2, noise_std=0)
    a.qber_at(0)
    assert a.abort_active()


def test_pool_consume():
    p = QKDKeyPool(1000, 100, init_fill_ratio=1)
    assert p.consume(100) and p.level_bits == 900


def test_pool_insufficient_atomic():
    p = QKDKeyPool(1000, 100, init_fill_ratio=0)
    assert not p.consume(1) and p.level_bits == 0


def test_pool_fill_clamped():
    assert QKDKeyPool(1000, 100, init_fill_ratio=2).level_bits == 1000


