"""Behavioral checks for hybrid."""
import random
import pytest
from quam.hybrid.types import Level, Mode, REQUIRED
from quam.hybrid.modes import LinkState, ModeSealer, QSDCChannel, resolve, gf128_mul
from quam.hybrid.policy import make_scenario, RuleTablePolicy, UniformPolicy, clamp_required


def test_stronger_levels_narrow_modes():
    for low, high in zip(Level, list(Level)[1:]):
        assert REQUIRED[high] < REQUIRED[low]


def test_plaintext_public_only():
    assert Mode.M0 in REQUIRED[Level.L0]
    assert all(Mode.M0 not in REQUIRED[l] for l in (Level.L1, Level.L2, Level.L3))


def test_highest_level_its():
    assert REQUIRED[Level.L3] == {Mode.M4, Mode.M5}


def test_policy_outputs_in_range():
    for seed in range(12):
        s = make_scenario(seed)
        modes = RuleTablePolicy().assign(s.features)
        assert len(modes) == len(s.features)
        assert all(m in REQUIRED[f.predicted_level] for m, f in zip(modes, s.features))


def test_policy_clamp():
    for seed in range(8):
        f = make_scenario(seed).features
        modes = clamp_required([Mode.M0]*len(f), f)
        assert all(m in REQUIRED[x.predicted_level] for m, x in zip(modes, f))


def test_uniform_policy():
    f = make_scenario(3).features
    assert UniformPolicy(Mode.M2).assign(f) == [Mode.M2]*len(f)


def test_qsdc_distance_cutoff():
    assert QSDCChannel(saturation='flat').rate(101) == 0


def test_qsdc_anchor():
    assert QSDCChannel(saturation='flat').rate(30) == 22400


def test_field_distributivity():
    r = random.Random(5)
    for _ in range(8):
        a,b,c = [r.getrandbits(128) for _ in range(3)]
        assert gf128_mul(a,b^c) == gf128_mul(a,b)^gf128_mul(a,c)


def test_otp_roundtrip_conservation():
    s = LinkState.analytic(pool_bits=10000)
    resolve([b'abc'], [Level.L3], [Mode.M4], s, 'H')
    a = ModeSealer(s)
    z = a.seal(Mode.M4, b'abc', b'aad')
    assert a.open(Mode.M4, z, b'aad') == b'abc'
    s.assert_consumed()
    # 3-byte pad (24) + tag mask (128) + one-time hash key setup (128)
    expected_debit = 24 + 128 + 128
    assert expected_debit > 0
    assert s.pool.total_consumed_bits == expected_debit
    assert s.pool.level_bits == 10000 - expected_debit
    assert s.pool.level_bits + s.pool.total_consumed_bits == s.pool.initial_level_bits


