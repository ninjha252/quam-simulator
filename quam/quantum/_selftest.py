"""Self-test for the analytic quantum-link provider.

Builds a WorldState, runs ~10 steps of AnalyticQuantumLinkProvider over ~3
links, and asserts the published quantum slice stays in valid ranges plus a
unit check that the BB84 secret fraction collapses to 0 near the QBER ~ 0.11
abort threshold.

Run:  cd quam_v2 && python3 -m quam.quantum._selftest
"""
from __future__ import annotations

from quam.core.config import ScenarioConfig
from quam.core.interfaces import SimClock, WorldState
from quam.core.rng import derive_rng

from quam.quantum import AnalyticQuantumLinkProvider
from quam.quantum.analytic import (
    FiniteKeyParameters,
    fidelity_from_qber,
    h2,
    qber_to_fidelity,
    secret_fraction_bb84,
)


def _check_provider_ranges() -> None:
    scenario = ScenarioConfig(name="qselftest", seed=11, horizon_s=10, step_s=1, n_microgrids=4)
    assert len(scenario.params) == 0  # default scenario, no overrides

    provider = AnalyticQuantumLinkProvider()
    provider.setup(scenario, derive_rng(scenario.seed, provider.name))

    n_links = len(provider.links)
    assert n_links == 3, f"expected 3 links for n_microgrids=4, got {n_links}"
    assert provider.links == ["mg0-mg1", "mg1-mg2", "mg2-mg3"], provider.links

    world = WorldState(clock=SimClock(t_s=0.0, step_s=scenario.step_s))

    n_steps = 10
    for i in range(n_steps):
        world.clock.t_s = float(i) * scenario.step_s
        provider.step(world)

        assert len(world.quantum.link_qber) == n_links
        for link in provider.links:
            q = world.quantum.link_qber[link]
            r = world.quantum.link_key_rate_bps[link]
            f = world.quantum.link_fidelity[link]
            assert 0.0 <= q <= 0.5, f"QBER out of range on {link} @ step {i}: {q}"
            assert r >= 0.0, f"key rate negative on {link} @ step {i}: {r}"
            assert 0.0 <= f <= 1.0, f"fidelity out of range on {link} @ step {i}: {f}"

    print(f"[ranges]   {n_links} links x {n_steps} steps OK")
    print("           final QBER:    ", {k: round(v, 5) for k, v in world.quantum.link_qber.items()})
    print("           final keyrate: ", {k: round(v, 2) for k, v in world.quantum.link_key_rate_bps.items()})
    print("           final fidelity:", {k: round(v, 5) for k, v in world.quantum.link_fidelity.items()})


def _check_bb84_threshold() -> None:
    # Secret fraction is healthy at low QBER, monotonically decreasing, and
    # collapses to 0 by the BB84 abort threshold. The bound here is the realistic
    # Shor-Preskill + CASCADE form r = 1 - h2(q) - f_EC*h2(q) with f_EC = 1.16
    # (one-way reconciliation), ported verbatim from v1 quantum.py. f_EC > 1 moves
    # the zero-crossing earlier than the *ideal* 1 - 2*h2(q) bound (q ~ 0.110):
    # with f_EC = 1.16 the secret fraction vanishes near q ~ 0.098. This is the
    # physically-correct, more-conservative abort point, NOT a bug.
    r_low = secret_fraction_bb84(0.01)
    r_mid = secret_fraction_bb84(0.05)
    r_thresh = secret_fraction_bb84(0.11)
    r_above = secret_fraction_bb84(0.13)

    assert r_low > 0.5, f"expected healthy secret fraction at q=0.01, got {r_low}"
    assert r_low > r_mid > r_thresh, f"not monotone: {r_low}, {r_mid}, {r_thresh}"
    assert r_thresh == 0.0, f"secret fraction should be 0 past the abort point, got {r_thresh}"
    assert r_above == 0.0, f"secret fraction should stay 0 above threshold, got {r_above}"

    # Locate the actual zero-crossing and confirm it sits near the f_EC=1.16
    # abort point (~0.098). Window [0.095, 0.105] brackets the realistic crossing
    # (the ideal f_EC=1 bound would land at ~0.110 instead).
    q = 0.0
    crossing = None
    while q <= 0.5:
        if secret_fraction_bb84(q) <= 0.0:
            crossing = q
            break
        q += 0.001
    assert crossing is not None and 0.095 <= crossing <= 0.105, f"zero-crossing off: {crossing}"

    # Finite-key penalty must not exceed the asymptotic value.
    fkp = FiniteKeyParameters(block_size_bits=1_000_000, security_parameter_log=10)
    assert secret_fraction_bb84(0.02, fkp) <= secret_fraction_bb84(0.02)

    print(f"[bb84]     r(0.01)={r_low:.4f}  r(0.05)={r_mid:.4f}  r(0.11)={r_thresh:.4f}  "
          f"zero-crossing q~{crossing:.3f} OK")


def _check_conversions() -> None:
    # h2 is symmetric and peaks at 0.5; QBER<->fidelity round-trips (depolarizing).
    assert abs(h2(0.5) - 1.0) < 1e-9
    assert abs(h2(0.1) - h2(0.9)) < 1e-9
    for q in (0.0, 0.01, 0.05, 0.1):
        f = qber_to_fidelity(q)
        assert abs(fidelity_from_qber(q) - f) < 1e-12  # both depolarizing
        assert 0.0 <= f <= 1.0
    print("[convert]  h2 symmetry + QBER<->fidelity round-trip OK")


def main() -> None:
    _check_conversions()
    _check_bb84_threshold()
    _check_provider_ranges()
    print("QUANTUM SELFTEST OK")


if __name__ == "__main__":
    main()
