"""Physics-invariant property tests.

Where F1 pins ABSOLUTE substrate values, F2 asserts properties that must hold for
ANY valid run, independent of the exact numbers -- the invariants a real bug would
have to violate. All checks run on the analytic backend + the pure physics helpers,
so this module needs NO SeQUeNCe venv and NO solver: it is always a real counted
check, never skip-green.

Invariants asserted (see the individual checks for the
derivations):

  INV-RANGE   For every published tick on every link, and across a QBER sweep:
              0 <= QBER <= 0.5, key_rate_bps >= 0, 0 <= fidelity <= 1, and the
              secret fraction r(q) in [0, 1] for all q in [0, 0.5].
  INV-NOKEY   No key from nothing: the Shor-Preskill secret fraction is exactly 0
              at/above the ~0.10 abort QBER; an above-threshold link is gated to a
              ZERO key rate (the pool never grows); and the physical PNS model
              collapses BB84's no-decoy secure fraction to 0 at long distance while
              SARG04 / decoy retain it (the zero is real physics, not a blanket clamp).
  INV-PLOB    No rate above the PLOB repeaterless secret-key capacity: the analytic
              per-channel-use secret rate is <= -log2(1 - eta) for every distance
              (eta = 10^(-alpha L / 10)), resting on the exact lemma eta <= -log2(1-eta).
  INV-DET     Determinism (a GENERAL harness, not per-protocol): the same seed
              reproduces an identical run_scenario summary AND an identical
              analytic-provider per-tick trace.
  INV-ENERGY  Power-side conservation sanity: EENS >= 0, 0 <= critical-EENS <= total
              EENS, served >= 0, shed >= 0, control quality in [0, 1], frequency > 0.

DEFERRED (reported, not asserted here):
  * The substrate-measured per-channel-use PLOB check (measured_bps / source_freq_hz
    <= -log2(1-eta)) needs the venv; it is corroborated by F1's captured pins in the
    report (e.g. 10 km: 2527.78 / 1e5 = 0.025 << bound 1.438) and is a natural later
    addition to F1's runs.
  * A true energy-balance identity (served + EENS == demand to the joule) needs a
    demand figure the summary does not expose today; only the cheap sign/ordering
    invariants above are asserted.

Run:  python3 -m quam._selftest_invariants   (needs no external tools)
"""
from __future__ import annotations

import math
from typing import Any, Dict, List, Tuple

from quam.quantum.analytic import (
    QKDLinkParameters,
    secret_fraction_bb84,
)
from quam.quantum import pns


# Reconciliation efficiency used by secret_fraction_bb84 (Shor-Preskill, f_EC=1.16);
# BB84 sifting keeps half the pulses. Both reused, not re-derived.
_BB84_SIFTING = 0.5


def _fmt_check(name: str, ok: bool, detail: str) -> Tuple[str, bool, str]:
    return (name, ok, detail)


# --------------------------------------------------------------------------- #
# INV-RANGE
# --------------------------------------------------------------------------- #
def _check_ranges() -> Tuple[bool, str]:
    from quam.core import ScenarioConfig, SimClock, WorldState
    from quam.core.rng import derive_rng
    from quam.quantum.provider import AnalyticQuantumLinkProvider

    # (a) pure secret-fraction range over a fine QBER sweep.
    bad_r = [q for q in (i / 200.0 for i in range(0, 101))          # q in [0, 0.5]
             if not (0.0 <= secret_fraction_bb84(q) <= 1.0)]
    r_ok = not bad_r

    # (b) published per-tick ranges from the real analytic provider, across a
    # QBER sweep and several distances, over many ticks.
    viol = 0
    n = 0
    for base_qber in (0.0, 0.01, 0.05, 0.1, 0.2, 0.5):
        for dist in (0.0, 10.0, 50.0, 100.0):
            scn = ScenarioConfig(
                name="f2_range", seed=7, horizon_s=25.0, step_s=1.0, n_microgrids=4,
                params={"quantum_base_qber": base_qber,
                        "quantum_link_distance_km": dist},
            )
            prov = AnalyticQuantumLinkProvider()
            prov.setup(scn, derive_rng(scn.seed, prov.name))
            world = WorldState(clock=SimClock(t_s=0.0, step_s=scn.step_s))
            for i in range(25):
                world.clock.t_s = float(i)
                prov.step(world)
                for link in prov.links:
                    q = world.quantum.link_qber[link]
                    rate = world.quantum.link_key_rate_bps[link]
                    fid = world.quantum.link_fidelity[link]
                    n += 1
                    if not (0.0 <= q <= 0.5 and rate >= 0.0 and 0.0 <= fid <= 1.0):
                        viol += 1
    prov_ok = viol == 0
    ok = r_ok and prov_ok
    return ok, (f"secret_fraction in [0,1] over 101 QBER pts: {r_ok} "
                f"(bad={len(bad_r)}); provider ranges over {n} link-ticks: "
                f"{prov_ok} (violations={viol})")


# --------------------------------------------------------------------------- #
# INV-NOKEY  (no key from nothing)
# --------------------------------------------------------------------------- #
def _check_no_key_from_nothing() -> Tuple[bool, str]:
    from quam.core import ScenarioConfig, SimClock, WorldState
    from quam.core.rng import derive_rng
    from quam.quantum.provider import AnalyticQuantumLinkProvider

    # (a) Shor-Preskill secret fraction is exactly 0 at/above the abort QBER.
    above = [0.11, 0.12, 0.15, 0.2, 0.3, 0.5]
    sf_zero = all(secret_fraction_bb84(q) == 0.0 for q in above)
    # ... and strictly positive below it (so the zero is a real threshold crossing,
    # not the function being identically zero).
    sf_pos = all(secret_fraction_bb84(q) > 0.0 for q in (0.0, 0.02, 0.05, 0.08))

    # (b) an above-threshold link is gated to ZERO key rate and the pool never grows.
    scn = ScenarioConfig(
        name="f2_nokey", seed=7, horizon_s=30.0, step_s=1.0, n_microgrids=3,
        params={"quantum_base_qber": 0.5},        # far above the 0.11 abort threshold
    )
    prov = AnalyticQuantumLinkProvider()
    prov.setup(scn, derive_rng(scn.seed, prov.name))
    world = WorldState(clock=SimClock(t_s=0.0, step_s=scn.step_s))
    pools = {link: prov.get_pool(link) for link in prov.links}
    start_level = {link: pools[link].level_bits for link in prov.links}
    max_rate = 0.0
    for i in range(30):
        world.clock.t_s = float(i)
        prov.step(world)
        for link in prov.links:
            max_rate = max(max_rate, world.quantum.link_key_rate_bps[link])
    grew = any(pools[link].level_bits > start_level[link] + 1e-9 for link in prov.links)
    gated = (max_rate == 0.0) and (not grew)

    # (c) physical PNS: BB84 no-decoy collapses to 0 at long distance, while SARG04
    # and decoy retain a positive secure fraction (the zero is physics, not a clamp).
    eta65 = pns.channel_transmittance(65.0)
    bb84_collapsed = pns.pns_key_fraction("bb84", 0.1, eta65, 0.017, decoy=False) == 0.0
    sarg04_retained = pns.pns_key_fraction("sarg04", 0.1, eta65, 0.017, decoy=False) > 0.0
    decoy_restored = pns.pns_key_fraction("bb84", 0.1, eta65, 0.017, decoy=True) > 0.0
    pns_ok = bb84_collapsed and sarg04_retained and decoy_restored

    ok = sf_zero and sf_pos and gated and pns_ok
    return ok, (f"r(q>=0.11)==0: {sf_zero}; r(q<0.10)>0: {sf_pos}; "
                f"above-threshold link key_rate max={max_rate:.3g}, pool grew={grew} "
                f"-> gated: {gated}; PNS@65km bb84_nodecoy=0:{bb84_collapsed} "
                f"sarg04>0:{sarg04_retained} decoy>0:{decoy_restored}")


# --------------------------------------------------------------------------- #
# INV-PLOB  (repeaterless secret-key capacity bound)
# --------------------------------------------------------------------------- #
def _check_plob() -> Tuple[bool, str]:
    from quam.core import ScenarioConfig, SimClock, WorldState
    from quam.core.rng import derive_rng
    from quam.quantum.provider import AnalyticQuantumLinkProvider, _DEFAULT_BASE_REFILL_BPS

    # (a) the exact lemma the bound rests on: for any lossy channel, the physical
    #     transmittance eta cannot exceed the PLOB capacity -log2(1-eta); since a
    #     secret fraction and sifting are each <= 1, no physical rate per channel
    #     use can exceed eta, hence never exceeds PLOB.
    lemma_ok = True
    for i in range(1, 1000):                         # eta in (0, 1)
        eta = i / 1000.0
        if not (eta <= -math.log2(1.0 - eta) + 1e-12):
            lemma_ok = False
            break

    # (b) the analytic model's OWN per-channel-use secret rate (from a real run)
    #     respects PLOB at every distance. The provider publishes
    #     rate = base_refill * eta * r(q); normalising by base_refill (the eta=1,
    #     r=1 "one secret bit per channel use" rate) gives eta*r = secret bits per
    #     channel use, which must sit under -log2(1-eta).
    worst_margin = float("inf")
    rows: List[str] = []
    model_ok = True
    for dist in (1.0, 5.0, 10.0, 25.0, 50.0, 75.0, 100.0):
        eta = QKDLinkParameters(distance_km=dist).channel_transmittance()
        plob = -math.log2(1.0 - eta)
        scn = ScenarioConfig(
            name="f2_plob", seed=7, horizon_s=5.0, step_s=1.0, n_microgrids=2,
            params={"quantum_base_qber": 0.01, "quantum_link_distance_km": dist},
        )
        prov = AnalyticQuantumLinkProvider()
        prov.setup(scn, derive_rng(scn.seed, prov.name))
        world = WorldState(clock=SimClock(t_s=0.0, step_s=scn.step_s))
        link = prov.links[0]
        per_use = 0.0
        for i in range(5):
            world.clock.t_s = float(i)
            prov.step(world)
            per_use = world.quantum.link_key_rate_bps[link] / _DEFAULT_BASE_REFILL_BPS
        if per_use > plob:
            model_ok = False
        worst_margin = min(worst_margin, plob - per_use)
        rows.append(f"{dist:g}km:eta={eta:.3f},rate/ch={per_use:.4f}<=PLOB={plob:.4f}")

    ok = lemma_ok and model_ok
    return ok, (f"lemma eta<=-log2(1-eta) over 999 pts: {lemma_ok}; model per-channel-"
                f"use <= PLOB at all distances: {model_ok} (worst margin={worst_margin:.4f}); "
                + " | ".join(rows))


# --------------------------------------------------------------------------- #
# INV-DET  (general determinism harness)
# --------------------------------------------------------------------------- #
def _assert_deterministic(overrides: Dict[str, Any]) -> Tuple[bool, str]:
    """General harness: run the SAME overrides twice, assert identical summaries."""
    from quam.scenarios.runner import run_scenario

    a = run_scenario(dict(overrides))
    b = run_scenario(dict(overrides))
    keys = ("served_kwh", "eens_kwh", "eens_critical_kwh", "mean_qber",
            "mean_control_quality", "mean_freq_hz")
    scalar_ok = all(a.get(k) == b.get(k) for k in keys)
    comms_ok = (a.get("comms_stats", {}) or {}) == (b.get("comms_stats", {}) or {})
    return scalar_ok and comms_ok, (f"scalars identical: {scalar_ok}; "
                                    f"comms_stats identical: {comms_ok}")


def _check_determinism() -> Tuple[bool, str]:
    from quam.core import ScenarioConfig, SimClock, WorldState
    from quam.core.rng import derive_rng
    from quam.quantum.provider import AnalyticQuantumLinkProvider

    # (a) whole-scenario determinism through the general harness.
    scen_ok, scen_detail = _assert_deterministic(
        {"name": "f2_det", "horizon_s": 120.0, "n_microgrids": 3,
         "coordination": "centralized"})

    # (b) provider per-tick trace determinism (same seed -> identical trace).
    def trace() -> List[Tuple[float, float, float]]:
        scn = ScenarioConfig(name="f2_det_q", seed=7, horizon_s=20.0, step_s=1.0,
                             n_microgrids=3)
        prov = AnalyticQuantumLinkProvider()
        prov.setup(scn, derive_rng(scn.seed, prov.name))
        world = WorldState(clock=SimClock(t_s=0.0, step_s=scn.step_s))
        out = []
        for i in range(20):
            world.clock.t_s = float(i)
            prov.step(world)
            for link in prov.links:
                out.append((world.quantum.link_qber[link],
                            world.quantum.link_key_rate_bps[link],
                            world.quantum.link_fidelity[link]))
        return out

    trace_ok = trace() == trace()
    ok = scen_ok and trace_ok
    return ok, f"scenario: {scen_detail}; provider per-tick trace identical: {trace_ok}"


# --------------------------------------------------------------------------- #
# INV-ENERGY  (power-side conservation sanity)
# --------------------------------------------------------------------------- #
def _check_energy() -> Tuple[bool, str]:
    from quam.scenarios.runner import run_scenario

    eps = 1e-9
    bad: List[str] = []
    for name, ov in (
        ("baseline", {"name": "f2_energy_base"}),
        ("highqber", {"name": "f2_energy_hq", "params": {"quantum_base_qber": 0.08}}),
        ("spoof_none", {"name": "f2_energy_spoof",
                        "params": {"attacks": ["spoof"], "attack_start_s": 100,
                                   "attack_end_s": 500, "defense": "none"}}),
    ):
        s = run_scenario(ov)
        eens = float(s.get("eens_kwh", 0.0))
        crit = float(s.get("eens_critical_kwh", 0.0))
        served = float(s.get("served_kwh", 0.0))
        shed = float(s.get("mean_shed_kw", 0.0))
        cq = float(s.get("mean_control_quality", 0.0))
        freq = float(s.get("mean_freq_hz", 0.0))
        if eens < -eps:
            bad.append(f"{name}:eens<0({eens})")
        if crit < -eps or crit > eens + eps:
            bad.append(f"{name}:crit_out[0,eens]({crit}vs{eens})")
        if served < -eps:
            bad.append(f"{name}:served<0({served})")
        if shed < -eps:
            bad.append(f"{name}:shed<0({shed})")
        if not (0.0 <= cq <= 1.0 + eps):
            bad.append(f"{name}:cq_out[0,1]({cq})")
        if freq <= 0.0:
            bad.append(f"{name}:freq<=0({freq})")
    ok = not bad
    return ok, ("EENS>=0, 0<=critEENS<=EENS, served>=0, shed>=0, cq in [0,1], freq>0 "
                f"across 3 scenarios: {ok}" + ("" if ok else f" violations={bad}"))


def main() -> int:
    checks = [
        ("INV-RANGE  QBER in [0,0.5], rate>=0, fidelity in [0,1], secret fraction in [0,1]",
         _check_ranges),
        ("INV-NOKEY  no key from nothing (r=0 above threshold; abort gates rate to 0; PNS collapse)",
         _check_no_key_from_nothing),
        ("INV-PLOB   secret rate <= -log2(1-eta) per channel use (repeaterless bound)",
         _check_plob),
        ("INV-DET    same seed -> identical result (general harness + provider trace)",
         _check_determinism),
        ("INV-ENERGY EENS>=0, critEENS<=EENS, served>=0, cq in [0,1], freq>0",
         _check_energy),
    ]
    ok = True
    for name, fn in checks:
        try:
            passed, detail = fn()
        except Exception as exc:  # pragma: no cover
            passed, detail = False, f"exception: {exc!r}"
        ok = ok and passed
        print(f"  [{'PASS' if passed else 'FAIL'}] {name}  ({detail})")
    print("PHYSICS INVARIANTS (F2) SELFTEST OK" if ok
          else "PHYSICS INVARIANTS (F2) SELFTEST FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
