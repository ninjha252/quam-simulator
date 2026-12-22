"""Pin the SeQUeNCe substrate's ABSOLUTE QBER and
secret-key-rate values, with tolerance, so an absolute-value parameter regression
in the physical substrate SURFACES in the gate.

WHY THIS EXISTS (the motivating failure). A real SeQUeNCe detector-parameter bug
-- ``dark_count`` 0 instead of 10, detector ``efficiency`` 0.9 instead of 0.8
(worker.py's ``_apply_detector_params``, the SeQUeNCe stock defaults leaking back
in) -- went UNDETECTED for months and passed the whole gate, because every
pre-F1 quantum check asserted only RELATIVE behaviour (QBER goes UP under attack,
key rate goes DOWN with distance, same-seed determinism) and never pinned an
ABSOLUTE substrate value. This module closes exactly that gap: it runs the live
substrate at fixed seed/params through the PRODUCTION provider path
(``SequenceQuantumLinkProvider``, which applies the very detector params the bug
corrupted) and asserts the measured absolute QBER and key rate land within a
stated tolerance of reference values captured from the committed code.

That the tolerances genuinely catch that bug is not asserted, it is MEASURED (see
the correct-vs-buggy numbers were measured: the
efficiency half of the bug shifts the KEY RATE by +12..+14% at every distance
(caught by the rate pins), and the dark-count half shifts the QBER by -27..-32% at
25/50 km (caught by the QBER pins). The full historical bug (both) is caught at
every distance by the ensemble -- redundantly, since it moves rate +9..+14% AND
QBER -14..-38%.

Skip-green (counted pass, returns 0) if the dedicated SeQUeNCe venv is absent: the
live substrate has no analytic-backend equivalent for an ABSOLUTE-value pin (the
analytic curve is a different model), so there is nothing meaningful to assert
without it -- the same convention as ``_selftest_pm_protocols`` / ``_selftest_qcka_n4``.

Run:  python3 -m quam.quantum._selftest_pins   (needs no external tools)
"""
from __future__ import annotations

import os
import statistics
from typing import Dict, List, Optional, Tuple

from quam.quantum import sequence_provider as _sp


# ===========================================================================
# PINNED REFERENCE VALUES  --  THE ONE BLOCK TO RE-PIN
# ===========================================================================
# Provenance: captured from the committed code on 2026-09-17 by driving the
# PRODUCTION path ``SequenceQuantumLinkProvider.setup()/step()`` as a single-link
# BB84 chain (n_microgrids=2 -> one link ``mg0-mg1``), seed 7, over 30 ticks, at
# the provider's own committed defaults (source 100 kHz, mean photon number 0.1,
# fibre 0.2 dB/km, polarization fidelity 0.97, detector efficiency 0.8,
# dark_count 10). Each distance is a SEPARATE single-link run so a pin is not
# sensitive to the shared-legacy-RNG cross-link coupling BB84 has (the caveat
# documented). The reference is the mean
# over the "warm" ticks (a completed key block that tick, i.e. published rate > 0);
# for these three distances every one of the 30 ticks is warm. Same-seed runs are
# bit-identical (verified run1 == run2 at every distance), so these means are
# deterministic; the tolerances below exist to catch a PARAMETER regression, not
# run-to-run noise (there is none at a fixed seed).
#
# !!! E2 WILL REQUIRE RE-PINNING THE QBER COLUMN !!!
# The finite-key change (QBER oracle -> finite-key estimate) changes what QBER
# each link reports. When E2 lands, re-run this module's capture (a standalone run
# prints the freshly measured mean), and replace the ``qber`` entries below (the
# ``rate`` entries and the tolerances should not need to change unless E2 also
# changes the rate accounting). Keep this block the single source of truth.
#
# distance_km : (qber_mean, key_rate_bps_mean)
_PINS: Dict[float, Tuple[float, float]] = {      # preset ideal (efficiency 0.8, dark count 10 Hz): unchanged
    10.0: (0.016667, 2527.78),
    25.0: (0.019401, 1268.52),
    50.0: (0.024219, 415.48),
}
# preset realistic (GYS row), seed 7, 30 ticks, measured 2026-11-24 in the validation worktree
# (warm ticks 29/27/19). Provenance: python3.11 -m quam.quantum._selftest_pins with
# QUAM_QKD_HARDWARE=realistic. The 50 km rate rests on 19 warm ticks of a 22 bit/s link.
_PINS_REALISTIC: Dict[float, Tuple[float, float]] = {
    10.0: (0.023572, 142.53),
    25.0: (0.022425, 68.11),
    50.0: (0.021998, 22.10),
}

# Tolerances (relative). Justification (see the report for the correct-vs-buggy
# measurements that set these):
#   * RATE +-8%: the detector-efficiency regression raises the rate +12..+14% at
#     every distance and the full bug raises it +9..+14%; an 8% band contains the
#     deterministic reference trivially yet excludes every one of those shifts.
#   * QBER +-20%: the dark-count regression drops the QBER -27..-32% at 25/50 km
#     (caught here) and the full bug drops it -38% at 50 km; 20% contains the
#     reference and excludes those, while being loose enough that the per-block
#     QBER's discreteness could never flake it. The QBER pin is NOT relied on to
#     catch the efficiency-only regression (that is the rate pin's job) -- the two
#     pins together give redundant coverage of both halves of the bug.
_QBER_REL_TOL = 0.20
_RATE_REL_TOL = 0.08

# Capture parameters (must match the provenance above if you re-pin).
_SEED = 7
_N_TICKS = 30


def _venv_available() -> bool:
    return os.path.exists(_sp._venv_python_path())


def _measure_link(distance_km: float, seed: int = _SEED,
                  n_ticks: int = _N_TICKS, hardware: str = "ideal") -> Optional[Tuple[float, float, int]]:
    """Drive a single-link BB84 substrate run through the production provider.

    Returns ``(mean_qber, mean_rate_bps, n_warm)`` averaged over the ticks that
    produced a completed key block (published rate > 0), or ``None`` if the
    provider fell back to the analytic backend (venv unusable).
    """
    from quam.core import ScenarioConfig, SimClock, WorldState
    from quam.core.rng import derive_rng

    scn = ScenarioConfig(
        name="f1_pin", seed=seed, horizon_s=float(n_ticks), step_s=1.0,
        n_microgrids=2,
        params={"quantum_backend": "sequence", "quantum_hardware": hardware,
                "quantum_link_distance_km": float(distance_km)},
    )
    prov = _sp.SequenceQuantumLinkProvider()
    prov.setup(scn, derive_rng(scn.seed, prov.name))
    if prov.backend != "sequence":
        prov.teardown()
        return None
    link = prov.links[0]
    warm_q: List[float] = []
    warm_r: List[float] = []
    world = WorldState(clock=SimClock(t_s=0.0, step_s=scn.step_s))
    try:
        for i in range(n_ticks):
            world.clock.t_s = float(i)
            prov.step(world)
            r = float(world.quantum.link_key_rate_bps[link])
            if r > 0.0:
                warm_q.append(float(world.quantum.link_qber[link]))
                warm_r.append(r)
    finally:
        prov.teardown()          # reap the worker subprocess (per-run)
    if not warm_r:
        return None
    return statistics.mean(warm_q), statistics.mean(warm_r), len(warm_r)


def main() -> int:
    if not _venv_available():
        print("sequence_worker venv not found -- skip-green (an ABSOLUTE-value "
              "substrate pin has no analytic-backend equivalent; F1 cannot "
              "exercise anything meaningful without the real SeQUeNCe substrate)")
        return 0

    ok = True
    for hw_name, pins in (("ideal", _PINS), ("realistic", _PINS_REALISTIC)):
        for distance_km in sorted(pins):
            qber_pin, rate_pin = pins[distance_km]
            measured = _measure_link(distance_km, hardware=hw_name)
            if measured is None:
                print(f"[FAIL] {hw_name} {distance_km:g} km: provider fell back to analytic / no "
                      f"warm ticks -- cannot pin the substrate")
                ok = False
                continue
            mq, mr, nwarm = measured
            q_tol = _QBER_REL_TOL * qber_pin
            r_tol = _RATE_REL_TOL * rate_pin
            q_ok = abs(mq - qber_pin) <= q_tol
            r_ok = abs(mr - rate_pin) <= r_tol
            ok = ok and q_ok and r_ok
            print(
                f"[{'PASS' if q_ok and r_ok else 'FAIL'}] {hw_name} {distance_km:g} km "
                f"(n_warm={nwarm}): "
                f"QBER {mq:.6f} vs pin {qber_pin:.6f} (+-{q_tol:.6f}) {'OK' if q_ok else 'OUT'}; "
                f"rate {mr:.2f} vs pin {rate_pin:.2f} (+-{r_tol:.2f}) bps {'OK' if r_ok else 'OUT'}"
            )

    print("SEQUENCE ABSOLUTE-VALUE PINS (F1) SELFTEST OK" if ok
          else "SEQUENCE ABSOLUTE-VALUE PINS (F1) SELFTEST FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
