"""Pure math for QCSN (networked QSTT clock-sync).

Design:
QCSN is PURE multi-link orchestration on the already-real analytic timing
observable single-link QSTT already models — no new quantum substrate.
Reuses ``qstt_math.breakeven_dt_s``/``spoof_detected`` (the closed
primitive) by import; the two new helpers here are the exact inverse of the
attacker's Δt→Δφ map and the per-bus SUBTRACTIVE reconstruction the design's
finding 5 requires (never a whole-vector pop at N>1 buses — that would be
physically dishonest for buses the operator cannot observe).

Physics/security framing (CITED, verbatim-checked):
two-way/pairwise photon-timing correlation
gives a picosecond, hard-to-forge Δt observable and its security value is
anti-spoof source authentication — Pelet, Sauder, Tanzilli, Alibart, Martin,
"Entanglement-based clock syntonization for quantum key distribution
networks: Demonstration over a 50 km-long link," Appl. Phys. Lett. 126,
174003 (2025), DOI 10.1063/5.0256758 = arXiv:2501.16796 ("requires less
hardware than a typical synchronization protocol" — the coverage-scarcity
premise); Alqedra et al., "Entanglement-verified time distribution in a
metropolitan network," Optica Quantum 4, 31 (2026) = arXiv:2504.00802
("secure against spoofing attacks ... verify the origin of the entangled
photons"). Quantum timing's near-term value is physical-layer anti-
manipulation security in a PARTIAL/staged deployment, not a precision/
Heisenberg-limit claim — Krelina, Tefek, Seskir, Durak, "Quantum Protocols
for Time Synchronisation and Distribution: A Critical Assessment,"
arXiv:2604.10243 ("its near-term value lies in physical-layer security
against timing manipulation ... will not replace classical methods for most
applications"). Kómár et al.'s GHZ-entangled-clock "quantum network of
clocks" (Nat. Phys. 10, 582 (2014), DOI 10.1038/nphys3000) needs distributed
multipartite entanglement the SeQUeNCe substrate lacks and is correctly OUT
of scope.

--------------------------------------------------------------------------------
PROJECT-OWN flag (the ``kak_math.QBER_eff`` / ``qma_math``-WC-MAC-vs-FDI /
``qcka_n_math``-CPS-multicast discipline): the cited sources support a
picosecond, hard-to-forge, anti-spoof timing observable and its sober-assessed
near-term security value. They do **NOT** support that such a channel defends
a power-grid WLS state estimator against a coordinated multi-PMU clock spoof,
the per-bus chi-squared break-even model, or the aggregate-harm/partial-
coverage-residual construction below. **The entire "networked QSTT closes a
coordinated multi-bus GPS spoof of the synchrophasor timing fabric, with
residual harm under partial coverage" application is THIS PROJECT'S OWN
reasoning adapting the cited two-way/pairwise quantum-time-transfer physics
and its sober-assessed near-term security value to this codebase's WLS-
estimator multi-PMU clock-spoof threat surface — NOT a CPS-security result
from the cited literature.**

The near-zero detection tolerance is unchanged from the single-link QSTT (reused via
``qstt_math.spoof_detected`` verbatim, not redefined here): this model has no
legitimate GPS-clock jitter, so a trustworthy timing channel flags ANY
nonzero measured asymmetry; a real deployment sizes the tolerance to its own
receiver's timing noise floor (``qstt_math.py``'s own disclosure, restated).

Deliberately pure: no ``WorldState``/``Provider``/I/O — mirrors
``qstt_math.py``/``qma_math.py``/``qcka_n_math.py``'s pure-math-vs-glue split.
"""
from __future__ import annotations

import math
from typing import Any, Dict, Iterable, Set

from quam.quantum.primitives.qstt_math import breakeven_dt_s, spoof_detected  # noqa: F401  (re-exported)

_F_HZ = 60.0  # nominal system frequency, the estimator/solver/T4 convention (gps_spoof.py's _F_HZ)


def dphi_from_dt(dt_s: float, f_hz: float = _F_HZ) -> float:
    """Exact inverse of the attacker's ``dt = dphi / (2*pi*f)`` (``gps_spoof.py``
    lines ~143/152). Given a MEASURED physical Delta-t (the trustworthy timing
    channel's own observable, never a ground-truth label), reconstructs the
    angle bias that produced it -- the same ``f_hz=60`` IEEE C37.118 convention
    every T4/QSTT component already uses.
    """
    return 2.0 * math.pi * float(f_hz) * float(dt_s)


def aggregate_bias(est: Any, bus_dphi: Dict[int, float]):
    """Sum of per-bus ``est.construct_local_clock_bias(bus, dphi)`` -- the
    N-bus combined measurement bias a coordinated multi-PMU spoof writes to
    the single ``MEASUREMENT_FDI`` slot. ``construct_local_clock_bias`` is
    exactly linear in ``dphi`` (``estimator.py`` lines ~211-228: each row is
    ``dphi * <fixed susceptance geometry>``), so this sum is the exact
    combined bias, not an approximation.
    """
    import numpy as np

    a = np.zeros(est.n_meas)
    for bus_idx, dphi in bus_dphi.items():
        a = a + est.construct_local_clock_bias(int(bus_idx), float(dphi))
    return a


def residual_after_coverage(
    est: Any,
    measurement_fdi,
    bus_dt: Dict[str, float],
    covered: Iterable[int],
    f_hz: float = _F_HZ,
):
    """The combined ``MEASUREMENT_FDI`` vector minus the RECONSTRUCTED
    contribution of every COVERED bus whose channel reports a real (detected)
    asymmetry -- the per-bus SUBTRACTIVE gate (NOT a
    whole-vector pop). Un-covered buses' bias is left untouched -- the
    physically-honest consequence of partial coverage (an operator with a
    trustworthy channel on bus i can correct exactly bus i's asymmetry, not
    one it cannot observe).

    ``bus_dt`` is keyed ``"bus{idx}"`` -> physical Delta-t seconds (the SAME
    ``QSTT_CHANNEL_DT_S`` shape the single-link QSTT reads). Reads ONLY the
    physical observable + the covered-bus set + the estimator's own (shared,
    non-secret) geometry -- never any ground-truth/attack label.

    Returns ``(corrected_vector, per_bus_report)`` where ``per_bus_report`` is
    ``{bus_idx: {"measured_dt_s":..., "detected": bool, "corrected": bool}}``
    for every COVERED bus (a diagnostic, not part of the correction logic).
    """
    import numpy as np

    covered_set: Set[int] = {int(b) for b in covered}
    corrected = np.array(measurement_fdi, dtype=float, copy=True)
    report: Dict[int, Dict[str, Any]] = {}

    for bus_idx in covered_set:
        measured_dt_s = float(bus_dt.get(f"bus{bus_idx}", 0.0))
        detected = spoof_detected(measured_dt_s)
        entry = {"measured_dt_s": measured_dt_s, "detected": detected, "corrected": False}
        if detected:
            dphi = dphi_from_dt(measured_dt_s, f_hz=f_hz)
            a_i = est.construct_local_clock_bias(bus_idx, dphi)
            corrected = corrected - a_i
            entry["corrected"] = True
        report[bus_idx] = entry

    return corrected, report


__all__ = [
    "breakeven_dt_s", "spoof_detected",  # re-exported (reused, not redefined)
    "dphi_from_dt", "aggregate_bias", "residual_after_coverage",
]
