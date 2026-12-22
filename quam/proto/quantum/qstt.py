"""QSTT (Quantum Secure Time Transfer) — the detection/gating layer.

Design:
QSTT closes the T4 (GPS/clock-spoof) gap by giving the operator a
**trustworthy, independent two-way clock-offset observable**, compared
against the exact per-bus chi-squared break-even T4's own attacker already
computes (``quam.quantum.primitives.qstt_math.breakeven_dt_s`` — the SAME
derivation as ``GPSSpoofThreatProvider.setup``'s inline computation, reused
not re-derived). This closes T4's real blind spot: the ``stealthy_budget``
attack mode stays UNDER the chi-squared bad-data threshold on the MEASUREMENT
channel (so the WLS/χ² estimator cannot catch it), but a physically-
authenticated TIMING channel does not need to hide under that threshold — it
measures the asymmetry directly, at any magnitude.

**What "quantum" buys here, stated plainly (anti-overclaiming discipline):**
the asymmetric-delay attack this defends against is provably immune to
encryption/authentication (arXiv:2203.03803) — quantum's contribution is NOT
"the timing signal is encrypted." It is that a two-way quantum time-transfer
channel provides a physically-authenticated, hard-to-spoof round-trip Δt
measurement (an attacker who only controls a classical GPS/PMU clock cannot
forge the entanglement/single-photon timing correlation) — a second,
trustworthy Δt observable to compare against the spoofable GPS-disciplined
one. The primary build here models that trustworthy observable directly (see
:class:`QSTTDetector`); the real SeQUeNCe two-way photon exchange (verified
feasible) is optional
physical-substrate realism, not required to close T4 — its 1-picosecond
timing precision is ~200,000x finer than T4's break-even (0.20-1.91 µs), so
precision was never the binding constraint.

Architecture: a plain class (NOT a ``Protocol`` subclass), mirroring QDS's
``QDSVerifier``/QSS's ``QSSAuthorizer`` — QSTT's core operation is a per-tick
estimator comparison, not a message exchange, so the ``on_tick``/``on_message``
SDK surface would be dead weight (the same fit-check QDS/QSS already made).

No ground-truth peeking: :meth:`QSTTDetector.detect` reads ONLY a measured
Δt (a physical timing observable — see ``quam/threats/gps_spoof.py``'s
``QSTT_CHANNEL_DT_S`` write, which is the real physical clock-offset the
attacker's spoof applies, not an ``is_attack`` label) + its own break-even
state — never ``is_attack``/``attack_label``.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict

from ...quantum.primitives.qstt_math import breakeven_dt_s, spoof_detected


@dataclass
class QSTTDetector:
    """Per-bus QSTT detector: flags a measured Δt against QSTT's OWN precision
    floor (NOT T4's χ² break-even — see ``qstt_math.spoof_detected``'s
    docstring for why reusing that threshold would be self-contradictory,
    a real inconsistency found and corrected during this build), while also
    publishing the χ² break-even as a DIAGNOSTIC comparison value (to show,
    for comparison, exactly how far below the χ²-blind threshold
    QSTT still catches the attack).

    Owns its own ``WLSStateEstimator`` reference, built the SAME way
    ``GPSSpoofThreatProvider`` builds its attacker estimator (via
    ``build_feeder_estimator`` on the SAME feeder the solver solves) — the
    shared-topology discipline T1/T4 already enforce, now extended to the
    defender. The break-even is computed ONCE at construction (deterministic,
    no RNG, matching T4's own "computed once at setup" contract).
    """

    est: Any
    monitored_bus_idx: int

    _breakeven_dt_s: float = field(init=False, default=0.0)

    def __post_init__(self) -> None:
        self._breakeven_dt_s = breakeven_dt_s(self.est, int(self.monitored_bus_idx), f_hz=60.0)

    def detect(self, measured_dt_s: float) -> Dict[str, Any]:
        """Compare ``measured_dt_s`` (a physical timing observable) against
        QSTT's own near-zero precision floor (the detection decision) and the
        χ² break-even (published as a diagnostic only).

        Reads ONLY ``measured_dt_s`` + this detector's own (deterministic,
        pre-computed) state — never any ground-truth/oracle field.
        """
        detected = spoof_detected(measured_dt_s)  # QSTT's own tolerance, NOT breakeven_dt_s
        return {
            "measured_dt_s": float(measured_dt_s),
            "breakeven_dt_s": self._breakeven_dt_s,
            "spoof_detected": bool(detected),
        }


__all__ = ["QSTTDetector"]
