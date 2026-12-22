"""QCSN (networked QSTT clock-sync) — the multi-link coverage/gating layer.

Design:
QCSN closes the WAN-scale residual of the single-link QSTT — not by
detecting BETTER (single-link QSTT already perfectly detects a single-bus
spoof), but by covering MORE buses and correcting each covered
bus's contribution INDEPENDENTLY, honestly leaving un-covered buses' bias in
place (the per-bus SUBTRACTIVE gate — NOT the whole-vector
pop the closed single-link :class:`~quam.scenarios.runner.QSTTProvider` uses,
which would be physically dishonest once more than one bus can be spoofed:
an operator with a trustworthy channel on bus *i* can only correct bus *i*'s
measured asymmetry).

Architecture: a plain class (:class:`QCSNCoverageBank`), NOT a ``Protocol``
subclass — mirrors :class:`~quam.proto.quantum.qstt.QSTTDetector`'s own fit-
check (a per-tick estimator comparison across a SET of buses, not a message
exchange). Owns one reused ``QSTTDetector`` per covered bus (the per-bus
break-even diagnostic, unchanged) plus the shared estimator geometry needed
to reconstruct and subtract each covered bus's contribution
(:func:`quam.quantum.primitives.qcsn_math.residual_after_coverage`).

No ground-truth peeking: :meth:`QCSNCoverageBank.correct` reads ONLY the
per-bus measured Δt (the SAME physical ``QSTT_CHANNEL_DT_S`` observable
single-link QSTT reads) + its own covered-bus set + the estimator's shared
(non-secret) geometry — never ``is_attack``/``attack_label``.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List

from ...quantum.primitives.qcsn_math import residual_after_coverage
from .qstt import QSTTDetector


@dataclass
class QCSNCoverageBank:
    """An M-of-N QSTT coverage bank: one :class:`QSTTDetector` per covered bus
    (the break-even diagnostic, reused unchanged) plus the per-bus subtractive
    correction over the full ``MEASUREMENT_FDI`` vector.

    Owns its own ``WLSStateEstimator`` reference, built the SAME way
    :class:`~quam.threats.gps_spoof_multi.MultiBusGPSSpoofThreatProvider`
    builds its attacker estimator (via ``build_feeder_estimator`` on the SAME
    feeder the solver solves) — the shared-topology discipline every T1/T4/
    QSTT/QMA component already enforces.
    """

    est: Any
    covered_bus_idxs: List[int]

    _detectors: Dict[int, QSTTDetector] = field(init=False, default_factory=dict)

    def __post_init__(self) -> None:
        self._detectors = {
            int(b): QSTTDetector(est=self.est, monitored_bus_idx=int(b))
            for b in self.covered_bus_idxs
        }

    def correct(self, measurement_fdi, channel_dt_s: Dict[str, float]) -> Dict[str, Any]:
        """Subtract every COVERED+detected bus's reconstructed contribution
        from ``measurement_fdi`` (per-bus subtractive gate).
        Un-covered buses' bias is left in place.

        Returns ``{"corrected": <vector>, "per_bus": {bus_idx: {...}},
        "n_covered": int, "n_detected": int, "n_corrected": int}``. Reads
        ONLY ``channel_dt_s`` (the physical observable) + the covered set +
        the shared estimator geometry — never any ground-truth field.
        """
        corrected, per_bus_raw = residual_after_coverage(
            self.est, measurement_fdi, channel_dt_s, covered=self.covered_bus_idxs,
        )
        per_bus: Dict[int, Dict[str, Any]] = {}
        for bus_idx, entry in per_bus_raw.items():
            det = self._detectors[bus_idx]
            diag = det.detect(entry["measured_dt_s"])
            per_bus[bus_idx] = {**entry, "breakeven_dt_s": diag["breakeven_dt_s"]}
        n_detected = sum(1 for v in per_bus.values() if v["detected"])
        n_corrected = sum(1 for v in per_bus.values() if v["corrected"])
        return {
            "corrected": corrected,
            "per_bus": per_bus,
            "n_covered": len(self.covered_bus_idxs),
            "n_detected": n_detected,
            "n_corrected": n_corrected,
        }


__all__ = ["QCSNCoverageBank"]
