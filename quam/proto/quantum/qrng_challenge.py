"""QRNG (Quantum Random Number Generation) sensor-challenge hardening.

A genuinely
NEW v2 primitive — v1 has a dataclass shape to port but no v2-quantum tie-in):
the real, checked QRNG source is **leftover/surplus QKD key material**
(``QKDKeyPool.level_bits``), NOT a fabricated separate resource. This is a
real, documented practice (ID Quantique and other QKD vendors output surplus
key material / raw quantum randomness generated as a side effect of BB84
basis/bit preparation as certified quantum random numbers) — confirmed via
the design's literature pass, not invented for this project. SeQUeNCe's
worker exposes NO raw randomness across the subprocess IPC boundary (only
the aggregate QBER float), so ``QKDKeyPool`` bits are the ONLY real,
mechanically-available v2 source — a load-bearing negative
finding, not an oversight.

**Faithful port of v1's exact mechanism** (``quam_microgrid/quam/quantum_protocols.py``
lines 968-1219, class ``QRNGSensorChallenger``), with ONLY the RNG-source
constructor argument changed (v1's synthetic independently-refilling
``QuantumRNG`` -> v2's :class:`LinkKeyPoolQRNG`, which drains the SAME
``QKDKeyPool`` real message traffic (KAK/priority-action transport) competes
for). This is an intentional, more-realistic coupling, not an accidental one:
a sustained ``KeyExhaustionAttack`` now has a plausible
secondary effect of starving QRNG challenge cadence too, alongside
PRIORITY_ACTION delivery — the acceptance-test contrast in
``_selftest_qrng.py`` checks exactly this.

**Two corrections carried forward from the design, stated plainly:**

1. **``prng_detection_rate_factor=0.5`` is v1's OWN chosen default**, not a
   derived or cited constant — the "quantum advantage" this model computes
   is a flat halving of the challenge-firing RATE when QRNG is unavailable,
   not a literal information-theoretic unpredictability proof. Flagged here
   exactly as the KAK 3.8% threshold was flagged in ``kak_math.py``.
2. **This targets a T1-adjacent compromised-SENSOR gap, NOT T2.** v2 has no
   existing classical-PRNG-timed challenge mechanism for QRNG to "harden" —
   there is no challenge mechanism in v2 at all before this module, and T2's
   current insider evasion is a pure MAGNITUDE bypass with zero timing
   component (confirmed via ``PlausibilityChecker``/``InsiderThreatAttack``
   read), so QRNG-challenge timing cannot close T2's specific gap. This
   module is new capability closing a gap none of the classical defenses cover:
   WHETHER the sensor/controller producing telemetry is itself compromised
   (a T1-adjacent FDI-style concern), not WHETHER a requested action's
   magnitude looks plausible. v1's own docstring already frames it this way;
   only the plan's one-line shorthand over-compressed it.

No ground-truth peeking in the pass/fail decision: :meth:`QRNGSensorChallenger.execute_challenge`
computes ``passed``/``failure_source`` from ONLY ``expected_*``/``reported_*``
+ the adaptive threshold, before any ground-truth comparison. ``fdi_active``
is consumed strictly for the confusion-matrix stats block afterward (mirrors
v1's own already-correct discipline, confirmed in the design's audit).
"""
from __future__ import annotations

import math
import random
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from ...quantum.analytic import QKDKeyPool


# ---------------------------------------------------------------------------
# QRNG source: real leftover QKD key-pool bits
# ---------------------------------------------------------------------------

class LinkKeyPoolQRNG:
    """QRNG sourced from a REAL per-link :class:`QKDKeyPool`'s surplus bits.

    Mirrors v1's ``QuantumRNG.can_consume(bits, t_s)``/``.consume(bits, t_s)``
    two-method surface (``quantum.py`` lines 828-841) so
    :meth:`QRNGSensorChallenger.should_challenge` ports with only the
    constructor changed — but drains the SAME pool KAK/priority-action
    traffic draws from (a deliberately more realistic coupling than v1's own
    independently-refilling synthetic buffer).
    """

    def __init__(self, pool: QKDKeyPool) -> None:
        self.pool = pool

    def can_consume(self, bits: float, t_s: float = 0.0) -> bool:
        return self.pool.can_consume(bits)

    def consume(self, bits: float, t_s: float = 0.0) -> bool:
        return self.pool.consume(bits)


# ---------------------------------------------------------------------------
# Config + result (faithful port of v1's dataclass shapes)
# ---------------------------------------------------------------------------

@dataclass
class QRNGSensorChallengeConfig:
    """Config for QRNG-based measurement-challenge sensor-integrity checking.

    Faithful port of v1's ``QRNGSensorChallengeConfig``
    (``quantum_protocols.py`` lines 891-933) — every constant here is v1's
    OWN chosen default (no external citation given in v1 either); carried
    forward unchanged rather than re-tuned, per this project's "cite or flag
    as chosen default" discipline.
    """

    mean_challenge_interval_s: float = 15.0
    min_interval_s: float = 5.0

    qrng_bits_per_challenge: int = 16

    solar_tolerance_frac: float = 0.20
    wind_tolerance_frac: float = 0.25
    smr_tolerance_frac: float = 0.05

    ewma_alpha: float = 0.3

    consecutive_failures_to_quarantine: int = 3

    # v1's OWN chosen default (NOT derived/cited) -- the "quantum advantage"
    # this model computes is a flat halving of the challenge-firing rate when
    # QRNG is unavailable, not a literal unpredictability proof (module
    # docstring point 1).
    prng_detection_rate_factor: float = 0.5

    enabled: bool = True


@dataclass
class SensorChallengeResult:
    """Result of a single QRNG measurement challenge (faithful v1 port)."""

    t_s: float
    node: str

    expected_solar_kw: float
    expected_wind_kw: float
    expected_smr_kw: float
    expected_total_kw: float

    reported_solar_kw: float
    reported_wind_kw: float
    reported_smr_kw: float
    reported_total_kw: float

    deviation_total_kw: float

    passed: bool
    failure_source: str

    qrng_quality: str  # "qrng" or "weak" (PRNG fallback)

    # Ground truth -- for confusion-matrix METRICS only, never read by the
    # pass/fail decision above (computed before this field is even consulted).
    fdi_active: bool


# ---------------------------------------------------------------------------
# The challenger itself (faithful port of v1's QRNGSensorChallenger)
# ---------------------------------------------------------------------------

class QRNGSensorChallenger:
    """QRNG-timed active measurement verification for compromised-sensor detection.

    Faithful port of v1's ``QRNGSensorChallenger``
    (``quantum_protocols.py`` lines 968-1219): unpredictable-timed physics-
    model-vs-reported-value comparison, EWMA deviation tracking (bookkeeping
    only -- does NOT feed the pass/fail decision, matching v1's own already-
    correct behavior), consecutive-failure quarantine triggering.

    ``qrng`` is a :class:`LinkKeyPoolQRNG` (v2) in place of v1's synthetic
    ``QuantumRNG`` -- see module docstring. ``quarantine_cb`` replaces v1's
    ``quarantine_mgr.trigger(t_s, node)`` call with a plain callable so this
    module has no hard dependency on a specific quarantine-manager class
    (v2 has no direct v1-``QuarantineManager`` analogue; callers inject
    whatever quarantine action makes sense for their scenario, or ``None`` to
    just count the trigger in ``stats``).
    """

    def __init__(
        self,
        cfg: QRNGSensorChallengeConfig,
        qrng: Optional[LinkKeyPoolQRNG],
        rng: random.Random,
        quarantine_cb: Optional[callable] = None,
    ) -> None:
        self.cfg = cfg
        self.qrng = qrng
        self.rng = rng
        self.quarantine_cb = quarantine_cb

        self._last_challenge_t: Dict[str, float] = {}
        self._ewma_deviation: Dict[str, float] = {}
        self._consecutive_failures: Dict[str, int] = {}
        self._adaptive_threshold: Dict[str, float] = {}
        # Per-node outcome of should_challenge()'s OWN QRNG-consumption attempt
        # for the triggering call, read by execute_challenge() below. v1
        # sourced qrng_quality from a nonce_mgr.last_quality side-channel this
        # port has no analogue for (v2 has no NonceManager, confirmed zero
        # grep hits) -- this makes the signal per-node-exact instead (a real,
        # small, justified correction: without it, qrng_quality/
        # challenges_with_qrng would only reflect "is a QRNG object configured
        # at all" -- constant for a whole run -- rather than "did THIS
        # specific challenge's timing draw actually consume QRNG bits",
        # making the stat decorative rather than a genuine per-challenge signal).
        self._last_use_qrng: Dict[str, bool] = {}

        self.results: List[SensorChallengeResult] = []

        self.stats: Dict[str, int] = {
            "challenges_sent": 0,
            "challenges_passed": 0,
            "challenges_failed": 0,
            "quarantines_triggered": 0,
            "challenges_with_qrng": 0,
            "challenges_with_prng_fallback": 0,
            "true_positives": 0,
            "false_positives": 0,
            "true_negatives": 0,
            "false_negatives": 0,
        }

    def compute_adaptive_threshold(
        self, node: str, solar_cap: float, wind_cap: float, smr_cap: float,
    ) -> float:
        """Per-node threshold from source capacities via root-sum-of-squares."""
        solar_tol = solar_cap * self.cfg.solar_tolerance_frac
        wind_tol = wind_cap * self.cfg.wind_tolerance_frac
        smr_tol = smr_cap * self.cfg.smr_tolerance_frac
        total_tol = math.sqrt(solar_tol ** 2 + wind_tol ** 2 + smr_tol ** 2)
        self._adaptive_threshold[node] = total_tol
        return total_tol

    def should_challenge(self, t_s: float, node: str) -> bool:
        """Unpredictable-timed decision: does a challenge fire this tick?

        QRNG availability gates whether the per-second firing PROBABILITY is
        ``p`` or ``p * prng_detection_rate_factor`` -- the actual "fires now"
        draw is a classical Bernoulli trial either way (module docstring
        point 1; this is v1's own exact mechanism, not altered here).
        """
        if not self.cfg.enabled:
            return False

        last = self._last_challenge_t.get(node, -1e18)
        if (t_s - last) < self.cfg.min_interval_s:
            return False

        use_qrng = False
        if self.qrng is not None and self.qrng.can_consume(self.cfg.qrng_bits_per_challenge, t_s):
            self.qrng.consume(self.cfg.qrng_bits_per_challenge, t_s)
            use_qrng = True
        self._last_use_qrng[node] = use_qrng

        p_challenge = 1.0 / max(1.0, self.cfg.mean_challenge_interval_s)
        if not use_qrng:
            p_challenge *= self.cfg.prng_detection_rate_factor

        return self.rng.random() < p_challenge

    def execute_challenge(
        self,
        t_s: float,
        node: str,
        expected_solar_kw: float,
        expected_wind_kw: float,
        expected_smr_kw: float,
        reported_solar_kw: float,
        reported_wind_kw: float,
        reported_smr_kw: float,
        fdi_active: bool = False,
    ) -> SensorChallengeResult:
        """Compare physics-model expectation against sensor-reported values.

        Reads ONLY the ``expected_*``/``reported_*`` arguments + this
        challenger's own adaptive-threshold state to decide ``passed`` — the
        ``fdi_active`` ground-truth flag is consulted strictly AFTER that
        decision, for the confusion-matrix stats block only (mirrors v1's
        own already-correct no-ground-truth-peeking discipline).
        """
        self._last_challenge_t[node] = t_s

        # Reflects the OUTCOME of the should_challenge() call that triggered
        # this specific challenge, not merely whether a QRNG object exists
        # (see _last_use_qrng's docstring in __init__). Defaults to "weak" if
        # execute_challenge is invoked without a preceding should_challenge
        # call for this node (a safe, conservative default).
        qrng_quality = "qrng" if self._last_use_qrng.get(node, False) else "weak"

        expected_total = expected_solar_kw + expected_wind_kw + expected_smr_kw
        reported_total = reported_solar_kw + reported_wind_kw + reported_smr_kw
        dev_solar = abs(expected_solar_kw - reported_solar_kw)
        dev_wind = abs(expected_wind_kw - reported_wind_kw)
        dev_smr = abs(expected_smr_kw - reported_smr_kw)
        dev_total = abs(expected_total - reported_total)

        passed = True
        failure_source = ""
        threshold = self._adaptive_threshold.get(node, 0.0)
        if threshold <= 0:
            threshold = 15.0  # fallback, matches v1 (shouldn't happen if compute_adaptive_threshold ran)

        if dev_total > threshold:
            passed = False
            if dev_solar >= dev_wind and dev_solar >= dev_smr:
                failure_source = "solar"
            elif dev_wind >= dev_smr:
                failure_source = "wind"
            else:
                failure_source = "smr"

        old_ewma = self._ewma_deviation.get(node, 0.0)
        self._ewma_deviation[node] = (
            self.cfg.ewma_alpha * dev_total + (1.0 - self.cfg.ewma_alpha) * old_ewma
        )

        if not passed:
            self._consecutive_failures[node] = self._consecutive_failures.get(node, 0) + 1
        else:
            self._consecutive_failures[node] = 0

        if self._consecutive_failures.get(node, 0) >= self.cfg.consecutive_failures_to_quarantine:
            if self.quarantine_cb is not None:
                self.quarantine_cb(t_s, node)
            self._consecutive_failures[node] = 0
            self.stats["quarantines_triggered"] += 1

        self.stats["challenges_sent"] += 1
        self.stats["challenges_passed" if passed else "challenges_failed"] += 1
        self.stats["challenges_with_qrng" if qrng_quality == "qrng" else "challenges_with_prng_fallback"] += 1

        # Confusion matrix -- ground truth used HERE ONLY, after passed/failure_source
        # are already fixed above.
        if fdi_active and not passed:
            self.stats["true_positives"] += 1
        elif fdi_active and passed:
            self.stats["false_negatives"] += 1
        elif not fdi_active and not passed:
            self.stats["false_positives"] += 1
        else:
            self.stats["true_negatives"] += 1

        result = SensorChallengeResult(
            t_s=t_s, node=node,
            expected_solar_kw=expected_solar_kw, expected_wind_kw=expected_wind_kw,
            expected_smr_kw=expected_smr_kw, expected_total_kw=expected_total,
            reported_solar_kw=reported_solar_kw, reported_wind_kw=reported_wind_kw,
            reported_smr_kw=reported_smr_kw, reported_total_kw=reported_total,
            deviation_total_kw=dev_total, passed=passed, failure_source=failure_source,
            qrng_quality=qrng_quality, fdi_active=fdi_active,
        )
        self.results.append(result)
        return result

    def get_stats(self) -> Dict[str, float]:
        """Confusion-matrix-derived rates, ported verbatim from v1's ``get_stats``
        (recall = TP / (TP + FN), the metric the acceptance test's detection-rate
        contrast asserts on)."""
        tp = self.stats["true_positives"]
        fn = self.stats["false_negatives"]
        fp = self.stats["false_positives"]
        tn = self.stats["true_negatives"]
        out = dict(self.stats)
        out["sc_recall"] = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        out["sc_precision"] = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        out["sc_specificity"] = tn / (tn + fp) if (tn + fp) > 0 else 0.0
        return out


__all__ = [
    "LinkKeyPoolQRNG",
    "QRNGSensorChallengeConfig",
    "SensorChallengeResult",
    "QRNGSensorChallenger",
]
