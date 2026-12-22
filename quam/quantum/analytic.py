"""Analytic QBER / secret-key model — the fast fallback quantum backend.

This is the ANALYTIC core of the QuAM v2 quantum-link domain. It is *not* a
quantum-state simulator: it models the operational consequence reviewers care
about::

    attack / noise  ->  QBER up  ->  secret-key rate down  ->  key scarcity

The physically-simulated SeQUeNCe substrate arrives behind the SAME
:class:`~quam.core.interfaces.QuantumLinkProvider` interface, so this module
deliberately stays pure-Python and dependency-free.

Ported faithfully from v1 (``quam_microgrid/quam/quantum.py``), distilling the
simpy/event machinery into plain per-step analytic updates:

* ``h2`` / ``clamp``                       — binary entropy + clamp helper
* :class:`NoiseModel`                       — channel noise models for fidelity
* ``secret_fraction_bb84``                  — Shor-Preskill BB84 secret fraction
* ``fidelity_from_qber`` / ``qber<->fidelity`` — Werner-state conversions
* :class:`FiniteKeyParameters`              — finite-key privacy-amplification penalty
* :class:`QKDLinkParameters`                — distance-dependent fiber-loss key rate
* :class:`QuantumLinkHealth`                — QBER dynamics (OU noise, rise/fall, abort)
* :class:`QKDKeyPool`                       — per-link key pool fill/drain

The one structural change vs. v1: v1 ran a background ``simpy`` refill *process*
(``_refill_process`` yielding ``env.timeout(1)``) and sampled health on a wall
clock. Here :class:`QuantumLinkHealth.qber_at` and :meth:`QKDKeyPool.refill`
take the simulation time directly, so a single ``step(t_s)`` call performs one
analytic update — no event loop required.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional
import math
import os
import random


# ---------------------------------------------------------------------------
# Utilities  (ported verbatim from v1)
# ---------------------------------------------------------------------------

def clamp(x: float, lo: float, hi: float) -> float:
    """Clamp ``x`` into the closed interval ``[lo, hi]``."""
    return max(lo, min(hi, x))


def h2(q: float) -> float:
    """Binary (Shannon) entropy ``h2(q)`` in bits, for ``q`` in ``[0, 1]``.

    Internally clamped away from 0 and 1 to avoid ``log(0)``.
    """
    q = clamp(q, 1e-12, 1.0 - 1e-12)
    return -(q * math.log2(q) + (1.0 - q) * math.log2(1.0 - q))


class NoiseModel(str, Enum):
    """Quantum-channel noise models relating QBER to fidelity."""

    DEPOLARIZING = "depolarizing"
    DEPHASING = "dephasing"
    BIT_FLIP = "bit_flip"
    AMPLITUDE_DAMPING = "amplitude_damping"
    GENERIC = "generic"


def resolve_noise_model(value) -> NoiseModel:
    """Coerce the ``quantum_noise_model`` scenario param into a :class:`NoiseModel`.

    The noise model is SCENARIO-level channel physics, not private provider
    state: every federate that derives fidelity from a published QBER (both
    quantum backends, and the threat provider when it perturbs a link) must
    resolve it identically from the same param, or the (QBER, fidelity) pair
    drifts off the Werner-state curve. Unrecognized / absent values default to
    depolarizing (typical fiber).
    """
    if isinstance(value, NoiseModel):
        return value
    if value is None:
        return NoiseModel.DEPOLARIZING
    try:
        return NoiseModel(str(value).lower())
    except ValueError:
        return NoiseModel.DEPOLARIZING


# ---------------------------------------------------------------------------
# QBER <-> fidelity conversions  (Werner-state model)
# ---------------------------------------------------------------------------

def fidelity_to_qber(fidelity: float) -> float:
    """Werner-state fidelity -> QBER:  ``q = (3/4)(1 - F)``."""
    return (3.0 / 4.0) * (1.0 - clamp(fidelity, 0.0, 1.0))


def qber_to_fidelity(qber: float) -> float:
    """QBER -> Werner-state fidelity:  ``F = 1 - (4/3) q``."""
    return max(0.0, 1.0 - (4.0 / 3.0) * clamp(qber, 0.0, 0.5))


def fidelity_from_qber(
    qber: float, noise_model: NoiseModel = NoiseModel.DEPOLARIZING
) -> float:
    """Fidelity from QBER for the selected channel noise model.

    * Depolarizing (typical fiber): ``F = 1 - (4/3) q``
    * Dephasing / bit-flip:         ``F = 1 - 2 q``
    * Amplitude damping (approx):   ``F = 1 - 1.5 q``
    * Generic (simple proxy):       ``F = 1 - q``
    """
    q = clamp(qber, 0.0, 0.5)

    if noise_model == NoiseModel.DEPOLARIZING:
        fidelity = 1.0 - (4.0 / 3.0) * q
    elif noise_model in (NoiseModel.DEPHASING, NoiseModel.BIT_FLIP):
        fidelity = 1.0 - 2.0 * q
    elif noise_model == NoiseModel.AMPLITUDE_DAMPING:
        fidelity = 1.0 - 1.5 * q
    else:
        fidelity = 1.0 - q

    return clamp(fidelity, 0.0, 1.0)


# ---------------------------------------------------------------------------
# Finite-key correction
# ---------------------------------------------------------------------------

@dataclass
class FiniteKeyParameters:
    """Finite-key security penalty.

    Practical QKD uses finite blocks, so extra privacy amplification reduces
    the secret-key rate below the asymptotic bound. Modelled as a multiplicative
    factor ``(1 - Delta)`` with ``Delta ~ 7 * sqrt(log2(2/eps) / n)`` (simplified).
    """

    block_size_bits: int = 10_000_000
    security_parameter_log: int = 10  # eps = 10**(-security_parameter_log)
    enabled: bool = True

    def epsilon_security(self) -> float:
        return 10.0 ** (-self.security_parameter_log)

    def correction_term(self) -> float:
        """``Delta ~ 7 * sqrt(log2(2/eps) / n)`` (simplified)."""
        if not self.enabled or self.block_size_bits <= 0:
            return 0.0
        n = float(self.block_size_bits)
        log_term = 1.0 + self.security_parameter_log * math.log2(10)
        c = 7.0
        return c * math.sqrt(log_term / n)

    def finite_key_factor(self) -> float:
        """Multiplicative rate penalty in ``[0, 1]``."""
        return max(0.0, 1.0 - self.correction_term())


# Named presets carried over from v1 for convenience / scenario params.
FINITE_KEY_PRESETS = {
    "disabled": FiniteKeyParameters(enabled=False),
    "large_block": FiniteKeyParameters(block_size_bits=100_000_000, security_parameter_log=10),
    "medium_block": FiniteKeyParameters(block_size_bits=10_000_000, security_parameter_log=10),
    "small_block": FiniteKeyParameters(block_size_bits=1_000_000, security_parameter_log=10),
    "high_security": FiniteKeyParameters(block_size_bits=10_000_000, security_parameter_log=15),
}


def get_finite_key_params(
    preset: str = "disabled",
    *,
    block_size_bits: Optional[int] = None,
    security_parameter_log: Optional[int] = None,
) -> FiniteKeyParameters:
    """Build :class:`FiniteKeyParameters` from a named preset + overrides."""
    name = str(preset or "disabled").lower()
    base = FINITE_KEY_PRESETS.get(name, FINITE_KEY_PRESETS["disabled"])
    params = FiniteKeyParameters(
        block_size_bits=base.block_size_bits,
        security_parameter_log=base.security_parameter_log,
        enabled=base.enabled,
    )
    if block_size_bits is not None:
        params.block_size_bits = int(block_size_bits)
    if security_parameter_log is not None:
        params.security_parameter_log = int(security_parameter_log)
    return params


# ---------------------------------------------------------------------------
# BB84 secret-key fraction
# ---------------------------------------------------------------------------

def secret_fraction_bb84(
    qber: float,
    finite_key_params: Optional[FiniteKeyParameters] = None,
    reconciliation_efficiency: float = 1.16,
) -> float:
    """BB84 secret-key fraction (Shor-Preskill bound, one-way reconciliation).

    Asymptotic::

        r = max(0, 1 - h2(q) - f_EC * h2(q))

    where ``f_EC = 1.16`` is the CASCADE reconciliation efficiency
    (Brassard & Salvail 1993). This crosses zero near ``q ~ 0.11`` — the
    classic BB84 abort threshold. Finite-key:  ``r_finite ~ r_inf * (1 - Delta)``.
    """
    q = clamp(qber, 0.0, 0.5)
    r_asymptotic = max(0.0, 1.0 - h2(q) - reconciliation_efficiency * h2(q))

    if finite_key_params is not None and finite_key_params.enabled:
        r_asymptotic *= finite_key_params.finite_key_factor()

    return max(0.0, r_asymptotic)


# ---------------------------------------------------------------------------
# Distance-dependent link parameters (fiber loss / detector efficiency)
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# QKD hardware presets (opt-in realism knob; resolution: parameter, env, default)
# ---------------------------------------------------------------------------

QKD_HARDWARE_ENV = "QUAM_QKD_HARDWARE"
DEFAULT_QKD_HARDWARE = "realistic"


@dataclass(frozen=True)
class QKDHardware:
    """Detector / fibre hardware used by every QKD key-rate or QBER model.

    ``ideal`` reproduces the model before the realism knob (no dark counts, detector
    efficiency not in the rate; ``None`` fields mean "keep the legacy default").
    ``realistic`` is the GYS row of Ma, Qi, Zhao, Lo, PRA 72, 012326 (2005), Table 1
    (1550 nm): alpha 0.21 dB/km, e_detector 3.3 %, Y0 1.7e-6, eta_Bob 0.045.
    """

    name: str
    detector_efficiency: Optional[float] = None
    dark_count_yield: float = 0.0
    e_detector: Optional[float] = None
    fiber_loss_db_per_km: Optional[float] = None


HARDWARE_PRESETS: Dict[str, QKDHardware] = {
    "ideal": QKDHardware("ideal"),
    "realistic": QKDHardware("realistic", detector_efficiency=0.045, dark_count_yield=1.7e-6,
                             e_detector=0.033, fiber_loss_db_per_km=0.21),
}

_HW_OVERRIDE_KEYS = {
    "quantum_detector_efficiency": "detector_efficiency",
    "quantum_dark_count_yield": "dark_count_yield",
    "quantum_e_detector": "e_detector",
    "quantum_fiber_loss_db_per_km": "fiber_loss_db_per_km",
}


def resolve_hardware(value: Optional[str] = None, params: Optional[dict] = None) -> QKDHardware:
    """Resolve the hardware preset: explicit ``value``, then ``QUAM_QKD_HARDWARE``, then realistic.

    ``params`` (a scenario params dict) may override single fields with the keys
    ``quantum_detector_efficiency``, ``quantum_dark_count_yield``, ``quantum_e_detector``
    and ``quantum_fiber_loss_db_per_km``. An unknown preset name raises ``ValueError``.
    """
    name = value if value not in (None, "") else os.environ.get(QKD_HARDWARE_ENV, "")
    name = (str(name).strip().lower() or DEFAULT_QKD_HARDWARE)
    if name not in HARDWARE_PRESETS:
        raise ValueError(f"unknown QKD hardware preset {name!r}; choose one of {sorted(HARDWARE_PRESETS)}")
    hw = HARDWARE_PRESETS[name]
    if params:
        ov = {field_: float(params[key]) for key, field_ in _HW_OVERRIDE_KEYS.items()
              if params.get(key) is not None}
        if ov:
            from dataclasses import replace as _replace
            hw = _replace(hw, **ov)
    return hw


@dataclass
class QKDLinkParameters:
    """Physical parameters of a QKD link (distance-dependent channel loss).

    ``distance_factor`` returns the channel transmittance only, so the base raw
    rate may already fold in detector effects if desired.
    """

    distance_km: float = 10.0
    fiber_loss_db_per_km: float = 0.2  # SMF-28 @ 1550 nm

    detector_efficiency: float = 0.15
    dark_count_rate_per_ns: float = 1e-7

    source_rate_ghz: float = 1.0
    mean_photon_number: float = 0.1

    # OPT-IN background (dark-count) yield Y0 per pulse; 0.0 = off (default, byte-identical).
    background_yield_y0: float = 0.0
    # OPT-IN: let detector_efficiency enter the raw key rate (distance_factor). Off by default.
    apply_detector_efficiency: bool = False   # retained for compatibility; no effect (delivered-rate reading)

    @classmethod
    def from_hardware(cls, hw: "QKDHardware", distance_km: float = 10.0) -> "QKDLinkParameters":
        """Link parameters for a hardware preset. ``ideal`` equals ``QKDLinkParameters(distance_km=...)``."""
        kw: Dict[str, Any] = {}
        if hw.fiber_loss_db_per_km is not None:
            kw["fiber_loss_db_per_km"] = float(hw.fiber_loss_db_per_km)
        if hw.detector_efficiency is not None:
            kw["detector_efficiency"] = float(hw.detector_efficiency)
        if hw.dark_count_yield:
            kw["background_yield_y0"] = float(hw.dark_count_yield)
        return cls(distance_km=float(distance_km), **kw)

    def effective_qber(self, base_qber: float, background_error: float = 0.5) -> float:
        """Distance-dependent QBER when the opt-in ``background_yield_y0`` is set.

        ``(e0 Y0 + e_det eta) / (Y0 + eta)`` with ``eta = total_efficiency()`` (single-photon
        yield and error, Lo-Ma-Chen PRL 94 230504). Returns ``base_qber`` unchanged when
        ``background_yield_y0`` is 0 (the default), so existing behaviour is byte-identical.
        """
        y0 = self.background_yield_y0
        if not y0 or y0 <= 0.0:
            return base_qber
        eta = self.total_efficiency()
        return (background_error * y0 + base_qber * eta) / (y0 + eta)

    def channel_transmittance(self) -> float:
        """``eta = 10^(-alpha L / 10)``."""
        return 10.0 ** (-self.fiber_loss_db_per_km * self.distance_km / 10.0)

    def total_efficiency(self) -> float:
        """Channel transmittance including detector efficiency (reference)."""
        return self.channel_transmittance() * self.detector_efficiency

    def distance_factor(self) -> float:
        """Normalised distance factor used to scale the base key rate.

        ``base_refill_bps`` is a DELIVERED rate at 0 km (it already contains Bob's
        detector efficiency), so the efficiency is NOT applied again here. It enters
        the key rate through the dark-count term of :meth:`effective_qber` (Y0 against
        eta_Bob T) and hence the secret fraction and the cutoff distance.
        """
        return self.channel_transmittance()

    def max_practical_distance_km(self, min_rate_bps: float = 100.0) -> float:
        """Approximate max distance for a given key-rate threshold."""
        base_rate = 1e6
        ratio = min_rate_bps / (base_rate * max(self.detector_efficiency, 1e-12))
        if ratio >= 1.0:
            return 0.0
        return -10.0 / max(self.fiber_loss_db_per_km, 1e-9) * math.log10(ratio)


# ---------------------------------------------------------------------------
# Link health: QBER dynamics with OU noise, rise/fall, and abort hysteresis
# ---------------------------------------------------------------------------

@dataclass
class QuantumLinkHealth:
    """Time-varying QBER for one link.

    QBER follows a baseline plus Ornstein-Uhlenbeck background fluctuation,
    with asymmetric rise/fall smoothing toward a target. An abort state with
    hysteresis gates key generation: once ``qber >= abort_qber`` the link aborts
    (no secret key) until it has held below ``recover_qber`` for ``recover_hold_s``.

    Distilled from v1: identical update math, but ``qber_at(t_s)`` is called once
    per simulation step instead of being driven by a simpy clock.
    """

    baseline_qber: float = 0.01
    rng: Optional[random.Random] = None
    noise_model: NoiseModel = NoiseModel.DEPOLARIZING

    # Noise + dynamics
    noise_std: float = 0.002          # background fluctuation magnitude
    noise_tau_s: float = 30.0         # OU correlation time (s)
    rise_tau_s: float = 20.0          # attack rise time constant (s)
    fall_tau_s: float = 120.0         # recovery time constant (s)
    min_qber: float = 0.001           # floor (avoid exactly 0)
    max_qber: float = 0.5

    # Abort / hysteresis for key generation
    abort_qber: float = 0.11          # enter abort if qber >= this
    recover_qber: float = 0.09        # candidate to exit abort if qber <= this
    abort_hold_s: float = 60.0        # minimum abort duration (s)
    recover_hold_s: float = 120.0     # time below recover_qber before keygen resumes (s)

    _last_t_s: float = field(default=-1.0, init=False)
    _last_qber: float = field(default=0.01, init=False)
    _noise_state: float = field(default=0.0, init=False)
    _abort_active: bool = field(default=False, init=False)
    _abort_until_s: float = field(default=-1.0, init=False)
    _recover_start_s: float = field(default=-1.0, init=False)

    def __post_init__(self) -> None:
        self._last_qber = clamp(self.baseline_qber, self.min_qber, self.max_qber)

    # -- internal dynamics --------------------------------------------------
    def _update_noise(self, dt_s: float) -> None:
        if self.rng is None or self.noise_std <= 0:
            return
        tau = max(self.noise_tau_s, 1e-6)
        alpha = math.exp(-float(dt_s) / tau)
        sigma = float(self.noise_std)
        # Ornstein-Uhlenbeck style update toward mean 0.
        self._noise_state = (
            alpha * self._noise_state
            + math.sqrt(max(0.0, 1.0 - alpha * alpha)) * sigma * self.rng.gauss(0.0, 1.0)
        )

    def _update_abort_state(self, t_s: float, q: float) -> None:
        if self._abort_active:
            if self._abort_until_s >= 0 and t_s < self._abort_until_s:
                return
            # Hold expired; require QBER to stay low for a recovery window.
            if q <= self.recover_qber:
                if self._recover_start_s < 0:
                    self._recover_start_s = t_s
                if (t_s - self._recover_start_s) >= self.recover_hold_s:
                    self._abort_active = False
                    self._abort_until_s = -1.0
                    self._recover_start_s = -1.0
            else:
                self._recover_start_s = -1.0  # QBER rose again; reset timer
        else:
            if q >= self.abort_qber:
                self._abort_active = True
                self._abort_until_s = t_s + self.abort_hold_s
                self._recover_start_s = -1.0

    # -- public API ---------------------------------------------------------
    def qber_at(self, t_s: float) -> float:
        """Advance the QBER process to simulation time ``t_s`` and return it."""
        t_s = float(t_s)
        if self._last_t_s < 0:
            # First call: initialise noise and snap to baseline + noise.
            self._last_t_s = t_s
            if self.rng is not None and self.noise_std > 0:
                self._noise_state = self.rng.gauss(0.0, self.noise_std)
            target = self.baseline_qber + self._noise_state
            self._last_qber = clamp(target, self.min_qber, self.max_qber)
            self._update_abort_state(t_s, self._last_qber)
            return self._last_qber

        dt = t_s - self._last_t_s
        if dt <= 0:
            return self._last_qber

        self._update_noise(dt)
        target = clamp(self.baseline_qber + self._noise_state, self.min_qber, self.max_qber)

        tau = self.rise_tau_s if target > self._last_qber else self.fall_tau_s
        alpha = 1.0 - math.exp(-float(dt) / max(tau, 1e-6))
        self._last_qber = clamp(
            self._last_qber + alpha * (target - self._last_qber),
            self.min_qber,
            self.max_qber,
        )
        self._last_t_s = t_s
        self._update_abort_state(t_s, self._last_qber)
        return self._last_qber

    def fidelity_at(self, t_s: float) -> float:
        """Fidelity derived from the current QBER under the configured noise model."""
        return fidelity_from_qber(self.qber_at(t_s), self.noise_model)

    def abort_active(self) -> bool:
        """True while the link is aborted (key generation suppressed)."""
        return bool(self._abort_active)


# ---------------------------------------------------------------------------
# Key pool: continuous fill (scaled by secret fraction) + drain
# ---------------------------------------------------------------------------

@dataclass
class QKDKeyPool:
    """Per-link secret-key pool (bits) with continuous fill and drain.

    The pool refills at ``base_refill_bits_per_s`` scaled by the link distance
    factor and the BB84 secret fraction ``r(qber)`` — so when ``r = 0`` (QBER at
    the abort threshold) no secret key accrues. Lightweight accounting counters
    are kept for invariant / sanity checks.

    Distilled from v1: the v1 simpy ``_refill_process`` (a generator yielding
    ``env.timeout(1)``) is replaced by :meth:`refill`, called once per step with
    the elapsed ``dt_s``.
    """

    capacity_bits: float
    base_refill_bits_per_s: float          # raw rate at ~0 km, QBER->0
    init_fill_ratio: float = 0.30
    link_params: QKDLinkParameters = field(default_factory=QKDLinkParameters)

    level_bits: float = field(init=False, default=0.0)
    initial_level_bits: float = field(init=False, default=0.0)
    total_added_bits: float = field(init=False, default=0.0)
    total_spilled_bits: float = field(init=False, default=0.0)   # generated but over capacity
    total_consumed_bits: float = field(init=False, default=0.0)
    total_failed_consume_bits: float = field(init=False, default=0.0)
    failed_consume_count: int = field(init=False, default=0)

    def __post_init__(self) -> None:
        self.level_bits = float(self.capacity_bits) * clamp(self.init_fill_ratio, 0.0, 1.0)
        self.initial_level_bits = float(self.level_bits)

    def distance_adjusted_refill_rate(self) -> float:
        """Raw refill rate scaled by the link distance factor (pre secret-fraction)."""
        return float(self.base_refill_bits_per_s) * float(self.link_params.distance_factor())

    def effective_refill_rate(self, secret_fraction: float) -> float:
        """Secret-key fill rate (bits/s) = distance-adjusted raw rate * r(qber)."""
        return self.distance_adjusted_refill_rate() * max(0.0, float(secret_fraction))

    def add_bits(self, bits: float) -> None:
        """Add ``bits`` to the pool, capping at capacity and tracking spill."""
        inc = max(0.0, float(bits))
        if inc <= 0.0:
            return
        pre = float(self.level_bits)
        cap = float(self.capacity_bits)
        post = min(cap, pre + inc)
        self.level_bits = post
        self.total_added_bits += max(0.0, post - pre)
        self.total_spilled_bits += max(0.0, inc - (post - pre))

    def refill(self, secret_fraction: float, dt_s: float) -> float:
        """Fill the pool for one step of ``dt_s`` seconds. Returns the key rate (bps).

        The returned rate is the *effective secret-key rate* (bits/s) that the
        provider also publishes to ``world.quantum.link_key_rate_bps``.
        """
        rate_bps = self.effective_refill_rate(secret_fraction)
        self.add_bits(rate_bps * max(0.0, float(dt_s)))
        return rate_bps

    def can_consume(self, bits: float) -> bool:
        return self.level_bits >= float(bits)

    def consume(self, bits: float) -> bool:
        """Drain ``bits`` from the pool. Returns True on success."""
        b = float(bits)
        if b <= 0:
            return True
        if self.level_bits + 1e-12 >= b:
            self.level_bits -= b
            self.total_consumed_bits += b
            return True
        self.total_failed_consume_bits += b
        self.failed_consume_count += 1
        return False
