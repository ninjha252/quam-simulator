"""Analytic quantum-link provider — writes the quantum slice of WorldState.

:class:`AnalyticQuantumLinkProvider` is the fast, dependency-free fallback
backend for the quantum-link domain. It conforms to
:class:`~quam.core.interfaces.QuantumLinkProvider` and is the clean *seam* behind
which the physically-simulated SeQUeNCe substrate will later drop in.

Contract (from ``quam.core.interfaces``):

* ``setup(scenario, rng)`` — build per-link health + key-pool state for the
  inter-MGCC links of a ``scenario.n_microgrids`` chain, seeded from ``rng``.
* ``step(world)`` — advance each link to ``world.clock.t_s`` and WRITE
  ``world.quantum.link_qber`` / ``link_key_rate_bps`` / ``link_fidelity``.

Links are keyed ``f"mg{i}-mg{i+1}"`` for a chain of ``n_microgrids``.
"""
from __future__ import annotations

from typing import Dict, List, Optional
import random

from quam.core.interfaces import QuantumLinkProvider, WorldState

from .analytic import (
    FiniteKeyParameters,
    NoiseModel,
    QKDKeyPool,
    QKDLinkParameters,
    QuantumLinkHealth,
    fidelity_from_qber,
    resolve_hardware,
    get_finite_key_params,
    resolve_noise_model,
    secret_fraction_bb84,
)
from quam.quantum.qkd_protocols import (
    QKDProtocol,
    protocol_abort_qber,
    protocol_secret_fraction,
    resolve_protocol,
)


# Defaults chosen to match v1's "conference scope" QuantumConfig sensibilities.
_DEFAULT_DISTANCE_KM = 10.0
_DEFAULT_BASE_REFILL_BPS = 2000.0
_DEFAULT_CAPACITY_BITS = 1_000_000.0
_DEFAULT_BASE_QBER = 0.01
_DEFAULT_INIT_FILL_RATIO = 0.30


class AnalyticQuantumLinkProvider(QuantumLinkProvider):
    """Analytic QBER / secret-key backend for the inter-MGCC quantum links.

    Reads optional knobs from ``scenario.params`` (all have sane defaults)::

        quantum_base_qber              float  baseline QBER per link
        quantum_base_refill_bps        float  raw key rate at 0 km, QBER->0
        quantum_capacity_bits          float  per-link key-pool capacity
        quantum_init_fill_ratio        float  initial pool fill fraction
        quantum_noise_model            str    NoiseModel value (e.g. "depolarizing")
        quantum_finite_key_preset      str    FiniteKeyParameters preset name
        quantum_link_distance_km       dict|float  per-link {"mg0-mg1": km} or scalar
    """

    name = "quantum"

    def setup(self, scenario, rng: random.Random) -> None:
        self.rng = rng
        params = dict(getattr(scenario, "params", {}) or {})

        n = max(2, int(getattr(scenario, "n_microgrids", 3)))
        self.links: List[str] = [f"mg{i}-mg{i + 1}" for i in range(n - 1)]
        # I2: opt-in QKD link set following the real architecture (star / ring / mesh /
        # witness) or an explicit selective deployment. Absent -> the chain above.
        from quam.net.qtopology import resolve_qkd_links
        _keyed = resolve_qkd_links(params, n)
        if _keyed is not None:
            self.links = list(_keyed)

        # Realism knob: parameter, then env QUAM_QKD_HARDWARE, then realistic (GYS row).
        self.hardware = resolve_hardware(params.get("quantum_hardware"), params)
        _hw_qber = self.hardware.e_detector
        base_qber = float(params.get(
            "quantum_base_qber", _DEFAULT_BASE_QBER if _hw_qber is None else _hw_qber))
        base_refill = float(params.get("quantum_base_refill_bps", _DEFAULT_BASE_REFILL_BPS))
        capacity = float(params.get("quantum_capacity_bits", _DEFAULT_CAPACITY_BITS))
        init_fill = float(params.get("quantum_init_fill_ratio", _DEFAULT_INIT_FILL_RATIO))

        self.noise_model = self._resolve_noise_model(params.get("quantum_noise_model"))
        self.finite_key_params = self._resolve_finite_key(params.get("quantum_finite_key_preset"))

        # QKD protocol family (opt-in): default BB84 -> byte-identical to the prior model.
        # A non-BB84 protocol swaps the secret-fraction curve + the link-abort threshold.
        self.qkd_protocol = resolve_protocol(params.get("qkd_protocol"))

        distances = self._resolve_distances(params.get("quantum_link_distance_km"))

        self.health: Dict[str, QuantumLinkHealth] = {}
        self.pools: Dict[str, QKDKeyPool] = {}

        for link in self.links:
            # Independent, deterministic per-link RNG stream derived from the
            # provided (already seeded) provider RNG — mirrors v1's per-edge RNG.
            link_rng = random.Random(self.rng.randint(0, 2**31 - 1))

            health_kwargs = dict(baseline_qber=base_qber, rng=link_rng, noise_model=self.noise_model)
            if self.qkd_protocol != QKDProtocol.BB84:
                # Per-protocol cited tolerable-QBER abort threshold (BB84 keeps the
                # constructor defaults 0.11/0.09 -> byte-identical).
                thr = protocol_abort_qber(self.qkd_protocol)
                health_kwargs["abort_qber"] = thr
                health_kwargs["recover_qber"] = max(0.0, thr - 0.02)
            self.health[link] = QuantumLinkHealth(**health_kwargs)

            link_params = QKDLinkParameters.from_hardware(
                self.hardware, float(distances.get(link, _DEFAULT_DISTANCE_KM))
            )
            self.pools[link] = QKDKeyPool(
                capacity_bits=capacity,
                base_refill_bits_per_s=base_refill,
                init_fill_ratio=init_fill,
                link_params=link_params,
            )

        # Track previous sim time so each step advances the pool by the true dt.
        self._last_t_s: Optional[float] = None

    def step(self, world: WorldState) -> None:
        t_s = float(world.clock.t_s)
        dt_s = world.clock.step_s if self._last_t_s is None else (t_s - self._last_t_s)
        if dt_s <= 0:
            dt_s = world.clock.step_s

        for link in self.links:
            health = self.health[link]
            pool = self.pools[link]

            # 1. QBER: advance the stochastic process to this sim time.
            qber = health.qber_at(t_s)
            # Dark counts (realistic hardware): distance-dependent effective QBER.
            # Identity when Y0 = 0 (ideal), so the ideal path is byte-identical.
            qber = pool.link_params.effective_qber(qber)

            # 2. Secret fraction r(qber) via the selected QKD protocol's bound (BB84
            #    Shor-Preskill by default -> byte-identical); gated to 0 in abort.
            if health.abort_active():
                secret_fraction = 0.0
            else:
                secret_fraction = protocol_secret_fraction(
                    self.qkd_protocol, qber, self.finite_key_params)

            # 3. Key rate = distance-adjusted raw rate * secret fraction.
            #    refill() also fills the pool by rate * dt for this step.
            key_rate_bps = pool.refill(secret_fraction, dt_s)

            # 4. Fidelity from QBER under the configured noise model.
            if pool.link_params.background_yield_y0 > 0.0:
                # realistic hardware: fidelity must track the effective (dark-count) QBER
                fidelity = fidelity_from_qber(qber, health.noise_model)
            else:
                fidelity = health.fidelity_at(t_s)

            # 5. WRITE the quantum slice of the shared WorldState.
            world.quantum.link_qber[link] = qber
            world.quantum.link_key_rate_bps[link] = key_rate_bps
            world.quantum.link_fidelity[link] = fidelity

        self._last_t_s = t_s

    # -- pool access ------------------------------------------------
    def get_pool(self, link: str) -> Optional[QKDKeyPool]:
        """Return the real per-link :class:`QKDKeyPool`, or ``None`` if unknown.

        Note: before the QSDC/KAK transport NOTHING in v2 ever called
        ``QKDKeyPool.consume()`` — the pool was refilled every tick but never
        drained (key-exhaustion harm was modeled purely via QBER -> latency/
        loss in ``quam.comms``, not pool depletion). This accessor is the
        narrow, read-only seam that lets primitives (QSDC/KAK's
        classical-fallback and classical-priority-action paths, and the QRNG
        sensor-challenger) become the pool's FIRST real consumers, so the
        "KAK bypasses key consumption" claim is a measurable fact about this
        object's ``level_bits``, not just narrative. Does not mutate provider
        state; equivalent to reading ``self.pools[link]`` directly, exposed as
        a stable method so callers outside this module don't reach into a
        private dict.
        """
        return self.pools.get(str(link))

    # -- helpers ------------------------------------------------------------
    @staticmethod
    def _resolve_noise_model(value) -> NoiseModel:
        # Delegates to the shared scenario-level resolution so the threat
        # provider and both quantum backends can never disagree on the model.
        return resolve_noise_model(value)

    @staticmethod
    def _resolve_finite_key(value) -> Optional[FiniteKeyParameters]:
        if isinstance(value, FiniteKeyParameters):
            return value
        if value is None:
            return None  # asymptotic bound (no finite-key penalty) by default
        return get_finite_key_params(str(value))

    def _resolve_distances(self, value) -> Dict[str, float]:
        """Accept a per-link dict, a scalar (applied to all links), or None."""
        if isinstance(value, dict):
            return {str(k): float(v) for k, v in value.items()}
        if value is None:
            return {}
        # Scalar -> same distance on every link.
        scalar = float(value)
        return {link: scalar for link in self.links}
