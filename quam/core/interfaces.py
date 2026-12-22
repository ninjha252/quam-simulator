"""Provider interfaces and the shared WorldState exchanged at sync barriers.

The orchestrator advances each federate (provider) to a common simulation time
and lets it read/write its slice of :class:`WorldState`. Boundary exchange is
deliberately dict-based for v2.0: power injections <-> served/shed load,
key-rate/QBER <-> message security, attack effects -> all layers.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, TYPE_CHECKING
import random

if TYPE_CHECKING:
    from .config import ScenarioConfig


@dataclass
class SimClock:
    """Shared simulation clock advanced by the orchestrator."""

    t_s: float = 0.0
    step_s: float = 1.0


@dataclass
class GridState:
    """Power-domain boundary outputs."""

    bus_voltage_pu: Dict[str, float] = field(default_factory=dict)
    line_flow_kw: Dict[str, float] = field(default_factory=dict)
    served_kw: Dict[str, float] = field(default_factory=dict)
    shed_kw: Dict[str, float] = field(default_factory=dict)
    # Per-node *critical*-load curtailment (kW) — the share of ``shed_kw`` that
    # falls on critical load under the tick's shed-allocation policy. Written by
    # the power provider: under coordinated secondary control it
    # is ~0 (critical-first protection), but a droop-fallback tick allocates the
    # same shortfall proportionally so critical load takes its share. This is the
    # boundary surface for the emergent ``eens_critical_kwh`` (the coordination
    # gap). Empty on backends/scenarios that never write it (back-compat no-op).
    shed_critical_kw: Dict[str, float] = field(default_factory=dict)
    frequency_hz: float = 60.0


@dataclass
class CommsState:
    """Communication-domain boundary outputs: per-link QoS + delivered control quality."""

    link_latency_ms: Dict[str, float] = field(default_factory=dict)
    link_loss: Dict[str, float] = field(default_factory=dict)
    control_quality: Dict[str, float] = field(default_factory=dict)


@dataclass
class QuantumState:
    """Quantum-link boundary outputs (emergent from the substrate)."""

    link_qber: Dict[str, float] = field(default_factory=dict)
    link_key_rate_bps: Dict[str, float] = field(default_factory=dict)
    link_fidelity: Dict[str, float] = field(default_factory=dict)


@dataclass
class QSTTState:
    """Quantum-secure-time-transfer boundary outputs.

    A trustworthy two-way round-trip clock-offset observable + a per-bus
    detection threshold, closing the GPS/clock-spoof gap that the T4 threat
    demonstrates (``quam.threats.gps_spoof``). Deliberately a SEPARATE
    namespace from :class:`QuantumState`: timing (round-trip time / detected
    offset / break-even) is a categorically different physical quantity from
    the QKD secret-key triple ``QuantumState`` carries (``link_qber``/
    ``link_key_rate_bps``/``link_fidelity``), so overloading those fields
    would be a type-confusing contract violation.

    Empty by default -> byte-identical for every scenario that does not
    enable QSTT (additive/opt-in, per the non-negotiable regression-byte-
    identity contract). Keyed by the monitored bus name, matching T4's
    target-bus convention (``gps_spoof.py``'s ``_target_bus_idx``).
    """

    measured_dt_s: Dict[str, float] = field(default_factory=dict)
    breakeven_dt_s: Dict[str, float] = field(default_factory=dict)
    spoof_detected: Dict[str, bool] = field(default_factory=dict)
    # Reserved: only populated by the OPTIONAL SeQUeNCe two-way photon-
    # exchange realism layer, which is not built
    # (the primary analytic-comparison provider was sufficient to
    # close T4). Currently always empty.
    round_trip_time_s: Dict[str, float] = field(default_factory=dict)


@dataclass
class WorldState:
    """Shared blackboard exchanged between providers at each sync barrier."""

    clock: SimClock
    grid: GridState = field(default_factory=GridState)
    comms: CommsState = field(default_factory=CommsState)
    quantum: QuantumState = field(default_factory=QuantumState)
    qstt: QSTTState = field(default_factory=QSTTState)
    extra: Dict[str, Any] = field(default_factory=dict)


class Provider(ABC):
    """A co-simulation federate. Subclasses implement exactly one domain.

    Execution order within a step is set by the orchestrator; the conventional
    order is ``quantum -> comms -> threat -> power -> defense -> metrics`` so that
    link security feeds comms, comms feeds control, attacks perturb all, and the
    power solve closes the loop.
    """

    name: str = "provider"

    @abstractmethod
    def setup(self, scenario: "ScenarioConfig", rng: random.Random) -> None:
        """Initialise from the scenario with a dedicated, seeded RNG stream."""

    @abstractmethod
    def step(self, world: WorldState) -> None:
        """Advance to ``world.clock.t_s``; read/write the relevant WorldState slice."""

    def teardown(self) -> None:
        """Optional cleanup / final metric flush. Default: no-op."""


class PowerProvider(Provider):
    """Power-system domain (pandapower / OpenDSS adapter)."""

    name = "power"


class CommsProvider(Provider):
    """Communication-network domain (layered, protocol-aware model)."""

    name = "comms"


class QuantumLinkProvider(Provider):
    """Quantum-link domain (SeQUeNCe substrate behind this interface)."""

    name = "quantum"


class ThreatProvider(Provider):
    """Attack injection domain (FDI, DoS, spoofing, insider, ...)."""

    name = "threat"


class DefenseProvider(Provider):
    """Defense domain (quantum primitives + classical policy gate)."""

    name = "defense"
