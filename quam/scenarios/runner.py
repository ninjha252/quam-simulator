"""Integration runner: the canonical provider chain + metric collection.

This is the first time all six ported domains run *together* through the
orchestrator. It surfaces cross-provider concerns the isolated self-tests could
not, the chief one being **message-bus lifecycle**: the threat provider appends
attack messages to ``world.extra["messages"]`` and the defense provider reads
that list every tick, but nothing clears it between ticks. Without a reset the
bus would accumulate and the gate would re-judge the entire history each step.
:class:`BusResetProvider` (placed first in the chain) clears the per-tick bus.
The message *lifecycle/delivery* model proper is comms work; this is the
documented scaffold.

Provider order (closed loop):
``quantum -> comms(Layered delivery) -> threat -> defense -> power``. Defense runs
*before* power so accepted control intent gates actuation; ``LayeredCommsProvider``
owns the per-tick ``messages`` reset, so ``BusResetProvider`` is retired from the
chain (the class remains for reference / the earlier scaffold).
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from quam.core.config import ScenarioConfig
from quam.core.interfaces import Provider, WorldState
from quam.core.orchestrator import Orchestrator

from quam.quantum.provider import AnalyticQuantumLinkProvider
from quam.quantum.sequence_provider import SequenceQuantumLinkProvider
from quam.comms.delivery import LayeredCommsProvider
from quam.comms.ns3_provider import Ns3CommsProvider
from quam.comms.messages import DeliveryStatus, Message, MsgType
from quam.threats.provider import AnalyticThreatProvider
from quam.threats.fdi import FDIThreatProvider
from quam.threats.gps_spoof import GPSSpoofThreatProvider
from quam.threats.gps_spoof_multi import MultiBusGPSSpoofThreatProvider
from quam.threats.hndl import HNDLThreatProvider
from quam.threats.madiot import MadIoTThreatProvider
from quam.threats.aurora import AuroraThreatProvider
from quam.threats.der_fleet import DerFleetThreatProvider
from quam.threats.industroyer import IndustroyerThreatProvider
from quam.threats.protocol_flood import ProtocolFloodThreatProvider
from quam.threats.maroochy import MaroochyThreatProvider
from quam.threats.triton import TritonThreatProvider
from quam.power.sis import SafetyInstrumentedSystemProvider
from quam.threats.quantum_channel import QuantumChannelAttackProvider
from quam.power.provider import AnalyticPowerProvider
from quam.power.authority_model import AuthorityModelProvider
from quam.power.solver import SolverPowerProvider
from quam.power.control_secondary import DerCapacity, SecondaryController
from quam.defenses.provider import PolicyDefenseProvider
from quam.privacy.provider import PrivacyProvider, PrivacyObserverProvider
from quam.proto.quantum.qsdc_kak import ClassicalPriorityActionProtocol, QSDCKakProtocol
from quam.proto.quantum.qstt import QSTTDetector
from quam.proto.quantum.qcsn import QCSNCoverageBank
from quam.proto.quantum.qcka import QCKAConferenceKey
from quam.proto.quantum.qba import QBAAuthorizer
from quam.proto.quantum.qma import QMAAuthorizer
from quam.proto.quantum.qcka_multicast import ConferenceMulticastAuthorizer
from quam.crypto.pqc import PQCAuthorizer, chain_links
from quam.core.loop_keys import (
    ACCEPTED_CONTROL_INTENT,
    AUTHORITY_STATS,
    COMMS_STATS,
    CONTROL_MODE,
    DELIVERED_MESSAGES,
    ESTIMATOR_STATS,
    FREQ_STATS,
    GRID_MODE,
    AURORA_STATS,
    HNDL_STATS,
    INDUSTROYER_STATS,
    PROTOCOL_FLOOD_STATS,
    MAROOCHY_STATS,
    SIS_STATS,
    TRITON_STATS,
    MADIOT_STATS,
    MEASUREMENT_FDI,
    MESSAGES,
    NS3_STATS,
    PQC_ESTABLISHED,
    PRIVACY_EVENTS,
    PRIVACY_STATS,
    QBA_AGREED_DECISION,
    QCKA_GATE_STATS,
    QCSN_STATS,
    QMA_STATS,
    QSTT_CHANNEL_DT_S,
    QUANTUM_CHANNEL_STATS,
    SETPOINT_STATS,
    mgcc_node,
    microgrid_of,
)

# The ``world.extra`` key the ``SecondaryController`` publishes its per-DER
# coordinated-setpoint map under, and the ``SecondarySetpointProtocol`` reads
# (its default ``world_setpoint_key``). NOT a loop_keys const: it is an internal
# power<->proto handoff (the control math the protocol serializes), analogous to
# how ``net_path`` is a plain payload key. Pinned here so the publisher provider
# (:class:`SecondarySetpointProvider`) and the protocol agree on the name.
SECONDARY_SETPOINTS_KEY = "secondary_setpoints"


# Baseline scenario knobs shared by every integration run (overridable).
DEFAULTS: Dict[str, Any] = {
    "seed": 7,
    "horizon_s": 600.0,
    "step_s": 1.0,
    "n_microgrids": 4,
    "coordination": "centralized",
}


class BusResetProvider(Provider):
    """Clears the per-tick message bus before producers/consumers run.

    scaffold for message lifecycle. Runs first each tick so that the
    threat provider's emissions and the defense provider's verdicts pertain to
    *this* tick only. Cumulative defense KPIs live on the defense provider
    (``world.extra["defense_kpis"]``), not in the cleared per-tick lists.
    """

    name = "bus"

    def setup(self, scenario: ScenarioConfig, rng) -> None:  # noqa: D401 - no state
        return None

    def step(self, world: WorldState) -> None:
        world.extra["messages"] = []
        world.extra["defense_decisions"] = []


class CongestionCouplingProvider(Provider):
    """Congestion coupling: congestion lowers ``control_quality`` (model B).

    **RETIRED.** This is the *tuned* model-B penalty
    (superseded).
    (``cq -= gain·(rho − rho_free)``) — its ``gain`` was fit to hit an EENS
    materiality bar. It is replaced by the
    **real control loop** (model A): the MGCC ships MMS setpoints to each DER
    (:class:`~quam.proto.SecondarySetpointProtocol`), the delivery model bites
    them under control-tier congestion, and the power provider's
    :class:`~quam.power.control_gate.ControlGate` turns the *measured*
    deadline-miss rate into a delivery-empirical control quality — **no tuned
    gain anywhere**. This class is **no longer wired into** :func:`build_providers`
    and is kept only as an auditable reference for the retirement (it has no
    consumer; ``world.extra["comms_link_rho"]`` still exists as harmless per-link
    telemetry but nothing reads it to set cq). Do NOT re-add it to the chain.

    Closes the **middle arrow** of the causal chain
    (``offered load -> rho -> queue/drop -> control late/dropped -> cq down ->
    EENS up``). ``LayeredCommsProvider`` already turns offered load into per-link
    utilization and publishes a per-link peak-rho snapshot
    (``world.extra["comms_link_rho"]``); this provider reads it, reduces each hop
    key to its owning microgrid, and subtracts a **clamped congestion penalty**
    from ``world.comms.control_quality[mg{i}]`` so power sheds more and EENS rises
    — exactly as the QBER path already does through the analytic key-wait term.

    Model B (direct penalty) is used, not model A (delivery-empirical cq): B is a
    small, reliable, additive seam that needs no new control-bearing protocol
    stream, and it is what the design recommends when A is not clearly
    cheap. (Model A — delivery-empirical cq from real MMS/DNP3 control delivery —
    is documented as a refinement.)

    Placement: **after** ``LayeredCommsProvider`` (so ``comms_link_rho`` and the
    analytic ``control_quality`` are populated) and **before** power/defense (so
    the penalized cq feeds the closed loop). It runs in the chain after the privacy
    observer, mirroring the comms slice's own timing.

    **Default off / inert.** With no ``params["congestion_penalty"]`` (and no
    ``congestion`` block requesting coupling) the gain is 0 and ``step`` is a
    no-op, so ``control_quality`` — and therefore EENS — is byte-for-byte
    unchanged. Only the explicit coupling scenario enables it.

    Penalty per microgrid (clamped):
        ``cq[mg] -= min(max_penalty, gain * max(0, rho_mg - rho_free))``
    where ``rho_mg`` is the peak utilization on any delivery link touching ``mg``,
    ``rho_free`` is a headroom below which congestion is free (default 0.5, so an
    uncongested run's sub-0.5 rho never bites), ``gain`` scales excess rho into a
    cq drop, and ``max_penalty`` bounds it (cq stays in [0, 1]).
    """

    name = "congestion_coupling"

    def __init__(self) -> None:
        self.enabled: bool = False
        self.gain: float = 0.0
        self.rho_free: float = 0.5
        self.max_penalty: float = 1.0

    def setup(self, scenario: ScenarioConfig, rng) -> None:
        params = dict(getattr(scenario, "params", {}) or {})
        # Coupling is enabled by an explicit ``congestion_penalty`` block/scalar,
        # or by ``congestion["couple_control_quality"] = True`` inside the
        # congestion block. Absent -> disabled (inert), baseline untouched.
        gain = 0.0
        rho_free = 0.5
        max_penalty = 1.0
        cp = params.get("congestion_penalty", None)
        if isinstance(cp, dict):
            gain = float(cp.get("gain", 1.0))
            rho_free = float(cp.get("rho_free", 0.5))
            max_penalty = float(cp.get("max_penalty", 1.0))
        elif isinstance(cp, (int, float)):
            gain = float(cp)
        else:
            craw = params.get("congestion", None)
            if isinstance(craw, dict) and bool(craw.get("couple_control_quality", False)):
                gain = float(craw.get("penalty_gain", 1.0))
                rho_free = float(craw.get("penalty_rho_free", 0.5))
                max_penalty = float(craw.get("penalty_max", 1.0))
        self.gain = gain
        self.rho_free = rho_free
        self.max_penalty = max_penalty
        self.enabled = gain > 0.0

    def step(self, world: WorldState) -> None:
        if not self.enabled:
            return
        link_rho = world.extra.get("comms_link_rho")
        if not isinstance(link_rho, dict) or not link_rho:
            return
        # Reduce per-link peak rho to a per-microgrid peak: a microgrid is
        # congested if ANY delivery link touching one of its nodes is congested.
        rho_mg: Dict[str, float] = {}
        for lk_key, rho in link_rho.items():
            for endpoint in str(lk_key).split("|"):
                mg = microgrid_of(endpoint)
                if mg is None:
                    continue
                if float(rho) > rho_mg.get(mg, 0.0):
                    rho_mg[mg] = float(rho)
        cq_map = world.comms.control_quality
        for mg, rho in rho_mg.items():
            excess = max(0.0, rho - self.rho_free)
            if excess <= 0.0:
                continue
            penalty = min(self.max_penalty, self.gain * excess)
            cur = float(cq_map.get(mg, 1.0))
            cq_map[mg] = max(0.0, min(1.0, cur - penalty))


class SecondarySetpointProvider(Provider):
    """Publishes the MGCC's coordinated setpoint map (``SecondaryController``).

    This is the **control-math** half
    of the secondary loop: once per control period it runs the pure
    :class:`~quam.power.control_secondary.SecondaryController` to compute one
    coordinated setpoint dict per DER (proportional power share by capacity, V/f
    restoration to nominal, critical-first shed slice) and publishes them as
    ``world.extra[SECONDARY_SETPOINTS_KEY]``. The **wire** half — the
    :class:`~quam.proto.SecondarySetpointProtocol` running inside
    ``LayeredCommsProvider``'s ``ProtocolRunner`` — reads that map (its mode-2
    ``world_setpoint_key`` path) and ships one MMS frame per DER, so control math
    stays in ``power/`` and serialize/deadline stays in ``proto/`` (the design's
    split). The delivered frames then feed the power provider's
    :class:`~quam.power.control_gate.ControlGate` → ``DELIVERED_CONTROL`` → regime
    switch (activated end-to-end).

    **Placement (tick ordering):** this provider runs **before** comms
    so the setpoint map is present in ``world.extra`` when the protocol's
    ``on_tick`` fires inside the comms step *this same tick* — no one-tick lag on
    the setpoint values. (The delivery latency itself is what lags/drops a frame,
    which is exactly the emergent coupling.)

    **Default off / opt-in (byte-identical existing scenarios).** It emits nothing
    — and publishes no key — unless the scenario turns the loop on via
    ``params["secondary_control"]`` (``True`` or a dict). So the existing 16 + QoS
    scenarios (which do not set it) see no ``secondary_setpoints`` key, the
    ``SecondarySetpointProtocol`` is not auto-wired, and the power ``ControlGate``
    stays a tolerant no-op — orchestration and QoS checks S2.1/2.2/2.5/2.6 remain byte-for-byte.

    **No EENS gain.** The setpoint *values* this provider publishes do
    NOT enter EENS — the gate's delivery-empirical control quality depends only on
    which frames arrive on-time (a pure delivery outcome). The controller's load
    mix + capacities are cited physical inputs (``EnergyParams`` /
    ``GenerationMix`` defaults), never tuned to move EENS; the ONLY swept input is
    offered load (congestion), which moves the miss-rate.
    """

    name = "secondary_control"

    # DER kinds by index within a microgrid (matches the two DER_CTRL nodes the
    # networked-microgrid builder wires per mg). SMR/BESS are grid-forming with
    # droop authority; the capacities mirror the GenerationMix nameplate defaults
    # (cited to the scenario calibration, not tuned).
    def __init__(self) -> None:
        self.enabled: bool = False
        self.controller: SecondaryController = SecondaryController()
        self.nodes: List[str] = []
        self._control_period_s: float = 1.0
        self._last_emit_s: float | None = None
        self._epoch: int = 0
        # Per-mg physical inputs for the coordinated plan (cited, not tuned).
        self._smr_cap_kw: float = 50.0
        self._solar_cap_kw: float = 60.0
        self._wind_cap_kw: float = 40.0
        self._base_load_kw: float = 120.0
        self._ai_load_kw: float = 60.0
        self._critical_load_kw: float = 110.0
        self._import_cap_kw: float = 60.0

    def setup(self, scenario: ScenarioConfig, rng) -> None:
        params = dict(getattr(scenario, "params", {}) or {})
        sc = params.get("secondary_control", None)
        self.enabled = bool(sc) if not isinstance(sc, dict) else bool(sc.get("enabled", True))
        n = int(getattr(scenario, "n_microgrids", 4))
        self.nodes = [f"mg{i}" for i in range(n)]
        self._last_emit_s = None
        self._epoch = 0
        cp = 1.0
        if isinstance(sc, dict):
            cp = float(sc.get("control_period_s", 1.0))
        self._control_period_s = cp
        # Read the (cited) load-mix + capacity physical inputs from the SAME
        # scenario params the power provider uses, so the coordinated plan is
        # computed on the real mix. Defaults match AnalyticPowerProvider.
        self._smr_cap_kw = float(params.get("smr_capacity_kw", 50.0))
        self._solar_cap_kw = float(params.get("solar_capacity_kw", 60.0))
        self._wind_cap_kw = float(params.get("wind_capacity_kw", 40.0))
        self._base_load_kw = float(params.get("base_load_kw", 120.0))
        self._ai_load_kw = float(params.get("ai_load_kw", 60.0))
        self._critical_load_kw = float(params.get("critical_load_kw", 110.0))
        self._import_cap_kw = float(params.get("import_cap_kw", 60.0))
        # per-microgrid deployment portfolios (name -> serialized
        # MicrogridSpec dict). Empty on the legacy path, so _ders_for/_loads_for
        # take exactly today's global-scalar path (byte-identical). When present,
        # the secondary controller sizes each mg's DERs + loads from that mg's
        # real portfolio, while the comms DER_CTRL node structure stays decoupled
        # (MC-2): we keep the same 2-node der_ctrl.{mg}.{0,1} shape the comms
        # builder wires, sized from the portfolio's dispatchable / renew+storage
        # nameplate rather than one-node-per-unit.
        deployment = params.get("deployment")
        dep_list = (deployment or {}).get("microgrids", []) if isinstance(deployment, dict) else []
        self._dep_mg = {str(mg.get("name", f"mg{i}")): mg for i, mg in enumerate(dep_list)}

    def _ders_for(self, mg: str) -> List[DerCapacity]:
        """The two DER_CTRL capacities for ``mg`` (grid-forming SMR + BESS-like).

        The networked-microgrid builder wires two ``der_ctrl.mg{i}.{k}`` nodes per
        microgrid. We split the dispatchable nameplate across them (SMR + a
        battery-backed slice), matching the ``GenerationMix`` calibration — a
        physical input, not an EENS knob.

        on the deployment path, size the SAME 2-node structure from this
        microgrid's real portfolio — DER 0 = dispatchable (smr + fuel_cell +
        genset), DER 1 = renewables + storage (solar + wind + battery) — keeping
        the comms DER_CTRL taxonomy decoupled (MC-2).
        """
        mg_spec = self._dep_mg.get(mg)
        if mg_spec is not None:
            disp_kw = 0.0
            renew_stor_kw = 0.0
            for der in (mg_spec.get("ders", []) or []):
                kind = str(der.get("kind", ""))
                cap = float(der.get("capacity_kw", 0.0))
                if kind in ("smr", "fuel_cell", "diesel", "gas"):
                    disp_kw += cap
                elif kind in ("solar", "wind", "battery"):
                    renew_stor_kw += cap
            return [
                DerCapacity(der_id=f"der_ctrl.{mg}.0", capacity_kw=max(1.0, disp_kw), der_kind="smr"),
                DerCapacity(der_id=f"der_ctrl.{mg}.1", capacity_kw=max(1.0, renew_stor_kw), der_kind="bess"),
            ]
        return [
            DerCapacity(der_id=f"der_ctrl.{mg}.0", capacity_kw=self._smr_cap_kw, der_kind="smr"),
            DerCapacity(
                der_id=f"der_ctrl.{mg}.1",
                capacity_kw=max(1.0, self._solar_cap_kw + self._wind_cap_kw),
                der_kind="bess",
            ),
        ]

    def _loads_for(self, mg: str):
        """(base_load_kw, ai_load_kw, critical_load_kw, import_cap_kw) for ``mg``.

        Legacy path returns the global scalars (byte-identical); deployment path
        returns this microgrid's own ``LoadSpec`` values (flexible_load_kw maps to
        the ai/pulse load)."""
        mg_spec = self._dep_mg.get(mg)
        if mg_spec is not None:
            load = dict(mg_spec.get("load", {}) or {})
            return (
                float(load.get("base_load_kw", 120.0)),
                float(load.get("flexible_load_kw", 60.0)),
                float(load.get("critical_load_kw", 110.0)),
                float(load.get("import_cap_kw", 60.0)),
            )
        return (self._base_load_kw, self._ai_load_kw, self._critical_load_kw, self._import_cap_kw)

    def step(self, world: WorldState) -> None:
        if not self.enabled:
            return
        t_s = float(world.clock.t_s)
        # Emit on the control-period cadence (1 s default), matching the protocol.
        if self._last_emit_s is not None and (t_s - self._last_emit_s) < (self._control_period_s - 1e-9):
            return
        self._last_emit_s = t_s
        self._epoch += 1
        issued_ms = int(round(t_s * 1000.0))

        setpoints: Dict[str, Dict[str, Any]] = {}
        for mg in self.nodes:
            ders = self._ders_for(mg)
            # Coordinated demand/deficit from the cited load mix. The AI pulse is
            # not modelled here (the setpoint VALUES do not enter EENS — only their
            # delivery does); the controller sees the base coordinated
            # dispatch. served_demand is the load the DERs must supply after import.
            # per-mg loads on the deployment path (else global scalars).
            base_load_kw, ai_load_kw, critical_load_kw, import_cap_kw = self._loads_for(mg)
            total_load_kw = base_load_kw + ai_load_kw
            served_demand_kw = max(0.0, total_load_kw - import_cap_kw)
            # Deficit vs dispatchable DER capacity (drives coordinated_shed_frac).
            der_cap_kw = sum(max(0.0, d.capacity_kw) for d in ders)
            deficit_kw = max(0.0, served_demand_kw - der_cap_kw)
            plans = self.controller.compute_setpoints(
                mg=mg,
                ders=ders,
                served_demand_kw=served_demand_kw,
                total_load_kw=total_load_kw,
                critical_load_kw=critical_load_kw,
                deficit_kw=deficit_kw,
                epoch=self._epoch,
                issued_ms=issued_ms,
            )
            for plan in plans:
                # The protocol reads a {der_id: setpoint_fields} map (mode 2); it
                # re-stamps kind/mg/der/epoch/issued_ms, so we hand it the control
                # fields keyed by der id.
                setpoints[str(plan["der"])] = {
                    "p_setpoint_pu": float(plan["p_setpoint_pu"]),
                    "q_setpoint_pu": float(plan["q_setpoint_pu"]),
                    "f_restore_hz": float(plan["f_restore_hz"]),
                    "v_restore_pu": float(plan["v_restore_pu"]),
                    "shed_plan_frac": float(plan["shed_plan_frac"]),
                }
        world.extra[SECONDARY_SETPOINTS_KEY] = setpoints


class PriorityActionTransportProvider(Provider):
    """QSDC/KAK transport for ``PRIORITY_ACTION`` messages.

    This provider
    routes PRIORITY_ACTION emission through :class:`QSDCKakProtocol`
    (``priority_action_protocol="qsdc_kak"``) or
    :class:`ClassicalPriorityActionProtocol`
    (``priority_action_protocol="classical"``, the default). Both share the
    SAME real ``QKDKeyPool`` (via :meth:`AnalyticQuantumLinkProvider.get_pool`
    /``SequenceQuantumLinkProvider`` when it exposes an equivalent — see
    :meth:`_resolve_pool_lookup`), so a scenario can show a genuine,
    measurable pool-level difference between the two paths, per the
    design (before this, NOTHING in v2 drew from
    the pool for any message).

    **Default OFF / byte-identical.** With no ``legit_priority_action_at_s``
    scenario param, this provider emits nothing — existing scenarios (and the
    38/38 regression) see zero behavior change. This is ALSO how a scenario
    injects a single legitimate (non-attack) PRIORITY_ACTION for the KAK
    acceptance test: at exactly ``legit_priority_action_at_s`` it constructs
    and emits one PRIORITY_ACTION message from the coordinator to
    ``legit_priority_action_link``'s far endpoint, transported per
    ``priority_action_protocol``. No existing protocol in ``quam/proto/
    examples.py`` emits PRIORITY_ACTION at all, so this is new, explicit
    test-harness-shaped code (mirrors how ``regression.py``'s own
    ``_fidelity_tracks_qber_probe`` hand-builds a minimal scenario rather
    than reusing a threat class for a non-attack purpose).

    Placement: **before** ``LayeredCommsProvider`` (like
    ``SecondarySetpointProvider``) so an emitted message is admitted the SAME
    tick. Runs **after** the quantum provider (needs its pool accessor).
    """

    name = "priority_action_transport"

    def __init__(self) -> None:
        self.protocol_name: str = "classical"
        self.kak: Optional[QSDCKakProtocol] = None
        self.classical: Optional[ClassicalPriorityActionProtocol] = None
        self.legit_at_s: Optional[float] = None
        self.legit_link: str = "mg0-mg1"
        self._fired = False
        self._quantum_provider: Any = None  # bound post-construction by build_providers

    def bind_quantum_provider(self, quantum_provider: Any) -> None:
        """Give this provider a reference to the quantum provider's pools.

        Called by :func:`build_providers` AFTER both providers exist (avoids
        ordering-dependent construction).
        """
        self._quantum_provider = quantum_provider

    def _pool_lookup(self, link: str):
        qp = self._quantum_provider
        get_pool = getattr(qp, "get_pool", None)
        if callable(get_pool):
            return get_pool(link)
        return None

    def setup(self, scenario: ScenarioConfig, rng) -> None:
        params = dict(getattr(scenario, "params", {}) or {})
        self.protocol_name = str(params.get("priority_action_protocol", "classical")).lower()
        noise_model = str(params.get("quantum_noise_model", "depolarizing"))
        self.kak = QSDCKakProtocol(noise_model=noise_model, key_pool_lookup=self._pool_lookup, rng=rng)
        self.classical = ClassicalPriorityActionProtocol(key_pool_lookup=self._pool_lookup)

        legit = params.get("legit_priority_action_at_s", None)
        self.legit_at_s = float(legit) if legit is not None else None
        self.legit_link = str(params.get("legit_priority_action_link", "mg0-mg1"))
        self._fired = False

    def step(self, world: WorldState) -> None:
        if self.legit_at_s is None or self._fired:
            return
        t_s = float(world.clock.t_s)
        if t_s < self.legit_at_s - 1e-9:
            return
        self._fired = True

        u, v = self.legit_link.split("-", 1)
        created_ms = int(round(t_s * 1000.0))
        msg = Message(
            msg_id=-(created_ms + 1),  # negative id namespace: avoids threat-provider id collisions
            created_ms=created_ms,
            src=mgcc_node(u),
            dst=mgcc_node(v),
            msg_type=MsgType.PRIORITY_ACTION,
            priority=100,
            deadline_ms=3,  # GOOSE-tier PRIORITY_ACTION budget (message_classes.py)
            size_bytes=32,
            requires_auth=True,
            requires_anon=False,
            is_attack=False,
            payload={"kind": "legitimate_emergency_action", "action": "shed_load_emergency",
                     "shed_frac_target": 0.1},
        )

        transport = self.kak if self.protocol_name == "qsdc_kak" else self.classical
        success, protocol_used, metrics = transport.transmit_priority_action(
            msg, self.legit_link, t_s, world
        )
        world.extra["priority_action_transport_result"] = {
            "success": success, "protocol_used": protocol_used, "metrics": dict(metrics),
        }
        world.extra.setdefault(MESSAGES, []).append(msg)


class QSTTProvider(Provider):
    """QSTT: closes T4 (GPS/clock-spoof) via a trustworthy
    two-way clock-offset observable.

    Reads the physical channel asymmetry ``GPSSpoofThreatProvider`` publishes
    (``QSTT_CHANNEL_DT_S`` — a real timing observable, not a ground-truth
    label), compares it against the exact per-bus χ² break-even (the SAME
    computation T4's own attacker uses, via :class:`QSTTDetector`), and —
    when detected — gates (zeros) ``MEASUREMENT_FDI`` so the operator does not
    act on the spoofed measurement bias.

    **Default OFF / byte-identical.** Absent ``params["qstt"]``, this
    provider writes nothing to ``world.qstt``/``world.extra`` and every
    existing scenario (incl. plain T4 scenarios) is byte-for-byte unchanged.

    **Placement (exact, per the design):** AFTER ``GPSSpoofThreatProvider``
    (must see its ``QSTT_CHANNEL_DT_S`` write for THIS tick) and BEFORE
    ``power`` (must gate ``MEASUREMENT_FDI`` before the solver consumes it) —
    the same "must run after the producer, before the consumer" ordering
    ``PriorityActionTransportProvider``/``priority_action_transport`` already
    established relative to ``AnalyticThreatProvider``.
    """

    name = "qstt"

    def __init__(self) -> None:
        self.active = False
        self.target_bus_idx = None
        self._detector = None

    def setup(self, scenario: ScenarioConfig, rng) -> None:
        params = dict(getattr(scenario, "params", {}) or {})
        cfg_raw = params.get("qstt", None)
        self.active = bool(cfg_raw) and (not isinstance(cfg_raw, dict) or cfg_raw.get("enabled", True))
        self._detector = None
        self.target_bus_idx = None
        if not self.active:
            return

        cfg = cfg_raw if isinstance(cfg_raw, dict) else {}
        # Build QSTT's OWN estimator from the SAME feeder the solver solves and
        # T4's attacker uses (shared-topology discipline, gps_spoof.py:109-125
        # mirrored exactly) -- any failure -> disarm, matching every other
        # opt-in threat/defense provider's fail-safe contract.
        try:
            if str(params.get("power_backend", "analytic")) != "solver":
                self.active = False
                return
            from quam.power.feeders import build_feeder
            from quam.power.estimator import build_feeder_estimator

            net, feeder = build_feeder(str(getattr(scenario, "feeder", "cigre_mv")))
            est, _limits, _is_line, _order, _sn = build_feeder_estimator(
                net, feeder.pcc_bus, head_line_limit_mw=params.get("head_line_limit_mw", None),
            )
            if est is None or not est.adjacency_idx:
                self.active = False
                return
            override = cfg.get("target_bus_idx", None)
            self.target_bus_idx = (
                int(override) if override is not None else int(est.adjacency_idx[0][0])
            )
            self._detector = QSTTDetector(est=est, monitored_bus_idx=self.target_bus_idx)
        except Exception:
            self.active = False

    def step(self, world: WorldState) -> None:
        if not self.active or self._detector is None:
            return

        bus_key = f"bus{self.target_bus_idx}"
        channel = world.extra.get(QSTT_CHANNEL_DT_S, {}) or {}
        measured_dt_s = float(channel.get(bus_key, 0.0))

        result = self._detector.detect(measured_dt_s)
        world.qstt.measured_dt_s[bus_key] = result["measured_dt_s"]
        world.qstt.breakeven_dt_s[bus_key] = result["breakeven_dt_s"]
        world.qstt.spoof_detected[bus_key] = result["spoof_detected"]

        if result["spoof_detected"]:
            # Authenticated timing flags this measurement bias as spoofed --
            # the operator does not act on it (gating seam).
            world.extra.pop(MEASUREMENT_FDI, None)


class QCSNProvider(Provider):
    """QCSN: networked QSTT (WAN-scale T4).


    Generalizes single-link :class:`QSTTProvider` to an M-of-N coverage bank
    over a coordinated multi-bus spoof
    (:class:`~quam.threats.gps_spoof_multi.MultiBusGPSSpoofThreatProvider`):
    for each bus in its OWN ``covered_buses`` set, reads that bus's measured
    Δt from the (now possibly multi-entry) ``QSTT_CHANNEL_DT_S`` dict and, if
    detected, SUBTRACTS the reconstructed per-bus contribution from
    ``MEASUREMENT_FDI`` (:class:`~quam.proto.quantum.qcsn.QCSNCoverageBank`,
    per-bus SUBTRACTIVE gating — NOT :class:`QSTTProvider`'s whole-vector
    pop, which would be physically dishonest once more than one bus can be
    spoofed: an operator can only correct buses it actually observes).
    Un-covered buses' bias survives — a genuine, quantifiable residual under
    partial coverage, the WAN-scale gap QCSN closes.

    **Default OFF / byte-identical.** Absent ``params["qcsn"]``, this
    provider writes nothing to ``world.extra`` and every existing scenario
    (incl. every single-bus T4/QSTT scenario) is byte-for-byte unchanged.

    **Placement:** identical seam to ``QSTTProvider`` — AFTER the threat
    (sees this tick's ``QSTT_CHANNEL_DT_S`` write) and BEFORE ``power``
    (gates ``MEASUREMENT_FDI`` before the solver consumes it).

    **Honest scope:** the ADMIT direction is unit-level only —
    no shipped scenario produces legitimately clock-authenticated telemetry
    (the same QSTT/QMA boundary); QCSN's genuine scenario closure is the
    reject/correct direction against the real (now multi-bus) T4 attack.
    """

    name = "qcsn"

    def __init__(self) -> None:
        self.active = False
        self.covered_bus_idxs: List[int] = []
        self._bank: Optional[QCSNCoverageBank] = None

    def setup(self, scenario: ScenarioConfig, rng) -> None:
        params = dict(getattr(scenario, "params", {}) or {})
        cfg_raw = params.get("qcsn", None)
        self.active = bool(cfg_raw) and (not isinstance(cfg_raw, dict) or cfg_raw.get("enabled", True))
        self._bank = None
        self.covered_bus_idxs = []
        if not self.active:
            return

        cfg = cfg_raw if isinstance(cfg_raw, dict) else {}
        try:
            if str(params.get("power_backend", "analytic")) != "solver":
                self.active = False
                return
            from quam.power.feeders import build_feeder
            from quam.power.estimator import build_feeder_estimator

            net, feeder = build_feeder(str(getattr(scenario, "feeder", "cigre_mv")))
            est, _limits, _is_line, _order, _sn = build_feeder_estimator(
                net, feeder.pcc_bus, head_line_limit_mw=params.get("head_line_limit_mw", None),
            )
            if est is None or not est.adjacency_idx:
                self.active = False
                return
            covered = cfg.get("covered_buses", None)
            if covered is None:
                self.active = False
                return
            self.covered_bus_idxs = [int(b) for b in covered]
            self._bank = QCSNCoverageBank(est=est, covered_bus_idxs=self.covered_bus_idxs)
        except Exception:
            self.active = False

    def step(self, world: WorldState) -> None:
        if not self.active or self._bank is None:
            return
        measurement_fdi = world.extra.get(MEASUREMENT_FDI)
        if measurement_fdi is None:
            return

        channel = world.extra.get(QSTT_CHANNEL_DT_S, {}) or {}
        result = self._bank.correct(measurement_fdi, channel)
        world.extra[MEASUREMENT_FDI] = result["corrected"]
        world.extra[QCSN_STATS] = {
            "n_covered": result["n_covered"],
            "n_detected": result["n_detected"],
            "n_corrected": result["n_corrected"],
            "per_bus": {str(k): v for k, v in result["per_bus"].items()},
        }


class QMAProvider(Provider):
    """QMA: QKD-authenticated measurement integrity — closes T1 (the
    FDI-vs-WLS gap classical checks leave open).
    See ``quam.proto.quantum.qma``'s
    module docstring for the full design/disclosures.

    A **drop-in sibling of** :class:`QSTTProvider`, on the identical seam: it runs
    AFTER ``FDIThreatProvider`` (sees this tick's ``MEASUREMENT_FDI`` write) and
    BEFORE ``power`` (gates the slot before the solver consumes it), and on a MAC
    failure does the identical ``world.extra.pop(MEASUREMENT_FDI, None)`` — differing
    from QSTT only in the decision rule (a Wegman–Carter ITS-MAC verify keyed by real
    QKD bits, instead of QSTT's timing-χ²). Owns a dedicated
    :class:`~quam.proto.quantum.qma.QMAAuthorizer` (reuses the QDS ``toeplitz_hash``
    core + ``QDSKeyPools``), refilled each tick from the real
    ``world.quantum.link_key_rate_bps`` (fail-closed under key starvation).

    **The T1 closure (REJECT direction):** ``FDIThreatProvider`` writes a raw untagged
    array to ``MEASUREMENT_FDI`` — by the authenticated-telemetry contract this is
    unauthenticated, so :meth:`QMAAuthorizer.authenticate` returns ``None`` → the slot
    is popped → the solver's ``_measurement_fdi`` reads zeros → clean ``z_true`` → the
    real overload re-appears → protective curtailment is restored to the no-FDI
    baseline (the χ² detector stays blind throughout; that is the gap QMA closes). A
    genuinely tagged, valid intake is instead admitted (its bare vector restored to the
    slot) — but no shipped scenario produces one (the disclosed admit-direction limit).

    **Default OFF / byte-identical.** Absent ``params["qma"]`` (a truthy value), this
    provider is inert and touches NOTHING — ``MEASUREMENT_FDI`` is untouched and every
    existing scenario is byte-for-byte unchanged (mirrors the ``gps_spoof``/``qstt``/
    ``byzantine_agreement`` opt-in convention). Requires the solver backend (the T1
    seam only exists there); disarms on the analytic backend.
    """

    name = "qma"

    def __init__(self) -> None:
        self.active = False
        self.authorizer: Optional[QMAAuthorizer] = None

    def setup(self, scenario: ScenarioConfig, rng) -> None:
        params = dict(getattr(scenario, "params", {}) or {})
        cfg_raw = params.get("qma", None)
        self.active = bool(cfg_raw) and (not isinstance(cfg_raw, dict) or cfg_raw.get("enabled", True))
        self.authorizer = None
        if not self.active:
            return
        # The T1 measurement seam only exists on the solver path (analytic power
        # has no WLS estimator / MEASUREMENT_FDI consumer) -- disarm otherwise,
        # matching FDIThreatProvider/QSTTProvider's own solver-only gating.
        if str(params.get("power_backend", "analytic")) != "solver":
            self.active = False
            return
        self.authorizer = QMAAuthorizer()
        self.authorizer.setup_keys(rng)

    def step(self, world: WorldState) -> None:
        if not self.active or self.authorizer is None:
            return
        # Refill the sensor->operator key pool from THIS tick's published secret-key
        # rate (same discipline QDS/KAK/QCKA/Q-BA use); under KeyExhaustionAttack the
        # rate -> 0 and the pool starves (fail-closed authentication).
        rate_map = dict(getattr(world.quantum, "link_key_rate_bps", {}) or {})
        self.authorizer.refill(rate_map, float(world.clock.step_s))

        payload = world.extra.get(MEASUREMENT_FDI)
        if payload is not None:
            admitted = self.authorizer.authenticate(payload)
            if admitted is None:
                # MAC failure (incl. the raw untagged FDI write) -> the operator does
                # not act on the unauthenticated measurement bias (the identical QSTT
                # gating pop). The solver then reads zeros -> clean z_true.
                world.extra.pop(MEASUREMENT_FDI, None)
            else:
                # Authenticated intake: hand the solver the bare vector it expects
                # (admit direction; unit-level only in shipped scenarios).
                world.extra[MEASUREMENT_FDI] = admitted

        world.extra[QMA_STATS] = self.authorizer.stats_snapshot()


class PQCProvider(Provider):
    """PQC baseline: a post-quantum-crypto classical-defense provider that
    models the ML-KEM (FIPS 203) key-establishment cost + confidentiality ledger a
    Harvest-Now-Decrypt-Later adversary attacks. See ``quam.crypto.pqc`` /
    ``quam.crypto.pqc_math`` for the full
    design + honest disclosures.

    A **drop-in sibling of** :class:`QMAProvider` on an INDEPENDENT seam: it needs no
    QKD key material (PQC is classical), touches no message/control flow, and writes
    only ``world.extra[PQC_ESTABLISHED]``. Each handshake period, for each inter-MGCC
    chain link, it models one ML-KEM handshake — charging the cited compute latency +
    wire bytes and growing the per-link ledger of harvestable ciphertext bytes +
    established-secret bits (COUNTS only; no secret ever touches WorldState).

    **Default OFF / byte-identical.** Absent ``params["pqc"]`` (truthy) this provider
    is inert and touches NOTHING, so every existing scenario is byte-for-byte
    unchanged (mirrors the ``qma``/``qcsn`` opt-in convention). Independent of the
    power/quantum backend (classical crypto runs on the analytic path).
    """

    name = "pqc"

    def __init__(self) -> None:
        self.active = False
        self.authorizer: Optional[PQCAuthorizer] = None
        self.links: List[str] = []

    def setup(self, scenario: ScenarioConfig, rng) -> None:
        from quam.crypto import pqc_math as _pm

        params = dict(getattr(scenario, "params", {}) or {})
        cfg_raw = params.get("pqc", None)
        self.active = bool(cfg_raw) and (not isinstance(cfg_raw, dict) or cfg_raw.get("enabled", True))
        self.authorizer = None
        self.links = []
        if not self.active:
            return
        cfg = cfg_raw if isinstance(cfg_raw, dict) else {}
        kem = str(cfg.get("kem_paramset", _pm.DEFAULT_KEM))
        sig = str(cfg.get("sig_paramset", _pm.DEFAULT_SIG))
        # A misconfigured parameter set is a scenario error -> fail loudly, don't
        # silently disarm (matches gps_spoof_multi's setup-time contract guard).
        if kem not in _pm.ML_KEM_SIZES:
            raise RuntimeError(f"PQCProvider: unknown kem_paramset {kem!r}; known {sorted(_pm.ML_KEM_SIZES)}")
        if sig not in _pm.ML_DSA_SIZES:
            raise RuntimeError(f"PQCProvider: unknown sig_paramset {sig!r}; known {sorted(_pm.ML_DSA_SIZES)}")
        # I1: ``key_exchange="X25519"`` records the PRE-MIGRATION classical baseline
        # (TLS 1.3 ECDHE) instead of ML-KEM, so HNDL can show the break a CRQC really
        # makes. Unknown names fail loudly, like the parameter sets above.
        kex = str(cfg.get("key_exchange", "") or "")
        if kex and kex not in _pm.CLASSICAL_KEX and kex not in _pm.ML_KEM_SIZES:
            raise RuntimeError(f"PQCProvider: unknown key_exchange {kex!r}; known "
                               f"{sorted(_pm.CLASSICAL_KEX) + sorted(_pm.ML_KEM_SIZES)}")
        period = float(cfg.get("handshake_period_s", _pm.PQC_HANDSHAKE_PERIOD_S))
        self.links = chain_links(int(getattr(scenario, "n_microgrids", 0) or 0))
        self.authorizer = PQCAuthorizer(kem_paramset=kem, sig_paramset=sig, handshake_period_s=period,
                                        key_exchange=kex)
        self.authorizer.setup_keys(rng)

    def step(self, world: WorldState) -> None:
        if not self.active or self.authorizer is None:
            return
        t_s = float(world.clock.t_s)
        for link in self.links:
            self.authorizer.maybe_establish(link, t_s)
        world.extra[PQC_ESTABLISHED] = self.authorizer.ledger_snapshot()


class ConferenceMulticastProvider(Provider):
    """QCKA-N=4: the first real inter-MGCC conference-keyed multicast flow.
    See
    ``quam.proto.quantum.qcka_multicast`` for the full design/disclosures.

    A SINGLE provider owning the shared N-party conference key, playing BOTH roles
    across the one-tick comms lag (the ``priority_action_transport`` pattern):

    * **Producer** — once per period, the proposer MGCC emits ONE conference-keyed
      ``restore_coord`` multicast per peer (the other N−1) onto the ``MESSAGES`` bus;
      ``LayeredCommsProvider`` routes them over the REAL ``_INTER_MGCC``
      ``QUANTUM_CHANNEL`` links (next tick's admit) → ``DELIVERED_MESSAGES``.
    * **Gate** — each tick, for every delivered conference multicast: authenticated-
      decrypt + verify the group-MAC using ONLY its own conference-key state + the
      payload (never ``is_attack``). On admit → RE-ESTABLISH the target mg's delivered
      ``control_quality`` (a disclosed modeling abstraction) by writing
      ``ACCEPTED_CONTROL_INTENT[target]["control_quality"]=1.0`` → the power provider's
      ``effective_control_quality`` restores coordinated control → EENS drops (the
      project's FIRST genuine grid-effect ADMIT closure). On MAC-fail (a forged/
      replayed multicast) → reject (``DROPPED_BLOCKED``), no grid effect.

    **Default OFF / byte-identical.** Absent ``params["qcka_multicast"]`` (truthy),
    this provider is inert and writes nothing — every existing scenario is
    byte-for-byte unchanged. ``params["qcka_multicast"]={"forge": True}`` models an
    attacker injecting forged (unkeyed) multicasts (the reject direction); a real
    ``SpoofingAttack``-driven harmful-shed variant is a separate future extension.

    Placement: AFTER ``comms`` (sees ``DELIVERED_MESSAGES``) and AFTER
    ``PolicyDefenseProvider`` / just before ``power`` (merges ``control_quality``
    additively into this tick's ``ACCEPTED_CONTROL_INTENT`` — only ADDS a key for the
    multicast's target node, never mutates existing intent). Zero edits to any closed
    primitive (reuses ``qcka_n_math`` + ``QCKAConferenceKey`` + ``qma_math`` by import).
    """

    name = "conference_multicast"

    def __init__(self) -> None:
        self.active = False
        self.authorizer: Optional[ConferenceMulticastAuthorizer] = None
        self.proposer = 0
        self.peers: List[int] = []
        self.forge = False
        self.period_s = 0.0
        self._analytic_rate = 0.0
        self._on_sequence = False
        self._ghz4_link: Optional[str] = None
        self._quantum_provider: Any = None
        self._last_emit: Optional[float] = None
        self._next_msg_id = 90_000_000  # high base -> no collision with other providers
        self._gate = {"gate_admitted": 0, "gate_rejected": 0}

    def bind_quantum_provider(self, quantum_provider: Any) -> None:
        """Give this provider a reference to the quantum provider's GHZ stats
        (N=4 path). Called by :func:`build_providers` AFTER both
        providers exist -- the SAME ordering discipline
        :class:`QCKAProvider` / :class:`PriorityActionTransportProvider` use.
        """
        self._quantum_provider = quantum_provider

    def setup(self, scenario: ScenarioConfig, rng) -> None:
        params = dict(getattr(scenario, "params", {}) or {})
        cfg_raw = params.get("qcka_multicast", None)
        self.active = bool(cfg_raw) and (not isinstance(cfg_raw, dict) or cfg_raw.get("enabled", True))
        self.authorizer = None
        if not self.active:
            return
        cfg = cfg_raw if isinstance(cfg_raw, dict) else {}
        n_mg = int(getattr(scenario, "n_microgrids", 4))
        self.proposer = int(cfg.get("proposer", 0))
        self.peers = [i for i in range(n_mg) if i != self.proposer]
        self.forge = bool(cfg.get("forge", False))
        self.period_s = float(cfg.get("period_s", 0.0))  # 0 => emit every tick
        self._analytic_rate = float(cfg.get("analytic_key_bits_per_tick", 100_000.0))
        self._on_sequence = str(params.get("quantum_backend", "analytic")) == "sequence"
        # Which N=4 GHZ link to pull real measured stats from
        # (the SAME param SequenceQuantumLinkProvider itself reads). Absent ->
        # sequence-backend runs still fall back to the analytic-rate funded
        # placeholder (byte-identical to pre-Step-3 behavior).
        ghz4_link = params.get("quantum_ghz4_link")
        self._ghz4_link = str(ghz4_link) if ghz4_link else None
        self._last_emit = None
        self.authorizer = ConferenceMulticastAuthorizer()
        self.authorizer.setup_keys(rng)

    def _ghz_stats_lookup(self) -> Optional[Dict[str, Any]]:
        qp = self._quantum_provider
        get_ghz_stats = getattr(qp, "get_ghz_stats", None)
        if callable(get_ghz_stats) and self._ghz4_link is not None:
            return get_ghz_stats(self._ghz4_link)
        return None

    def step(self, world: WorldState) -> None:
        if not self.active or self.authorizer is None:
            return
        # Refill the conference-key pool. Sequence backend: real measured
        # N=4 GHZ output when quantum_ghz4_link is configured (Step-3
        # substrate path, fail-closed under real QBER starvation / before the
        # first fusion completes -- ghz_stats is None, refill is a no-op,
        # UNCHANGED from the pre-Step-3 gap for any scenario that doesn't set
        # quantum_ghz4_link). Analytic backend: the funded placeholder
        # (see authorizer docstring) -- unchanged.
        if self._on_sequence:
            self.authorizer.refill(self._ghz_stats_lookup(), analytic_rate_bits=0.0)
        else:
            self.authorizer.refill(None, analytic_rate_bits=self._analytic_rate)

        # -- GATE: verify this tick's delivered conference multicasts --
        delivered = world.extra.get(DELIVERED_MESSAGES, []) or []
        intent = world.extra.get(ACCEPTED_CONTROL_INTENT)
        if not isinstance(intent, dict):
            intent = {}
            world.extra[ACCEPTED_CONTROL_INTENT] = intent
        for msg in delivered:
            payload = getattr(msg, "payload", {}) or {}
            if not payload.get("qcka_multicast"):
                continue
            cmd = self.authorizer.decrypt_command(payload.get("ciphertext"), payload.get("otp_id"))
            ok = cmd is not None and self.authorizer.verify_command(
                cmd, payload.get("qcka_tag"), payload.get("otp_id")
            )
            if ok and isinstance(cmd, dict) and cmd.get("op") == "restore_coord":
                target = str(cmd.get("target_mg", ""))
                if target:
                    node = intent.setdefault(target, {})
                    if isinstance(node, dict):
                        node["control_quality"] = 1.0  # re-established coordinated control
                    self._gate["gate_admitted"] += 1
            else:
                # A forged/replayed/garbled multicast (decrypt-fail OR MAC-fail) -> reject.
                self._gate["gate_rejected"] += 1
                try:
                    msg.mark_dropped(DeliveryStatus.DROPPED_BLOCKED, "qcka_verify_failed")
                except Exception:
                    pass

        # -- PRODUCER: emit conference-keyed multicasts for NEXT tick's admit --
        t_s = float(world.clock.t_s)
        due = (
            self.period_s <= 0.0
            or self._last_emit is None
            or (t_s - self._last_emit) >= (self.period_s - 1e-9)
        )
        if due:
            self._last_emit = t_s
            self._emit_multicasts(world)

        snap = self.authorizer.stats_snapshot()
        snap.update(self._gate)
        world.extra[QCKA_GATE_STATS] = snap

    def _emit_multicasts(self, world: WorldState) -> None:
        created = int(round(float(world.clock.t_s) * 1000.0))
        bus = world.extra.setdefault(MESSAGES, [])
        src = mgcc_node(f"mg{self.proposer}")
        for peer in self.peers:
            target_mg = f"mg{peer}"
            command = {
                "cmd_id": self._next_msg_id,
                "epoch": int(float(world.clock.t_s)),
                "op": "restore_coord",
                "target_mg": target_mg,
            }
            if self.forge:
                # Forger lacks the conference key -> an unkeyed/garbage payload that
                # the gate's authenticated-decrypt + MAC-verify rejects.
                tagged = {"otp_id": 0, "qcka_tag": "00" * (128 // 8), "ciphertext": (b"\x00" * 8).hex()}
            else:
                tagged = self.authorizer.tag_command(command)
                if tagged is None:
                    continue  # conference-key pool starved -> fail-closed (no multicast)
            payload = {
                "qcka_multicast": True,
                "otp_id": tagged["otp_id"],
                "qcka_tag": tagged["qcka_tag"],
                "ciphertext": tagged["ciphertext"],
            }
            bus.append(Message(
                msg_id=self._next_msg_id, created_ms=created, src=src, dst=mgcc_node(target_mg),
                msg_type=MsgType.CONTROL_SETPOINT, priority=60, deadline_ms=1000, size_bytes=256,
                requires_auth=True, is_attack=self.forge,
                attack_label=("qcka_multicast_forge" if self.forge else ""),
                payload=payload,
            ))
            self._next_msg_id += 1


class QCKAProvider(Provider):
    """QCKA: produces real N=3 conference-key material from
    the SeQUeNCe GHZ-fusion substrate.

    Owns a :class:`QCKAConferenceKey` (a fresh key-pool instance, keyed by
    the GHZ link's own name — NOT a reuse of any pairwise ``QKDKeyPool``,
    refilled each tick from the REAL measured GHZ output pulled via
    ``SequenceQuantumLinkProvider.get_ghz_stats`` (bound after construction,
    mirroring :class:`PriorityActionTransportProvider`'s exact
    ``bind_quantum_provider`` pattern — avoids an ordering-dependent
    constructor).

    **Default OFF / byte-identical.** Active only when BOTH
    ``params["quantum_ghz_link"]`` (which link to build as GHZ — the SAME
    param :class:`SequenceQuantumLinkProvider` itself reads) AND
    ``params["qcka"]`` (a truthy dict; absent -> inert) are set — mirroring
    the codebase's established ``bool(cfg_raw) and (...)`` opt-in convention
    (``gps_spoof.py``/``qss`` wiring). With either absent, this provider
    writes nothing and every existing scenario is byte-for-byte unchanged.

    Placement: after ``quantum`` (needs its ``get_ghz_stats`` output for
    THIS tick — the quantum provider's own ``step()`` already ran earlier in
    the chain, publishing this tick's fresh worker response).
    """

    name = "qcka"

    def __init__(self) -> None:
        self.active = False
        self.link: Optional[str] = None
        self.conference_key: Optional[QCKAConferenceKey] = None
        self._quantum_provider: Any = None

    def bind_quantum_provider(self, quantum_provider: Any) -> None:
        """Give this provider a reference to the quantum provider's GHZ stats.

        Called by :func:`build_providers` AFTER both providers exist (the
        SAME ordering discipline ``PriorityActionTransportProvider`` uses).
        """
        self._quantum_provider = quantum_provider

    def setup(self, scenario: ScenarioConfig, rng) -> None:
        params = dict(getattr(scenario, "params", {}) or {})
        ghz_link = params.get("quantum_ghz_link")
        qcka_cfg = params.get("qcka", None)
        self.active = bool(ghz_link) and bool(qcka_cfg)
        self.conference_key = None
        self.link = None
        if not self.active:
            return
        self.link = str(ghz_link)
        self.conference_key = QCKAConferenceKey(link=self.link)

    def _ghz_stats_lookup(self) -> Optional[Dict[str, Any]]:
        qp = self._quantum_provider
        get_ghz_stats = getattr(qp, "get_ghz_stats", None)
        if callable(get_ghz_stats) and self.link is not None:
            return get_ghz_stats(self.link)
        return None

    def step(self, world: WorldState) -> None:
        if not self.active or self.conference_key is None:
            return
        ghz_stats = self._ghz_stats_lookup()
        self.conference_key.refill_from_ghz_stats(ghz_stats)
        # Lightweight, additive telemetry snapshot -- NOT the pool object
        # itself (the pool lives inside QCKAConferenceKey,
        # never on WorldState, mirroring the pairwise QKDKeyPool contract).
        world.extra["qcka_stats"] = {
            "link": self.link,
            "level_bits": self.conference_key.level_bits,
            **dict(self.conference_key.stats),
        }


class ByzantineAgreementProvider(Provider):
    """Q-BA: QDS-authenticated detectable Byzantine agreement among
    MGCCs (independently
    re-verified) — see ``quam.proto.quantum.qba``'s module docstring for the
    full design/disclosure.

    Owns a :class:`~quam.proto.quantum.qba.QBAAuthorizer` (a DEDICATED QDS
    verifier — not shared with ``PolicyDefenseProvider``'s own
    ``command_signing="qds"`` verifier, if separately armed). Each tick,
    refills the authorizer's key pools from the REAL
    ``world.quantum.link_key_rate_bps`` (the SAME per-tick refill discipline
    QDS/KAK/QCKA all already use) and republishes every resolved decision
    into ``world.extra[QBA_AGREED_DECISION]`` so ``PolicyDefenseProvider``'s
    admission gate can consume it.

    **Default OFF / byte-identical.** Absent ``params["byzantine_agreement"]``
    (a truthy dict), this provider does nothing and writes nothing —
    mirroring the codebase's established ``bool(cfg_raw) and (...)`` opt-in
    convention (``gps_spoof.py``/``qss``/``qcka`` wiring).

    **Honest limitation, disclosed proactively (the SAME shape as QSS's own):**
    no production
    code path anywhere in this codebase drives a legitimate multi-party
    Q-BA round today (no organic MGCC-to-MGCC consensus message flow exists
    to trigger one). Concretely: in a real scenario, ``resolve()`` is never
    called by anything, so ``world.extra[QBA_AGREED_DECISION]`` stays empty
    and EVERY catastrophic ``forced_shed_frac`` intent is rejected for lack
    of a committed decision — including a hypothetical legitimate one. This
    provider still does real, verifiable work (key-pool refill; and its
    ``QBAAuthorizer`` is exercised directly, end-to-end, by
    ``_selftest_qba.py``'s unit-level commit/abort checks) — it is the
    REJECT direction (against a real, unmodified ``InsiderThreatAttack``)
    that is proven at full scenario level.

    Placement: after ``qcka`` (mirrors its ordering — after ``quantum``,
    needs this tick's ``link_key_rate_bps``) and BEFORE
    ``PolicyDefenseProvider`` (so any resolved decision is present when the
    gate's Phase A consumes it).
    """

    name = "byzantine_agreement"

    def __init__(self) -> None:
        self.active = False
        self.authorizer: Optional[QBAAuthorizer] = None

    def setup(self, scenario: ScenarioConfig, rng) -> None:
        params = dict(getattr(scenario, "params", {}) or {})
        cfg_raw = params.get("byzantine_agreement", None)
        self.active = bool(cfg_raw) and (not isinstance(cfg_raw, dict) or cfg_raw.get("enabled", True))
        self.authorizer = None
        if not self.active:
            return
        cfg = cfg_raw if isinstance(cfg_raw, dict) else {}
        n_mg = int(getattr(scenario, "n_microgrids", 3))
        f = int(cfg.get("f", 1))
        self.authorizer = QBAAuthorizer(n_microgrids=n_mg, f=f)
        self.authorizer.setup_keys(rng)

    def step(self, world: WorldState) -> None:
        if not self.active or self.authorizer is None:
            return
        rate_map = dict(getattr(world.quantum, "link_key_rate_bps", {}) or {})
        self.authorizer.refill(rate_map, float(world.clock.step_s))

        # Republish every request this authorizer has ever resolved (cheap:
        # scenario request counts are small; mirrors QCKA's own per-tick
        # stats-snapshot republish pattern). Never grows unbounded relative
        # to real request volume, and absent any propose()/resolve() calls
        # (today's honest-limitation case) this stays {}.
        world.extra[QBA_AGREED_DECISION] = {
            req_id: dict(self.authorizer.agreed_decision(req_id) or {})
            for req_id in self.authorizer.resolved_request_ids()
        }


def _mean(d: Dict[str, float], default: float = 0.0) -> float:
    vals = list(d.values())
    return sum(vals) / len(vals) if vals else default


class MetricCollector:
    """Accumulates per-tick aggregates via the orchestrator ``on_step`` hook."""

    def __init__(self, step_s: float) -> None:
        self.step_s = float(step_s)
        self.n_ticks = 0
        self._served_kw_sum = 0.0   # sum over ticks of (sum over nodes served_kw)
        self._shed_kw_sum = 0.0
        # Critical-load curtailment (kW·ticks) — the emergent coordination-gap
        # surface. Accumulated from ``world.grid.shed_critical_kw``
        # exactly as ``_shed_kw_sum`` is from ``shed_kw``; 0 when unwritten.
        self._shed_critical_kw_sum = 0.0
        self._freq_sum = 0.0
        self._cq_sum = 0.0
        self._qber_sum = 0.0
        # Mean quantum secret-key rate (bits/s) — drops with fibre distance via the
        # channel transmittance, so the GUI can show distance actually mattering (the
        # QBER alone is ~flat with distance). Additive: a new summary key; existing
        # checks are unchanged.
        self._key_rate_sum = 0.0
        # surfaces -------------------------------------------
        # ``comms_stats`` is a *cumulative* running total republished each tick
        # (delivered_on_time / delivered_late / dropped_loss / inflight), so we
        # keep only the LAST tick's snapshot -- summing would double-count.
        self._comms_stats: Dict[str, int] = {}
        # Islanded occupancy: fraction of tick-node observations in ISLANDED.
        self._grid_mode_obs = 0
        self._islanded_obs = 0
        # Bus voltage extremes across the run (populated only on the solver
        # backend; ``world.grid.bus_voltage_pu`` is empty on the analytic path).
        self._v_min: float | None = None
        self._v_max: float | None = None
        # (secondary control) surfaces --------------------------------
        # ``SETPOINT_STATS`` is a *cumulative* running total republished each tick
        # (issued / on_time / late / dropped / miss_rate / fallback_intervals), so
        # keep only the LAST tick's snapshot — summing would double-count.
        self._setpoint_stats: Dict[str, Any] = {}
        # CONTROL_MODE occupancy: count per-mg regime observations across ticks so
        # the regression can assert "droop_fallback intervals coincide with shed"
        # and report the secondary-vs-fallback split.
        self._control_mode_obs = 0
        self._droop_fallback_obs = 0
        # last-tick estimator/binding stats (solver path only).
        self._estimator_stats: Dict[str, Any] = {}
        # transient dynamics: last-tick freq_stats snapshot (do NOT accumulate;
        # the snapshot is itself cumulative over the run). {} on the legacy path (opt-in).
        self._freq_stats: Dict[str, Any] = {}

    def on_step(self, world: WorldState) -> None:
        self.n_ticks += 1
        self._served_kw_sum += sum(world.grid.served_kw.values())
        self._shed_kw_sum += sum(world.grid.shed_kw.values())
        self._shed_critical_kw_sum += sum(world.grid.shed_critical_kw.values())
        self._freq_sum += float(world.grid.frequency_hz)
        self._cq_sum += _mean(world.comms.control_quality, default=1.0)
        self._qber_sum += _mean(world.quantum.link_qber, default=0.0)
        self._key_rate_sum += _mean(world.quantum.link_key_rate_bps, default=0.0)

        # Last-tick cumulative comms delivery totals (do NOT accumulate).
        cs = world.extra.get(COMMS_STATS)
        if isinstance(cs, dict):
            self._comms_stats = dict(cs)

        # grid_mode occupancy: count per-node mode observations this tick.
        gm = world.extra.get(GRID_MODE)
        if isinstance(gm, dict):
            for mode in gm.values():
                self._grid_mode_obs += 1
                if str(mode) == "islanded":
                    self._islanded_obs += 1

        # Bus voltage extremes (solver backend only; empty on analytic).
        bv = world.grid.bus_voltage_pu
        if bv:
            lo = min(bv.values())
            hi = max(bv.values())
            self._v_min = lo if self._v_min is None else min(self._v_min, lo)
            self._v_max = hi if self._v_max is None else max(self._v_max, hi)

        # last-tick cumulative SETPOINT_STATS (do NOT accumulate) + the
        # per-tick CONTROL_MODE regime occupancy. Both keys are
        # only present once a setpoint stream is wired (opt-in); absent -> ignored,
        # so existing scenarios are untouched.
        ss = world.extra.get(SETPOINT_STATS)
        if isinstance(ss, dict):
            self._setpoint_stats = dict(ss)
        cm = world.extra.get(CONTROL_MODE)
        if isinstance(cm, dict):
            for mode in cm.values():
                self._control_mode_obs += 1
                if str(mode) == "droop_fallback":
                    self._droop_fallback_obs += 1

        # T0b: last-tick cumulative estimator/binding stats
        # (solver path only; absent on analytic -> stays {}). Do NOT accumulate.
        es = world.extra.get(ESTIMATOR_STATS)
        if isinstance(es, dict):
            self._estimator_stats = dict(es)

        # transient dynamics: last-tick freq_stats (opt-in; absent -> stays {}).
        fs = world.extra.get(FREQ_STATS)
        if isinstance(fs, dict):
            self._freq_stats = dict(fs)

    def summary(self) -> Dict[str, Any]:
        n = max(1, self.n_ticks)
        hours = self.step_s / 3600.0
        islanded_frac = (
            self._islanded_obs / self._grid_mode_obs if self._grid_mode_obs else 0.0
        )
        return {
            "n_ticks": self.n_ticks,
            "mean_served_kw": self._served_kw_sum / n,   # mean instantaneous feeder load served
            "mean_shed_kw": self._shed_kw_sum / n,
            "served_kwh": self._served_kw_sum * hours,    # energy served over the run
            "eens_kwh": self._shed_kw_sum * hours,        # energy expected-not-served (total)
            # Critical-load EENS (kWh): the emergent coordination-gap metric.
            # Under coordinated secondary control critical load
            # is protected first (~0 here); a droop-fallback tick allocates the
            # same shortfall proportionally, so this rises with the fallback
            # fraction — and collapses to ~0 when there is no critical load
            # (crit=0 ⇒ gap=0, genuinely). NO magnitude dial feeds it.
            "eens_critical_kwh": self._shed_critical_kw_sum * hours,
            "mean_freq_hz": self._freq_sum / n,
            "mean_control_quality": self._cq_sum / n,
            "mean_qber": self._qber_sum / n,
            "mean_key_rate_bps": self._key_rate_sum / n,  # falls with distance (channel loss)
            # surfaces --------------------------------------
            # ``comms_stats`` carries the last-tick cumulative delivery totals,
            # now including the QoS keys published by
            # ``LayeredCommsProvider``: ``dropped_congestion``,
            # ``delivered_late_congestion``, ``max_link_rho``,
            # ``mean_queue_delay_ms``, ``mean_jitter_ms`` — the signals the
            # QoS-coupling checks (S2.1-S2.6) read.
            "comms_stats": dict(self._comms_stats),
            "islanded_tick_fraction": islanded_frac,      # ISLANDED occupancy over run
            "bus_voltage_min": self._v_min,               # None on analytic backend
            "bus_voltage_max": self._v_max,
            # secondary-control surfaces. The x-axis of
            # the congestion->EENS curve (``setpoint_stats.miss_rate``) + the regime
            # occupancy (``droop_fallback`` fraction). Empty {}/0.0 when no setpoint
            # stream is wired (opt-in), so existing scenarios carry the same shape.
            "setpoint_stats": dict(self._setpoint_stats),
            "control_mode_fallback_fraction": (
                self._droop_fallback_obs / self._control_mode_obs
                if self._control_mode_obs else 0.0
            ),
            # T0b: WLS estimator + thermal-binding stats
            # (solver path only; {} on analytic). Carries binding_curtail_kwh,
            # se_detection_rate, se_max_residual_J, etc.
            "estimator_stats": dict(self._estimator_stats),
            # transient dynamics: last-tick transient snapshot (nadir, 0.5 s
            # ROCOF, qss, UFLS stage/shed, IEEE-1547 trip/collapse). {} on the legacy
            # path (opt-in) -> a dict value, ignored by run_batch numeric aggregation
            # -> byte-identical (the setpoint_stats/estimator_stats precedent).
            "freq_stats": dict(self._freq_stats),
        }


def _merge_params(overrides: Dict[str, Any]) -> Dict[str, Any]:
    """Merge DEFAULTS with overrides, deep-merging the nested ``params`` dict."""
    d = dict(DEFAULTS)
    params: Dict[str, Any] = {}
    params.update(overrides.get("params", {}) or {})
    d.update({k: v for k, v in overrides.items() if k != "params"})
    d["params"] = params
    return d


class LegitCommandTrafficProvider(Provider):
    """Realism layer: emit PERIODIC LEGITIMATE priority-action traffic so the defense
    must DISTINGUISH real commands from forged ones — surfacing a genuine false-positive
    / detection tradeoff instead of a flat, cost-free 100% block rate.

    **Why this exists.** The shipped attack scenarios contain only attack traffic
    (``n_legit_action_msgs == 0``), so a crypto defense that rejects every forgery
    reads as a trivial "100% block, 0 cost" — the toy-like artifact. Worse, the only
    prior legit-priority path (``PriorityActionTransportProvider``, ``mg0→mg1``) is
    UNSIGNED and its ``mg0`` signer is a chain endpoint with no valid QDS third party
    ("Charlie"), so arming it just makes QDS block the legit message too
    (``false_block_rate == 1.0``) — the long-disclosed "QDS admit direction is
    unit-level only" gap made concrete.

    This provider closes that gap in a FULL scenario: it emits legit ``PRIORITY_ACTION``
    commands from a SIGNABLE signer (default ``mg1``, whose Charlie is ``mg0``), and —
    when ``command_signing="qds"`` — signs each with a :class:`QDSVerifier` provisioned
    from the SAME deterministic key stream the defense's gate verifier uses
    (``derive_rng(seed, "defense_qds")`` — real QKD produces identical bytes at both
    endpoints), so the gate ADMITS them. The result is the realistic picture: QDS
    passes signed legit traffic (``true_allow≈1``, ``false_block≈0``) AND rejects
    forgeries (``false_allow≈0``) — it EARNS its block rate — while a classical
    ACL/signature defense faces a real tradeoff (loosen → forgeries pass; tighten →
    legit blocked). Under a ``KeyExhaustionAttack`` the emitter's pool starves, signing
    fails, and the legit message is blocked (``false_block`` rises) — the honest
    fail-closed cost of the 100%.

    **Default OFF / byte-identical.** Absent ``params["legit_traffic"]`` this provider
    emits nothing — every existing scenario is byte-for-byte unchanged. No ground-truth
    peeking: it authors its OWN messages (``is_attack=False`` by construction, a label
    it SETS, never reads from another provider's traffic).

    Config: ``params["legit_traffic"] = {"signer": "mg1", "dst": "mg2", "period_s": 30.0,
    "start_s": 0.0, "end_s": 1e18, "shed_frac_target": 0.1, "action": "shed_load_emergency"}``.
    """

    name = "legit_traffic"

    def __init__(self) -> None:
        self.active = False
        self.signer = "mg1"
        self.dst = "mg2"
        self.period_s = 30.0
        self.start_s = 0.0
        self.end_s = 1e18
        self.shed_frac_target = 0.1
        self.action = "shed_load_emergency"
        self.sign_qds = False
        self.diagnostics = False
        self.verifier = None
        self.pqc_signer = None
        self.pqc_signed = 0
        self.pqc_sig_bytes = 0
        self._next_emit_s: Optional[float] = None
        self.stats: Dict[str, Any] = {"legit_emitted": 0, "legit_signed": 0, "legit_unsigned_starved": 0}

    def setup(self, scenario: ScenarioConfig, rng) -> None:
        params = dict(getattr(scenario, "params", {}) or {})
        cfg_raw = params.get("legit_traffic", None)
        self.stats = {"legit_emitted": 0, "legit_signed": 0, "legit_unsigned_starved": 0}
        self.active = bool(cfg_raw) and (not isinstance(cfg_raw, dict) or cfg_raw.get("enabled", True))
        self.verifier = None
        self.pqc_signer = None
        self.pqc_signed = 0
        self.pqc_sig_bytes = 0
        self._next_emit_s = None
        if not self.active:
            return
        cfg = cfg_raw if isinstance(cfg_raw, dict) else {}
        # I5: under the "utility" command authority the DERMS is the legitimate issuer.
        from quam.net.qtopology import authorities, command_authority
        _mode = command_authority(params)
        self.signer = str(cfg.get("signer", "mg1" if _mode == "cluster" else authorities(_mode)[0]))
        self.dst = str(cfg.get("dst", "mg2"))
        self.period_s = float(cfg.get("period_s", 30.0))
        self.start_s = float(cfg.get("start_s", 0.0))
        self.end_s = float(cfg.get("end_s", 1e18))
        self.shed_frac_target = float(cfg.get("shed_frac_target", 0.1))
        self.action = str(cfg.get("action", "shed_load_emergency"))
        # How many distinct shed levels the stream cycles through (P1.1). SL2+'s replay
        # detector compares CONTENT only (no sequence number) and blocks a command identical
        # to one seen in the last command_cooldown_s (60 s), so a legitimate stream needs at
        # least as many distinct commands as it sends per window, standing in for the
        # sequence numbers real IEC 62351-5 commands carry. Default 5 = unchanged.
        self.shed_levels = max(1, int(cfg.get("shed_levels", 5)))
        # The shared classical control-signature the gate's "hardened" bundle checks — a
        # legit control authority holds it (the insider attack FORGES it to evade, which is
        # exactly why the classical layer alone can't tell them apart, and why QDS is needed).
        self.control_signature_value = str(params.get("defense_control_signature_value", "quam_ctrl_v1"))
        # H1: a legitimate authority also PQC-signs whenever PQC is part of the design
        # (the pqc block is armed, or the QKD-failure policy falls back to / runs PQC).
        # Without this, hybrid_pqc would block honest commands and the policy
        # comparison would be rigged against it.
        _pol = str(params.get("qkd_failure_policy", "fail_closed"))
        # Sign whenever the gate requires PQC, including a QDS outage policy.
        self.sign_pqc = (bool(params.get("pqc")) or bool(params.get("pqc_command_signing"))
                         or _pol in ("fallback_pqc", "hybrid_pqc"))
        # Opt-in service diagnostics: PQC attachment count and every emission time.
        # Off by default so existing scenarios' results stay byte-identical.
        self.diagnostics = bool(cfg.get("diagnostics", False))
        if self.diagnostics:
            # Keep the historical metric name for result compatibility. In the default
            # mode it counts real command signatures, separate from QDS signatures.
            self.stats["legit_pqc_marked"] = 0
            self.stats["legit_emit_s"] = []
        self.pqc_signature_value = str(params.get("pqc_signature_value", "quam_pqc_v1"))
        self.pqc_signature_mode = str(params.get("pqc_signature_mode", "ml_dsa")).lower()
        if self.sign_pqc and self.pqc_signature_mode != "marker":
            from quam.crypto.mldsa import CommandSigner, backend, issuer_keys
            selected_backend = backend()
            _, private_key = issuer_keys(int(getattr(scenario, "seed", 0)), self.signer,
                                         selected_backend)
            self.pqc_signer = CommandSigner(self.signer, private_key, selected_backend)
        self._seq = 0
        self._next_emit_s = self.start_s

        # Sign with QDS iff the defense requires it — provisioned from the IDENTICAL
        # deterministic key stream the gate's verifier uses, so the gate admits us.
        self.sign_qds = str(params.get("command_signing", "none")).lower() == "qds"
        if self.sign_qds:
            from quam.proto.quantum.qds import QDSVerifier
            from quam.core.rng import derive_rng
            n_mg = int(getattr(scenario, "n_microgrids", 3))
            qds_n_bits = int(params.get("qds_n_bits", 128))
            from quam.net.qtopology import resolve_qkd_links  # I2: keyed link set
            self.verifier = QDSVerifier(n_microgrids=n_mg, n_bits=qds_n_bits,
                                        links=resolve_qkd_links(params, n_mg))
            self.verifier.setup_keys(derive_rng(int(getattr(scenario, "seed", 0)), "defense_qds"))

    def step(self, world: WorldState) -> None:
        if not self.active:
            return
        # Keep the signing key pool fed from THIS tick's real secret-key rate (so under
        # a KeyExhaustionAttack the pool starves and signing fails -> honest fail-closed).
        if self.verifier is not None:
            rate_map = dict(getattr(world.quantum, "link_key_rate_bps", {}) or {})
            self.verifier.refill(rate_map, float(world.clock.step_s))

        t_s = float(world.clock.t_s)
        if self._next_emit_s is None or t_s < self._next_emit_s - 1e-9 or t_s > self.end_s:
            return
        self._next_emit_s = t_s + self.period_s

        created_ms = int(round(t_s * 1000.0))
        # A real emergency-shed command varies its target with conditions; the small
        # per-emission variation also keeps each command DISTINCT so the gate's replay
        # detector does not (correctly) flag identical repeats.
        shed = round(self.shed_frac_target + 0.01 * (self._seq % self.shed_levels), 4)
        self._seq += 1
        msg = Message(
            msg_id=-(created_ms + 500),  # negative-id namespace: avoids threat id collisions
            created_ms=created_ms,
            src=self.signer, dst=self.dst,
            msg_type=MsgType.PRIORITY_ACTION,
            priority=100, deadline_ms=200, size_bytes=64,
            requires_auth=True, requires_anon=False,
            is_attack=False,
            payload={"kind": "legitimate_emergency_action", "action": self.action,
                     "shed_frac_target": shed,
                     "control_signature": self.control_signature_value},
        )
        if self.sign_qds and self.verifier is not None:
            from quam.proto.quantum.qds import canonical_doc_bytes
            sig = self.verifier.sign(self.signer, self.dst, canonical_doc_bytes(msg))
            if sig is not None:
                msg.payload["qds_sig"] = sig
                self.stats["legit_signed"] += 1
            else:
                # Pool starved (e.g. KeyExhaustionAttack) -> emit unsigned; the gate will
                # block it (fail-closed) -> a REAL false-positive, the honest cost of QDS.
                self.stats["legit_unsigned_starved"] += 1
        if getattr(self, "sign_pqc", False):
            if self.pqc_signature_mode == "marker":
                msg.payload["pqc_signature"] = self.pqc_signature_value
            elif self.pqc_signer is not None:
                self.pqc_sig_bytes += self.pqc_signer.sign(msg)
                self.pqc_signed += 1
            if self.diagnostics:
                self.stats["legit_pqc_marked"] += 1
        self.stats["legit_emitted"] += 1
        if self.diagnostics:
            self.stats["legit_emit_s"].append(float(t_s))
        world.extra.setdefault(MESSAGES, []).append(msg)
        if self.sign_pqc:
            world.extra["pqc_legit_signing"] = {"pqc_signed": self.pqc_signed,
                                                "pqc_sig_bytes": self.pqc_sig_bytes}
        world.extra.setdefault("threat_stats", {})["legit_traffic"] = {
            k: (list(v) if isinstance(v, list) else v) for k, v in self.stats.items()}


class PQCThreatProvider(AnalyticThreatProvider):
    """Give private keys only to the two stolen-key attacks.

    All other forgers omit the PQC signature.
    """

    def setup(self, scenario: ScenarioConfig, rng) -> None:
        super().setup(scenario, rng)
        params = dict(getattr(scenario, "params", {}) or {})
        mode = str(params.get("pqc_signature_mode", "ml_dsa")).lower()
        from quam.threats.attacks import InsiderThreatAttack, SpoofingAttack
        if mode == "marker":
            for scheduled in self.scheduled:
                scheduled.attack.pqc_signature_mode = "marker"
            return
        armed = (bool(params.get("pqc_command_signing")) or bool(params.get("pqc")) or
                 str(params.get("qkd_failure_policy", "fail_closed")) in
                 ("fallback_pqc", "hybrid_pqc"))
        if not armed:
            return
        from quam.crypto.mldsa import CommandSigner, backend, issuer_keys
        selected_backend = backend()
        seed = int(getattr(scenario, "seed", 0))
        for scheduled in self.scheduled:
            attack = scheduled.attack
            attack.pqc_signature_mode = mode
            stolen = ((isinstance(attack, SpoofingAttack) and
                       str(attack.cfg.key_compromise).lower() == "all_long_term") or
                      (isinstance(attack, InsiderThreatAttack) and attack._campaign))
            if stolen:
                issuer = str(attack.controller)
                _, private_key = issuer_keys(seed, issuer, selected_backend)
                attack.pqc_signer = CommandSigner(issuer, private_key, selected_backend)


# Stable names for the built-in chain positions, in execution order. They exist so a
# USER provider can state where it belongs ("after comms", "before power") instead of
# passing a magic index — placement relative to comms, the defense gate and the power
# solve is a modelling decision, not an implementation detail. Kept parallel to the
# list ``build_providers`` returns and guarded by ``_selftest_extensions``.
CHAIN_SLOTS: tuple = (
    "quantum", "quantum_channel_attack", "privacy", "secondary_control", "comms",
    "privacy_observer", "threat", "legit_traffic", "priority_action_transport", "qcka",
    "byzantine_agreement", "policy_defense", "fdi", "gps_spoof", "gps_spoof_multi",
    "qstt", "qcsn", "qma", "pqc", "hndl", "madiot", "aurora", "industroyer", "der_fleet",
    "protocol_flood", "maroochy", "qcka_multicast", "authority_model", "triton", "sis",
    "power",
)


def _splice_extensions(chain: List[Provider], extensions) -> List[Provider]:
    """Insert user providers at their declared chain anchors.

    ``extensions`` is an iterable of ``(provider, anchor, position)`` triples or of
    :class:`~quam.registry.ProviderRegistration`-shaped objects. Unknown anchors raise
    rather than silently appending, because a misplaced provider produces a plausible
    but wrong result.
    """
    if len(chain) != len(CHAIN_SLOTS):
        raise RuntimeError(
            f"CHAIN_SLOTS ({len(CHAIN_SLOTS)}) is out of sync with the provider chain "
            f"({len(chain)}); update CHAIN_SLOTS in quam/scenarios/runner.py"
        )
    slots = list(CHAIN_SLOTS)
    out = list(chain)
    # A provider's own ``name`` is accepted as an alias for its slot (``defense`` for
    # ``policy_defense``); the slot names stay valid.
    aliases = {str(getattr(p, "name", "")).lower(): s for p, s in zip(chain, CHAIN_SLOTS)}
    for provider, anchor, position in extensions:
        key = str(anchor).strip().lower()
        if key not in slots:
            key = aliases.get(key, key)
        if key not in slots:
            raise KeyError(
                f"unknown chain anchor {anchor!r}; valid anchors: {', '.join(CHAIN_SLOTS)}"
            )
        idx = slots.index(key)
        at = idx + 1 if position == "after" else idx
        out.insert(at, provider)
        slots.insert(at, f"~user:{getattr(provider, 'name', 'provider')}")
    return out


def build_providers(power_backend: str = "analytic", quantum_backend: str = "analytic",
                    comms_backend: str = "layered", extensions=None) -> List[Provider]:
    """The canonical provider chain, in execution order.

    Chain (model B retired, real control loop wired)::

        quantum -> privacy -> secondary_control -> comms -> privacy_observer
                -> threat -> defense -> power

    * ``PrivacyProvider`` runs **before** comms so its QAN cover+real traffic is
      admitted the same tick (comms clears the bus after admit).
    * ``SecondarySetpointProvider`` runs **before** comms so the MGCC's coordinated
      setpoint map (``world.extra[SECONDARY_SETPOINTS_KEY]``) is present when the
      :class:`~quam.proto.SecondarySetpointProtocol` (inside ``LayeredCommsProvider``)
      emits it this same tick — the control-hierarchy down-link.
      **Opt-in**: inert unless a scenario sets ``params["secondary_control"]``.
    * ``PrivacyObserverProvider`` runs **after** comms so it observes the
      *delivered* traffic on its routed links (``payload["net_path"]``). It is
      bound to the emitter so both share one ``TrafficAnalyzer``.

    **Model B retired.** :class:`CongestionCouplingProvider` (the tuned
    ``cq -= gain·(rho − rho_free)`` penalty, M1) is **removed from the chain**. The
    congestion->EENS coupling is now the *real* loop: MMS setpoints
    (``SecondarySetpointProvider`` + protocol) → delivery → the power provider's
    :class:`~quam.power.control_gate.ControlGate` (``DELIVERED_CONTROL`` → regime
    switch → delivery-empirical control quality). No tuned EENS gain exists.

    All added providers are **inert by default**: ``PrivacyProvider`` emits nothing
    unless a scenario configures ``params["qan"]`` events; ``SecondarySetpointProvider``
    publishes nothing unless ``params["secondary_control"]`` is set (and the protocol
    is not auto-wired), so the power ``ControlGate`` stays a tolerant no-op. Hence the
    existing 16 + QoS scenarios stay byte-for-byte green.

    ``power_backend`` selects the power actuator:
      * ``"analytic"`` (default) -> :class:`AnalyticPowerProvider` (fast, no deps).
      * ``"solver"`` -> :class:`SolverPowerProvider` (pandapower AC power-flow;
        transparently falls back to the analytic dispatch if pandapower or the
        feeder build is unavailable). Both backends close the attack->power loop
        identically via ``accepted_control_intent`` and share one ``ControlGate``
        contract.

    ``quantum_backend`` selects the quantum-link substrate:
      * ``"analytic"`` (default) -> :class:`AnalyticQuantumLinkProvider` (fast,
        closed-form QBER/key-rate model, no deps).
      * ``"sequence"`` -> :class:`SequenceQuantumLinkProvider` (a live BB84
        co-simulation via the real SeQUeNCe simulator, in a dedicated
        subprocess; transparently falls back to the analytic model if the
        dedicated venv/worker is unavailable or fails its setup handshake).
    """
    power: Provider = (
        SolverPowerProvider() if str(power_backend).lower() == "solver"
        else AnalyticPowerProvider()
    )
    quantum: Provider = (
        SequenceQuantumLinkProvider() if str(quantum_backend).lower() == "sequence"
        else AnalyticQuantumLinkProvider()
    )
    # Task 1 (T1a): the classical comms backend.
    #   * "layered" (default) -> LayeredCommsProvider (stateless per-tick closed-form
    #     rho congestion). The factory constructs it VERBATIM, so absent the opt-in
    #     the regression is byte-identical (the same additive discipline every stage
    #     uses).
    #   * "ns3" -> Ns3CommsProvider (an in-repo, ns-3-informed persistent drop-tail
    #     packet queue whose backlog carries across ticks; the fidelity the four
    #     ns-3-enabled attacks layer on). Honours the identical delivery contract, so
    #     every downstream layer is unchanged.
    comms: Provider = (
        Ns3CommsProvider() if str(comms_backend).lower() == "ns3"
        else LayeredCommsProvider()
    )
    # Privacy emit/observe pair share one analyzer; bind the observer to the
    # emitter so it pulls the shared TrafficAnalyzer / accounting.
    privacy = PrivacyProvider()
    privacy_observer = PrivacyObserverProvider(privacy)
    # QSDC/KAK transport for a scenario-injected legitimate
    # PRIORITY_ACTION (opt-in via params["legit_priority_action_at_s"];
    # inert otherwise). Bound to the quantum provider's real QKDKeyPool AFTER
    # both are constructed (avoids an
    # ordering-dependent constructor).
    #
    # PLACEMENT (real finding, not a guess): this provider runs AFTER
    # ``AnalyticThreatProvider``, NOT before comms like ``SecondarySetpointProvider``.
    # ``KeyExhaustionAttack``'s QBER perturbation
    # (``AnalyticThreatProvider._perturb_qber``) mutates ``world.quantum.link_qber``
    # directly WITHOUT updating ``QuantumLinkHealth``'s own internal OU-process
    # state -- so a provider running BEFORE threat (in the SAME tick) only ever
    # sees the quantum layer's freshly-recomputed, un-perturbed baseline QBER;
    # the perturbation is only visible to providers running AFTER threat in that
    # same tick (confirmed empirically: with this provider placed before comms,
    # it read ~0.008 QBER on every tick of an active qber_cap=0.3 flood, never
    # the perturbed value). Placing it after threat means its emitted message
    # misses THIS tick's ``LayeredCommsProvider`` admit pass and is picked up on
    # the FOLLOWING tick's admit instead -- the SAME one-tick-lag pattern
    # ``ProtocolRunner.dispatch_delivered``'s own follow-on messages already use
    # (``delivery.py``: "These are created now; they enter next tick's admit
    # pass."), not a new mechanism.
    priority_action_transport = PriorityActionTransportProvider()
    priority_action_transport.bind_quantum_provider(quantum)
    # QCKA conference-key accounting from the real GHZ-fusion
    # substrate (opt-in; params["quantum_ghz_link"] + params["qcka"] both
    # required; inert otherwise). Bound to the quantum provider AFTER both
    # exist -- SAME ordering discipline as priority_action_transport above.
    # Placement: post-quantum (needs get_ghz_stats' THIS-tick output);
    # consumes no other provider's output and gates nothing downstream, so
    # it slots in alongside priority_action_transport.
    qcka = QCKAProvider()
    qcka.bind_quantum_provider(quantum)
    # Q-BA: QDS-authenticated detectable Byzantine agreement (opt-in;
    # params["byzantine_agreement"] required; inert otherwise). Placement:
    # AFTER qcka (mirrors its ordering -- needs THIS tick's
    # link_key_rate_bps for key-pool refill), BEFORE PolicyDefenseProvider
    # (so any resolved decision is present when the gate's Phase A consumes
    # it).
    byzantine_agreement = ByzantineAgreementProvider()
    # Bind the conference-multicast provider to the quantum
    # provider's get_ghz_stats -- SAME ordering discipline as qcka/
    # priority_action_transport above (both providers must exist first).
    conference_multicast = ConferenceMulticastProvider()
    conference_multicast.bind_quantum_provider(quantum)
    chain: List[Provider] = [
        quantum,                         # writes QBER + key rate
        QuantumChannelAttackProvider(),  # Realism: PNS/Trojan-horse QKD-channel attack (opt-in; AFTER quantum (perturbs published QBER/key-rate), BEFORE the key-consuming defenses; inert w/o params["quantum_channel_attack"])
        privacy,                         # emits QAN cover+real onto the bus (inert w/o qan params)
        SecondarySetpointProvider(),     # publishes MGCC coordinated setpoints (opt-in; before comms)
        comms,                           # delivers over quam/net; owns the per-tick messages reset (layered default; ns-3 persistent-queue backend when params["comms_backend"]=="ns3")
        privacy_observer,                # observes delivered anon traffic on routed links
        PQCThreatProvider(),             # emits attack messages and scopes stolen command keys
        LegitCommandTrafficProvider(),   # Realism: periodic LEGIT (signed) priority traffic so the defense earns its block rate (opt-in; AFTER threat, same emit timing; inert w/o params["legit_traffic"])
        priority_action_transport,       # KAK/classical PRIORITY_ACTION transport (opt-in; AFTER threat, sees real perturbed QBER; message enters NEXT tick's admit)
        qcka,                            # QCKA conference-key accounting (opt-in; AFTER quantum, sees THIS tick's GHZ output; inert w/o params["quantum_ghz_link"]+["qcka"])
        byzantine_agreement,              # Q-BA: QDS-authenticated agreement (opt-in; AFTER qcka, BEFORE defense; inert w/o params["byzantine_agreement"])
        PolicyDefenseProvider(),         # judges delivered control -> accepted_control_intent
        FDIThreatProvider(),             # T1: FDI on the estimator (opt-in; before power; inert w/o params["fdi"])
        GPSSpoofThreatProvider(),        # T4: GPS/clock spoof (opt-in; before power; inert w/o params["gps_spoof"])
        MultiBusGPSSpoofThreatProvider(),  # coordinated N-bus GPS/clock spoof (opt-in; before power; inert w/o params["gps_spoof_multi"])
        QSTTProvider(),                  # QSTT closes T4 (opt-in; AFTER T4 (sees QSTT_CHANNEL_DT_S), BEFORE power (gates MEASUREMENT_FDI); inert w/o params["qstt"])
        QCSNProvider(),                  # networked QSTT, M-of-N coverage bank + per-bus subtractive gate (opt-in; AFTER the multi-bus attacker, BEFORE power; inert w/o params["qcsn"])
        QMAProvider(),                   # QMA closes T1 (opt-in; drop-in QSTT sibling; AFTER FDI (sees MEASUREMENT_FDI), BEFORE power (gates it via MAC-verify); inert w/o params["qma"])
        PQCProvider(),                   # PQC baseline — models ML-KEM handshake cost + confidentiality ledger (opt-in; independent seam, no message flow; inert w/o params["pqc"])
        HNDLThreatProvider(),            # Harvest-Now-Decrypt-Later adversary (opt-in; AFTER PQCProvider (harvests this tick's PQC_ESTABLISHED ledger), BEFORE power; inert w/o params["hndl"])
        MadIoTThreatProvider(),          # Realism: MadIoT IoT-botnet demand surge (opt-in; BEFORE power (writes MADIOT_SURGE_KW the freq model reads); drives transient; inert w/o params["madiot"])
        AuroraThreatProvider(),          # Realism: Aurora malicious breaker open/reclose -> generation loss (opt-in; BEFORE power (writes AURORA_GEN_LOSS_KW); drives transient/collapse; inert w/o params["aurora"])
        IndustroyerThreatProvider(),     # Task 1 T1b: Industroyer IEC-104 breaker-open injection (own INDUSTROYER_GEN_LOSS_KW seam, composes additively with Aurora) + SIPROTEC relay-flood DoS (rides the T1a ns-3 queue); opt-in; AFTER comms so its flood enters next tick's admit; inert w/o params["industroyer"]
        DerFleetThreatProvider(),        # H3: DER-fleet compromise via a trusted aggregator -> curtails the TARGET's inverter capacity (own DER_FLEET_GEN_LOSS_KW seam, composes additively); opt-in; inert w/o params["der_fleet"]
        ProtocolFloodThreatProvider(),   # Task 1 T1c: distributed botnet flood on the inter-MGCC control backbone -> denies the recovery/coordination channel (e.g. QCKA restore_coord) during a physical attack so harm persists; rides the T1a ns-3 queue; opt-in; AFTER comms (flood enters next tick's admit); inert w/o params["protocol_flood"]
        MaroochyThreatProvider(),        # Task 1 T1d: Maroochy shared-medium wireless -> RF JAMMING (publishes JAMMED_LINKS; the ns-3 backend drops ALL traffic on the segment regardless of priority, a physical denial) + BROADCAST injection (one forged command reaches every segment node); opt-in; jam read next tick by comms; inert w/o params["maroochy"]
        conference_multicast,             # QCKA conference-keyed inter-MGCC multicast (opt-in; producer+gate; AFTER comms/defense, BEFORE power (merges control_quality on admit); inert w/o params["qcka_multicast"]); Step 3: real N=4 GHZ refill via bind_quantum_provider
        AuthorityModelProvider(),        # Realism: bound attacker reach by the control-authority structure (opt-in; AFTER defense (scales ACCEPTED_CONTROL_INTENT forced-shed), BEFORE power; inert w/o params["authority_model"])
        TritonThreatProvider(),          # Task 1 T1e: TRITON/TRISIS TriStation-1502 injection -> publishes SIS_REPROGRAM disabling the SIS (opt-in; BEFORE the SIS so the reprogram lands same-tick; inert w/o params["triton"])
        SafetyInstrumentedSystemProvider(),  # Task 1 T1e: last-line SIS safety trip (freq/ROCOF) -> sheds SIS_SHED_KW to arrest before UF2 collapse, unless TRITON disabled it; QMA-authenticated reprogram; opt-in; AFTER Triton, BEFORE power (reads FREQ_STATS t-1, writes SIS_SHED_KW); inert w/o params["sis"]
        power,                           # applies accepted intent -> grid outputs (loop closed; reads DELIVERED_CONTROL)
    ]
    # Absent user extensions this returns the list verbatim -- the default path is
    # unchanged, so every existing scenario stays byte-identical.
    if not extensions:
        return chain
    return _splice_extensions(chain, extensions)


def run_scenario(overrides: Dict[str, Any], extensions=None) -> Dict[str, Any]:
    """Run one integrated scenario; return an aggregate metrics summary.

    ``overrides`` may set any :class:`ScenarioConfig` field plus a nested
    ``params`` dict (threat/defense/quantum/comms knobs).

    ``extensions`` optionally splices USER providers into the chain as
    ``(provider, anchor, "before"|"after")`` triples -- see :data:`CHAIN_SLOTS`.
    Absent it (the default) the chain is built exactly as before.
    """
    cfg = ScenarioConfig.from_dict(_merge_params(overrides))
    # ``power_backend``/``quantum_backend`` live in params ("analytic" default
    # for both). ``net_feeder`` (also in params) reaches LayeredCommsProvider
    # automatically via ScenarioConfig.
    power_backend = str((cfg.params or {}).get("power_backend", "analytic"))
    quantum_backend = str((cfg.params or {}).get("quantum_backend", "analytic"))
    comms_backend = str((cfg.params or {}).get("comms_backend", "layered"))
    providers = build_providers(power_backend=power_backend, quantum_backend=quantum_backend,
                                comms_backend=comms_backend, extensions=extensions)
    collector = MetricCollector(step_s=cfg.step_s)
    orch = Orchestrator(cfg, providers, on_step=collector.on_step)
    world = orch.run()

    summary = collector.summary()
    summary["name"] = cfg.name
    summary["defense_kpis"] = dict(world.extra.get("defense_kpis", {}) or {})
    summary["threat_stats"] = dict(world.extra.get("threat_stats", {}) or {})
    # QMA per-tick verify/reject/key snapshot ({} when QMA is inert -> a
    # dict value, ignored by run_batch's numeric-only aggregation, so byte-identical).
    summary["qma_stats"] = dict(world.extra.get(QMA_STATS, {}) or {})
    # QCKA conference-multicast gate snapshot ({} when inert; dict -> ignored
    # by run_batch numeric aggregation, byte-identical).
    summary["qcka_gate_stats"] = dict(world.extra.get(QCKA_GATE_STATS, {}) or {})
    # QCSN per-tick coverage/detection/correction snapshot ({} when inert;
    # dict -> ignored by run_batch numeric aggregation, byte-identical).
    summary["qcsn_stats"] = dict(world.extra.get(QCSN_STATS, {}) or {})
    # PQC key-establishment ledger + HNDL harvest/decrypt snapshot ({} when
    # inert; dict values -> ignored by run_batch numeric aggregation, byte-identical).
    summary["pqc_stats"] = dict(world.extra.get(PQC_ESTABLISHED, {}) or {})
    summary["hndl_stats"] = dict(world.extra.get(HNDL_STATS, {}) or {})
    # Realism (MadIoT): per-tick demand-surge snapshot ({} when inert; dict -> ignored by
    # run_batch numeric aggregation, byte-identical).
    summary["madiot_stats"] = dict(world.extra.get(MADIOT_STATS, {}) or {})
    # Realism (control authority): per-tick reach snapshot ({} when inert; dict -> ignored
    # by run_batch numeric aggregation, byte-identical).
    summary["authority_stats"] = dict(world.extra.get(AUTHORITY_STATS, {}) or {})
    # Realism (Aurora): per-tick breaker/gen-loss snapshot ({} when inert; dict -> ignored).
    summary["aurora_stats"] = dict(world.extra.get(AURORA_STATS, {}) or {})
    # Task 1 (T1b): Industroyer IEC-104 injection + SIPROTEC flood snapshot ({} when inert; dict -> ignored).
    summary["industroyer_stats"] = dict(world.extra.get(INDUSTROYER_STATS, {}) or {})
    # Task 1 (T1c): protocol-flood (backbone DoS) snapshot ({} when inert; dict -> ignored).
    summary["protocol_flood_stats"] = dict(world.extra.get(PROTOCOL_FLOOD_STATS, {}) or {})
    # Task 1 (T1d): Maroochy wireless (RF jam + broadcast inject) snapshot ({} when inert; dict -> ignored).
    summary["maroochy_stats"] = dict(world.extra.get(MAROOCHY_STATS, {}) or {})
    # Task 1 (T1e): SIS safety trip + TRITON snapshots ({} when inert; dict -> ignored).
    summary["sis_stats"] = dict(world.extra.get(SIS_STATS, {}) or {})
    summary["triton_stats"] = dict(world.extra.get(TRITON_STATS, {}) or {})
    # Realism (quantum-channel attack): PNS/Trojan snapshot ({} when inert; dict -> ignored).
    summary["quantum_channel_stats"] = dict(world.extra.get(QUANTUM_CHANNEL_STATS, {}) or {})
    # Task 1 (T1a): ns-3 persistent-queue snapshot ({} unless comms_backend=="ns3"; dict -> ignored).
    summary["ns3_stats"] = dict(world.extra.get(NS3_STATS, {}) or {})
    # Resolve the actual power backend from the provider's own report. Only
    # SolverPowerProvider carries describe()["backend"] ("pandapower" or, on
    # fallback, "analytic"); AnalyticPowerProvider has none -> "analytic".
    # NB: resolved from the objects the factory returned, not by index -- a user
    # extension spliced around ``power``/``quantum`` must not change which provider
    # is interrogated here. Without extensions these are providers[-1]/providers[0].
    power_provider = providers[-1] if not extensions else next(
        p for p in reversed(providers) if isinstance(p, (SolverPowerProvider, AnalyticPowerProvider)))
    describe = getattr(power_provider, "describe", None)
    if callable(describe):
        info = describe() or {}
        summary["backend"] = info.get("backend", "analytic")
    else:
        summary["backend"] = "analytic"
    # Resolve the actual quantum backend the same way (providers[0] is always
    # the quantum provider, see the chain built above). AnalyticQuantumLinkProvider
    # has no describe() -> "analytic".
    quantum_provider = providers[0] if not extensions else next(
        p for p in providers
        if isinstance(p, (SequenceQuantumLinkProvider, AnalyticQuantumLinkProvider)))
    describe_q = getattr(quantum_provider, "describe", None)
    if callable(describe_q):
        info_q = describe_q() or {}
        summary["quantum_backend_actual"] = info_q.get("backend", "analytic")
    else:
        summary["quantum_backend_actual"] = "analytic"
    # QKD protocol family (T-QKD): the resolved key-distribution protocol (default bb84).
    # ``protocol_key`` == ``resolve_protocol(...).value`` for every built-in, and also
    # resolves a user-registered custom protocol (which has no enum member) to its key.
    from quam.quantum.qkd_protocols import protocol_key
    summary["qkd_protocol"] = protocol_key((cfg.params or {}).get("qkd_protocol"))
    return summary


__all__ = [
    "run_scenario", "build_providers", "CHAIN_SLOTS", "DEFAULTS", "MetricCollector",
    "BusResetProvider", "SecondarySetpointProvider", "SECONDARY_SETPOINTS_KEY",
    "PriorityActionTransportProvider", "ByzantineAgreementProvider", "QMAProvider",
    "ConferenceMulticastProvider",
]
