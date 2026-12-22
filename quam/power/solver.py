"""Real power-flow backend for QuAM v2.

:class:`SolverPowerProvider` runs an **actual AC power flow** (Newton-Raphson,
via `pandapower <https://pandapower.readthedocs.io>`_) on a real
**distribution feeder** each step (CIGRE MV / IEEE 33-bus / Oberrhein MV — see
:mod:`quam.power.feeders`; these are the honest network names, not "the IEEE
13/34/123 feeders"), and writes real ``bus_voltage_pu`` / ``line_flow_kw`` into
:class:`~quam.core.WorldState` alongside the per-microgrid ``served_kw`` /
``shed_kw`` boundary outputs.

It shares the analytic backend's *dispatch* physics (generation profiles +
per-microgrid energy balance from :mod:`quam.power.generation` /
:mod:`quam.power.energy`) so numbers stay comparable to
:class:`~quam.power.provider.AnalyticPowerProvider`, then couples that dispatch
into the network solve: each microgrid's served demand and DER generation are
written to its host bus as ``load`` and ``sgen`` (scaled by the feeder's
``injection_scale`` so the microgrid is *electrically meaningful* — a forced
shed moves the host bus >= 0.01 pu — without changing the reported kW),
``pp.runpp`` is solved, and bus voltages / line + transformer flows are read
back out.

Graceful degradation (critical, runs unattended)
------------------------------------------------
pandapower is imported **lazily inside** :meth:`setup`. If the import (or the
feeder build / first solve) fails for *any* reason, the provider transparently
**delegates every call to a composed** :class:`AnalyticPowerProvider`, so the
seam exists and nothing blocks. ``self.backend`` is ``"pandapower"`` or
``"analytic"`` after ``setup`` for introspection. The analytic provider remains
the default fast backend; ``SolverPowerProvider`` is opt-in.

Co-sim contract (see ``quam/core/interfaces.py``)
-------------------------------------------------
  * READS  ``world.extra[ACCEPTED_CONTROL_INTENT]`` (defense-filtered forced-shed
  intent from the defense layer; absent -> healthy) and ``world.comms.control_quality[node]``
    (0..1; absent -> 1.0), both via the shared :mod:`.closed_loop` helper so this
    backend and the analytic backend stay in exact lock-step.
  * WRITES ``world.grid.bus_voltage_pu[bus]``, ``world.grid.line_flow_kw[line]``,
    ``world.grid.served_kw[node]``, ``world.grid.shed_kw[node]``,
    ``world.grid.frequency_hz``, ``world.extra[GRID_MODE][node]``.

``mg{i}`` -> bus mapping: microgrids are round-robin assigned across the
feeder's candidate load buses (:mod:`quam.power.feeders`); the mapping is
recorded in ``self.node_buses``.
"""

from __future__ import annotations

import random
from typing import Any, Dict, List, Optional

from quam.core import PowerProvider, WorldState
from quam.core.loop_keys import ESTIMATOR_STATS, MEASUREMENT_FDI

from .closed_loop import (
    IslandingController,
    apply_forced_shed_floor,
    critical_shed_kw,
    effective_control_quality,
    forced_shed_frac,
    read_accepted_intent,
)
from .control_gate import ControlGate, MODE_DROOP_FALLBACK
from .dynamics import FrequencyDynamics, FrequencyDynamicsConfig
from .energy import EnergyBalance, EnergyParams, GridMode
from .generation import GenerationMix, SMRProfile, SolarProfile, WindProfile
from .provider import AnalyticPowerProvider

# kW <-> MW (pandapower works in MW; the WorldState boundary is in kW).
_KW_PER_MW = 1000.0


class SolverPowerProvider(PowerProvider):
    """pandapower AC power-flow backend behind the :class:`PowerProvider` seam.

    Falls back to a composed :class:`AnalyticPowerProvider` if pandapower is
    unavailable at :meth:`setup` time (or the feeder cannot be built/solved).
    """

    name = "power"

    def __init__(self) -> None:
        # Dispatch physics (shared with the analytic backend), per node.
        self.nodes: List[str] = []
        self.mixes: Dict[str, GenerationMix] = {}
        self.energy: Dict[str, EnergyBalance] = {}
        # per-microgrid heterogeneous DER portfolios (empty on the
        # legacy path; populated only when a deployment spec is present).
        self.portfolios: Dict[str, Any] = {}
        self.freq: Optional[FrequencyDynamics] = None

        # Network state (only populated in the pandapower path).
        self._pp = None                       # the pandapower module (lazy)
        self.net = None                       # the pandapower network
        self.feeder = None                    # FeederInfo
        self.node_buses: Dict[str, int] = {}  # mg{i} -> host bus
        # per-node pandapower element indices we drive each step
        self._node_load_idx: Dict[str, int] = {}
        self._node_sgen_idx: Dict[str, int] = {}

        # Backend selector + fallback delegate.
        self.backend: str = "analytic"
        self._fallback: Optional[AnalyticPowerProvider] = None

        # closed loop: per-node islanding hysteresis controller (used on
        # the pandapower path; the fallback delegate owns its own).
        self.islanding = IslandingController()
        # secondary control gate (used on the pandapower path; the
        # fallback delegate owns its own, exactly like `islanding`). Feeds a
        # model-A control_quality (delivered MMS setpoints) into the energy.py
        # seam so both backends stay in lock-step.
        self.control_gate = ControlGate()

        # T0b: DC state-estimator-in-the-loop. Built from the
        # feeder at setup; None disables binding (pandapower-only, inert when healthy).
        self.estimator = None
        self._line_limits_mw: list = []
        self._branch_is_line: list = []
        self._est_bus_order: list = []
        self._est_sn: float = 1.0
        self._binding_curtail_kwh: float = 0.0

        self._step_s: float = 1.0
        self._pf_power_factor: float = 0.95   # assumed load power factor for Q
        # MW gain applied to microgrid injections in the electrical solve so the
        # microgrid is electrically meaningful. Does NOT scale the
        # reported served_kw/shed_kw. Sourced from the feeder, overridable via
        # scenario param "injection_scale".
        self._injection_scale: float = 1.0

    # ------------------------------------------------------------------ #
    # construction helpers (mirrors AnalyticPowerProvider so numbers match)
    # ------------------------------------------------------------------ #
    def _build_mix(self, p: Dict) -> GenerationMix:
        return GenerationMix(
            solar=SolarProfile(
                capacity_kw=float(p.get("solar_capacity_kw", 60.0)),
                time_of_day_h=float(p.get("solar_time_of_day_h", 12.0)),
                cloud_transition_s=float(p.get("solar_cloud_transition_s", 300.0)),
            ),
            wind=WindProfile(
                capacity_kw=float(p.get("wind_capacity_kw", 40.0)),
                mean_speed_ms=float(p.get("wind_mean_speed_ms", 7.0)),
                turbulence_intensity=float(p.get("wind_turbulence_intensity", 0.15)),
                correlation_s=float(p.get("wind_correlation_s", 30.0)),
            ),
            smr=SMRProfile(
                capacity_kw=float(p.get("smr_capacity_kw", 50.0)),
                availability=float(p.get("smr_availability", 0.90)),
            ),
        )

    def _build_energy(self, name: str, p: Dict) -> EnergyBalance:
        params = EnergyParams(
            name=name,
            base_load_kw=float(p.get("base_load_kw", 120.0)),
            ai_load_kw=float(p.get("ai_load_kw", 60.0)),
            critical_load_kw=float(p.get("critical_load_kw", 110.0)),
            ai_pulse_start_s=float(p.get("ai_pulse_start_s", 200.0)),
            ai_pulse_end_s=float(p.get("ai_pulse_end_s", 400.0)),
            import_cap_kw=float(p.get("import_cap_kw", 60.0)),
            max_shed_frac=float(p.get("max_shed_frac", 0.90)),
            shed_ramp_per_s=float(p.get("shed_ramp_per_s", 0.25)),
            control_quality_shed_gain=float(p.get("control_quality_shed_gain", 0.18)),
            recovery_rate_per_min=float(p.get("recovery_rate_per_min", 0.02)),
            battery_capacity_kwh=float(p.get("battery_capacity_kwh", 100.0)),
            battery_init_kwh=float(p.get("battery_init_kwh", 50.0)),
            battery_max_discharge_kw=float(p.get("battery_max_discharge_kw", 50.0)),
            battery_max_charge_kw=float(p.get("battery_max_charge_kw", 50.0)),
        )
        return EnergyBalance(params=params, mode=GridMode.GRID_TIED)

    def _build_energy_from_deployment(self, name: str, mg: Dict, battery, p: Dict) -> EnergyBalance:
        """Deployment path: per-microgrid ``LoadSpec`` + portfolio
        battery override the global scalars; control params keep defaults.
        Mirrors ``AnalyticPowerProvider._build_energy_from_deployment``."""
        load = dict(mg.get("load", {}) or {})
        win = load.get("flexible_window_s", (200.0, 400.0))
        if isinstance(win, (list, tuple)) and len(win) == 2:
            pulse_start, pulse_end = float(win[0]), float(win[1])
        else:
            pulse_start, pulse_end = 200.0, 400.0
        params = EnergyParams(
            name=name,
            base_load_kw=float(load.get("base_load_kw", 120.0)),
            ai_load_kw=float(load.get("flexible_load_kw", 60.0)),
            critical_load_kw=float(load.get("critical_load_kw", 110.0)),
            ai_pulse_start_s=pulse_start,
            ai_pulse_end_s=pulse_end,
            import_cap_kw=float(load.get("import_cap_kw", 60.0)),
            max_shed_frac=float(p.get("max_shed_frac", 0.90)),
            shed_ramp_per_s=float(p.get("shed_ramp_per_s", 0.25)),
            control_quality_shed_gain=float(p.get("control_quality_shed_gain", 0.18)),
            recovery_rate_per_min=float(p.get("recovery_rate_per_min", 0.02)),
            battery_capacity_kwh=float(battery.capacity_kwh),
            battery_init_kwh=float(battery.init_kwh),
            battery_max_discharge_kw=float(battery.max_discharge_kw),
            battery_max_charge_kw=float(battery.max_charge_kw),
        )
        return EnergyBalance(params=params, mode=GridMode.GRID_TIED)

    # ------------------------------------------------------------------ #
    # Provider interface
    # ------------------------------------------------------------------ #
    def setup(self, scenario, rng: random.Random) -> None:
        p = dict(scenario.params or {})
        n = int(scenario.n_microgrids)
        self._step_s = float(scenario.step_s)
        # T1: optional tight thermal limit (MW) on the head monitored line so
        # exactly ONE line is the binding constraint (the honest FDI-hide demonstrator
        # scenario). None -> feeder ratings (inert default).
        self._head_line_limit_mw = p.get("head_line_limit_mw", None)
        # NOTE (RNG parity): this getrandbits() consumes the provided
        # `rng` stream. Fallback reproducibility depends on _activate_fallback
        # re-deriving the delegate's own RNG via derive_rng(seed, name) rather
        # than reusing this (already-consumed) stream -- so if you add any RNG
        # use BEFORE the pandapower try-block below, mirror it in the analytic
        # provider or fallback served_kw parity will silently drift.
        base_seed = rng.getrandbits(32)

        # S3.4 diagnostic: opt-in force-secondary (see analytic backend).
        self.control_gate.force_secondary = bool(p.get("secondary_force_on_time", False))

        # -- dispatch physics: one mix + energy balance per microgrid --------
        # heterogeneous per-mg portfolios on the deployment path (else
        # the exact legacy loop; byte-identical by avoidance — mirrors
        # AnalyticPowerProvider.setup).
        deployment = p.get("deployment")
        dep_mgs = (deployment or {}).get("microgrids", []) if isinstance(deployment, dict) else []
        use_deployment = bool(dep_mgs)

        self.nodes = [f"mg{i}" for i in range(n)]
        self.mixes = {}
        self.energy = {}
        self.portfolios = {}
        for i, node in enumerate(self.nodes):
            if use_deployment and i < len(dep_mgs):
                from ..deploy.portfolio import DERPortfolio
                port = DERPortfolio.from_microgrid_dict(dep_mgs[i])
                port.seed(base_seed, node_idx=i)
                self.portfolios[node] = port
                self.energy[node] = self._build_energy_from_deployment(node, dep_mgs[i], port.battery, p)
            else:
                mix = self._build_mix(p)
                mix.seed(base_seed, node_idx=i)
                self.mixes[node] = mix
                self.energy[node] = self._build_energy(node, p)

        if use_deployment:
            p_rated_total = max(1.0, sum(port.nameplate_generation_kw() for port in self.portfolios.values()))
        else:
            p_rated_total = max(
                1.0,
                sum(
                    m.solar.capacity_kw + m.wind.capacity_kw + m.smr.capacity_kw
                    for m in self.mixes.values()
                ),
            )
        self.freq = FrequencyDynamics(
            cfg=FrequencyDynamicsConfig(), p_rated_kw=p_rated_total, seed=base_seed
        )

        # -- try to bring up the pandapower network (lazy import) ------------
        # ANY failure here -> delegate to the analytic backend and return.
        try:
            import pandapower as pp  # noqa: F401  (lazy; ImportError -> fallback)

            from .feeders import build_feeder

            self._pp = pp
            # prefer a custom / imported ELECTRICAL feeder from the
            # deployment block (the electrical feeder is separate from
            # scenario.feeder, which is the comms size-tier anchor). Absent a
            # deployment feeder (or when it only names a catalog), fall back to
            # the existing catalog build_feeder(scenario.feeder) — byte-identical.
            dep = p.get("deployment")
            dep_feeder = dep.get("feeder") if isinstance(dep, dict) else None
            if isinstance(dep_feeder, dict) and (
                dep_feeder.get("buses") or dep_feeder.get("lines") or dep_feeder.get("import_ref")
            ):
                from .feeders import build_deployment_feeder
                self.net, self.feeder = build_deployment_feeder(dep_feeder)
            else:
                self.net, self.feeder = build_feeder(str(getattr(scenario, "feeder", "cigre_mv")))
            # Injection scale: feeder default, overridable via scenario param.
            self._injection_scale = float(
                p.get("injection_scale", self.feeder.injection_scale)
            )
            self._map_nodes_to_buses()
            self._install_node_elements()
            # (T0b): build the DC state estimator from THIS feeder (one
            # electrical model for both the AC solve and the estimator). Any failure
            # leaves self.estimator=None -> binding disabled, behaves like today.
            self._build_estimator()
            # Prove the network actually solves before committing to it.
            self._runpp()
            if not bool(getattr(self.net, "converged", False)):
                raise RuntimeError("initial pandapower solve did not converge")
            self.backend = "pandapower"
            self._fallback = None
        except Exception as exc:  # ImportError or any build/solve failure
            self._activate_fallback(scenario, rng, reason=repr(exc))

    def _activate_fallback(self, scenario, rng: random.Random, reason: str) -> None:
        """Compose an :class:`AnalyticPowerProvider` and delegate to it."""
        self.backend = "analytic"
        self._pp = None
        self.net = None
        self._fallback = AnalyticPowerProvider()
        # Re-derive an independent RNG so the delegate seeds itself exactly as a
        # standalone AnalyticPowerProvider would (getrandbits already consumed
        # this stream). This keeps fallback results reproducible.
        from quam.core.rng import derive_rng

        self._fallback.setup(scenario, derive_rng(scenario.seed, self.name))
        # Best-effort breadcrumb for debugging (not required by the contract).
        self._fallback_reason = reason

    # -- node <-> bus mapping -------------------------------------------------
    def _map_nodes_to_buses(self) -> None:
        """Assign each ``mg{i}`` to a distinct candidate load bus where possible.

        If there are at least as many candidate load buses as
        microgrids, every ``mg{i}`` gets a **unique** host bus (no collisions).
        If ``n_microgrids`` exceeds the candidate count, we fall back to
        round-robin (multiple microgrids share a bus) and record
        ``self.bus_collision = True`` so callers can detect the shared-bus
        modeling regime rather than have it happen silently.
        """
        buses = list(self.feeder.load_buses) or [self.feeder.pcc_bus]
        self.bus_collision = len(self.nodes) > len(buses)
        self.node_buses = {}
        for i, node in enumerate(self.nodes):
            self.node_buses[node] = int(buses[i % len(buses)])

    def _install_node_elements(self) -> None:
        """Create one dedicated load + sgen per microgrid on its host bus.

        We add *our own* elements (rather than mutating the feeder's stock
        loads/sgens) so each ``mg{i}`` maps to exactly one controllable load and
        one controllable generator, and the feeder's baseline elements provide a
        realistic background network to solve against.
        """
        pp = self._pp
        self._node_load_idx = {}
        self._node_sgen_idx = {}
        for node in self.nodes:
            bus = self.node_buses[node]
            self._node_load_idx[node] = pp.create_load(
                self.net, bus=bus, p_mw=0.0, q_mvar=0.0, name=f"{node}_load"
            )
            self._node_sgen_idx[node] = pp.create_sgen(
                self.net, bus=bus, p_mw=0.0, q_mvar=0.0, name=f"{node}_gen"
            )

    def _runpp(self) -> None:
        """Solve the power flow; tolerate non-convergence by not raising here.

        ``numba=False`` avoids the optional-numba speed warning and keeps the
        call dependency-light. The init strategy is the feeder's ``pf_init``
        (``"auto"`` by default -- required for meshed feeders like mv_oberrhein,
        which do not converge from a flat start); if that fails we retry once
        with ``"auto"`` before reporting non-convergence.
        """
        pp = self._pp
        init = getattr(self.feeder, "pf_init", "auto") if self.feeder else "auto"
        try:
            pp.runpp(self.net, numba=False, init=init, calculate_voltage_angles=True)
            return
        except Exception:
            pass
        if init != "auto":
            try:
                pp.runpp(self.net, numba=False, init="auto")
                return
            except Exception:
                pass
        # Convergence failures are surfaced via net.converged; leave last good
        # results in place and let step() report dispatch-only served/shed.
        try:
            self.net["converged"] = False
        except Exception:
            pass

    # ------------------------------------------------------------------ #
    # (T0b): DC state-estimator-in-the-loop + thermal security binding
    # ------------------------------------------------------------------ #
    def _build_estimator(self) -> None:
        """Build one DC WLS estimator from THIS feeder.

        Branches = in-service lines (monitored, thermal `limit_mw = max_i_ka·vn·√3`)
        MINUS lines made electrically absent by an OPEN switch (cigre_mv operates
        its meshed topology radially — a DC model that closed them would compute
        spurious loop flows), PLUS in-service transformers (needed for
        OBSERVABILITY — cigre_mv reaches the PCC only through trafos — with a BIG
        limit so only lines bind). Per-line `b = 1/x_pu`. Reference = `pcc_bus`.
        Any failure -> self.estimator stays None (binding disabled).
        """
        self.estimator = None
        try:
            from .estimator import build_feeder_estimator

            est, limits, is_line, ordered, sn = build_feeder_estimator(
                self.net, self.feeder.pcc_bus,
                head_line_limit_mw=self._head_line_limit_mw,
            )
            if est is None:
                return
            self.estimator = est
            self._line_limits_mw = limits
            self._branch_is_line = is_line
            self._est_bus_order = ordered
            self._est_sn = sn
        except Exception:
            self.estimator = None

    def _measure_z(self):
        """DC-consistent measurement `z = H @ θ_state` from the solved bus angles.

        Uses the TRUE solved angles (`res_bus.va_degree`) so healthy ⇒ estimate
        recovers truth exactly (J≈0) and binding is inert — the byte-identity
        guarantee (AT-2/AT-3). Measurement *noise* is a separate T1 opt-in.
        """
        import math
        import numpy as np

        res = self.net.res_bus
        theta = []
        for b in self._est_bus_order[1:]:   # drop the reference bus
            theta.append(math.radians(float(res.at[b, "va_degree"])))
        theta = np.asarray(theta, dtype=float)
        return self.estimator.H @ theta

    @staticmethod
    def _measurement_fdi(world: WorldState, n_meas: int):
        """Additive FDI bias on the measurement vector (T1 hook). Zero in shipped.

        Reads ``world.extra[MEASUREMENT_FDI]`` — an array-like of length ``n_meas``
        (T1 supplies ``a = H c``). Absent / wrong-length -> zeros (no-op), so every
        shipped scenario is unchanged.
        """
        import numpy as np

        a = world.extra.get(MEASUREMENT_FDI)
        if a is None:
            return np.zeros(n_meas)
        try:
            arr = np.asarray(a, dtype=float)
            if arr.shape == (n_meas,):
                return arr
        except Exception:
            pass
        return np.zeros(n_meas)

    def _estimated_line_loading(self, x_hat):
        """Per-monitored-line loading ratio |estimated MW flow| / thermal limit."""
        import numpy as np

        est_flow_mw = (self.estimator.H[self.estimator.n_bus:] @ x_hat) * self._est_sn
        loading = []
        for k, is_ln in enumerate(self._branch_is_line):
            if is_ln and self._line_limits_mw[k] > 0:
                loading.append(abs(float(est_flow_mw[k])) / self._line_limits_mw[k])
        return loading

    def _apply_security_binding(self, world: WorldState, disp: dict) -> None:
        """Measure → estimate → χ² → **net-injection** SCED re-dispatch (the estimate).

        Requires the predictor solve to have converged. Records estimator stats.
        If any MONITORED line's ESTIMATED flow exceeds its thermal limit, relieves it
        by curtailing the microgrid **net injection** — served load AND DER generation
        scaled in lockstep so ``|P_net| → 0`` monotonically (DC ``f_L = Σ PTDF·P_net``).
        Curtailing load ALONE is wrong: it drives ``P_net``
        through zero into reverse flow (the F-B1 V-curve), which *re-loads* the line
        with opposite sign and diverges. A **stop-when-not-relieving** guard bounds an
        unrelievable (e.g. FDI-fabricated) overload to a finite step instead of a
        blackout, and a **per-tick served floor** (≥10%) is a hard belt-and-suspenders
        bound. Harm is denominated in the model's real EENS units — no tuned
        coefficient. Healthy ⇒ worst ρ ≪ 1 ⇒ loop never enters ⇒ byte-identical.

        Fidelity note: this is a **greedy per-tick** relief (a
        ``0.99/ρ`` proportional step), NOT an LP-OPF. For a moderate-overload band it
        may exit at the iteration cap with the estimated ρ marginally > 1 (still
        descending, above the floor) — safe (monotone, bounded, never over-curtails),
        consistent with the DC-estimator fidelity; a full SCED/OPF is a later refinement.
        """
        est = self.estimator
        if est is None or not bool(getattr(self.net, "converged", False)):
            self._est_last = None
            return

        z_true = self._measure_z()                       # true (un-attacked) measurement
        z = z_true + self._measurement_fdi(world, est.n_meas)
        x_hat, _r, J = est.estimate(z)                    # the OPERATOR's (possibly fooled) estimate
        self._est_last = {"J": float(J), "bad": bool(est.is_bad_data(J))}
        # The pre-re-dispatch ESTIMATED monitored-line flows (MW): the OPERATOR's view
        # (post-FDI, what a dashboard shows). Used for the security binding.
        _flows0 = (est.H[est.n_bus:] @ x_hat) * self._est_sn
        self._est_flows0_mw = [float(_flows0[k]) for k, is_ln in enumerate(self._branch_is_line) if is_ln]
        # The TRUE monitored-line flows: the raw telemetry an FDI attacker observes
        # to size its injection (Liu-2011 — the attacker sees z BEFORE adding its own
        # bias, NOT its own concealed value). Computed via the WLS solve DIRECTLY so
        # the estimator's own stat counters (n_estimations etc.) count only the
        # operator's real estimates, not this attacker-view read.
        import numpy as _np
        x_true = _np.linalg.solve(est.G, est.H.T @ est.W @ z_true)
        _flows_true = (est.H[est.n_bus:] @ x_true) * self._est_sn
        self._true_flows_mw = [float(_flows_true[k]) for k, is_ln in enumerate(self._branch_is_line) if is_ln]

        # Base served (kW) + base generation (MW, already ×injection_scale from the
        # dispatch loop) per node, for the net-injection lockstep + the served floor.
        served0 = {n: disp[n]["served"] for n in self.nodes}
        gen0_mw = {n: float(self.net.sgen.at[self._node_sgen_idx[n], "p_mw"])
                   for n in self.nodes}
        _CAP_FRAC = 0.90      # retain >= 10% of each node's base served per tick
        _RHO_EPS = 1e-6
        prev_rho = None
        for _ in range(8):    # bounded iterations
            loading = self._estimated_line_loading(x_hat)
            rho = max(loading) if loading else 0.0
            if rho <= 1.0:
                break                                  # relieved
            if prev_rho is not None and rho >= prev_rho - _RHO_EPS:
                break         # not relieving -> fabricated/unreachable overload: STOP
            prev_rho = rho
            scale = max(0.0, min(1.0, 0.99 / rho))     # bring worst est line to ~limit
            for node in self.nodes:
                floor = served0[node] * (1.0 - _CAP_FRAC)
                new_served = max(floor, disp[node]["served"] * scale)
                ratio = (new_served / served0[node]) if served0[node] > 0 else 1.0
                self._binding_curtail_kwh += max(0.0, disp[node]["served"] - new_served) * (
                    self._step_s / 3600.0
                )
                disp[node]["served"] = new_served
                self._set_load_mw(node, new_served / _KW_PER_MW)
                # Curtail generation IN LOCKSTEP so NET injection -> 0. gen0_mw is
                # already ×injection_scale (read from the net); _set_sgen_mw re-applies
                # injection_scale, so divide it back out (gen0_mw is MW, NOT kW).
                self._set_sgen_mw(node, (gen0_mw[node] * ratio) / self._injection_scale)
            self._runpp()   # re-measure against the re-dispatched network
            if not bool(getattr(self.net, "converged", False)):
                break
            z = self._measure_z() + self._measurement_fdi(world, est.n_meas)
            x_hat, _r, J = est.estimate(z)

    def _write_estimator_stats(self, world: WorldState) -> None:
        """Publish cumulative estimator + binding stats (ESTIMATOR_STATS)."""
        if self.estimator is None:
            return
        stats = dict(self.estimator.get_stats())
        stats["binding_curtail_kwh"] = float(self._binding_curtail_kwh)
        # Last-tick estimate snapshot (per-tick surface for T1 + not dead state).
        last = getattr(self, "_est_last", None)
        if isinstance(last, dict):
            stats["last_J"] = float(last.get("J", 0.0))
            stats["last_bad_data"] = bool(last.get("bad", False))
        # Head monitored-line estimated flow + limit (the T1 attacker's target):
        # the pre-re-dispatch "SCADA measurement" of the single binding line.
        flows0 = getattr(self, "_est_flows0_mw", None)
        if flows0:
            head_lim = next((self._line_limits_mw[k] for k, is_ln
                             in enumerate(self._branch_is_line) if is_ln), None)
            stats["head_line_est_mw"] = float(flows0[0])   # operator view (post-FDI)
            if head_lim is not None:
                stats["head_line_limit_mw"] = float(head_lim)
        true_flows = getattr(self, "_true_flows_mw", None)
        if true_flows:
            # The attacker's honest observation: the TRUE head-line flow (pre-injection).
            stats["head_line_true_mw"] = float(true_flows[0])
        world.extra[ESTIMATOR_STATS] = stats

    def step(self, world: WorldState) -> None:
        # Fallback path: pure delegation to the analytic backend.
        if self.backend != "pandapower" or self.net is None:
            assert self._fallback is not None
            self._fallback.step(world)
            return

        pp = self._pp
        t_s = float(world.clock.t_s)
        dt_s = float(world.clock.step_s)
        cq_map = world.comms.control_quality
        # closed loop: defense-ACCEPTED intent (was raw control_intent).
        intent = read_accepted_intent(world)

        # secondary control: reduce delivered MMS setpoints -> per-DER
        # freshness (DELIVERED_CONTROL) before the node loop. Tolerant no-op if
        # no setpoint stream is configured.
        self.control_gate.begin_tick()
        self.control_gate.reduce(world)

        agg_gen_kw = 0.0
        agg_smr_kw = 0.0
        agg_solar_kw = 0.0
        agg_wind_kw = 0.0
        n_islanded = 0
        # Per-node provisional dispatch, collected so the T0b security binding can
        # re-dispatch (curtail) after the predictor solve and we write the FINAL
        # served/shed once (deferred from the loop).
        disp: Dict[str, Dict[str, float]] = {}

        # -- 1) dispatch each microgrid, set its P/Q injections in the net ----
        for node in self.nodes:
            cq = effective_control_quality(node, cq_map, intent)
            # two-law dispatch (see AnalyticPowerProvider.step): the regime
            # switch drives the SHED ALLOCATION (critical-first vs proportional),
            # NOT a cq floor. Model-A setpoint cq is deliberately not folded in.
            mode = self.control_gate.regime(node, world)
            proportional = mode == MODE_DROOP_FALLBACK
            forced = forced_shed_frac(node, intent)

            eb = self.energy[node]
            # islanding: evaluate the per-node hysteresis controller BEFORE
            # the energy-balance step so eb.mode gates this tick's import cap
            # (ISLANDED -> no grid import). Conservative -- healthy cq never islands.
            self.islanding.update(
                node=node, dt_s=dt_s, control_quality=cq, forced=forced, eb=eb,
            )

            # Advance the natural energy balance FIRST, unperturbed. This evolves
            # the persistent shed actuator only via its own dynamics (control-
            # quality floor + recovery decay). on the deployment path,
            # dispatch the heterogeneous portfolio (genset follower + EV load);
            # else the exact legacy mix path (byte-identical).
            if node in self.portfolios:
                smp = self.portfolios[node].sample(t_s, dt_s, eb.current_total_load_kw(t_s))
                solar_kw, wind_kw, smr_kw = smp.solar_kw, smp.wind_kw, smp.smr_kw
                res = eb.step(
                    t_s=t_s, dt_s=dt_s,
                    solar_kw=solar_kw, wind_kw=wind_kw, smr_kw=smr_kw,
                    fuel_cell_kw=smp.fuel_cell_kw, dispatchable_kw=smp.dispatchable_kw,
                    extra_load_kw=smp.ev_load_kw,
                    control_quality=cq,
                    shed_allocation="proportional" if proportional else "critical_first",
                )
            else:
                solar_kw, wind_kw, smr_kw = self.mixes[node].get_power(t_s, dt_s)
                res = eb.step(
                    t_s=t_s, dt_s=dt_s,
                    solar_kw=solar_kw, wind_kw=wind_kw, smr_kw=smr_kw,
                    control_quality=cq,
                    shed_allocation="proportional" if proportional else "critical_first",
                )

            # Accepted control may force additional shedding (spoof / insider
            # forced-shed -- the closed-loop hook). Apply it as
            # a *transient per-tick floor* on this tick's served output, WITHOUT
            # writing into the persistent EnergyBalance.shed_target.
            served_kw, _shed_kw = apply_forced_shed_floor(
                forced=forced,
                total_load_kw=res.total_load_kw,
                served_kw=res.served_kw,
                natural_shed_frac=res.shed_frac,
            )

            # Net injection at the microgrid bus (scaled into the solve).
            gen_kw = max(0.0, res.gen_kw)
            self._set_load_mw(node, served_kw / _KW_PER_MW)
            self._set_sgen_mw(node, gen_kw / _KW_PER_MW)

            agg_gen_kw += gen_kw
            agg_smr_kw += smr_kw
            agg_solar_kw += solar_kw
            agg_wind_kw += wind_kw
            if eb.mode in (GridMode.ISLANDED, GridMode.QUARANTINE):
                n_islanded += 1

            disp[node] = {
                "served": served_kw,
                "total_load": res.total_load_kw,
                "critical_load": res.critical_load_kw,
                "proportional": 1.0 if proportional else 0.0,
            }

        # Publish the per-tick GridMode snapshot for metrics / regression.
        self.islanding.publish(world)
        # publish CONTROL_MODE snapshot + cumulative SETPOINT_STATS.
        self.control_gate.publish(world)

        # -- 2) PREDICTOR solve: gives the measured network state -------------
        self._runpp()

        # -- 2.5) T0b SECURITY BINDING: estimate -> thermal re-dispatch --------
        # Measures z from the solved angles, runs the DC WLS estimator (+ any T1
        # FDI on z), and curtails served load driven by the ESTIMATE where a
        # monitored line's estimated flow exceeds its thermal limit. Inert when
        # healthy (no line over limit) -> disp unchanged -> byte-identical.
        self._apply_security_binding(world, disp)

        # -- 3) COMMITTED solve + write bus voltages / line flows -------------
        self._runpp()
        if bool(getattr(self.net, "converged", False)):
            self._write_bus_voltages(world)
            self._write_line_flows(world)

        # -- 3.5) write FINAL served/shed/critical (reflecting any re-dispatch) -
        agg_load_kw = 0.0
        for node in self.nodes:
            served_kw = disp[node]["served"]
            total_load = disp[node]["total_load"]
            proportional = disp[node]["proportional"] >= 0.5
            world.grid.served_kw[node] = served_kw
            world.grid.shed_kw[node] = max(0.0, total_load - served_kw)
            world.grid.shed_critical_kw[node] = critical_shed_kw(
                served_kw=served_kw,
                total_load_kw=total_load,
                critical_load_kw=disp[node]["critical_load"],
                proportional=proportional,
            )
            agg_load_kw += served_kw
        # Publish estimator + binding stats (ESTIMATOR_STATS; solver path only).
        self._write_estimator_stats(world)

        # -- 4) aggregate frequency dynamics (shared analytic swing model) ----
        all_islanded = n_islanded > 0 and n_islanded == len(self.nodes)
        if self.freq is not None:
            self.freq.step(
                t_s=t_s, dt_s=dt_s,
                gen_kw=agg_gen_kw, load_kw=agg_load_kw,
                smr_kw=agg_smr_kw, solar_kw=agg_solar_kw, wind_kw=agg_wind_kw,
                is_islanded=all_islanded,
            )
            world.grid.frequency_hz = self.freq.frequency_hz

    # ------------------------------------------------------------------ #
    # control-intent handling (accepted control from defense; seam)
    # ------------------------------------------------------------------ #
    # These thin wrappers delegate to the shared :mod:`.closed_loop` helpers so
    # the solver and the analytic backend read intent identically. Kept as
    # methods for backward compatibility; ``step`` uses the module functions
    # directly. The read now targets ``ACCEPTED_CONTROL_INTENT``, not
    # the raw ``control_intent``.
    def _read_control_intent(self, world: WorldState) -> Dict:
        """Return the accepted control-intent mapping (``{}`` if absent)."""
        return read_accepted_intent(world)

    def _node_intent(self, node: str, intent: Dict) -> Dict:
        """Per-node intent sub-dict (tolerant of a flat or nested schema)."""
        from .closed_loop import node_intent
        return node_intent(node, intent)

    def _effective_control_quality(self, node: str, cq_map: Dict, intent: Dict) -> float:
        """Delivered control quality: comms value, overridable by intent."""
        return effective_control_quality(node, cq_map, intent)

    def _forced_shed_frac(self, node: str, intent: Dict) -> Optional[float]:
        """Accepted forced-shed fraction for a node, if the intent carries one."""
        return forced_shed_frac(node, intent)

    # ------------------------------------------------------------------ #
    # pandapower element / result plumbing
    # ------------------------------------------------------------------ #
    def _set_load_mw(self, node: str, p_mw: float) -> None:
        # Scale into the electrical solve so the microgrid is meaningful (C3).
        p_mw = float(p_mw) * self._injection_scale
        idx = self._node_load_idx[node]
        self.net.load.at[idx, "p_mw"] = p_mw
        # Assign reactive power from an assumed lagging power factor.
        pf = min(0.999, max(0.5, self._pf_power_factor))
        tan_phi = ((1.0 / (pf * pf)) - 1.0) ** 0.5
        self.net.load.at[idx, "q_mvar"] = p_mw * tan_phi

    def _set_sgen_mw(self, node: str, p_mw: float) -> None:
        p_mw = float(p_mw) * self._injection_scale
        idx = self._node_sgen_idx[node]
        self.net.sgen.at[idx, "p_mw"] = p_mw
        self.net.sgen.at[idx, "q_mvar"] = 0.0  # unity-PF DER injection

    def _write_bus_voltages(self, world: WorldState) -> None:
        """Write per-bus voltage magnitude (pu) keyed by ``bus{index}``."""
        res = self.net.res_bus
        for bus_idx in res.index:
            vm = res.at[bus_idx, "vm_pu"]
            if vm is not None and vm == vm:  # not NaN
                world.grid.bus_voltage_pu[f"bus{int(bus_idx)}"] = float(vm)

    def _write_line_flows(self, world: WorldState) -> None:
        """Write branch active-power flows (kW) into ``line_flow_kw``.

        Line branches are keyed ``line{index}``; **transformer** branches are
        keyed ``trafo{index}`` so the PCC tie -- the most interesting
        boundary quantity for a networked microgrid -- is visible (e.g. CIGRE-MV
        couples the feeder to the PCC through 2 transformers).
        """
        res_line = self.net.res_line
        for line_idx in res_line.index:
            p_from_mw = res_line.at[line_idx, "p_from_mw"]
            if p_from_mw is not None and p_from_mw == p_from_mw:  # not NaN
                world.grid.line_flow_kw[f"line{int(line_idx)}"] = (
                    float(p_from_mw) * _KW_PER_MW
                )
        res_trafo = getattr(self.net, "res_trafo", None)
        if res_trafo is not None and len(res_trafo) > 0:
            for tr_idx in res_trafo.index:
                p_hv_mw = res_trafo.at[tr_idx, "p_hv_mw"]
                if p_hv_mw is not None and p_hv_mw == p_hv_mw:  # not NaN
                    world.grid.line_flow_kw[f"trafo{int(tr_idx)}"] = (
                        float(p_hv_mw) * _KW_PER_MW
                    )

    # ------------------------------------------------------------------ #
    # introspection
    # ------------------------------------------------------------------ #
    def describe(self) -> Dict:
        """A small summary dict (backend, feeder, mapping) for logs/notes."""
        d: Dict = {"backend": self.backend, "nodes": list(self.nodes)}
        if self.backend == "pandapower" and self.feeder is not None:
            d.update(
                feeder=self.feeder.name,
                builder=self.feeder.builder,
                n_buses=self.feeder.n_buses,
                pcc_bus=self.feeder.pcc_bus,
                node_buses=dict(self.node_buses),
                strip_stock=self.feeder.strip_stock,
                injection_scale=self._injection_scale,
                bus_collision=getattr(self, "bus_collision", False),
            )
        else:
            d["fallback_reason"] = getattr(self, "_fallback_reason", "n/a")
        return d
