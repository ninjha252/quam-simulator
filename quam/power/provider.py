"""Analytic power provider: the fast, dependency-free power backend.

Wraps the ported v1 energy model behind the v2 :class:`PowerProvider` contract.
The real solver/pandapower adapter sits behind the same interface.

Co-sim contract (see ``quam/core/interfaces.py``):
  * WRITES ``world.grid.served_kw[node]``, ``world.grid.shed_kw[node]``,
    ``world.grid.frequency_hz``, ``world.extra[GRID_MODE][node]``.
  * READS  ``world.comms.control_quality[node]`` (0..1; absent -> 1.0 healthy)
    and modulates each node's control responsiveness by it, plus the
    ``world.extra[ACCEPTED_CONTROL_INTENT]`` (defense-filtered forced-shed;
    absent -> healthy no-op) via the shared :mod:`.closed_loop` helper so this
    backend closes the attack->power loop identically to the solver backend.

In ``setup`` it builds ``scenario.n_microgrids`` microgrids named ``mg{i}``,
each with a :class:`GenerationMix` and an :class:`EnergyBalance`, seeding all
sub-RNGs deterministically from the provider's dedicated ``rng`` stream.
"""

from __future__ import annotations

import random
from typing import Any, Dict, List

from quam.core import PowerProvider, WorldState
from quam.core.loop_keys import (
    FREQ_STATS, MADIOT_SURGE_KW, AURORA_GEN_LOSS_KW, INDUSTROYER_GEN_LOSS_KW, SIS_SHED_KW,
    DER_FLEET_GEN_LOSS_KW,
)

from .closed_loop import (
    IslandingController,
    apply_forced_shed_floor,
    critical_shed_kw,
    effective_control_quality,
    forced_shed_frac,
    read_accepted_intent,
)
from .control_gate import ControlGate, MODE_DROOP_FALLBACK
from .dynamics import (
    FrequencyDynamics,
    FrequencyDynamicsConfig,
    TransientDynamics,
    TransientDynamicsConfig,
)
from .energy import EnergyBalance, EnergyParams, GridMode
from .generation import GenerationMix, SMRProfile, SolarProfile, WindProfile


class AnalyticPowerProvider(PowerProvider):
    """Per-microgrid analytic energy balance + aggregate frequency dynamics."""

    name = "power"

    def __init__(self) -> None:
        self.nodes: List[str] = []
        self.mixes: Dict[str, GenerationMix] = {}
        self.energy: Dict[str, EnergyBalance] = {}
        # per-microgrid heterogeneous DER portfolios (empty on the
        # legacy path; populated only when a deployment spec is present).
        self.portfolios: Dict[str, Any] = {}
        self.freq: FrequencyDynamics | None = None
        self._step_s: float = 1.0
        # closed loop: per-node islanding hysteresis controller.
        self.islanding = IslandingController()
        # secondary control: the freshness reducer + regime switch. Feeds
        # a model-A control_quality (measured over delivered MMS setpoints) into
        # the existing energy.py cq seam. Tolerant no-op until a setpoint stream
        # is wired.
        self.control_gate = ControlGate()

    # -- construction -----------------------------------------------------

    def _build_mix(self, p: Dict) -> GenerationMix:
        """Build a generation mix from scenario params (with v1 defaults)."""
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
        """Build an energy balance from scenario params (with v1 defaults)."""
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
        """Build an energy balance for a deployment microgrid: the
        per-microgrid ``LoadSpec`` + the portfolio's aggregate battery override
        the global scalars; all the *control* params (shed ramp/gain/recovery,
        max_shed) keep their existing defaults so the emergent dynamics
        are unchanged. ``mg`` is a serialized ``MicrogridSpec`` dict."""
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

    # -- Provider interface -----------------------------------------------

    def setup(self, scenario, rng: random.Random) -> None:
        p = dict(scenario.params or {})
        n = int(scenario.n_microgrids)
        self._step_s = float(scenario.step_s)

        # S3.4 diagnostic: force coordinated secondary even under a
        # flood, to isolate the fallback (not the flood) as the EENS cause. Off in
        # every shipped scenario; opt-in via ``params["secondary_force_on_time"]``.
        self.control_gate.force_secondary = bool(p.get("secondary_force_on_time", False))

        # Derive a single integer seed from the dedicated RNG stream so that
        # the generation mixes (which seed their own sub-RNGs) are reproducible
        # yet independent of other providers' draws.
        base_seed = rng.getrandbits(32)

        # heterogeneous per-microgrid DER portfolios (deployment path).
        # Absent params["deployment"], dep_mgs is empty, self.portfolios stays
        # empty, and this whole block collapses to exactly the legacy loop below
        # (byte-identical by avoidance).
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

        # Aggregate frequency dynamics across the whole feeder. Rated power is
        # the summed nameplate generation of all microgrids.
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
        # Transient dynamics: opt-in. Absent params["dynamics"] this is the
        # EXACT legacy construction (byte-identical). Present, swap in the drop-in
        # TransientDynamics subclass (identical step()/frequency_hz/get_stats() surface,
        # so the per-tick step body below is unchanged).
        dyn = p.get("dynamics")
        if dyn:
            dcfg = dict(dyn) if isinstance(dyn, dict) else {}
            tcfg = TransientDynamicsConfig()
            for _fld in ("h_smr_s", "h_gfm_inverter_s", "h_gfl_s", "d_pu_per_hz",
                         "droop_pct", "t_response_s", "governor_model",
                         "gov_t1_s", "gov_t2_s", "gov_t3_s", "ufls_relay_delay_s", "ufls_enabled",
                         "normal_band_hz", "ufls_threshold_hz"):
                if _fld in dcfg:
                    setattr(tcfg, _fld, dcfg[_fld])
            if dcfg.get("ufls"):
                tcfg.ufls_stages = tuple((float(a), float(b)) for a, b in dcfg["ufls"])
            self.freq = TransientDynamics(
                cfg=tcfg, p_rated_kw=p_rated_total, seed=base_seed,
                disturbances=list(dcfg.get("disturbances", [])),
                der_category=str(dcfg.get("der_category", "II")),
                dt_int_s=float(dcfg.get("dt_int_s", 0.01)),
            )
        else:
            self.freq = FrequencyDynamics(
                cfg=FrequencyDynamicsConfig(),
                p_rated_kw=p_rated_total,
                seed=base_seed,
            )

    def step(self, world: WorldState) -> None:
        t_s = float(world.clock.t_s)
        dt_s = float(world.clock.step_s)
        cq_map = world.comms.control_quality
        # closed loop: defense-accepted control intent (absent -> {}).
        intent = read_accepted_intent(world)

        # secondary control: reduce delivered MMS setpoints -> per-DER
        # freshness (DELIVERED_CONTROL) BEFORE the per-node loop so the regime and
        # the model-A cq are available this tick. Tolerant no-op if no stream.
        self.control_gate.begin_tick()
        self.control_gate.reduce(world)

        agg_gen_kw = 0.0
        agg_load_kw = 0.0
        agg_smr_kw = 0.0
        agg_solar_kw = 0.0
        agg_wind_kw = 0.0
        n_islanded = 0
        critical_loads = {}

        for node in self.nodes:
            # Boundary input: delivered control quality (default healthy = 1.0),
            # possibly overridden by accepted intent (shared helper).
            cq = effective_control_quality(node, cq_map, intent)
            # Two-law dispatch. The
            # regime switch drives the SHED ALLOCATION, not a cq floor: a fresh
            # on-time secondary setpoint keeps this mg on coordinated critical-first
            # control; a late/dropped setpoint past the hold horizon drops it to
            # primary droop only, which curtails PROPORTIONALLY (critical takes its
            # share). The model-A setpoint cq is deliberately NOT folded into ``cq``
            # here — that regressed as a hidden magnitude dial (islanding + shed
            # gain); the emergent coupling is carried purely by eens_critical.
            mode = self.control_gate.regime(node, world)
            proportional = mode == MODE_DROOP_FALLBACK
            forced = forced_shed_frac(node, intent)

            eb = self.energy[node]
            # islanding: evaluate the per-node hysteresis controller
            # BEFORE the energy-balance step so eb.mode gates this tick's import
            # capability. Conservative -- healthy cq (~1.0) never islands.
            self.islanding.update(
                node=node, dt_s=dt_s, control_quality=cq, forced=forced, eb=eb,
            )

            # Sample native generation for this node at the current time.
            if node in self.portfolios:
                # deployment path: dispatch the heterogeneous portfolio.
                # base demand (pre-EV, pre-shed) drives the genset follower.
                smp = self.portfolios[node].sample(t_s, dt_s, eb.current_total_load_kw(t_s))
                solar_kw, wind_kw, smr_kw = smp.solar_kw, smp.wind_kw, smp.smr_kw
                res = eb.step(
                    t_s=t_s,
                    dt_s=dt_s,
                    solar_kw=solar_kw,
                    wind_kw=wind_kw,
                    smr_kw=smr_kw,
                    fuel_cell_kw=smp.fuel_cell_kw,
                    dispatchable_kw=smp.dispatchable_kw,
                    extra_load_kw=smp.ev_load_kw,
                    control_quality=cq,
                    shed_allocation="proportional" if proportional else "critical_first",
                )
            else:
                solar_kw, wind_kw, smr_kw = self.mixes[node].get_power(t_s, dt_s)
                res = eb.step(
                    t_s=t_s,
                    dt_s=dt_s,
                    solar_kw=solar_kw,
                    wind_kw=wind_kw,
                    smr_kw=smr_kw,
                    control_quality=cq,
                    shed_allocation="proportional" if proportional else "critical_first",
                )

            # Accepted forced-shed floor (transient per-tick; does NOT mutate
            # eb.shed_target -- the C1 ratchet). Recovers next tick when cleared.
            served_kw, shed_kw = apply_forced_shed_floor(
                forced=forced,
                total_load_kw=res.total_load_kw,
                served_kw=res.served_kw,
                natural_shed_frac=res.shed_frac,
            )

            # WRITE the boundary outputs for this node.
            world.grid.served_kw[node] = served_kw
            # shed_kw = load that is not served (deliberate shedding + any
            # residual unserved deficit) -- the lost-load seen at the boundary.
            world.grid.shed_kw[node] = shed_kw
            # Critical-load curtailment surface (the emergent coordination gap).
            # Recompute from the possibly-floored served under the same allocation
            # law so eens_critical stays consistent with the boundary served/shed.
            world.grid.shed_critical_kw[node] = critical_shed_kw(
                served_kw=served_kw,
                total_load_kw=res.total_load_kw,
                critical_load_kw=res.critical_load_kw,
                proportional=proportional,
            )

            critical_loads[node] = res.critical_load_kw

            agg_gen_kw += res.gen_kw
            agg_load_kw += served_kw  # frequency follows the served balance
            agg_smr_kw += smr_kw
            agg_solar_kw += solar_kw
            agg_wind_kw += wind_kw
            if eb.mode in (GridMode.ISLANDED, GridMode.QUARANTINE):
                n_islanded += 1

        # Publish the per-tick GridMode snapshot for metrics / regression.
        self.islanding.publish(world)
        # publish the per-tick CONTROL_MODE snapshot + cumulative
        # SETPOINT_STATS (the deadline-miss rate — the x-axis of the curve).
        self.control_gate.publish(world)

        # Advance aggregate system frequency and WRITE it.
        # F1: the feeder stays tied to the main grid at the PCC,
        # so a *single* microgrid islanding internally must NOT collapse the whole
        # feeder frequency -- feeding one MG's island into the aggregate swing was an
        # artifact (one ~130 kW MG islanding drove 55-61 Hz swings, 6.3 Hz/s ROCOF).
        # The islanded MG's real cost is its lost grid import (higher EENS), already
        # modelled. Only treat the aggregate as islanded if EVERY microgrid islands.
        all_islanded = n_islanded > 0 and n_islanded == len(self.nodes)
        if self.freq is not None:
            # Realism (MadIoT): an IoT-botnet demand surge (quam.threats.madiot) adds
            # attacker-induced load the frequency model must absorb. Guarded to the
            # transient path only (is_transient) and to a present surge key, so
            # absent params["madiot"] (or params["dynamics"]) this is +0 -> byte-identical.
            freq_load_kw = agg_load_kw
            freq_gen_kw = agg_gen_kw
            if getattr(self.freq, "is_transient", False):
                freq_load_kw += float(world.extra.get(MADIOT_SURGE_KW, 0.0) or 0.0)   # MadIoT demand surge
                # Aurora + Industroyer (T1b): generation lost while a breaker is
                # (maliciously) held open. Two independent keys so the breaker attacks
                # compose additively; each is -0 when its provider is inert (byte-identical).
                freq_gen_kw = max(0.0, freq_gen_kw
                                  - float(world.extra.get(AURORA_GEN_LOSS_KW, 0.0) or 0.0)
                                  - float(world.extra.get(INDUSTROYER_GEN_LOSS_KW, 0.0) or 0.0)
                                  - float(world.extra.get(DER_FLEET_GEN_LOSS_KW, 0.0) or 0.0))  # H3
                # T1e SIS: emergency load the safety trip sheds to ARREST the disturbance
                # (raises ΔP -> freq recovers). -0 when the SIS is inert/disabled/untripped
                # (byte-identical), same guarded-realism-read pattern as above.
                freq_load_kw = max(0.0, freq_load_kw - float(world.extra.get(SIS_SHED_KW, 0.0) or 0.0))
            self.freq.step(
                t_s=t_s,
                dt_s=dt_s,
                gen_kw=freq_gen_kw,
                load_kw=freq_load_kw,
                smr_kw=agg_smr_kw,
                solar_kw=agg_solar_kw,
                wind_kw=agg_wind_kw,
                is_islanded=all_islanded,
            )
            world.grid.frequency_hz = self.freq.frequency_hz
            # publish the transient snapshot ONLY on the opt-in path.
            # `is_transient` is a class attr on TransientDynamics only, so on the legacy
            # FrequencyDynamics this getattr is False -> no write -> byte-identical.
            if getattr(self.freq, "is_transient", False):
                if self.freq.island_collapsed:
                    fraction = self.freq.collapse_outage_fraction
                    for node in self.nodes:
                        lost = fraction * world.grid.served_kw[node]
                        world.grid.served_kw[node] -= lost
                        world.grid.shed_kw[node] += lost
                        # The outage removes the same time fraction of remaining
                        # critical service, including under critical-first allocation.
                        world.grid.shed_critical_kw[node] += fraction * (
                            critical_loads[node] - world.grid.shed_critical_kw[node])
                world.extra[FREQ_STATS] = self.freq.get_stats()
