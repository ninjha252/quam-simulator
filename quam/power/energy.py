"""Per-microgrid energy balance: load, shedding, generation, import, BESS.

This is a clean port of the core of QuAM v1's ``MicrogridState.step()``
(``quam_microgrid/quam/model.py``). It keeps the parts that are genuinely
*power-domain* physics and drops the v1 machinery that belongs to other v2
domains (action logging, message handling, comm-energy bookkeeping, spoof/FDI
guardrails, per-step ``EnergyRecord`` history). Those re-emerge from the
threat/comms/defense providers and the metrics layer in later stages.

What is ported, faithfully:

  * Load model: ``base_load + ai_pulse_scale * ai_load`` (the AI pulse window).
  * Shedding *actuator*: ramp-limited ``shed_frac -> shed_target`` slew.
  * Control-quality coupling: degraded control raises a shed-target *floor*
    (``control_quality_shed_gain``), and recovery decays the target over time.
    v1 fed this from network stats; here ``control_quality in [0, 1]`` is the
    boundary input written by the comms provider.
  * Dispatch order: native generation -> grid import (mode-dependent cap) ->
    battery discharge -> (surplus) battery charge.
  * Served / shed / unserved accounting with critical-first allocation, and
    cumulative EENS (kWh) accumulators.

The class is deliberately RNG-free: stochasticity lives in the generation
profiles. Generation is passed *in* each step (the provider samples the mix).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


# ---------------------------------------------------------------------------
# Operational mode (ported from v1 GridMode)
# ---------------------------------------------------------------------------

class GridMode(str, Enum):
    GRID_TIED = "grid_tied"
    ISLANDED = "islanded"
    RESTORATION = "restoration"
    QUARANTINE = "quarantine"


# ---------------------------------------------------------------------------
# Parameters (subset of v1 MicrogridParams relevant to the energy balance)
# ---------------------------------------------------------------------------

@dataclass
class EnergyParams:
    """Energy-balance parameters for one microgrid (ported from MicrogridParams)."""

    name: str = "default"

    # Loads (kW)
    base_load_kw: float = 120.0
    ai_load_kw: float = 60.0
    critical_load_kw: float = 110.0

    # AI pulse window (seconds): load spikes between start and end.
    ai_pulse_start_s: float = 200.0
    ai_pulse_end_s: float = 400.0

    # Grid-tied import capability (kW)
    import_cap_kw: float = 60.0

    # Load-shedding dynamics
    max_shed_frac: float = 0.90
    shed_ramp_per_s: float = 0.25

    # Control-quality coupling.
    # Lower gain avoids hard saturation of the shed response when control
    # quality drops (v1 default).
    control_quality_shed_gain: float = 0.18
    recovery_rate_per_min: float = 0.02

    # Battery Energy Storage System (BESS)
    battery_capacity_kwh: float = 100.0
    battery_init_kwh: float = 50.0
    battery_max_discharge_kw: float = 50.0
    battery_max_charge_kw: float = 50.0


# ---------------------------------------------------------------------------
# Per-step result (lightweight EnergyRecord, power-domain fields only)
# ---------------------------------------------------------------------------

@dataclass
class EnergyResult:
    """Outputs of one :meth:`EnergyBalance.step` call."""

    t_s: float

    # Load
    total_load_kw: float
    critical_load_kw: float
    noncritical_load_kw: float

    # Supply
    gen_kw: float
    import_kw: float
    import_cap_kw: float

    # Per-source generation
    solar_kw: float
    wind_kw: float
    smr_kw: float

    # Balance
    served_kw: float
    unserved_kw: float
    unserved_critical_kw: float
    unserved_noncritical_kw: float

    # Battery
    battery_kwh: float
    battery_discharge_kw: float
    battery_charge_kw: float

    # Control state
    shed_frac: float
    shed_target: float

    # Mode
    mode: str

    # Boundary input echoed for traceability
    control_quality: float

    # Cumulative
    eens_total_kwh: float
    eens_critical_kwh: float

    # heterogeneous-portfolio breakdown (default 0.0 => legacy runs
    # unchanged; populated only on the deployment path). ``dispatchable_kw`` is
    # the dispatched genset output this tick; ``ev_load_kw`` is the controllable
    # EV charging load added to demand.
    fuel_cell_kw: float = 0.0
    dispatchable_kw: float = 0.0
    ev_load_kw: float = 0.0


# ---------------------------------------------------------------------------
# Energy balance engine
# ---------------------------------------------------------------------------

class EnergyBalance:
    """Stateful per-microgrid energy balance (one instance per node).

    Holds the mutable shed actuator / battery / EENS state and advances it one
    timestep at a time via :meth:`step`. Generation is supplied by the caller
    so this class stays deterministic and decoupled from the RNG-driven mix.
    """

    def __init__(self, params: Optional[EnergyParams] = None,
                 mode: GridMode = GridMode.GRID_TIED) -> None:
        self.params = params or EnergyParams()
        self.mode = mode

        # Shedding control state
        self.shed_frac: float = 0.0
        self.shed_target: float = 0.0

        # Battery state (clamped into [0, capacity])
        cap = max(0.0, self.params.battery_capacity_kwh)
        self.battery_kwh: float = max(0.0, min(self.params.battery_init_kwh, cap))

        # EENS accumulators (kWh)
        self.eens_total_kwh: float = 0.0
        self.eens_critical_kwh: float = 0.0
        self.eens_noncritical_kwh: float = 0.0
        self.critical_outage_minutes: float = 0.0

    # -- load model (ported from MicrogridState) --------------------------

    def _pulse_scale(self, t_s: float) -> float:
        p = self.params
        return 1.0 if (p.ai_pulse_start_s <= t_s <= p.ai_pulse_end_s) else 0.2

    def current_total_load_kw(self, t_s: float) -> float:
        p = self.params
        return p.base_load_kw + self._pulse_scale(t_s) * p.ai_load_kw

    def current_critical_load_kw(self, t_s: float) -> float:
        return max(0.0, min(self.params.critical_load_kw, self.current_total_load_kw(t_s)))

    # -- shedding actuator -------------------------------------------------

    def clamp_targets(self) -> None:
        p = self.params
        self.shed_target = max(0.0, min(self.shed_target, p.max_shed_frac))
        self.shed_frac = max(0.0, min(self.shed_frac, p.max_shed_frac))

    def _update_shed_actuator(self, dt_s: float) -> None:
        p = self.params
        self.clamp_targets()
        delta = self.shed_target - self.shed_frac
        max_step = p.shed_ramp_per_s * dt_s
        if abs(delta) <= max_step:
            self.shed_frac = self.shed_target
        else:
            self.shed_frac += max_step * (1.0 if delta > 0 else -1.0)
        self.clamp_targets()

    # -- import capability (mode-dependent) -------------------------------

    def _current_import_cap_kw(self) -> float:
        if self.mode == GridMode.GRID_TIED:
            return self.params.import_cap_kw
        if self.mode == GridMode.RESTORATION:
            return 0.5 * self.params.import_cap_kw
        # ISLANDED, QUARANTINE -> no import
        return 0.0

    # -- the energy balance step ------------------------------------------

    def step(self, *, t_s: float, dt_s: float,
             solar_kw: float = 0.0, wind_kw: float = 0.0, smr_kw: float = 0.0,
             fuel_cell_kw: float = 0.0, dispatchable_kw: float = 0.0,
             extra_load_kw: float = 0.0,
             control_quality: float = 1.0,
             shed_allocation: str = "critical_first") -> EnergyResult:
        """Advance the energy balance by ``dt_s`` seconds and return the result.

        Parameters
        ----------
        t_s, dt_s :
            Simulation time and step length (seconds).
        solar_kw, wind_kw, smr_kw :
            Native generation sampled by the caller (kW). Their sum is the
            available generation for this microgrid.
        control_quality :
            Delivered control quality in ``[0, 1]`` from the comms/quantum domain
            (QBER path + any accepted attack intent). ``1.0`` = healthy control;
            lower values raise the shed-target floor. **This is the comms cq only**
            — the secondary-setpoint control loop does NOT feed this seam
            (that regressed as a hidden magnitude dial; see ``shed_allocation``).
        shed_allocation :
            **Two-law dispatch**: which
            control law allocates this tick's served power across critical vs
            non-critical load.

              * ``"critical_first"`` (secondary regime, default) — the MGCC has a
                whole-microgrid view, so the *same* total curtailment is placed on
                non-critical load first, protecting critical load. This is the
                coordinated good behaviour and the back-compatible default.
              * ``"proportional"`` (droop-fallback regime) — a DER running on
                primary droop only, blind to the whole-microgrid critical/non-
                critical split, curtails **proportionally** across all load, so
                critical load takes its share.

            The *total* served/curtailed power is IDENTICAL under both laws — the
            regime changes only **which** load is cut, so the emergent coupling is
            carried entirely by ``eens_critical_kwh`` (the coordination gap), with
            **no magnitude coefficient**. At zero deficit the two laws agree, and
            with no critical load the gap is identically zero.
        """
        p = self.params
        cq = max(0.0, min(1.0, float(control_quality)))
        # Total generation for this microgrid. solar/wind/smr are the legacy
        # must-take sources; ``fuel_cell_kw`` is an additional must-take source
        # and ``dispatchable_kw`` is already-dispatched genset output (a
        # residual-following backup source, ranked higher-merit than grid import
        # — see the DERPortfolio). All three new terms default to 0.0,
        # so the legacy path (``solar_kw + wind_kw + smr_kw``) is byte-identical.
        gen_kw = max(0.0, solar_kw + wind_kw + smr_kw + fuel_cell_kw + dispatchable_kw)

        # --- control-quality penalty + recovery on the shed *target* ------
        # Degraded control imposes a floor on the shed target; recovery lets
        # the target decay back toward zero over time. (Ported from v1's
        # control-quality coupling, with control_quality supplied as the
        # boundary input instead of derived from network stats.)
        penalty = 0.0
        if cq < 1.0:
            penalty = max(0.0, p.control_quality_shed_gain * (1.0 - cq))

        decay = p.recovery_rate_per_min * (dt_s / 60.0)
        if decay > 0:
            self.shed_target = max(0.0, self.shed_target - decay)
        if penalty > 0.0:
            # Penalty acts as a floor, not a sticky ratchet.
            self.shed_target = max(self.shed_target, penalty)

        self._update_shed_actuator(dt_s)

        # --- load ---------------------------------------------------------
        # ``extra_load_kw`` (e.g. EV charging, a controllable/deferrable load,
        # adds to the microgrid's NON-critical load; defaults to 0.0 so
        # the legacy path is byte-identical. Critical load is unchanged (EV is
        # never critical), so noncritical = (base_total + extra) - critical.
        total_load_kw = self.current_total_load_kw(t_s) + max(0.0, extra_load_kw)
        critical_load_kw = self.current_critical_load_kw(t_s)
        noncritical_load_kw = max(0.0, total_load_kw - critical_load_kw)

        served_demand_kw = total_load_kw * (1.0 - self.shed_frac)

        # --- generation + grid import ------------------------------------
        import_cap_kw = self._current_import_cap_kw()
        deficit_kw = max(0.0, served_demand_kw - gen_kw)
        import_kw = min(import_cap_kw, deficit_kw)

        supply_kw = gen_kw + import_kw
        remaining_deficit_kw = max(0.0, served_demand_kw - supply_kw)

        # --- battery discharge to cover remaining deficit -----------------
        discharge_kw = 0.0
        if remaining_deficit_kw > 0.0 and p.battery_capacity_kwh > 0.0:
            max_discharge_kw = min(
                p.battery_max_discharge_kw,
                (self.battery_kwh * 3600.0 / dt_s) if dt_s > 0 else 0.0,
            )
            discharge_kw = min(remaining_deficit_kw, max_discharge_kw)
            if discharge_kw > 0.0:
                self.battery_kwh -= discharge_kw * (dt_s / 3600.0)
                remaining_deficit_kw = max(0.0, remaining_deficit_kw - discharge_kw)

        # --- battery charge from surplus ----------------------------------
        charge_kw = 0.0
        if remaining_deficit_kw <= 0.0 and p.battery_capacity_kwh > 0.0:
            surplus_kw = max(0.0, supply_kw - served_demand_kw)
            headroom_kwh = max(0.0, p.battery_capacity_kwh - self.battery_kwh)
            max_charge_kw = min(
                p.battery_max_charge_kw,
                (headroom_kwh * 3600.0 / dt_s) if dt_s > 0 else 0.0,
            )
            charge_kw = min(surplus_kw, max_charge_kw)
            if charge_kw > 0.0:
                self.battery_kwh += charge_kw * (dt_s / 3600.0)

        served_kw = max(0.0, served_demand_kw - remaining_deficit_kw)
        unserved_kw = max(0.0, remaining_deficit_kw)

        # --- allocation of served power (two-law dispatch) --------
        # The regime picks the control law. Total served/curtailed power is the
        # same either way; only the critical/non-critical split differs, so the
        # coordination gap shows up purely in ``eens_critical_kwh``.
        if shed_allocation == "proportional":
            # Droop-fallback: no whole-microgrid view -> curtail proportionally,
            # so critical load takes its load-share of the shortfall.
            crit_share = (critical_load_kw / total_load_kw) if total_load_kw > 0.0 else 0.0
            served_to_critical_kw = served_kw * crit_share
            served_to_noncritical_kw = served_kw * (1.0 - crit_share)
        else:
            # Coordinated secondary: critical-first (protect critical load).
            served_to_critical_kw = min(critical_load_kw, served_kw)
            remaining_kw = max(0.0, served_kw - served_to_critical_kw)
            served_to_noncritical_kw = min(noncritical_load_kw, remaining_kw)

        unserved_critical_kw = max(0.0, critical_load_kw - served_to_critical_kw)
        unserved_noncritical_kw = max(0.0, noncritical_load_kw - served_to_noncritical_kw)

        # --- accumulate EENS (kWh) using total load curtailment -----------
        curtailed_kw = max(0.0, total_load_kw - served_kw)
        self.eens_total_kwh += curtailed_kw * (dt_s / 3600.0)
        self.eens_critical_kwh += unserved_critical_kw * (dt_s / 3600.0)
        noncritical_curtailed_kw = max(0.0, curtailed_kw - unserved_critical_kw)
        self.eens_noncritical_kwh += noncritical_curtailed_kw * (dt_s / 3600.0)

        if unserved_critical_kw > 1e-9:
            self.critical_outage_minutes += (dt_s / 60.0)

        return EnergyResult(
            t_s=t_s,
            total_load_kw=total_load_kw,
            critical_load_kw=critical_load_kw,
            noncritical_load_kw=noncritical_load_kw,
            gen_kw=gen_kw,
            import_kw=import_kw,
            import_cap_kw=import_cap_kw,
            solar_kw=solar_kw,
            wind_kw=wind_kw,
            smr_kw=smr_kw,
            served_kw=served_kw,
            unserved_kw=unserved_kw,
            unserved_critical_kw=unserved_critical_kw,
            unserved_noncritical_kw=unserved_noncritical_kw,
            battery_kwh=self.battery_kwh,
            battery_discharge_kw=discharge_kw,
            battery_charge_kw=charge_kw,
            shed_frac=self.shed_frac,
            shed_target=self.shed_target,
            mode=self.mode.value,
            control_quality=cq,
            eens_total_kwh=self.eens_total_kwh,
            eens_critical_kwh=self.eens_critical_kwh,
            fuel_cell_kw=max(0.0, fuel_cell_kw),
            dispatchable_kw=max(0.0, dispatchable_kw),
            ev_load_kw=max(0.0, extra_load_kw),
        )
