"""The heterogeneous DER portfolio — replaces the fixed
``GenerationMix`` role for the deployment path.

A :class:`DERPortfolio` is built from ONE microgrid's serialized DER list
(``params["deployment"]["microgrids"][i]``) and owns the **real dispatch
order** (the RISK-1 / MC-1 new physics):

  must-take renewables + fuel cell  →  dispatchable gensets FOLLOW the residual
  deficit (ramp- and fuel-limited)  →  [grid import + battery handled downstream
  by ``EnergyBalance`` exactly as today].

It also aggregates the microgrid's batteries (fed into ``EnergyParams``, since
the battery dispatch already lives in ``EnergyBalance``) and its EV charging
(a controllable LOAD, routed to the demand side — never generation).

Deterministic given a seed (mirrors ``GenerationMix.seed``). This module is the
ONLY place the deployment path's per-unit dispatch lives; the power providers
call :meth:`sample` and pass the resulting scalars into ``EnergyBalance.step``'s
additive (default-0) generation/load inputs, so absent a deployment block the
legacy path is byte-identical by avoidance.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field, fields
from typing import Any, Dict, List, NamedTuple

from ..power.generation import (
    DispatchableGensetProfile,
    EVChargingProfile,
    FuelCellProfile,
    SolarProfile,
    SMRProfile,
    WindProfile,
)


class PortfolioSample(NamedTuple):
    """One tick's dispatched breakdown, ready to hand to ``EnergyBalance.step``."""
    solar_kw: float
    wind_kw: float
    smr_kw: float
    fuel_cell_kw: float
    dispatchable_kw: float   # dispatched genset output (residual follower)
    ev_load_kw: float        # controllable EV LOAD (negative injection)


@dataclass
class BatteryAggregate:
    """Aggregate battery for a microgrid (fed into ``EnergyParams``)."""
    capacity_kwh: float = 0.0
    init_kwh: float = 0.0
    max_charge_kw: float = 0.0
    max_discharge_kw: float = 0.0

    @property
    def present(self) -> bool:
        return self.capacity_kwh > 0.0


def _build_profile(cls, capacity_kw: float, params: Dict[str, Any]):
    """Construct a profile dataclass from ``capacity_kw`` + the spec ``params``,
    keeping only params that are real (non-underscore) fields of ``cls``."""
    known = {f.name for f in fields(cls) if not f.name.startswith("_")}
    kwargs: Dict[str, Any] = {"capacity_kw": float(capacity_kw)}
    for k, v in (params or {}).items():
        if k in known and k != "capacity_kw":
            kwargs[k] = v
    return cls(**kwargs)


@dataclass
class DERPortfolio:
    """A microgrid's heterogeneous DER portfolio + its dispatch logic."""

    solar: List[SolarProfile] = field(default_factory=list)
    wind: List[WindProfile] = field(default_factory=list)
    smr: List[SMRProfile] = field(default_factory=list)
    fuel_cells: List[FuelCellProfile] = field(default_factory=list)
    gensets: List[DispatchableGensetProfile] = field(default_factory=list)
    evs: List[EVChargingProfile] = field(default_factory=list)
    battery: BatteryAggregate = field(default_factory=BatteryAggregate)

    @classmethod
    def from_microgrid_dict(cls, mg: Dict[str, Any]) -> "DERPortfolio":
        """Build from a serialized ``MicrogridSpec`` dict (the form carried in
        ``params["deployment"]["microgrids"][i]``)."""
        port = cls()
        for der in (mg.get("ders", []) or []):
            kind = str(der.get("kind", ""))
            cap = float(der.get("capacity_kw", 0.0))
            params = dict(der.get("params", {}) or {})
            if kind == "solar":
                port.solar.append(_build_profile(SolarProfile, cap, params))
            elif kind == "wind":
                port.wind.append(_build_profile(WindProfile, cap, params))
            elif kind == "smr":
                port.smr.append(_build_profile(SMRProfile, cap, params))
            elif kind == "fuel_cell":
                port.fuel_cells.append(_build_profile(FuelCellProfile, cap, params))
            elif kind in ("diesel", "gas"):
                g = _build_profile(DispatchableGensetProfile, cap, params)
                g.fuel_kind = kind
                port.gensets.append(g)
            elif kind == "ev_charging":
                port.evs.append(_build_profile(EVChargingProfile, cap, params))
            elif kind == "battery":
                port.battery.capacity_kwh += float(params.get("capacity_kwh", 0.0))
                port.battery.init_kwh += float(params.get("init_kwh", 0.5 * float(params.get("capacity_kwh", 0.0))))
                port.battery.max_charge_kw += float(params.get("max_charge_kw", cap))
                port.battery.max_discharge_kw += float(params.get("max_discharge_kw", cap))
            # unknown kinds are rejected by the validator before we get here
        return port

    def seed(self, seed: int, node_idx: int = 0) -> None:
        """Seed every sub-profile with a deterministic, distinct RNG (mirrors
        ``GenerationMix.seed``; ``node_idx`` gives different nodes different
        weather/behaviour). Distinct offsets per unit index avoid two same-kind
        units being perfectly correlated."""
        base = seed + node_idx * 100
        groups = (
            (self.solar, 1), (self.wind, 2), (self.smr, 3),
            (self.fuel_cells, 4), (self.gensets, 5), (self.evs, 6),
        )
        for units, tag in groups:
            for i, u in enumerate(units):
                u.seed(random.Random(base + tag * 1000 + i))

    def nameplate_generation_kw(self) -> float:
        """Sum of dispatchable + must-take generator nameplate (excludes EV load
        and battery power)."""
        total = 0.0
        for units in (self.solar, self.wind, self.smr, self.fuel_cells, self.gensets):
            total += sum(u.capacity_kw for u in units)
        return total

    # -- dispatch -----------------------------------------------------------
    def _must_take(self, t_s: float, dt_s: float):
        s = sum(u.get_power_kw(t_s, dt_s) for u in self.solar)
        w = sum(u.get_power_kw(t_s, dt_s) for u in self.wind)
        m = sum(u.get_power_kw(t_s, dt_s) for u in self.smr)
        fc = sum(u.get_power_kw(t_s, dt_s) for u in self.fuel_cells)
        return s, w, m, fc

    def ev_load_kw(self, t_s: float, dt_s: float) -> float:
        return sum(u.get_power_kw(t_s, dt_s) for u in self.evs)

    def dispatch_gensets(self, residual_kw: float, dt_s: float) -> float:
        """Command the gensets (in list order) to cover ``residual_kw``, each
        ramp- and fuel-limited; returns the total dispatched output. Greedy:
        each genset is commanded toward the remaining residual up to its
        capacity, and its ACTUAL (ramp/fuel-limited) output reduces the residual
        for the next unit."""
        remaining = max(0.0, residual_kw)
        total = 0.0
        for g in self.gensets:
            out = g.dispatch(remaining, dt_s)
            total += out
            remaining = max(0.0, remaining - out)
        return total

    def sample(self, t_s: float, dt_s: float, base_demand_kw: float) -> PortfolioSample:
        """Dispatch one tick. ``base_demand_kw`` is this microgrid's demand
        BEFORE EV (from ``EnergyBalance.current_total_load_kw``). The gensets
        follow the residual = (base_demand + EV) − must-take generation. This is
        a per-tick, ramp-limited dispatch against pre-shed demand (a disclosed
        modeling choice: gensets are slow and follow the load trend, not the
        instantaneous shed).

        DISCLOSED LIMITATION: the residual here
        is GROSS pre-import/pre-battery demand — grid import and battery
        discharge are downstream stages inside ``EnergyBalance``. So the genset
        is commanded to cover load that import/battery would otherwise serve; it
        over-dispatches vs the true NET deficit, and the surplus charges the
        battery / is curtailed while ``fuel_tank_kwh`` depletes faster than an
        economic dispatch would. No energy is created from nothing (served ≤
        load) — this is a conservative UPPER BOUND on genset fuel use/utilization,
        not an economic-dispatch optimum."""
        s, w, m, fc = self._must_take(t_s, dt_s)
        ev = self.ev_load_kw(t_s, dt_s)
        demand = max(0.0, float(base_demand_kw)) + ev
        must_take = s + w + m + fc
        residual = max(0.0, demand - must_take)
        disp = self.dispatch_gensets(residual, dt_s)
        return PortfolioSample(
            solar_kw=s, wind_kw=w, smr_kw=m, fuel_cell_kw=fc,
            dispatchable_kw=disp, ev_load_kw=ev,
        )


__all__ = ["DERPortfolio", "PortfolioSample", "BatteryAggregate"]
