"""Distributed energy resource (DER) generation profiles for the analytic backend.

Ported faithfully from QuAM v1 ``quam/generation.py``. Three physically-grounded
sources, each exposing ``get_power_kw(t_s, dt_s)`` for the per-step energy balance:

1. :class:`SolarProfile` -- PV array with a diurnal envelope + Markov cloud model.
2. :class:`WindProfile`  -- wind turbine with an Ornstein-Uhlenbeck wind-speed process.
3. :class:`SMRProfile`   -- Small Modular Reactor (baseload) with thermal inertia.

The only deviation from v1 is that the step length ``dt_s`` is threaded through
the API (v1 hard-coded ``dt_s = 1.0`` inside the wind O-U integrator). This lets
the co-sim respect ``world.clock.step_s``; with ``dt_s = 1.0`` behaviour is
identical to v1.

Literature basis (unchanged from v1):
  - Solar clearness-index Markov model: Aguiar & Collares-Pereira (1992)
  - Wind O-U process: Bianchi, De Battista & Mantz, "Wind Turbine Control
    Systems" (Springer, 2007)
  - SMR capacity factors: IAEA TECDOC-1936 (2021), NuScale Power Module specs
  - Weibull wind speed: IEC 61400-1 wind turbine classes
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass, field
from typing import Optional, Tuple


# ---------------------------------------------------------------------------
#  Solar PV Profile
# ---------------------------------------------------------------------------

@dataclass
class SolarProfile:
    """Photovoltaic generation with a diurnal curve + stochastic cloud cover.

    Parameters
    ----------
    capacity_kw : float
        Nameplate peak capacity under Standard Test Conditions (STC).
    time_of_day_h : float
        Clock hour at simulation t=0 (e.g. 10.0 = 10 AM start).
    latitude_deg : float
        Site latitude (governs the solar-elevation envelope).
    cloud_transition_s : float
        Mean sojourn time in each cloud state (Markov chain).
    clear_cf_range : tuple
        (min, max) capacity factor in the "clear" state.
    cloudy_cf_range : tuple
        (min, max) capacity factor in the "cloudy" state.
    ramp_s : float
        Smoothing time constant for cloud transitions (seconds).
    """

    capacity_kw: float = 60.0
    time_of_day_h: float = 10.0       # sim starts at 10 AM
    latitude_deg: float = 35.0        # mid-latitude site
    cloud_transition_s: float = 300.0  # ~5 min mean between changes
    clear_cf_range: Tuple[float, float] = (0.80, 1.00)
    cloudy_cf_range: Tuple[float, float] = (0.20, 0.50)
    ramp_s: float = 60.0              # 1-min smoothing for cloud transitions

    # Internal state
    _rng: random.Random = field(default=None, repr=False)
    _is_clear: bool = field(default=True, repr=False)
    _next_transition_s: float = field(default=0.0, repr=False)
    _target_cf: float = field(default=0.9, repr=False)
    _smooth_cf: float = field(default=0.9, repr=False)

    def __post_init__(self) -> None:
        if self._rng is None:
            self._rng = random.Random(42)
        self._is_clear = True
        self._target_cf = self._rng.uniform(*self.clear_cf_range)
        self._smooth_cf = self._target_cf
        self._next_transition_s = self._rng.expovariate(1.0 / self.cloud_transition_s)

    def seed(self, rng: random.Random) -> None:
        """Attach an external RNG for reproducibility."""
        self._rng = rng
        self._next_transition_s = self._rng.expovariate(1.0 / self.cloud_transition_s)

    def _solar_elevation_factor(self, t_s: float) -> float:
        """Simplified diurnal envelope. 0 at night, peaks ~1.0 at solar noon."""
        hour = self.time_of_day_h + t_s / 3600.0
        hour_angle = (hour % 24.0) - 12.0
        lat_rad = math.radians(self.latitude_deg)
        # Simplified declination (assume equinox -> decl approx 0)
        cos_zenith = math.sin(lat_rad) * 0.0 + math.cos(lat_rad) * math.cos(
            math.radians(hour_angle * 15.0)
        )
        return max(0.0, cos_zenith)

    def _update_cloud_state(self, t_s: float) -> None:
        """Markov-chain cloud state transitions."""
        if t_s >= self._next_transition_s:
            self._is_clear = not self._is_clear
            if self._is_clear:
                self._target_cf = self._rng.uniform(*self.clear_cf_range)
            else:
                self._target_cf = self._rng.uniform(*self.cloudy_cf_range)
            self._next_transition_s = t_s + self._rng.expovariate(
                1.0 / self.cloud_transition_s
            )

    def get_power_kw(self, t_s: float, dt_s: float = 1.0) -> float:
        """Return solar generation (kW) at simulation second ``t_s``."""
        self._update_cloud_state(t_s)

        # Exponential smoothing for cloud transitions (scaled by step length)
        if self.ramp_s > 0:
            alpha = min(1.0, dt_s / self.ramp_s)
        else:
            alpha = 1.0
        self._smooth_cf += alpha * (self._target_cf - self._smooth_cf)

        elevation = self._solar_elevation_factor(t_s)
        return max(0.0, self.capacity_kw * self._smooth_cf * elevation)


# ---------------------------------------------------------------------------
#  Wind Turbine Profile
# ---------------------------------------------------------------------------

@dataclass
class WindProfile:
    """Wind turbine generation using an Ornstein-Uhlenbeck wind-speed process.

    The O-U process gives mean-reverting, temporally-correlated wind speeds,
    unlike white-noise Gaussian sampling. A standard IEC power curve converts
    wind speed to electrical output.

    Parameters
    ----------
    capacity_kw : float
        Rated electrical output at rated wind speed.
    mean_speed_ms : float
        Long-term mean wind speed (Weibull scale ~ mean for k ~ 2).
    turbulence_intensity : float
        sigma_v / mean_v -- standard IEC definition.
    correlation_s : float
        O-U mean-reversion timescale tau (seconds).
    cut_in_ms : float
        Cut-in wind speed (m/s).
    rated_ms : float
        Rated wind speed -- output reaches ``capacity_kw``.
    cut_out_ms : float
        Cut-out (safety shutdown) wind speed.
    """

    capacity_kw: float = 40.0
    mean_speed_ms: float = 7.0
    turbulence_intensity: float = 0.15
    correlation_s: float = 30.0        # 30-s mean reversion
    cut_in_ms: float = 3.0
    rated_ms: float = 12.0
    cut_out_ms: float = 25.0

    # Internal state
    _rng: random.Random = field(default=None, repr=False)
    _v: float = field(default=0.0, repr=False)  # current wind speed

    def __post_init__(self) -> None:
        if self._rng is None:
            self._rng = random.Random(43)
        self._v = self.mean_speed_ms

    def seed(self, rng: random.Random) -> None:
        self._rng = rng
        self._v = self.mean_speed_ms + self._rng.gauss(
            0, self.mean_speed_ms * self.turbulence_intensity
        )

    def _step_ou(self, dt_s: float = 1.0) -> float:
        """Advance the Ornstein-Uhlenbeck process by ``dt_s`` seconds.

        dv = theta(mu - v)dt + sigma dW
        """
        theta = 1.0 / max(1.0, self.correlation_s)
        sigma = self.mean_speed_ms * self.turbulence_intensity * math.sqrt(2.0 * theta)
        drift = theta * (self.mean_speed_ms - self._v) * dt_s
        diffusion = sigma * math.sqrt(dt_s) * self._rng.gauss(0, 1)
        self._v = max(0.0, self._v + drift + diffusion)
        return self._v

    def _power_curve(self, v: float) -> float:
        """IEC-style cubic power curve with cut-in/rated/cut-out."""
        if v < self.cut_in_ms or v >= self.cut_out_ms:
            return 0.0
        if v >= self.rated_ms:
            return self.capacity_kw
        frac = (v - self.cut_in_ms) / (self.rated_ms - self.cut_in_ms)
        return self.capacity_kw * (frac ** 3)

    def get_power_kw(self, t_s: float, dt_s: float = 1.0) -> float:
        """Return wind generation (kW) at simulation second ``t_s``."""
        v = self._step_ou(dt_s=dt_s)
        return self._power_curve(v)


# ---------------------------------------------------------------------------
#  Small Modular Reactor (SMR) Profile
# ---------------------------------------------------------------------------

@dataclass
class SMRProfile:
    """Small Modular Reactor providing near-constant baseload.

    SMRs (e.g. NuScale VOYGR, GE-Hitachi BWRX-300) have high capacity factors
    (85-95%) and very slow thermal ramp rates. Over short windows the output is
    effectively constant with minor instrumentation noise.

    Parameters
    ----------
    capacity_kw : float
        Rated thermal-to-electric output.
    availability : float
        Long-term availability factor (0-1).
    noise_sigma_frac : float
        Fractional noise sigma (instrument/measurement jitter).
    ramp_rate_frac_per_min : float
        Maximum output change per minute (fraction of rated).
    """

    capacity_kw: float = 50.0
    availability: float = 0.90
    noise_sigma_frac: float = 0.015    # 1.5% jitter
    ramp_rate_frac_per_min: float = 0.01  # 1% per minute max ramp

    # Internal state
    _rng: random.Random = field(default=None, repr=False)
    _current_output_frac: float = field(default=0.0, repr=False)

    def __post_init__(self) -> None:
        if self._rng is None:
            self._rng = random.Random(44)
        self._current_output_frac = self.availability

    def seed(self, rng: random.Random) -> None:
        self._rng = rng
        self._current_output_frac = self.availability

    def get_power_kw(self, t_s: float, dt_s: float = 1.0) -> float:
        """Return SMR generation (kW) at simulation second ``t_s``."""
        noise = self._rng.gauss(0, self.noise_sigma_frac)
        output_frac = self._current_output_frac + noise
        output_frac = max(0.0, min(1.0, output_frac))
        return self.capacity_kw * output_frac


# ---------------------------------------------------------------------------
#  Combined Generation Mix
# ---------------------------------------------------------------------------

@dataclass
class GenerationMix:
    """Aggregate generation from solar + wind + SMR sources.

    Provides a single ``get_power(t_s, dt_s)`` returning per-source + total.
    """

    solar: SolarProfile = field(default_factory=SolarProfile)
    wind: WindProfile = field(default_factory=WindProfile)
    smr: SMRProfile = field(default_factory=SMRProfile)

    def seed(self, seed: int, node_idx: int = 0) -> None:
        """Seed all sub-profiles with deterministic but distinct RNGs.

        ``node_idx`` offsets ensure different nodes get different weather.
        """
        self.solar.seed(random.Random(seed + node_idx * 100 + 1))
        self.wind.seed(random.Random(seed + node_idx * 100 + 2))
        self.smr.seed(random.Random(seed + node_idx * 100 + 3))

    def get_power(self, t_s: float, dt_s: float = 1.0) -> Tuple[float, float, float]:
        """Return ``(solar_kw, wind_kw, smr_kw)`` at simulation second ``t_s``."""
        s = self.solar.get_power_kw(t_s, dt_s)
        w = self.wind.get_power_kw(t_s, dt_s)
        m = self.smr.get_power_kw(t_s, dt_s)
        return (s, w, m)

    def get_total_kw(self, t_s: float, dt_s: float = 1.0) -> float:
        s, w, m = self.get_power(t_s, dt_s)
        return s + w + m


# ===========================================================================
# deployment DER types (fuel cell, dispatchable genset, EV charging)
# ---------------------------------------------------------------------------
# Added alongside the v1 three above, same dataclass + get_power_kw + seed
# pattern. These are the real-deployment DER kinds a campus / C&I microgrid
# actually uses. Every constant is cited to a real
# source or explicitly flagged as this project's own default (the same
# discipline the v1 profiles above already carry).
# ===========================================================================


@dataclass
class FuelCellProfile:
    """Solid-oxide fuel cell (SOFC) providing steady baseload generation.

    SOFCs (e.g. Bloom Energy Server class) run near-continuously at high
    capacity factor with high electrical efficiency (~60% LHV) and only slow
    load-following; over the short co-sim windows here the output is
    effectively a steady baseload with minor instrumentation jitter — modeled
    like the SMR baseload but with fuel-cell availability. It is a **must-take**
    source (summed into ``gen_kw``, not a residual follower).

    Literature: IEA Advanced Fuel Cells, "High-Temperature Fuel Cell — SOFC"
    (SOFC electrical efficiency ~60% LHV, high part-load efficiency, high CF);
    Bloom Energy "Load Following Solid Oxide Fuel Cell" (2024). The
    ``availability``/``noise_sigma_frac`` defaults are representative
    project-own values (flagged), in the SOFC high-CF class the literature
    supports.

    Parameters
    ----------
    capacity_kw : float
        Rated electrical output.
    availability : float
        Long-term availability / steady output fraction (SOFC class ~0.90-0.95).
    noise_sigma_frac : float
        Fractional instrumentation jitter (project-own default).
    """

    capacity_kw: float = 200.0
    availability: float = 0.92
    noise_sigma_frac: float = 0.01

    _rng: random.Random = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if self._rng is None:
            self._rng = random.Random(45)

    def seed(self, rng: random.Random) -> None:
        self._rng = rng

    def get_power_kw(self, t_s: float, dt_s: float = 1.0) -> float:
        """Steady SOFC output (kW) with minor jitter, clamped to [0, capacity]."""
        frac = self.availability + self._rng.gauss(0, self.noise_sigma_frac)
        frac = max(0.0, min(1.0, frac))
        return self.capacity_kw * frac


@dataclass
class DispatchableGensetProfile:
    """A dispatchable, ramp- and fuel-limited backup genset (diesel or gas).

    Unlike the must-take renewables/SMR/fuel-cell, a genset **follows the
    residual net load**: it is commanded each tick toward the demand not met by
    must-take generation, ramps toward that command at a physically-limited
    rate, and depletes a finite fuel budget. Its output is dispatched via
    :meth:`dispatch` (the ``DERPortfolio`` owns the command = residual deficit);
    :meth:`get_power_kw` just reports the current holding output.

    Literature / cited constants:
      * ``ramp_rate_frac_per_s = 0.0167`` — NFPA-110 emergency-genset load
        acceptance (full load within ~60 s of a stable start ⇒ ~1.67 %/s).
      * ``start_time_s = 10`` — NFPA-110 10-second start (informational; the
        analytic model ramps from 0, so start latency is folded into the ramp).
      * ``min_load_frac = 0.30`` — a representative *classic-set* minimum
        continuous load. **Honest caveat:** modern EPA
        Tier-4 diesel sets prefer ≥60-75 % load to avoid wet stacking; 0.30 is
        NOT universally safe. This model does NOT enforce a min-load output
        floor (that would create spurious surplus) — it is documented as an
        efficiency/emissions consideration for the user, not a dispatch rule.
      * Fuel is tracked directly as an electrical-energy budget
        (``fuel_tank_kwh``); when exhausted the genset outputs 0. (A heat-rate
        conversion, EPA CHP Catalog §2 recip-engine ~8,000-8,400 Btu/kWh HHV,
        could convert liters↔kWh; tracking kWh directly is a disclosed
        simplification.)

    Parameters
    ----------
    capacity_kw : float
        Rated electrical output.
    fuel_kind : str
        ``"diesel"`` | ``"gas"`` — tags the unit; both share this dispatch model
        (gas gensets are cleaner/comparable per the EPA CHP catalog).
    ramp_rate_frac_per_s : float
        Max output change per second as a fraction of rated (NFPA-110).
    min_load_frac : float
        Documented minimum continuous load (NOT enforced; see caveat above).
    fuel_tank_kwh : float
        Available fuel as electrical-energy budget (kWh). <=0 => unlimited.
    start_time_s : float
        Informational NFPA-110 start latency.
    """

    capacity_kw: float = 400.0
    fuel_kind: str = "diesel"
    ramp_rate_frac_per_s: float = 0.0167
    min_load_frac: float = 0.30
    fuel_tank_kwh: float = 0.0     # 0 => unlimited fuel
    start_time_s: float = 10.0

    _rng: random.Random = field(default=None, repr=False)
    _output_kw: float = field(default=0.0, repr=False)
    _fuel_kwh: float = field(default=0.0, repr=False)

    def __post_init__(self) -> None:
        if self._rng is None:
            self._rng = random.Random(46)
        self._output_kw = 0.0
        self._fuel_kwh = self.fuel_tank_kwh

    def seed(self, rng: random.Random) -> None:
        self._rng = rng
        self._output_kw = 0.0
        self._fuel_kwh = self.fuel_tank_kwh

    @property
    def fuel_remaining_kwh(self) -> float:
        return self._fuel_kwh

    def dispatch(self, command_kw: float, dt_s: float = 1.0) -> float:
        """Advance the genset toward ``command_kw`` (ramp- and fuel-limited).

        Returns the actual output (kW) this tick. The command is the residual
        deficit the portfolio wants the genset to cover; the genset ramps toward
        ``clamp(command, 0, capacity)`` by at most ``ramp_rate_frac_per_s *
        capacity * dt_s`` per step, and cannot exceed what the remaining fuel
        supports. Fuel is depleted by the delivered energy.
        """
        target = max(0.0, min(float(command_kw), self.capacity_kw))

        # Fuel gate: if the tank is finite and empty, the genset is dead.
        if self.fuel_tank_kwh > 0.0 and self._fuel_kwh <= 0.0:
            self._output_kw = 0.0
            return 0.0

        # Ramp toward the target.
        max_step_kw = self.ramp_rate_frac_per_s * self.capacity_kw * max(0.0, dt_s)
        delta = target - self._output_kw
        if abs(delta) <= max_step_kw:
            self._output_kw = target
        else:
            self._output_kw += max_step_kw * (1.0 if delta > 0 else -1.0)
        self._output_kw = max(0.0, min(self.capacity_kw, self._output_kw))

        # Fuel limit: cap this tick's output to what the remaining fuel supports,
        # then deplete.
        if self.fuel_tank_kwh > 0.0:
            max_kw_from_fuel = (self._fuel_kwh * 3600.0 / dt_s) if dt_s > 0 else 0.0
            if self._output_kw > max_kw_from_fuel:
                self._output_kw = max(0.0, max_kw_from_fuel)
            self._fuel_kwh = max(0.0, self._fuel_kwh - self._output_kw * (dt_s / 3600.0))

        return self._output_kw

    def get_power_kw(self, t_s: float, dt_s: float = 1.0) -> float:
        """Report the current holding output (no new command). Use
        :meth:`dispatch` to drive the follower."""
        return self._output_kw


@dataclass
class EVChargingProfile:
    """Electric-vehicle charging as an AGGREGATE, controllable LOAD.

    EV charging is a **negative injection** (a load, ``role="load"``) — it draws
    power, it does not generate. This is an **aggregate site model**: the whole
    charging plaza's draw is ``capacity_kw`` (= ``n_ports * port_kw``) shaped by
    a diurnal occupancy curve, with an optional demand-response deferral lever.

    **HONEST SCOPE: this is a fixed diurnal-bell
    AGGREGATE model — it does NOT track per-vehicle state of charge, arrival/
    departure/dwell, or charge-to-target-SOC deadlines.** Per-vehicle SOC
    dynamics and V2G (vehicle-to-grid discharge) are out of scope; a real
    deployment would supply a measured/forecast charging profile. The
    ``controllable`` flag models an aggregate demand-response DEFERRAL (shaving a
    ``max_defer_frac`` of the load), NOT per-vehicle SOC-aware scheduling.

    Literature: SAE J1772 charging levels — Level 1 ~1.4-1.9 kW, Level 2 up to
    19.2 kW (typ. 3.3-7.2 kW), DC fast up to 350 kW. The **occupancy/utilization
    SHAPE and the deferral lever are this project's own representative defaults
    (flagged)** — not cited profiles.

    Parameters
    ----------
    capacity_kw : float
        Aggregate max charging draw. If left 0 and ``n_ports``/``port_kw`` are
        given, it is derived as ``n_ports * port_kw`` (SAE J1772 port powers).
    n_ports, port_kw : float
        Number of charging ports and per-port power (kW); used to derive
        ``capacity_kw`` when it is not given directly. Load-bearing.
    controllable : bool
        If True, an aggregate demand-response deferral shaves up to
        ``max_defer_frac`` of the load (a controllable site smooths its peak).
    max_defer_frac : float
        Fraction of the aggregate load a controllable site defers (0..1).
    peak_hour, width_h, base_util, time_of_day_h, noise_sigma_frac :
        Diurnal-bell shape (project-own).
    """

    capacity_kw: float = 0.0          # 0 -> derive from n_ports * port_kw
    n_ports: float = 0.0
    port_kw: float = 0.0
    controllable: bool = False
    max_defer_frac: float = 0.20
    peak_hour: float = 13.0
    width_h: float = 3.0
    base_util: float = 0.10
    time_of_day_h: float = 10.0
    noise_sigma_frac: float = 0.03

    _rng: random.Random = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if self._rng is None:
            self._rng = random.Random(47)
        # Derive the aggregate nameplate from ports if capacity wasn't given.
        if self.capacity_kw <= 0.0 and self.n_ports > 0.0 and self.port_kw > 0.0:
            self.capacity_kw = self.n_ports * self.port_kw
        # A controllable site defers a fraction of its charging (DR lever).
        self._defer = self.max_defer_frac if self.controllable else 0.0

    def seed(self, rng: random.Random) -> None:
        self._rng = rng

    def _utilization(self, t_s: float) -> float:
        hour = (self.time_of_day_h + t_s / 3600.0) % 24.0
        # Circular distance to the peak hour (hours), so the bell wraps midnight.
        d = abs(hour - self.peak_hour)
        d = min(d, 24.0 - d)
        bell = math.exp(-0.5 * (d / max(1e-6, self.width_h)) ** 2)
        util = self.base_util + (1.0 - self.base_util) * bell
        util += self._rng.gauss(0, self.noise_sigma_frac)
        util = max(0.0, min(1.0, util))
        # Aggregate demand-response deferral (controllable sites only).
        return util * (1.0 - max(0.0, min(1.0, self._defer)))

    def get_power_kw(self, t_s: float, dt_s: float = 1.0) -> float:
        """Aggregate EV charging LOAD (kW) at simulation second ``t_s``. This is
        a load magnitude; the portfolio routes it to the demand side, never to
        generation."""
        return self.capacity_kw * self._utilization(t_s)
