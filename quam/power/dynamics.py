"""Aggregate frequency dynamics: swing equation + droop control.

Faithful port of QuAM v1's ``FrequencyDynamics`` / ``FrequencyDynamicsConfig``
(``quam_microgrid/quam/model.py``). The analytic power provider runs a single
*aggregate* instance across the whole feeder (system frequency is a shared
quantity), driven by the summed generation and load of all microgrids.

Physics (per-unit):

    2H . d(df)/dt = dP - D . df/f0

where ``H`` is the generation-weighted aggregate inertia, ``dP`` the per-unit
power imbalance, ``D`` the load-frequency damping, and ``df = f - f0``.

Droop control adds primary response ``dP_droop = -(1/R) . df/f0``.

Grid-tied frequency is held by the infinite bus with an Ornstein-Uhlenbeck
ambient-noise process; islanded frequency follows the swing equation from the
power imbalance.

References (unchanged from v1):
  - Kundur, "Power System Stability and Control" (1994)
  - Rocabert et al., "Control of Power Converters in AC Microgrids",
    IEEE Trans. Power Electron. 27(11), 2012
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass
from typing import List, Optional, Tuple


@dataclass
class FrequencyDynamicsConfig:
    """Configuration for the microgrid frequency-dynamics model."""

    f_nominal_hz: float = 60.0
    # Inertia constants (seconds)
    h_smr_s: float = 3.0           # Synchronous machine (SMR) inertia
    h_inverter_s: float = 0.5      # Virtual synchronous generator inertia
    # Damping & droop
    d_pu_per_hz: float = 1.5       # Load-frequency damping coefficient
    droop_pct: float = 5.0         # Primary frequency droop (%)
    # Thresholds
    normal_band_hz: float = 0.5    # +/- 0.5 Hz normal operating band
    ufls_threshold_hz: float = 57.5  # Under-Frequency Load Shedding trip point
    ofgs_threshold_hz: float = 62.5  # Over-Frequency Generation Shedding


class FrequencyDynamics:
    """Aggregate swing-equation model for microgrid frequency stability.

    Grid-tied: frequency held by the infinite bus with stochastic ambient
               noise (Ornstein-Uhlenbeck, sigma ~ 0.03 Hz), modelling real-world
               interconnection deviations per NERC BAL-001 (CPS1/CPS2).
    Islanded:  the swing equation governs frequency from the power imbalance.
    """

    def __init__(self, cfg: Optional[FrequencyDynamicsConfig] = None,
                 p_rated_kw: float = 150.0,
                 seed: int = 0) -> None:
        self.cfg = cfg or FrequencyDynamicsConfig()
        self.p_rated = max(1.0, p_rated_kw)
        # RNG for grid-tied ambient frequency noise (deterministic per node)
        self._rng = random.Random(seed ^ 0xF8EE)

        # State
        self.frequency_hz: float = self.cfg.f_nominal_hz
        self.delta_f: float = 0.0
        self.rocof: float = 0.0        # df/dt (Hz/s)

        # Statistics
        self.nadir_hz: float = self.cfg.f_nominal_hz
        self.zenith_hz: float = self.cfg.f_nominal_hz
        self.max_rocof: float = 0.0
        self.violation_s: float = 0.0   # Time outside the normal band
        self.ufls_s: float = 0.0        # Time below the UFLS threshold
        self.clipped: bool = False  # sticky numerical-guard diagnostic
        self.total_steps: int = 0

        # Time series (sampled every 5 s for plotting)
        self.history: List[Tuple[float, float, float]] = []  # (t_s, freq_hz, rocof)

    # -----------------------------------------------------------------
    def _h_aggregate(self, smr_kw: float, inv_kw: float) -> float:
        """Generation-weighted aggregate inertia constant."""
        total = max(1.0, smr_kw + inv_kw)
        h = (self.cfg.h_smr_s * smr_kw +
             self.cfg.h_inverter_s * inv_kw) / total
        return max(0.1, h)

    # -----------------------------------------------------------------
    def step(self, *, t_s: float, dt_s: float,
             gen_kw: float, load_kw: float,
             smr_kw: float = 0.0, solar_kw: float = 0.0, wind_kw: float = 0.0,
             is_islanded: bool = False, record: bool = True) -> None:
        """Advance frequency by one timestep."""
        self.total_steps += 1
        f0 = self.cfg.f_nominal_hz

        if not is_islanded:
            # Grid-tied: infinite bus restores frequency quickly.
            self.delta_f *= max(0.0, 1.0 - 2.0 * dt_s)   # ~0.5 s time constant
            # Stochastic ambient noise (Ornstein-Uhlenbeck), modelling
            # interconnection variations: sigma ~ 0.02-0.04 Hz, tau ~ 4 s.
            sigma_ambient = 0.03      # Hz
            theta_ou = 0.25           # mean-reversion rate (1/tau)
            noise = self._rng.gauss(0.0, sigma_ambient * (dt_s ** 0.5))
            self.delta_f += -theta_ou * self.delta_f * dt_s + noise
            self.delta_f = max(-0.15, min(0.15, self.delta_f))  # clamp +/-0.15 Hz
            self.rocof = -self.delta_f * 2.0
        else:
            h_agg = self._h_aggregate(smr_kw, solar_kw + wind_kw)

            # Per-unit power imbalance
            delta_p = (gen_kw - load_kw) / self.p_rated

            # Primary droop response
            R = max(0.01, self.cfg.droop_pct / 100.0)
            droop = -(1.0 / R) * (self.delta_f / f0)
            droop = max(-0.3, min(0.3, droop))

            # Damping
            damping = self.cfg.d_pu_per_hz * (self.delta_f / f0)

            # Swing equation
            accel = (delta_p + droop - damping) * f0 / (2.0 * h_agg)

            self.rocof = accel
            self.delta_f += accel * dt_s
            self.clipped |= abs(self.delta_f) >= 5.0
            self.delta_f = max(-5.0, min(5.0, self.delta_f))

        self.frequency_hz = f0 + self.delta_f

        # Track statistics
        self.nadir_hz = min(self.nadir_hz, self.frequency_hz)
        self.zenith_hz = max(self.zenith_hz, self.frequency_hz)
        self.max_rocof = max(self.max_rocof, abs(self.rocof))
        if abs(self.delta_f) > self.cfg.normal_band_hz:
            self.violation_s += dt_s
        if self.frequency_hz < self.cfg.ufls_threshold_hz:
            self.ufls_s += dt_s

        if record and int(t_s) % 5 == 0:
            self.history.append((t_s, self.frequency_hz, self.rocof))

    # -----------------------------------------------------------------
    def get_stats(self) -> dict:
        return {
            "clipped": self.clipped,
            "freq_final_hz": round(self.frequency_hz, 4),
            "freq_nadir_hz": round(self.nadir_hz, 4),
            "freq_zenith_hz": round(self.zenith_hz, 4),
            "freq_max_rocof_hz_s": round(self.max_rocof, 4),
            "freq_violation_s": round(self.violation_s, 2),
            "freq_ufls_s": round(self.ufls_s, 2),
        }


# ===========================================================================
# Transient / dynamic stability (ADDITIVE, opt-in via params["dynamics"])
# ===========================================================================
#
# TransientDynamics EXTENDS FrequencyDynamics into a real inter-tick transient: a
# sub-stepped swing-equation trajectory with a grid-forming vs grid-following inertia
# split (ROCOF), staged under-frequency load shedding (UFLS), and an IEEE 1547-2018
# frequency ride-through / must-trip envelope. It is a lumped center-of-inertia model
# (not an EMT/per-phase solver — the disclosed scope). The legacy FrequencyDynamics
# classes ABOVE are UNTOUCHED; absent params["dynamics"] the provider constructs the
# legacy class and every existing scenario is byte-identical.
#
# Cited constants (every number below verified
# Every number below was verified
# against primary sources: IEEE 1547-2018 trip/ROCOF-ride-through via MISO+NRECA,
# UFLS via SEL, the transient-security windows via arXiv 2007.03149).


@dataclass
class TransientDynamicsConfig(FrequencyDynamicsConfig):
    """Config for :class:`TransientDynamics` — the legacy fields PLUS the transient
    physics constants. Every added value is cited or flagged
    project-own within a cited range.
    """

    # --- grid-forming vs grid-following inertia split ---
    # h_smr_s (synchronous grid-forming, inherited) = 3.0 s [CITED-range 2-10 s].
    h_gfm_inverter_s: float = 2.0   # grid-forming VSG/VSM inverter (BESS/fuel-cell/genset)
                                    #   [CITED-range 1-4 s; 2.0 project-own within range]
    h_gfl_s: float = 0.0            # grid-following PV+wind (PLL current source) contribute
                                    #   ~ZERO inertia [CITED — the key correction over legacy]
    # d_pu_per_hz (load damping, inherited) = 1.5 [CITED-range 1.0-2.0 pu].
    # droop_pct (primary droop, inherited) = 5.0 % [CITED IEEE 1547-2018 default k=0.05].
    # Primary-response (governor / grid-forming actuator) first-order lag: droop power
    # ramps in over this time constant, so inertia governs the initial fall (ROCOF) and
    # droop arrests it a few seconds later -> a GENUINE frequency nadir + recovery, not a
    # stiff instantaneous relaxation. [CITED IEEE 1547-2018 default Tresponse = 5 s].
    t_response_s: float = 5.0
    # Optional detailed governor (opt-in). "lag" keeps the first-order lag above; "tgov1"
    # uses valve lag T1 and turbine lead-lag (1+T2 s)/(1+T3 s). Values are those of the ANDES
    # IEEE 14-bus case. t_response_s is unused in tgov1 mode.
    governor_model: str = "lag"   # "lag" (default) or "tgov1"
    gov_t1_s: float = 0.05
    gov_t2_s: float = 1.0
    gov_t3_s: float = 2.1

    # --- staged UFLS — (threshold_hz, shed_frac); SEL/Xcel 3-stage [CITED] ---
    ufls_stages: tuple = ((59.3, 0.10), (59.0, 0.10), (58.7, 0.10))
    ufls_relay_delay_s: float = 0.1   # [PROJECT-OWN — SEL gives no per-stage delay; ~6-cycle order]
    ufls_enabled: bool = True

    # --- IEEE 1547-2018 frequency ride-through / must-trip envelope [CITED] ---
    uf1_hz: float = 58.5;  uf1_time_s: float = 300.0   # under-freq, sustained trip
    uf2_hz: float = 56.5;  uf2_time_s: float = 0.16    # under-freq, FAST must-trip (collapse)
    of1_hz: float = 61.2;  of1_time_s: float = 300.0   # over-freq, sustained trip
    of2_hz: float = 62.0;  of2_time_s: float = 0.16    # over-freq, fast must-trip
    # ROCOF ride-through by Category (Table 21): I 0.5, II 2.0, III 3.0 Hz/s [CITED].
    rocof_ride_through_hz_s: tuple = (("I", 0.5), ("II", 2.0), ("III", 3.0))
    collapse_hz: float = 57.0        # real-island blackout boundary [CITED SEL/§G3] (reference)


class TransientDynamics(FrequencyDynamics):
    """Sub-stepped transient swing-equation model (opt-in; the extension).

    A ``FrequencyDynamics`` drop-in: identical ``step()``/``frequency_hz``/``get_stats()``
    surface, so ``AnalyticPowerProvider.step`` is byte-unchanged. Differences fire ONLY
    in the islanded branch (or under an explicit ``island`` disturbance): the aggregate
    frequency is advanced by a sub-stepped (``dt_int_s``) swing equation with an
    inertia-weighted grid-forming/grid-following split, staged UFLS arrests the decline,
    and the IEEE 1547 envelope decides ride-through vs trip. The grid-tied branch
    DELEGATES to the legacy ``FrequencyDynamics.step`` verbatim (super()), so a transient
    scenario that never islands reproduces the legacy frequency exactly.
    """

    is_transient = True  # class marker the provider's guarded freq_stats publish keys on

    def __init__(self, cfg: Optional[FrequencyDynamicsConfig] = None,
                 p_rated_kw: float = 150.0, seed: int = 0, *,
                 disturbances: Optional[List[dict]] = None,
                 der_category: str = "II", dt_int_s: float = 0.01) -> None:
        super().__init__(cfg=cfg or TransientDynamicsConfig(), p_rated_kw=p_rated_kw, seed=seed)
        self.tcfg: TransientDynamicsConfig = (
            self.cfg if isinstance(self.cfg, TransientDynamicsConfig) else TransientDynamicsConfig()
        )
        gm = self.tcfg.governor_model
        if gm not in ("lag", "tgov1"):
            raise ValueError(f"unknown governor_model {gm!r} (use 'lag' or 'tgov1')")
        if gm == "tgov1" and (self.tcfg.gov_t1_s <= 0 or self.tcfg.gov_t3_s <= 0
                              or self.tcfg.gov_t2_s < 0):
            raise ValueError("tgov1 needs gov_t1_s > 0, gov_t3_s > 0 and gov_t2_s >= 0")
        self.disturbances: List[dict] = list(disturbances or [])
        self.der_category = str(der_category).upper()
        self.dt_int_s = max(1e-4, float(dt_int_s))

        # ROCOF ride-through limit for the configured Category.
        self._rocof_limit = dict(self.tcfg.rocof_ride_through_hz_s).get(self.der_category, 2.0)

        # --- transient state ---
        self._t_int: float = 0.0             # cumulative internal (sub-step) time
        self._forced_island: bool = False    # set by an "island" disturbance
        self._applied: set = set()           # ids of one-shot disturbances already applied
        self._trip_kw: float = 0.0           # persistent gen removed by a tripped unit (gen_trip)
        self._trip_h_removed_kw: float = 0.0 # grid-forming kW removed (loss-of-inertia)
        self.ufls_stage: int = 0
        self.ufls_shed_frac: float = 0.0
        self._ufls_breach_t: dict = {}       # stage_idx -> internal time f first breached its threshold
        self._droop_state: float = 0.0       # first-order governor/actuator output (pu)
        self._gov_valve: float = 0.0         # tgov1 valve position (pu)
        self._gov_lag: float = 0.0           # tgov1 turbine lag state (pu)
        self.der_tripped: bool = False
        self.island_collapsed: bool = False
        self.t_collapse_s: Optional[float] = None
        self.collapse_frequency_hz: Optional[float] = None
        self.collapse_outage_fraction: float = 0.0
        self._trip_dwell: dict = {"uf1": None, "uf2": None, "of1": None, "of2": None}
        self.rocof_ride_through_exceeded: bool = False
        self.freq_rocof_05s: float = 0.0     # max 0.5 s-window |ROCOF| (the reported metric)
        self._roc_window: list = []          # [(t_int, f)] over the last ~0.5 s
        self._last_unsettled_t: float = 0.0  # last internal time |ROCOF_sub| was non-trivial
        self.freq_qss_hz: float = self.cfg.f_nominal_hz

    # ------------------------------------------------------------------ #
    def _h_aggregate_split(self, smr_kw: float, gfm_inv_kw: float, gfl_kw: float) -> float:
        """Inertia-weighted aggregate H over the three source classes.

        Grid-following (PV+wind) contribute ``h_gfl_s`` (≈0) -> a PV/wind-dominated
        feeder has a LOW H_agg -> steeper ROCOF for the same ΔP (the physically-correct
        low-inertia behaviour, and the mechanism by which the GFM/GFL mix bites).
        """
        tot = max(1.0, smr_kw + gfm_inv_kw + gfl_kw)
        h = (self.cfg.h_smr_s * smr_kw
             + self.tcfg.h_gfm_inverter_s * gfm_inv_kw
             + self.tcfg.h_gfl_s * gfl_kw) / tot
        return max(0.1, h)

    def _apply_disturbances(self, t_s: float, gen_kw: float, load_kw: float,
                            smr_kw: float, gfm_inv_kw: float):
        """Fold any active disturbance into the effective balance / inertia.

        Returns (gen_eff, load_eff, smr_eff, gfm_inv_eff, forced_island, new_event).
        Persisting: a ``gen_trip`` removes generation (and its inertia if grid-forming)
        from this tick onward; a ``load_step`` adds load; an ``island`` forces the
        islanded branch. ``new_event`` is True on the step a fresh disturbance first
        fires (used to reset the ROCOF window so it measures the inertial fall from the
        event onset, not a stale trailing average).
        """
        forced_island = self._forced_island
        gen_eff, load_eff = float(gen_kw), float(load_kw)
        smr_eff, gfm_inv_eff = float(smr_kw), float(gfm_inv_kw)
        new_event = False  # a fresh disturbance fired this step -> reset the ROCOF window
        for i, d in enumerate(self.disturbances):
            if float(d.get("t_s", 0.0)) > float(t_s):
                continue
            dtype = str(d.get("type", "")).lower()
            newly = i not in self._applied
            if newly:
                self._applied.add(i)
                new_event = True
            if dtype == "island":
                self._forced_island = True
                forced_island = True
            elif dtype == "load_step":
                # persistent load surge (MadIoT/AI pulse) — additive to load every step.
                load_eff += float(d.get("magnitude_kw", 0.0))
            elif dtype == "gen_trip":
                if newly:
                    mag = float(d.get("magnitude_kw", 0.0))
                    self._trip_kw += mag
                    src = str(d.get("source", "")).lower()
                    if src in ("smr", "gfm", "genset", "fuel_cell", "dispatchable"):
                        self._trip_h_removed_kw += mag  # loss-of-inertia steepens ROCOF
        gen_eff -= self._trip_kw
        # Remove tripped grid-forming inertia (prefer SMR then GFM inverter share).
        rem = self._trip_h_removed_kw
        take_smr = min(smr_eff, rem)
        smr_eff -= take_smr
        gfm_inv_eff -= min(gfm_inv_eff, rem - take_smr)
        return (max(0.0, gen_eff), max(0.0, load_eff), max(0.0, smr_eff),
                max(0.0, gfm_inv_eff), forced_island, new_event)

    def _update_ufls(self, f: float) -> None:
        """Staged UFLS: latch a stage's shed once f holds below its threshold for the
        relay delay. Latching (stays shed for the run)."""
        if not self.tcfg.ufls_enabled:
            return
        for idx, (thr, shed) in enumerate(self.tcfg.ufls_stages):
            if idx < self.ufls_stage:
                continue  # already shed this (and lower) stage(s)
            if f < thr:
                start = self._ufls_breach_t.get(idx)
                if start is None:
                    self._ufls_breach_t[idx] = self._t_int
                elif (self._t_int - start) >= self.tcfg.ufls_relay_delay_s:
                    self.ufls_shed_frac = min(1.0, self.ufls_shed_frac + shed)
                    self.ufls_stage = idx + 1
            else:
                self._ufls_breach_t[idx] = None  # recovered above threshold; reset timer
            break  # only evaluate the next un-shed stage per sub-step (ordered shedding)

    def _update_trip(self, f: float) -> None:
        """IEEE 1547 ride-through / must-trip dwell logic."""
        def dwell(key: str, cond: bool, limit_s: float) -> bool:
            if cond:
                if self._trip_dwell[key] is None:
                    self._trip_dwell[key] = self._t_int
                return (self._t_int - self._trip_dwell[key]) >= limit_s
            self._trip_dwell[key] = None
            return False

        if dwell("uf2", f < self.tcfg.uf2_hz, self.tcfg.uf2_time_s):
            self.der_tripped = True
            self._collapse(self._t_int, f)
        if dwell("of2", f > self.tcfg.of2_hz, self.tcfg.of2_time_s):
            self.der_tripped = True
        if dwell("uf1", f < self.tcfg.uf1_hz, self.tcfg.uf1_time_s):
            self.der_tripped = True
        if dwell("of1", f > self.tcfg.of1_hz, self.tcfg.of1_time_s):
            self.der_tripped = True

    def _collapse(self, t_s: float, frequency_hz: float) -> None:
        """Latch an absorbing outage and preserve the first crossing event."""
        if not self.island_collapsed:
            self.island_collapsed = True
            self.der_tripped = True
            self.t_collapse_s = t_s
            self.collapse_frequency_hz = frequency_hz

    def _track_rocof_window(self, f: float) -> None:
        """Update the reported ROCOF over a trailing window of up to 0.5 s.

        Reports the DOWNWARD (frequency-fall) slope — the inertial ROCOF signature that
        ``= f0·ΔP/(2H)`` at onset and orders by inertia. The window is reset at each
        disturbance (:meth:`step`), so early in the event it is short and captures the
        steep initial fall (a fast island reaches nadir in < 0.5 s). Upward recovery
        (governor + UFLS control response, NOT inertia) is deliberately excluded, so the
        metric is not conflated by a UFLS load-shed step. Independently cross-checked
        against a from-scratch RK4 integrator.
        """
        self._roc_window.append((self._t_int, f))
        while self._roc_window and (self._t_int - self._roc_window[0][0]) > 0.5 + 1e-9:
            self._roc_window.pop(0)
        t0, f0 = self._roc_window[0]
        span = self._t_int - t0
        if span >= 0.05:  # need a meaningful window before reporting
            fall = (f0 - f) / span   # positive while falling (the inertial signature)
            if fall > 0.0:
                self.freq_rocof_05s = max(self.freq_rocof_05s, fall)
                if fall > self._rocof_limit:
                    self.rocof_ride_through_exceeded = True

    # ------------------------------------------------------------------ #
    def step(self, *, t_s: float, dt_s: float,
             gen_kw: float, load_kw: float,
             smr_kw: float = 0.0, solar_kw: float = 0.0, wind_kw: float = 0.0,
             is_islanded: bool = False, record: bool = True) -> None:
        """Advance frequency by one tick. Grid-tied -> legacy branch (byte-identical);
        islanded (or forced-island) -> sub-stepped transient swing trajectory."""
        f0 = self.cfg.f_nominal_hz
        # Grid-following = PV+wind (PLL current sources); grid-forming inverters =
        # the dispatchable remainder (BESS/fuel-cell/genset); synchronous = SMR.
        gfl_kw = float(solar_kw) + float(wind_kw)
        gfm_inv_kw = max(0.0, float(gen_kw) - float(smr_kw) - gfl_kw)

        # Fold in any active disturbance (may set forced_island).
        gen_eff, load_eff, smr_eff, gfm_inv_eff, forced_island, new_event = self._apply_disturbances(
            t_s, gen_kw, load_kw, smr_kw, gfm_inv_kw
        )
        if new_event:
            # A fresh disturbance fired -> reset the ROCOF window so it measures the
            # inertial fall from the event onset (not a 0.5 s trailing average pre-filled
            # with flat pre-event data). See _track_rocof_window.
            self._roc_window = []
        islanded_eff = bool(is_islanded) or forced_island
        self._t_int = float(t_s)
        self.collapse_outage_fraction = 0.0
        if self.island_collapsed:
            # An external grid-tied flag cannot restart a collapsed island.
            self.collapse_outage_fraction = 1.0
            self._t_int = float(t_s) + float(dt_s)
            return

        if not islanded_eff:
            # Grid-tied: the infinite bus holds frequency -> EXACT legacy branch
            # (delegated verbatim, same RNG sequence) so a never-islanding transient
            # scenario matches legacy. Disturbances have ~no frequency effect while the
            # PCC holds (physically correct); they bite once islanded.
            super().step(t_s=t_s, dt_s=dt_s, gen_kw=gen_kw, load_kw=load_kw,
                         smr_kw=smr_kw, solar_kw=solar_kw, wind_kw=wind_kw,
                         is_islanded=False, record=record)
            self._t_int += float(dt_s)
            self._track_rocof_window(self.frequency_hz)
            self.freq_qss_hz = self.frequency_hz
            return

        # --- islanded transient branch: sub-stepped swing equation ---
        R = max(0.01, self.cfg.droop_pct / 100.0)
        D = self.cfg.d_pu_per_hz
        H = self._h_aggregate_split(smr_eff, gfm_inv_eff, gfl_kw)

        n_sub = max(1, math.ceil(float(dt_s) / self.dt_int_s))
        dt_int = float(dt_s) / n_sub
        for _ in range(n_sub):
            self._t_int += dt_int
            # UFLS first (reduces the effective load it sees this + later sub-steps).
            self._update_ufls(self.frequency_hz)
            load_now = load_eff * (1.0 - self.ufls_shed_frac)
            gen_now = gen_eff
            if self.der_tripped and not self.island_collapsed:
                gen_now = max(0.0, gen_eff - gfl_kw)  # a GFL trip loses generation (worsens UF)

            delta_p = (gen_now - load_now) / self.p_rated
            # Primary droop COMMAND (clamped to the ±0.3 pu headroom), delivered through a
            # first-order actuator lag (Tresponse) -> inertia governs the initial fall,
            # droop ramps in and arrests it a few seconds later (the real nadir mechanism).
            droop_cmd = max(-0.3, min(0.3, -(1.0 / R) * (self.delta_f / f0)))
            if self.tcfg.governor_model == "tgov1":
                t1, t2, t3 = self.tcfg.gov_t1_s, self.tcfg.gov_t2_s, self.tcfg.gov_t3_s
                self._gov_valve += (droop_cmd - self._gov_valve) * dt_int / max(dt_int, t1)
                self._gov_lag += (self._gov_valve - self._gov_lag) * dt_int / max(dt_int, t3)
                self._droop_state = self._gov_lag + (t2 / t3) * (self._gov_valve - self._gov_lag)
            else:
                tau_g = max(dt_int, self.tcfg.t_response_s)
                self._droop_state += (droop_cmd - self._droop_state) * (dt_int / tau_g)
            damping = D * (self.delta_f / f0)
            accel = (delta_p + self._droop_state - damping) * f0 / (2.0 * H)  # Hz/s (fwd Euler; dt_int<<τ)

            df_raw = self.delta_f + accel * dt_int
            self.clipped |= abs(df_raw) >= 5.0
            df_new = max(-5.0, min(5.0, df_raw))
            active_dt = dt_int
            # Detect the physical crossing before the numerical guard can hide it.
            if f0 + df_raw <= self.tcfg.collapse_hz:
                start_f = self.frequency_hz
                fraction = (start_f - self.tcfg.collapse_hz) / (start_f - (f0 + df_raw)) if df_raw != self.delta_f else 0.0
                fraction = max(0.0, min(1.0, fraction))
                active_dt = dt_int * fraction
                crossing_t = self._t_int - dt_int + active_dt
                self._collapse(crossing_t, self.tcfg.collapse_hz)
                df_new = self.tcfg.collapse_hz - f0
            self.rocof = accel if self.island_collapsed else (df_new - self.delta_f) / dt_int
            self.delta_f = df_new
            self.frequency_hz = f0 + self.delta_f

            # sub-step stats (finer than legacy's 5 s sampling).
            self.nadir_hz = min(self.nadir_hz, self.frequency_hz)
            self.zenith_hz = max(self.zenith_hz, self.frequency_hz)
            self.max_rocof = max(self.max_rocof, abs(self.rocof))
            if abs(self.delta_f) > self.cfg.normal_band_hz:
                self.violation_s += active_dt
            if self.frequency_hz < self.cfg.ufls_threshold_hz:
                self.ufls_s += active_dt
            if abs(self.rocof) > 0.02:
                self._last_unsettled_t = self._t_int
            if self.island_collapsed:
                self._t_int = self.t_collapse_s
            self._track_rocof_window(self.frequency_hz)
            self._update_trip(self.frequency_hz)
            if self.island_collapsed:
                break

        if self.island_collapsed:
            self.collapse_outage_fraction = max(0.0, min(
                1.0, (float(t_s) + float(dt_s) - self.t_collapse_s) / float(dt_s)))
        self._t_int = float(t_s) + float(dt_s)
        self.freq_qss_hz = self.frequency_hz
        if record and int(t_s) % 5 == 0:
            self.history.append((t_s, self.frequency_hz, self.rocof))

    # ------------------------------------------------------------------ #
    def get_stats(self) -> dict:
        base = super().get_stats()
        settling = max(0.0, self._last_unsettled_t)
        base.update({
            "is_transient": True,
            "freq_qss_hz": round(self.freq_qss_hz, 4),
            "freq_rocof_05s_hz_s": round(self.freq_rocof_05s, 4),
            "freq_settling_s": round(settling, 3),
            "ufls_stage": int(self.ufls_stage),
            "ufls_shed_frac": round(self.ufls_shed_frac, 4),
            "der_tripped": bool(self.der_tripped),
            "island_collapsed": bool(self.island_collapsed),
            "collapsed": bool(self.island_collapsed),
            "t_collapse_s": self.t_collapse_s,
            "collapse_frequency_hz": self.collapse_frequency_hz,
            "collapse_outage_fraction": self.collapse_outage_fraction,
            "rocof_ride_through_exceeded": bool(self.rocof_ride_through_exceeded),
            "der_category": self.der_category,
            "rocof_ride_through_limit_hz_s": float(self._rocof_limit),
        })
        if self.island_collapsed:
            # There is no operating frequency or nadir after the outage.
            base["freq_nadir_hz"] = None
            base["freq_final_hz"] = None
            base["freq_qss_hz"] = None
        return base
