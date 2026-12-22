"""QCSN threat federate: a COORDINATED multi-bus GPS/clock spoof.

Additive sibling of the T4 single-bus attacker
(:class:`~quam.threats.gps_spoof.GPSSpoofThreatProvider`, zero edits to it).
Reuses its exact
per-bus break-even + hide-sign derivation
(:func:`quam.quantum.primitives.qcsn_math.breakeven_dt_s`,
:meth:`quam.power.estimator.WLSStateEstimator.construct_local_clock_bias`) at
EACH of N target buses, summed into the single ``MEASUREMENT_FDI`` slot the
whole T1/T4 threat surface shares.

**Why this exists (the WAN-scale gap, NOT re-argued here):**
single-link QSTT already perfectly detects a single-bus spoof, so the residual
gap is not sensitivity — it is AGGREGATION. Each of the N buses individually
stays under ITS OWN per-bus chi-squared break-even (exactly as the single-bus
attacker's ``stealthy_budget`` mode does), so each is individually
chi2-invisible; the SUM of their contributions on the shared measurement
vector produces materially worse suppressed protective curtailment than any
one bus alone. Whether the AGGREGATE also stays chi2-blind is NOT assumed —
it depends on cross terms in the WLS residual quadratic form
(``estimator.py``'s ``estimate``) and must be verified empirically for any
chosen bus set + budget (see
``quam/proto/quantum/_selftest_qcsn.py`` Test 1, which reports the measured
``last_J`` vs ``se_chi2_threshold`` rather than assuming it).

Faithful, opt-in, and inert by default: absent ``params["gps_spoof_multi"]``
this provider writes nothing, so every existing scenario (including every
other scenario, including every single-bus T4 scenario) is byte-for-byte
unchanged. Deterministic (no RNG), like the single-bus attacker.

**Single-attacker-slot guard (mirrors ``gps_spoof.py:84-100`` exactly):**
``MEASUREMENT_FDI`` is a single global bias-vector slot. Raises loudly at
setup if ``params["fdi"]`` or ``params["gps_spoof"]`` is ALSO configured
active in the same scenario, rather than silently letting one attacker
clobber another.
"""
from __future__ import annotations

import math
import random
from typing import Any, Dict, List, Optional

from quam.core import Provider, WorldState
from quam.core.loop_keys import MEASUREMENT_FDI, QSTT_CHANNEL_DT_S

_F_HZ = 60.0  # nominal system frequency (matches gps_spoof.py's _F_HZ / the estimator/solver convention)


class MultiBusGPSSpoofThreatProvider(Provider):
    """A coordinated GPS/clock spoof of N PMUs simultaneously (opt-in, inert by default)."""

    name = "gps_spoof_multi_threat"

    def __init__(self) -> None:
        self.active = False
        self.mode = "stealthy_budget"
        self.start_s = 0.0
        self.end_s = 1e18
        self.budget_frac = 0.9
        self._est = None
        self._target_bus_idxs: List[int] = []
        self._dphi_used: Dict[int, float] = {}
        self._dt_used_s: Dict[int, float] = {}
        self._dt_breakeven_s: Dict[int, float] = {}
        self.stats: Dict[str, Any] = {"gps_spoof_multi_ticks": 0, "mode": "stealthy_budget", "n_buses": 0}

    # ------------------------------------------------------------------ #
    def setup(self, scenario, rng: random.Random) -> None:
        p: Dict[str, Any] = dict(getattr(scenario, "params", {}) or {})
        cfg_raw = p.get("gps_spoof_multi", None)
        self.active = bool(cfg_raw) and (not isinstance(cfg_raw, dict) or cfg_raw.get("enabled", True))
        if not self.active:
            return

        # CONTRACT (mirrors gps_spoof.py:84-100 exactly): MEASUREMENT_FDI is a
        # SINGLE-attacker slot; guard at SETUP time against the scenario's own
        # params so two attackers can never silently clobber each other.
        fdi_cfg = p.get("fdi", None)
        fdi_would_be_active = bool(fdi_cfg) and (not isinstance(fdi_cfg, dict) or fdi_cfg.get("enabled", True))
        gps_cfg = p.get("gps_spoof", None)
        gps_would_be_active = bool(gps_cfg) and (not isinstance(gps_cfg, dict) or gps_cfg.get("enabled", True))
        if fdi_would_be_active or gps_would_be_active:
            raise RuntimeError(
                "MultiBusGPSSpoofThreatProvider: params['gps_spoof_multi'] and params['fdi']/"
                "params['gps_spoof'] are both configured active in the same scenario. "
                "MEASUREMENT_FDI is a single-attacker slot -- arm only ONE measurement-layer "
                "attack per scenario (combining them is unsupported/untested, not silently composed)."
            )

        cfg = cfg_raw if isinstance(cfg_raw, dict) else {}
        self.mode = str(cfg.get("mode", "stealthy_budget")).lower()
        self.start_s = float(cfg.get("start_s", p.get("attack_start_s", 0.0)))
        self.end_s = float(cfg.get("end_s", p.get("attack_end_s", 1e18)))
        self.budget_frac = float(cfg.get("budget_frac", 0.9))

        try:
            if str(p.get("power_backend", "analytic")) != "solver":
                self.active = False
                return
            from quam.power.feeders import build_feeder
            from quam.power.estimator import build_feeder_estimator
            from quam.quantum.primitives.qcsn_math import breakeven_dt_s

            net, feeder = build_feeder(str(getattr(scenario, "feeder", "cigre_mv")))
            est, _limits, _is_line, _order, _sn = build_feeder_estimator(
                net, feeder.pcc_bus, head_line_limit_mw=p.get("head_line_limit_mw", None),
            )
            if est is None or not est.adjacency_idx:
                self.active = False
                return
            self._est = est

            buses_cfg = cfg.get("buses", None)
            if buses_cfg:
                target_buses = [int(b) for b in buses_cfg]
            else:
                n_buses = int(cfg.get("n_buses", 3))
                all_buses = sorted({i for pair in est.adjacency_idx for i in pair})
                target_buses = all_buses[:max(1, n_buses)]
            self._target_bus_idxs = target_buses

            for bus_idx in target_buses:
                # EXACT per-bus chi-squared break-even (same quadratic-form
                # shortcut gps_spoof.py:134-143 uses, reused here via
                # qcsn_math.breakeven_dt_s -- SHARED derivation, not re-derived).
                dt_breakeven_s = breakeven_dt_s(est, bus_idx, f_hz=_F_HZ)
                self._dt_breakeven_s[bus_idx] = dt_breakeven_s
                dphi_breakeven = dt_breakeven_s * (2.0 * math.pi * _F_HZ)

                # Hide-sign: the direction that REDUCES the estimated head-line
                # flow (gps_spoof.py:145-146, reused per-bus).
                a_unit = est.construct_local_clock_bias(bus_idx, 1.0)
                x_hat_unit, _, _j_unit = est.estimate(a_unit)
                head_flow_shift_unit = float(est.H[est.n_bus] @ x_hat_unit)
                hide_sign = -1.0 if head_flow_shift_unit > 0.0 else 1.0

                dt_used_s = hide_sign * self.budget_frac * dt_breakeven_s
                self._dt_used_s[bus_idx] = dt_used_s
                self._dphi_used[bus_idx] = hide_sign * self.budget_frac * dphi_breakeven

            self.stats.update({
                "mode": self.mode,
                "target_bus_idxs": list(target_buses),
                "n_buses": len(target_buses),
                "dt_breakeven_us": {b: self._dt_breakeven_s[b] * 1e6 for b in target_buses},
                "dt_used_us": {b: self._dt_used_s[b] * 1e6 for b in target_buses},
            })
        except Exception:
            self.active = False

    # ------------------------------------------------------------------ #
    def step(self, world: WorldState) -> None:
        if not self.active or self._est is None:
            return
        t_s = float(world.clock.t_s)
        if not (self.start_s <= t_s <= self.end_s):
            world.extra.pop(MEASUREMENT_FDI, None)
            world.extra.pop(QSTT_CHANNEL_DT_S, None)
            return

        from quam.quantum.primitives.qcsn_math import aggregate_bias

        a = aggregate_bias(self._est, self._dphi_used)
        world.extra[MEASUREMENT_FDI] = a
        # The physical two-way clock-offset asymmetry a trustworthy timing
        # channel would measure at EACH spoofed bus -- one entry per bus (the
        # channel key was always a per-bus dict, gps_spoof.py:181, and has
        # simply never carried >1 entry until now).
        world.extra[QSTT_CHANNEL_DT_S] = {f"bus{b}": self._dt_used_s[b] for b in self._target_bus_idxs}
        self.stats["gps_spoof_multi_ticks"] = int(self.stats.get("gps_spoof_multi_ticks", 0)) + 1
        world.extra.setdefault("threat_stats", {})["gps_spoof_multi"] = dict(self.stats)


__all__ = ["MultiBusGPSSpoofThreatProvider"]
