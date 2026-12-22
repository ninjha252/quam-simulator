"""T4 threat federate: GPS / clock spoofing of a single PMU.

A measurement-layer attack, sibling to T1's :class:`~quam.threats.fdi.FDIThreatProvider`,
but a **different, smaller, physically-typed** attacker construction — NOT a new
coupling. It reuses 100% of the T0/T1 machinery (the DC WLS estimator, the security
binding, the ``MEASUREMENT_FDI`` hook, the single-binding-line scenario).

Threat model / honesty: this is the
corrected model after the originally-proposed ``a = H·(Δφ·e_bus)`` was DISPROVEN:

  * A synchrophasor's GPS-disciplined clock error rotates **only that station's
    own** locally-computed voltage/current phasors by ``Δφ = 2π·f·Δt``; power
    computed *entirely* at that station (its own bus injection) is invariant (the
    local V–I phase difference is unchanged). The measurement-layer consequence is
    confined to that station's own injection row + the line-flow rows of lines
    incident to it (:meth:`quam.power.estimator.WLSStateEstimator.construct_local_clock_bias`)
    — **NOT** ``a = H·(Δφ·e_bus)`` (the disproven "naturally stealthy" claim: that
    global, least-squares-consistent object requires spillover onto a NEIGHBORING
    station's own separately-metered rows, which no single clock can produce;
    numerically confirmed — even best-fit 15-station
    coordination leaves a 26% residual).
  * Because this local bias is generally **not** in ``range(H)``, it is generally
    **DETECTABLE** by χ² (unlike T1's topology-aware ``a=Hc``) — stealthy only
    below a small, **computable per-bus break-even** ``Δt`` (§3: ~0.2–1.9 µs on
    cigre_mv — 2–3 orders tighter than the 1 ms illustrative example in the
    original design, and tighter than typical field-trial GPS-spoof magnitudes).
    The break-even is computed exactly (not searched): ``J`` is a quadratic form
    in ``Δφ`` (the bias scales linearly with ``Δφ``), so one probe at ``Δφ=1``
    rad gives the exact scaling — a physical, computable number, never tuned.
  * **``stealthy_budget``** mode (default, graded): use ``budget_frac`` × the
    computed break-even for the target bus — stays undetected, still shifts the
    head-line estimate materially. Harm reuses T1's exact surface
    (single-binding-line scenario + ``binding_curtail_kwh``).
  * **``overshoot``** mode (qualitative contrast): a Δt ABOVE break-even —
    demonstrates the detectability result is wired into the actual code path
    (``J ≫ threshold`` ⇒ CAUGHT), not just the research doc.

Faithful, opt-in, and inert by default: absent ``params["gps_spoof"]`` this
provider writes nothing, so every existing scenario is byte-for-byte unchanged.
Deterministic (no RNG): ``Δt`` is computed once at setup from the estimator's own
χ² threshold and the feeder's own susceptances — no ``harm_gain``, no tuned
constant.
"""

from __future__ import annotations

import math
import random
from typing import Any, Dict, Optional

from quam.core import Provider, WorldState
from quam.core.loop_keys import MEASUREMENT_FDI, QSTT_CHANNEL_DT_S

_F_HZ = 60.0  # nominal system frequency (matches the estimator/solver convention)


class GPSSpoofThreatProvider(Provider):
    """GPS/clock-spoof of a single PMU's timestamp (opt-in, inert by default)."""

    name = "gps_spoof_threat"

    def __init__(self) -> None:
        self.active = False
        self.mode = "stealthy_budget"
        self.start_s = 0.0
        self.end_s = 1e18
        self.budget_frac = 0.9        # fraction of break-even Δt used in stealthy_budget
        self.overshoot_factor = 2.0   # multiple of break-even Δt used in overshoot
        self._est = None
        self._target_bus_idx: Optional[int] = None
        self._dt_used_s = 0.0
        self._dphi_used = 0.0
        self._dt_breakeven_s = 0.0
        self.stats: Dict[str, Any] = {"gps_spoof_ticks": 0, "mode": "stealthy_budget"}

    # ------------------------------------------------------------------ #
    def setup(self, scenario, rng: random.Random) -> None:
        p: Dict[str, Any] = dict(getattr(scenario, "params", {}) or {})
        cfg_raw = p.get("gps_spoof", None)
        self.active = bool(cfg_raw) and (not isinstance(cfg_raw, dict) or cfg_raw.get("enabled", True))
        if not self.active:
            return

        # CONTRACT: world.extra[MEASUREMENT_FDI] is a SINGLE-
        # attacker slot; a runtime presence-check can't distinguish "another attacker
        # wrote it this tick" from "I wrote it myself last tick and never popped it"
        # (this provider never pops the key between in-window ticks), so the guard
        # must be at SETUP time against the scenario's own params, mirroring
        # FDIThreatProvider's own activation logic exactly. Fail LOUD rather than
        # silently letting whichever provider runs later in the chain
        # (quam/scenarios/runner.py) clobber the other's injection.
        fdi_cfg = p.get("fdi", None)
        fdi_would_be_active = bool(fdi_cfg) and (not isinstance(fdi_cfg, dict) or fdi_cfg.get("enabled", True))
        if fdi_would_be_active:
            raise RuntimeError(
                "GPSSpoofThreatProvider: params['gps_spoof'] and params['fdi'] are both "
                "configured active in the same scenario. MEASUREMENT_FDI is a single-"
                "attacker slot -- arm only ONE measurement-layer attack per scenario "
                "(combining them is unsupported/untested, not silently composed)."
            )

        cfg = cfg_raw if isinstance(cfg_raw, dict) else {}
        self.mode = str(cfg.get("mode", "stealthy_budget")).lower()
        self.start_s = float(cfg.get("start_s", p.get("attack_start_s", 0.0)))
        self.end_s = float(cfg.get("end_s", p.get("attack_end_s", 1e18)))
        self.budget_frac = float(cfg.get("budget_frac", 0.9))
        self.overshoot_factor = float(cfg.get("overshoot_factor", 2.0))

        # Build the attacker's OWN estimator from the SAME feeder the solver solves
        # (topology-knowledge assumption, matching T1). Any failure -> disarm.
        try:
            if str(p.get("power_backend", "analytic")) != "solver":
                self.active = False
                return
            from quam.power.feeders import build_feeder
            from quam.power.estimator import build_feeder_estimator

            net, feeder = build_feeder(str(getattr(scenario, "feeder", "cigre_mv")))
            est, _limits, _is_line, _order, _sn = build_feeder_estimator(
                net, feeder.pcc_bus, head_line_limit_mw=p.get("head_line_limit_mw", None),
            )
            if est is None or not est.adjacency_idx:
                self.active = False
                return
            self._est = est
            # Target bus: an explicit override, else the head monitored line's
            # "from" endpoint (mirrors T1's fixed head-line targeting;
            # the worked example targets "bus 1 feeding line 0 — the head line").
            override = cfg.get("target_bus_idx", None)
            self._target_bus_idx = (
                int(override) if override is not None else int(est.adjacency_idx[0][0])
            )

            # Exact per-bus χ² break-even Δφ (quadratic-form shortcut):
            # probe at Δφ=1 rad, then scale by sqrt(threshold / J_unit). J is
            # a quadratic form (symmetric in sign), but the DIRECTION of the induced
            # head-line-estimate shift is not — capture x_hat from the same probe to
            # pick the sign that HIDES (reduces the estimated head-line flow), the
            # harm surface T1/T4 share (§6: "reuse T1's exact hide-direction harm").
            a_unit = est.construct_local_clock_bias(self._target_bus_idx, 1.0)
            x_hat_unit, _, j_unit = est.estimate(a_unit)
            dphi_breakeven = math.sqrt(est.chi2_threshold / j_unit) if j_unit > 0 else float("inf")
            self._dt_breakeven_s = dphi_breakeven / (2.0 * math.pi * _F_HZ)

            head_flow_shift_unit = float(est.H[est.n_bus] @ x_hat_unit)
            hide_sign = -1.0 if head_flow_shift_unit > 0.0 else 1.0

            if self.mode == "overshoot":
                self._dt_used_s = hide_sign * self.overshoot_factor * self._dt_breakeven_s
            else:  # stealthy_budget
                self._dt_used_s = hide_sign * self.budget_frac * self._dt_breakeven_s
            self._dphi_used = 2.0 * math.pi * _F_HZ * self._dt_used_s

            self.stats.update({
                "mode": self.mode,
                "target_bus_idx": self._target_bus_idx,
                "dt_breakeven_us": self._dt_breakeven_s * 1e6,
                "dt_used_us": self._dt_used_s * 1e6,
            })
        except Exception:
            self.active = False

    # ------------------------------------------------------------------ #
    def step(self, world: WorldState) -> None:
        if not self.active or self._est is None:
            return
        t_s = float(world.clock.t_s)
        if not (self.start_s <= t_s <= self.end_s):
            world.extra.pop(MEASUREMENT_FDI, None)   # outside window -> no injection
            world.extra.pop(QSTT_CHANNEL_DT_S, None)  # outside window -> no channel asymmetry either
            return

        a = self._est.construct_local_clock_bias(self._target_bus_idx, self._dphi_used)
        world.extra[MEASUREMENT_FDI] = a
        # QSTT input: the PHYSICAL two-way clock-offset asymmetry a
        # trustworthy timing channel would measure -- the same real Delta-t the
        # attacker's spoofed clock actually applies, not a ground-truth attack
        # label. A real QSTT receiver observes exactly this physical quantity
        # (a real two-way photon
        # exchange recovers it bit-for-bit). Keyed by "bus{idx}", one entry.
        world.extra[QSTT_CHANNEL_DT_S] = {f"bus{self._target_bus_idx}": self._dt_used_s}
        self.stats["gps_spoof_ticks"] = int(self.stats.get("gps_spoof_ticks", 0)) + 1
        world.extra.setdefault("threat_stats", {})["gps_spoof"] = dict(self.stats)


__all__ = ["GPSSpoofThreatProvider"]
