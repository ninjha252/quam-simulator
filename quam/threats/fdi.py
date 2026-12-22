"""T1 threat federate: stealthy FDI against the WLS state estimator.

A measurement-layer attack (distinct from the message-based attacks in
:mod:`quam.threats.attacks`): instead of forging a control message, the adversary
injects a false-data vector ``a = H·c`` onto the estimator's measurement stream
(``world.extra[MEASUREMENT_FDI]``, read by the power provider's DC state estimator).
Because ``a ∈ range(H)`` the χ² residual is unchanged (Liu, Ning & Reiter, IEEE TSG
2011), so bad-data detection is blind while the estimate — and thus the operator's
security re-dispatch — is corrupted.

Threat model / honesty:
  * The attacker knows the topology (``H`` is the SAME feeder model the operator
    uses — built via :func:`quam.power.estimator.build_feeder_estimator`), the
    Liu-2011 assumption made exact.
  * **hide** mode conceals a genuine overload on the head binding line (pulls its
    estimate below limit) so the operator fails to re-dispatch — the honest,
    graded FDI-in-EMS harm surface (harm = suppressed protective curtailment,
    denominated in the real overload magnitude; no ``harm_gain``).
  * **fabricate** mode invents an overload on a safe line (unnecessary curtailment)
    — a qualitative contrast (saturates; not a graded curve).
  * **naive** mode injects a non-``Hc`` bias of the same norm — CAUGHT by χ², the
    stealthy-vs-detectable contrast.

Faithful, opt-in, and inert by default: absent ``params["fdi"]`` this provider
writes nothing, so every existing scenario is byte-for-byte unchanged. The attacker
sizes its injection from the PREVIOUS tick's published estimate
(``ESTIMATOR_STATS.head_line_est_mw``) — a realistic one-tick-delayed observation
of the SCADA/telemetry stream (the estimate is quasi-static under slow dispatch).
"""

from __future__ import annotations

import random
from typing import Any, Dict, Optional

from quam.core import Provider, WorldState
from quam.core.loop_keys import ESTIMATOR_STATS, MEASUREMENT_FDI


class FDIThreatProvider(Provider):
    """False-data-injection attack on the DC state estimator (opt-in, inert by default)."""

    name = "fdi_threat"

    def __init__(self) -> None:
        self.active = False
        self.mode = "hide"
        self.start_s = 0.0
        self.end_s = 1e18
        self.hide_to_frac = 0.5      # target the head estimate to this × its limit
        self.rng = random.Random()
        self._est = None             # attacker's estimator (same H as the operator)
        self._sn = 1.0
        self._n_meas = 0
        self.stats: Dict[str, Any] = {"fdi_ticks": 0, "mode": "hide"}

    # ------------------------------------------------------------------ #
    def setup(self, scenario, rng: random.Random) -> None:
        self.rng = rng
        p: Dict[str, Any] = dict(getattr(scenario, "params", {}) or {})
        fdi = p.get("fdi", None)
        self.active = bool(fdi) and (not isinstance(fdi, dict) or fdi.get("enabled", True))
        if not self.active:
            return
        cfg = fdi if isinstance(fdi, dict) else {}
        self.mode = str(cfg.get("mode", "hide")).lower()
        self.start_s = float(cfg.get("start_s", p.get("attack_start_s", 0.0)))
        self.end_s = float(cfg.get("end_s", p.get("attack_end_s", 1e18)))
        self.hide_to_frac = float(cfg.get("hide_to_frac", 0.5))
        self.stats["mode"] = self.mode

        # Build the attacker's estimator from the SAME feeder the solver solves, so
        # a = H·c uses the operator's exact H (topology-knowledge assumption). Any
        # failure -> disarm (inert), so a non-solver scenario can't break.
        try:
            if str(p.get("power_backend", "analytic")) != "solver":
                self.active = False
                return
            from quam.power.feeders import build_feeder
            from quam.power.estimator import build_feeder_estimator

            net, feeder = build_feeder(str(getattr(scenario, "feeder", "cigre_mv")))
            est, _limits, _is_line, _order, sn = build_feeder_estimator(
                net, feeder.pcc_bus, head_line_limit_mw=p.get("head_line_limit_mw", None),
            )
            if est is None:
                self.active = False
                return
            self._est = est
            self._sn = float(sn)
            self._n_meas = int(est.n_meas)
        except Exception:
            self.active = False

    # ------------------------------------------------------------------ #
    def step(self, world: WorldState) -> None:
        if not self.active or self._est is None:
            return
        t_s = float(world.clock.t_s)
        if not (self.start_s <= t_s <= self.end_s):
            world.extra.pop(MEASUREMENT_FDI, None)   # outside window -> no injection
            return

        # CONTRACT: MEASUREMENT_FDI is a SINGLE-attacker slot.
        # This provider runs FIRST in the chain (quam/scenarios/runner.py), so it
        # cannot itself detect a later writer; T4's GPSSpoofThreatProvider carries the
        # runtime guard (raises if the key is already set) since it runs second. Arm
        # only ONE measurement-layer attack (params['fdi'] XOR params['gps_spoof'])
        # per scenario.
        import numpy as np

        est = self._est
        head_row = est.H[est.n_bus]                  # head (first) line-flow row

        # Observe the previous tick's TRUE head-line flow + limit (the attacker sees
        # the raw telemetry it will bias — Liu-2011 — NOT its own concealed estimate;
        # reading back the concealed value would cause a spurious every-other-tick
        # feedback oscillation. Absent on the first tick -> skip this tick).
        stats = world.extra.get(ESTIMATOR_STATS, {}) or {}
        head_est_mw = stats.get("head_line_true_mw", None)
        head_lim_mw = stats.get("head_line_limit_mw", None)

        if self.mode == "naive":
            # Non-Hc bias of a representative norm (CAUGHT by χ²). Deterministic.
            if head_est_mw is None:
                return
            a_ref = self._hide_vector(head_row, float(head_est_mw),
                                      self.hide_to_frac * float(head_lim_mw or 0.25))
            a = np.array([self.rng.gauss(0.0, 1.0) for _ in range(self._n_meas)])
            nrm = float(np.linalg.norm(a))
            if nrm > 0:
                a *= float(np.linalg.norm(a_ref)) / nrm
        else:
            if head_est_mw is None or head_lim_mw is None:
                return
            if self.mode == "fabricate":
                # push a (currently safe) line's estimate ABOVE its limit
                target = 2.0 * float(head_lim_mw)
            else:  # hide
                target = self.hide_to_frac * float(head_lim_mw)
            a = self._hide_vector(head_row, float(head_est_mw), target)

        world.extra[MEASUREMENT_FDI] = a
        self.stats["fdi_ticks"] = int(self.stats.get("fdi_ticks", 0)) + 1
        world.extra.setdefault("threat_stats", {})["fdi"] = dict(self.stats)

    # ------------------------------------------------------------------ #
    def _hide_vector(self, head_row, head_est_mw: float, target_mw: float):
        """a = H c that moves the head-line estimate from head_est_mw to target_mw."""
        import numpy as np

        delta_pu = (float(head_est_mw) - float(target_mw)) / self._sn
        denom = float(head_row @ head_row)
        c = -head_row * (delta_pu / denom) if denom > 0 else np.zeros_like(head_row)
        return self._est.H @ c


__all__ = ["FDIThreatProvider"]
