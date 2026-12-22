"""Stuxnet-style sensor replay -- record normal readings, replay them, drive the plant.

Stuxnet's sabotage stage (widely reported: Falliere et al. 2011; Langner 2013; NOT VERIFIED
BY US, the Symantec dossier link is dead) did two things at once on the target PLCs: it
changed the physical process (drive frequencies / speeds) away from safe values, and it
fed the operator's HMI and the protection logic RECORDED normal input values, so the
operator screens kept showing a healthy process while the plant diverged. This module
models that pattern in two layers, because QuAM has two places where "readings" matter.

LAYER 1  ``mode="governor"`` (analytic power + dynamics; the physical demo)
    * RECORD: during ``[start_s - record_s, start_s)`` the provider stores the PMU-style
      system frequency reading (the previous tick's ``world.grid.frequency_hz``).
    * REPLAY: from ``start_s`` the operator view (``world.extra["operator_view"]``, a key
      this module owns) shows the recorded readings in a loop instead of the live ones.
    * DRIVE: from ``start_s`` a DER / governor setpoint is ramped to an unsafe value, which
      QuAM expresses as lost generation on the existing ``DER_FLEET_GEN_LOSS_KW`` seam
      (ramped over ``ramp_s``, a slow drift like Stuxnet's gradual speed change, ASSUMED).
    * RESULT: the TRUE frequency departs from nominal while the SHOWN frequency stays in
      the normal band. UFLS and the collapse logic act on the true value and are not fooled.
    Nothing in QuAM reads ``operator_view`` (there is no HMI model); it is the observable
    this module publishes so a test can state "what the operator sees". Stated limitation.

LAYER 2  ``mode="estimator"`` (solver backend; the bad-data / estimator check)
    The same replay applied to the DC state estimator's measurement stream: the head-line
    reading the estimator receives is replaced by a recorded normal-load trace through the
    single ``MEASUREMENT_FDI`` slot, as a false-data vector ``a = H c`` (a recorded
    snapshot is a self-consistent measurement set, so it lies in range(H) and the
    chi-squared residual stays at its clean level; Liu, Ning, Reiter, ACM TISSEC 2011).
    The recorded trace is a project input (``recorded_frac_of_limit``): the solver feeder
    has no load profile, so the "recorded on a lighter-load period" trace is ASSUMED.
    The solver exposes no DER/governor setpoint seam, so layer 2 shows replay against the
    estimator only; it does not drive a setpoint.

DEFENSE VIEW (what the model can and cannot show)
    * Stuxnet tampered the setpoint INSIDE the controller (PLC code), not by a network
      command, so command-authentication defenses (SL4, PQC, QDS) have nothing to verify on
      the layer-1 path. The model does not route the setpoint through the admission gate,
      and the report says that instead of crediting any arm.
    * On layer 2 the existing chi-squared check is blind to the in-range(H) replay, and the
      QMA primitive (QKD-authenticated telemetry, in the augmented arm) rejects the
      untagged forged update, so the estimator sees the truth. Both are MEASURED, not assumed.

Opt-in (``params["stuxnet_replay"]`` AND the ``extension(mode)`` provider); inert and
byte-identical otherwise. Conflicts: ``der_fleet`` (layer 1 seam), ``fdi`` / ``gps_spoof``
(layer 2 slot). No ground-truth peeking.
"""
from __future__ import annotations

import random
from typing import Any, Dict, List, Optional, Tuple

from quam.core import Provider, WorldState
from quam.core.loop_keys import DER_FLEET_GEN_LOSS_KW, ESTIMATOR_STATS, MEASUREMENT_FDI
from quam.threats.incident_common import (
    ASSUMED, DOCUMENTED, UNVERIFIED, Behavior, cfg_of, window)

NAME = "stuxnet_replay"
OPERATOR_VIEW = "operator_view"
_SYM = "widely reported (Falliere et al. 2011; Langner 2013), not verified by us"
_LANGNER = _SYM

BEHAVIORS: Tuple[Behavior, ...] = (
    Behavior("replay", "recorded normal process inputs are fed back to the controller logic and operator while sabotage runs",
             "recorded frequency readings shown in a loop; recorded head-line trace fed to the estimator",
             _SYM, UNVERIFIED),
    Behavior("record_length", "the recorded window length used by the real malware",
             "record_s parameter (default 30 s); no real value is used", _SYM, UNVERIFIED),
    Behavior("setpoint_drive", "process speed was driven away from the safe value, in the real case centrifuge drive frequency",
             "a DER / governor setpoint ramp, as lost generation on DER_FLEET_GEN_LOSS_KW",
             _SYM, UNVERIFIED),
    Behavior("target_mapping", "centrifuge cascades are not a power-system device",
             "mapped to a DER / governor setpoint, the spec's example", "project modeling choice", ASSUMED),
    Behavior("slow_drift", "the sabotage was gradual and intermittent rather than abrupt",
             "linear ramp over ramp_s (default 20 s)", _SYM, ASSUMED),
    Behavior("in_controller", "the tampering ran as code inside the PLC, not as a network command",
             "no message goes through the admission gate; no command-auth arm can act on it",
             _SYM, UNVERIFIED),
    Behavior("consistent_replay", "a recorded snapshot is a self-consistent measurement set",
             "a = H c with c chosen to land the head-line reading on the recorded value; chi-squared unchanged",
             "Liu, Ning, Reiter, ACM TISSEC 14(1), 2011", DOCUMENTED),
    Behavior("recorded_trace", "which trace the attacker had recorded",
             "recorded_frac_of_limit x head-line limit (default 0.40-0.50), a lighter-load trace", "none", ASSUMED),
    Behavior("operator_alarm_band", "operator alarms when frequency leaves a band",
             "alarm_band_hz = 0.4 Hz about nominal (the clean island wanders to about 0.3 Hz)", "none (project convention)", ASSUMED),
)

_NOMINAL_HZ = 60.0
_DEFAULT_FRACS = (0.40, 0.45, 0.50, 0.45)


class StuxnetReplayProvider(Provider):
    """Sensor-replay with a physical setpoint drive (opt-in, inert by default)."""

    name = "stuxnet_replay_threat"

    def __init__(self, mode: str = "governor") -> None:
        if mode not in ("governor", "estimator"):
            raise ValueError("stuxnet_replay mode must be governor|estimator")
        self.mode = mode
        self.active = False
        self.stats: Dict[str, Any] = {}

    # ------------------------------------------------------------------ #
    def setup(self, scenario, rng: random.Random) -> None:
        p: Dict[str, Any] = dict(getattr(scenario, "params", {}) or {})
        self.active, cfg = cfg_of(p, NAME)
        self.stats = {"mode": self.mode, "ticks": 0}
        if not self.active:
            return
        if str(cfg.get("mode", self.mode)) != self.mode:
            raise ValueError(f"stuxnet_replay block mode {cfg.get('mode')!r} does not match the "
                             f"provider mode {self.mode!r}")
        self.start_s, self.end_s = window(cfg, p)
        self.record_s = max(1.0, float(cfg.get("record_s", 30.0)))
        self._trace: List[float] = []
        self._k = 0
        if self.mode == "governor":
            if p.get("der_fleet"):
                raise ValueError("stuxnet_replay (governor) and der_fleet share DER_FLEET_GEN_LOSS_KW")
            n_mg = int(getattr(scenario, "n_microgrids", 3) or 3)
            nominal = max(1.0, (float(p.get("base_load_kw", 120.0))
                                + float(p.get("ai_load_kw", p.get("flexible_load_kw", 60.0)))) * n_mg)
            self.gen_loss_kw = (float(cfg["gen_loss_kw"]) if cfg.get("gen_loss_kw") is not None
                                else float(cfg.get("gen_loss_frac", 0.1)) * nominal)
            self.ramp_s = max(1.0, float(cfg.get("ramp_s", 20.0)))
            self.alarm_band_hz = float(cfg.get("alarm_band_hz", 0.4))
            self.stats.update({"seam_live": bool(p.get("dynamics")), "gen_loss_kw": round(self.gen_loss_kw, 3),
                               "max_true_dev_hz": 0.0, "max_shown_dev_hz": 0.0,
                               "ticks_true_alarm": 0, "ticks_shown_alarm": 0,
                               "first_true_alarm_s": None, "replay_len": 0})
        else:
            if p.get("fdi") or p.get("gps_spoof") or p.get("gps_spoof_multi"):
                raise ValueError("stuxnet_replay (estimator) shares the single MEASUREMENT_FDI "
                                 "slot with fdi / gps_spoof; arm one")
            self.fracs = tuple(float(x) for x in (cfg.get("recorded_frac_of_limit") or _DEFAULT_FRACS))
            self._est = None
            try:
                if str(p.get("power_backend", "analytic")) != "solver":
                    self.active = False
                    return
                from quam.power.estimator import build_feeder_estimator
                from quam.power.feeders import build_feeder
                net, feeder = build_feeder(str(getattr(scenario, "feeder", "cigre_mv")))
                est, _lim, _isl, _ord, sn = build_feeder_estimator(
                    net, feeder.pcc_bus, head_line_limit_mw=p.get("head_line_limit_mw", None))
                if est is None:
                    self.active = False
                    return
                self._est, self._sn, self._n_meas = est, float(sn), int(est.n_meas)
            except Exception:
                self.active = False
                return
            self.stats.update({"replay_ticks": 0, "shown_head_mw": None, "true_head_mw": None})

    # ------------------------------------------------------------------ #
    def step(self, world: WorldState) -> None:
        if not self.active:
            return
        self.stats["ticks"] += 1
        if self.mode == "governor":
            self._step_governor(world)
        else:
            self._step_estimator(world)
        world.extra.setdefault("threat_stats", {})[NAME] = dict(self.stats)

    # ---- layer 1 ------------------------------------------------------ #
    def _step_governor(self, world: WorldState) -> None:
        t_s = float(world.clock.t_s)
        true_hz = float(world.grid.frequency_hz)          # previous tick's published reading
        attacking = self.start_s <= t_s <= self.end_s
        if self.start_s - self.record_s <= t_s < self.start_s:
            self._trace.append(true_hz)
            self.stats["replay_len"] = len(self._trace)
        if attacking:
            frac = min(1.0, (t_s - self.start_s) / self.ramp_s)
            world.extra[DER_FLEET_GEN_LOSS_KW] = self.gen_loss_kw * frac
            if self._trace:
                shown = self._trace[self._k % len(self._trace)]
                self._k += 1
            else:
                shown = true_hz                            # nothing recorded: cannot replay
        else:
            world.extra.pop(DER_FLEET_GEN_LOSS_KW, None)
            shown = true_hz
        world.extra[OPERATOR_VIEW] = {"frequency_hz": shown}
        if attacking:
            td, sd = abs(true_hz - _NOMINAL_HZ), abs(shown - _NOMINAL_HZ)
            self.stats["max_true_dev_hz"] = round(max(self.stats["max_true_dev_hz"], td), 6)
            self.stats["max_shown_dev_hz"] = round(max(self.stats["max_shown_dev_hz"], sd), 6)
            if td > self.alarm_band_hz:
                self.stats["ticks_true_alarm"] += 1
                if self.stats["first_true_alarm_s"] is None:
                    self.stats["first_true_alarm_s"] = t_s
            if sd > self.alarm_band_hz:
                self.stats["ticks_shown_alarm"] += 1

    # ---- layer 2 ------------------------------------------------------ #
    def _step_estimator(self, world: WorldState) -> None:
        import numpy as np
        t_s = float(world.clock.t_s)
        if not (self.start_s <= t_s <= self.end_s):
            world.extra.pop(MEASUREMENT_FDI, None)
            return
        stats = world.extra.get(ESTIMATOR_STATS, {}) or {}
        true_mw, lim_mw = stats.get("head_line_true_mw"), stats.get("head_line_limit_mw")
        if true_mw is None or lim_mw is None:
            return                                          # first tick: nothing observed yet
        target = self.fracs[self._k % len(self.fracs)] * float(lim_mw)
        self._k += 1
        est = self._est
        row = est.H[est.n_bus]
        denom = float(row @ row)
        c = -row * (((float(true_mw) - target) / self._sn) / denom) if denom > 0 else np.zeros_like(row)
        world.extra[MEASUREMENT_FDI] = est.H @ c
        self.stats["replay_ticks"] += 1
        self.stats["shown_head_mw"] = round(target, 6)
        self.stats["true_head_mw"] = round(float(true_mw), 6)


def extension(mode: str = "governor") -> Tuple[Any, str, str]:
    """A fresh provider and its chain placement (governor: before power; estimator: after fdi)."""
    prov = StuxnetReplayProvider(mode)
    return (prov, "der_fleet", "after") if mode == "governor" else (prov, "fdi", "after")


__all__ = ["StuxnetReplayProvider", "BEHAVIORS", "NAME", "OPERATOR_VIEW", "extension"]
