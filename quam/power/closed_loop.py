"""closed loop coupling for the power domain (shared by both backends).

This module is the single home of the two power-side halves of the closed
attack -> power loop, so the analytic and pandapower backends stay in exact
lock-step:

  (i) **Accepted-intent forced-shed floor.** Read
      ``world.extra[ACCEPTED_CONTROL_INTENT]`` (the defense-filtered intent
      produced by the defense layer; absent -> healthy no-op) and turn a node's accepted
      ``forced_shed_frac`` into a *transient per-tick* floor on that tick's
      served/shed output. Critically this does **NOT** mutate
      :attr:`EnergyBalance.shed_target` -- that is the persistent C1 ratchet
      (decays at only ``recovery_rate_per_min`` ~0.02/min, so writing a
      one-tick attack into it would latch shedding for ~25 min). Applying the
      forced value as a floor on the *output* leaves ``eb`` state untouched, so
      the microgrid recovers on the very next tick once the intent clears.

 (ii) **GridMode islanding state machine.** A per-node hysteresis controller
      (enter/exit thresholds + hold, mirroring
      ``quam/defenses/gates.py:_update_degraded_mode``) that flips a microgrid
      to :attr:`GridMode.ISLANDED` under a *sustained* control-quality collapse
      (and/or accepted attack pressure), and back to ``GRID_TIED`` once control
      quality recovers and no attack pressure persists. It is deliberately
      conservative: at healthy control quality (~1.0) it never islands, so the
      baseline / no-attack scenarios stay ``GRID_TIED`` and the
      regression is unaffected. Islanding drops grid import
      (:meth:`EnergyBalance._current_import_cap_kw` -> 0), so served load falls
      if local supply < demand -- the real cost of islanding under attack.

Both halves read tolerantly (``.get(ACCEPTED_CONTROL_INTENT, {})``): before the
defense reduction runs (and in the chain, which produces no
accepted intent) the intent map is empty, the floor is a no-op, control quality
stays healthy, nothing islands -- an exact identity with the earlier power
path.

Pure Python, no new dependencies. Depends only on :mod:`quam.core.loop_keys`
for the canonical key names (never hardcode the strings) and :mod:`.energy` for
:class:`GridMode`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Optional

from quam.core import WorldState
from quam.core.loop_keys import ACCEPTED_CONTROL_INTENT, GRID_MODE

from .energy import EnergyBalance, GridMode


# ---------------------------------------------------------------------------
# (i) Accepted-intent read + transient forced-shed floor
# ---------------------------------------------------------------------------
# Recognised per-node forced-shed keys, first present wins. Kept identical to
# the solver's original private reader so the analytic backend behaves the same.
_FORCED_SHED_KEYS = ("forced_shed_frac", "shed_frac", "shed")


def read_accepted_intent(world: WorldState) -> Dict:
    """Return the *accepted* control-intent mapping (``{}`` when absent).

    Reads ``world.extra[ACCEPTED_CONTROL_INTENT]`` -- the defense-filtered
    intent (raw malicious intent gated by the per-message verdict + delivery,
    produced by the defense layer). Tolerant of a missing key / wrong type so that before
    the defense reduction lands (and in the chain) this is a clean
    no-op returning ``{}``.
    """
    try:
        ci = world.extra.get(ACCEPTED_CONTROL_INTENT, {})
        return ci if isinstance(ci, dict) else {}
    except Exception:
        return {}


def node_intent(node: str, intent: Dict) -> Dict:
    """Per-node intent sub-dict (tolerant of a flat / nested / absent schema)."""
    v = intent.get(node)
    return v if isinstance(v, dict) else {}


def forced_shed_frac(node: str, intent: Dict) -> Optional[float]:
    """Accepted forced-shed fraction for ``node`` in ``[0, 1]``, or ``None``.

    Recognised keys (first present wins): ``forced_shed_frac``, ``shed_frac``,
    ``shed``. Returns ``None`` when the node carries no forced-shed command, so
    callers can distinguish "no command" from "commanded 0.0".
    """
    ni = node_intent(node, intent)
    for key in _FORCED_SHED_KEYS:
        if key in ni:
            try:
                return max(0.0, min(1.0, float(ni[key])))
            except Exception:
                return None
    return None


def effective_control_quality(node: str, cq_map: Dict, intent: Dict) -> float:
    """Delivered control quality for ``node`` (comms value, intent may override).

    Defaults to healthy (``1.0``). An accepted
    ``control_intent[node]["control_quality"]`` takes precedence over the comms
    boundary value (mirrors the solver's original ``_effective_control_quality``
    so both backends agree).
    """
    ni = node_intent(node, intent)
    if "control_quality" in ni:
        try:
            return max(0.0, min(1.0, float(ni["control_quality"])))
        except Exception:
            pass
    return float(cq_map.get(node, 1.0))


def critical_shed_kw(
    *,
    served_kw: float,
    total_load_kw: float,
    critical_load_kw: float,
    proportional: bool,
) -> float:
    """Critical-load curtailment (kW) for a given served power + allocation law.

    Mirrors :meth:`EnergyBalance.step`'s two-law allocation so the boundary
    ``shed_critical_kw`` surface stays consistent whether the served output came
    from the natural energy balance or from a transient forced-shed floor.
    ``proportional=True`` is the droop-fallback regime
    (critical takes its load-share of the shortfall); ``False`` is coordinated
    critical-first (protect critical). Returns 0 when there is no critical load,
    so ``crit=0 ⇒ no critical EENS`` holds by construction.
    """
    served = max(0.0, float(served_kw))
    total = max(0.0, float(total_load_kw))
    crit = max(0.0, min(float(critical_load_kw), total))
    if crit <= 0.0:
        return 0.0
    if proportional:
        crit_share = (crit / total) if total > 0.0 else 0.0
        served_to_critical = served * crit_share
    else:
        served_to_critical = min(crit, served)
    return max(0.0, crit - served_to_critical)


def apply_forced_shed_floor(
    *,
    forced: Optional[float],
    total_load_kw: float,
    served_kw: float,
    natural_shed_frac: float,
) -> tuple[float, float]:
    """Apply an accepted forced-shed value as a transient floor on this tick.

    Given the microgrid's *natural* (unperturbed) ``served_kw`` and the energy
    balance's own ``natural_shed_frac`` for this tick, return the possibly
    floored ``(served_kw, shed_kw)``. When the accepted ``forced`` fraction
    exceeds the natural shed fraction, served/shed are recomputed transiently
    from ``total_load_kw`` (``served = load * (1 - forced)``); otherwise the
    natural values pass through unchanged.

    This never touches persistent :class:`EnergyBalance` state -- it is a pure
    function of this tick's numbers, which is exactly why a one-tick attack
    clears on the next tick.
    """
    served = max(0.0, served_kw)
    shed = max(0.0, total_load_kw - served)
    if forced is not None and forced > natural_shed_frac:
        served = max(0.0, total_load_kw * (1.0 - float(forced)))
        shed = max(0.0, total_load_kw - served)
    return served, shed


# ---------------------------------------------------------------------------
# (ii) GridMode islanding state machine (per node, hysteresis + hold)
# ---------------------------------------------------------------------------

@dataclass
class IslandingConfig:
    """Thresholds for the islanding hysteresis controller.

    Conservative defaults: baseline control quality (~1.0) sits far above
    ``cq_enter``, so no baseline microgrid ever islands. Enter/exit thresholds
    with an exit hold give the same clean hysteresis as the defense degraded-mode
    controller (``gates.py:_update_degraded_mode``).
    """

    # Enter ISLANDED when delivered control quality stays *below* cq_enter for at
    # least sustain_s of continuous simulation time (a sustained collapse, not a
    # transient dip).
    cq_enter: float = 0.35
    sustain_s: float = 10.0

    # Exit back toward GRID_TIED when control quality has recovered *above*
    # cq_exit (>= cq_enter, a deadband) AND no attack pressure persists, held for
    # hold_s of continuous time (islanding is "sticky" -- it does not chatter).
    cq_exit: float = 0.55
    hold_s: float = 60.0

    # An accepted forced-shed at or above this fraction counts as "attack
    # pressure": it blocks recovery and, on its own, can drive islanding when
    # sustained (a spoof can command a large shed even while control quality
    # still reads healthy).
    attack_shed_frac: float = 0.50


@dataclass
class _IslandNodeState:
    """Mutable per-node controller state."""

    islanded: bool = False
    # Continuous time (s) the enter condition has held while grid-tied.
    below_s: float = 0.0
    # Continuous time (s) the recovery condition has held while islanded.
    recover_s: float = 0.0


class IslandingController:
    """Per-microgrid islanding state machine with hysteresis.

    One instance per power provider; holds state across ticks for every node.
    Call :meth:`update` once per node per tick *before* the energy-balance step
    so the resulting :class:`GridMode` gates that tick's import capability, then
    :meth:`publish` once per tick to write ``world.extra[GRID_MODE]``.
    """

    def __init__(self, cfg: Optional[IslandingConfig] = None) -> None:
        self.cfg = cfg or IslandingConfig()
        self._nodes: Dict[str, _IslandNodeState] = {}
        # Counters for tests / notes (not part of the contract).
        self.stats: Dict[str, int] = {"island_enters": 0, "island_exits": 0}

    def _state(self, node: str) -> _IslandNodeState:
        st = self._nodes.get(node)
        if st is None:
            st = _IslandNodeState()
            self._nodes[node] = st
        return st

    def is_islanded(self, node: str) -> bool:
        st = self._nodes.get(node)
        return bool(st and st.islanded)

    def update(
        self,
        *,
        node: str,
        dt_s: float,
        control_quality: float,
        forced: Optional[float],
        eb: EnergyBalance,
    ) -> GridMode:
        """Advance the controller for ``node`` and set ``eb.mode`` accordingly.

        Returns the resulting :class:`GridMode`. Only ever moves a node between
        ``GRID_TIED`` and ``ISLANDED``; a node the operator placed in
        ``QUARANTINE`` / ``RESTORATION`` out-of-band is left untouched (this
        controller does not own those modes).
        """
        cfg = self.cfg
        st = self._state(node)
        dt = max(0.0, float(dt_s))

        cq = max(0.0, min(1.0, float(control_quality)))
        attack_pressure = forced is not None and float(forced) >= cfg.attack_shed_frac

        # A node parked in QUARANTINE/RESTORATION out-of-band is not ours to move.
        if eb.mode in (GridMode.QUARANTINE, GridMode.RESTORATION):
            st.islanded = False
            st.below_s = 0.0
            st.recover_s = 0.0
            return eb.mode

        if not st.islanded:
            # --- grid-tied: accumulate time the enter condition holds ---------
            enter_condition = (cq < cfg.cq_enter) or attack_pressure
            if enter_condition:
                st.below_s += dt
            else:
                st.below_s = 0.0
            if st.below_s >= cfg.sustain_s:
                st.islanded = True
                st.below_s = 0.0
                st.recover_s = 0.0
                self.stats["island_enters"] += 1
        else:
            # --- islanded: accumulate time the recovery condition holds -------
            recovered = (cq > cfg.cq_exit) and (not attack_pressure)
            if recovered:
                st.recover_s += dt
                if st.recover_s >= cfg.hold_s:
                    st.islanded = False
                    st.recover_s = 0.0
                    st.below_s = 0.0
                    self.stats["island_exits"] += 1
            else:
                st.recover_s = 0.0

        eb.mode = GridMode.ISLANDED if st.islanded else GridMode.GRID_TIED
        return eb.mode

    def publish(self, world: WorldState) -> None:
        """Write ``world.extra[GRID_MODE][node] = mode.value`` for every node.

        Overwrites (does not merge) so the map is a fresh per-tick snapshot, the
        lifetime the loop-keys contract specifies for ``GRID_MODE``.
        """
        modes: Dict[str, str] = {}
        for node, st in self._nodes.items():
            modes[node] = (GridMode.ISLANDED if st.islanded else GridMode.GRID_TIED).value
        world.extra[GRID_MODE] = modes


__all__ = [
    "read_accepted_intent",
    "node_intent",
    "forced_shed_frac",
    "effective_control_quality",
    "critical_shed_kw",
    "apply_forced_shed_floor",
    "IslandingConfig",
    "IslandingController",
]
