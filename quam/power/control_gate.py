"""The freshness reducer + regime switch (the honest coupling seam).

Covers the reducer, the switch,
the model-A ``control_quality``, and the ``DELIVERED_CONTROL`` schema.

This is the crux of model A: it reads the **delivered** secondary-setpoint MMS
frames (``DELIVERED_MESSAGES`` published by ``LayeredCommsProvider``), applies a
per-DER **zero-order-hold** freshness reduction into ``DELIVERED_CONTROL``, and
computes the **regime switch** — a DER holding a fresh on-time setpoint tracks the
coordinated secondary plan; a DER whose setpoint is late/dropped past the ~2 s
hold horizon falls back to **primary droop only** (ZOH). It publishes
``CONTROL_MODE[mg]`` and accumulates ``SETPOINT_STATS`` (the deadline-miss rate).

**Two-law dispatch (revised).** The regime this switch emits drives the
**shed ALLOCATION** in ``energy.py`` (``secondary`` ⇒ critical-first; ``droop_
fallback`` ⇒ proportional), so the coordination gap emerges in ``eens_critical``
with **no magnitude coefficient**. The earlier design fed a **model-A
control_quality** (``clamp01(on_time_ratio − 0.5·drop_ratio)``) from this gate into
the ``energy.py`` shed-gain seam; that regressed into a hidden magnitude dial +
islanding cascade and has been **removed** — this
module no longer touches ``control_quality`` at all. The model-A cq law is still
computed *for the S2.3′ narrative*, but from ``SETPOINT_STATS`` counts in the
regression, not here.

Shared by BOTH power backends (analytic + solver), the ``closed_loop.py`` pattern.

**Tolerant default.** If no setpoint stream is
configured — i.e. ``DELIVERED_CONTROL`` is absent AND this gate has never seen a
``secondary_setpoint`` frame — every microgrid defaults to **healthy / secondary**
(critical-first allocation), so existing scenarios are byte-for-byte
unchanged until the orchestrator wires the MMS setpoint stream in.

Cited constants (the citability ledger):
  * MMS deadline 1000 ms — the on-time/late classification is done upstream by the
    delivery model against ``MessageClass.MMS.max_latency_ms``.
  * Secondary hold horizon ~2 s (1 control period + 1 deadline) — operator
    practice: hold the last good setpoint for ~one missed cycle.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional

from quam.core import WorldState
from quam.core.loop_keys import (
    CONTROL_MODE,
    DELIVERED_CONTROL,
    DELIVERED_MESSAGES,
    SETPOINT_STATS,
    microgrid_of,
)

from ..comms.messages import DeliveryStatus, Message


# ---------------------------------------------------------------------------
# Regime labels (CONTROL_MODE values)
# ---------------------------------------------------------------------------
MODE_SECONDARY = "secondary"
MODE_DROOP_FALLBACK = "droop_fallback"


# ---------------------------------------------------------------------------
# Cited constants
# ---------------------------------------------------------------------------
# Secondary hold horizon: 1 control period (1.0 s, IEC 61850 MMS)
# + 1 deadline (1.0 s, MMS max_latency) = ~2 s. An operator holds the last good
# setpoint for ~one missed cycle before declaring the link stale.
_SECONDARY_HOLD_S_DEFAULT = 2.0


def _is_setpoint_frame(msg: Message) -> bool:
    """True iff ``msg`` is a delivered secondary-setpoint MMS frame."""
    pl = getattr(msg, "payload", None) or {}
    return pl.get("kind") == "secondary_setpoint"


# ---------------------------------------------------------------------------
# Per-DER zero-order-hold freshness state
# ---------------------------------------------------------------------------
@dataclass
class _DerFreshness:
    """Mutable per-DER ZOH + issuance-accounting state held across ticks.

    Issuance model: once a DER is **registered** (its
    first setpoint delivers, so the gate knows it is on the stream), the MGCC is
    expected to issue one setpoint per control period. The gate advances an
    ``expected`` counter each tick after registration; a tick that delivers a
    fresh on-time frame counts as ``on_time``, one that delivers a late frame as
    ``late``, and a tick with **neither** is a **dropped/missed** setpoint —
    inferred as ``expected − on_time − late``. A *dropped* frame never appears in
    DELIVERED_MESSAGES, so this per-tick expected-vs-delivered
    accounting is the only way to measure the drop, and it needs no cadence
    assumption (it is tick-driven) and no ρ.
    """

    # -- ZOH held setpoint --------------------------------------------------
    setpoint: Optional[Dict] = None
    epoch: int = -1          # epoch of the held setpoint (-1 = none ever accepted)
    age_ms: float = 0.0      # age of the held setpoint (0 on a fresh accept)
    on_time: bool = False    # is the held setpoint fresh-on-time this tick?

    # -- issuance accounting (for SETPOINT_STATS + the model-A cq) ----------
    registered: bool = False      # has any setpoint for this DER ever delivered?
    expected: int = 0             # setpoints expected since registration (issued)
    n_on_time: int = 0            # delivered on-time
    n_late: int = 0               # delivered late

    @property
    def n_dropped(self) -> int:
        """Setpoints expected but neither delivered on-time nor late = dropped."""
        return max(0, self.expected - self.n_on_time - self.n_late)


@dataclass
class _Stats:
    """Cumulative cross-DER accumulators."""

    fallback_intervals: int = 0   # (mg, tick) pairs that ran droop-fallback

    @staticmethod
    def totals(ders: Dict[str, _DerFreshness]) -> tuple:
        """Aggregate (issued, on_time, late, dropped) across all registered DERs."""
        issued = sum(d.expected for d in ders.values())
        on_time = sum(d.n_on_time for d in ders.values())
        late = sum(d.n_late for d in ders.values())
        dropped = sum(d.n_dropped for d in ders.values())
        return issued, on_time, late, dropped


class ControlGate:
    """Freshness reducer + regime switch, shared by both power backends.

    One instance per power provider; holds per-DER ZOH state + cumulative stats
    across ticks. Usage each tick, inside the power ``step``:

        gate.reduce(world)                 # DELIVERED_MESSAGES -> DELIVERED_CONTROL
        ...for each mg:
            mode = gate.regime(mg)         # "secondary" | "droop_fallback"
                                           # -> drives energy.py shed_allocation
        gate.publish(world)                # CONTROL_MODE + SETPOINT_STATS
    """

    def __init__(
        self,
        *,
        secondary_hold_s: float = _SECONDARY_HOLD_S_DEFAULT,
        force_secondary: bool = False,
    ) -> None:
        self.secondary_hold_s = float(secondary_hold_s)
        # Diagnostic: force every microgrid to SECONDARY even
        # under a flood, pretending all setpoints are on-time. This isolates the
        # fallback (not the flood) as the EENS cause — the flood is still present
        # (setpoints still miss, miss_rate still rises) but the regime never drops
        # to droop, so ``eens_critical`` must collapse back to baseline. Test-only;
        # never set in shipped scenarios.
        self.force_secondary = bool(force_secondary)

        self._ders: Dict[str, _DerFreshness] = {}
        self._stats = _Stats()
        # Whether ANY secondary_setpoint frame has ever been observed. Until it
        # has (and DELIVERED_CONTROL is absent), the gate is a tolerant no-op:
        # regime=secondary, no cq floor (tolerant default).
        self._seen_any_setpoint: bool = False
        # Per-tick snapshot of which mgs ran which regime (for CONTROL_MODE).
        self._mode_this_tick: Dict[str, str] = {}

    # ------------------------------------------------------------------ #
    # (1) freshness reduction: DELIVERED_MESSAGES -> DELIVERED_CONTROL
    # ------------------------------------------------------------------ #
    def reduce(self, world: WorldState) -> Dict[str, Dict]:
        """Reduce this tick's delivered setpoints into per-DER freshness.

        Steps:
          1. Read ``DELIVERED_MESSAGES``.
          2. Filter to ``kind == "secondary_setpoint"`` MMS frames.
          3. Classify on-time iff ``status == DELIVERED_ON_TIME`` (delivery model
             already stamped this vs the 1000 ms MMS deadline).
          4. Per-DER ZOH: on an on-time frame with a newer epoch, replace the held
             setpoint and stamp ``on_time=True, age_ms=0``; on a tick with no fresh
             on-time setpoint for that DER, hold the last and mark it stale
             (``on_time=False``), incrementing ``age_ms += step_ms``.
          5. Publish ``DELIVERED_CONTROL`` and accumulate stats.
        """
        step_ms = float(getattr(world.clock, "step_s", 1.0)) * 1000.0
        delivered: List[Message] = list(world.extra.get(DELIVERED_MESSAGES, []) or [])

        # Group this tick's delivered setpoint frames by DER. Track the freshest
        # on-time payload (for ZOH) and whether the DER had *any* late frame this
        # tick (for the per-tick outcome classification).
        fresh_on_time: Dict[str, Dict] = {}   # der_id -> best on-time payload this tick
        had_late: Dict[str, bool] = {}        # der_id -> saw a late frame this tick
        for msg in delivered:
            if not _is_setpoint_frame(msg):
                continue
            self._seen_any_setpoint = True
            pl = msg.payload or {}
            der_id = str(pl.get("der", msg.dst))
            epoch = int(pl.get("epoch", 0))
            st = self._der(der_id)
            st.registered = True  # this DER is on the setpoint stream

            if msg.status == DeliveryStatus.DELIVERED_ON_TIME:
                cur = fresh_on_time.get(der_id)
                if cur is None or epoch > int(cur.get("epoch", -1)):
                    fresh_on_time[der_id] = dict(pl)
            elif msg.status == DeliveryStatus.DELIVERED_LATE:
                had_late[der_id] = True

        # Per-DER update: advance the ZOH hold AND the per-tick issuance account.
        # Once a DER is registered, the MGCC is expected to issue one setpoint per
        # control period, so every subsequent tick counts as one `expected` and is
        # classified on-time / late / dropped.
        control: Dict[str, Dict] = {}
        for der_id, st in self._ders.items():
            if not st.registered:
                continue  # not yet on the stream; nothing to account or hold

            st.expected += 1  # one setpoint expected this control period
            new = fresh_on_time.get(der_id)
            if new is not None and int(new.get("epoch", -1)) > st.epoch:
                # A fresh, newer on-time setpoint arrived: accept + reset ZOH age.
                st.setpoint = new
                st.epoch = int(new.get("epoch", st.epoch))
                st.age_ms = 0.0
                st.on_time = True
                st.n_on_time += 1
            else:
                # No fresh on-time setpoint this tick: hold last (ZOH), age it, and
                # classify the miss as late (a late frame did arrive) or dropped.
                if st.setpoint is not None:
                    st.age_ms += step_ms
                st.on_time = False
                if had_late.get(der_id):
                    st.n_late += 1
                # else: dropped — inferred as expected − on_time − late (n_dropped).

            control[der_id] = {
                "epoch": st.epoch,
                "on_time": bool(st.on_time),
                "age_ms": float(st.age_ms),
                "setpoint": dict(st.setpoint) if st.setpoint is not None else None,
            }

        world.extra[DELIVERED_CONTROL] = control
        return control

    # ------------------------------------------------------------------ #
    # (2) the regime switch (secondary-track vs droop-only), per microgrid
    # ------------------------------------------------------------------ #
    def regime(self, mg: str, world: Optional[WorldState] = None) -> str:
        """Regime for microgrid ``mg`` this tick: SECONDARY or DROOP_FALLBACK.

        Freshness policy / deadline gate: a DER is in
        **secondary-tracking** iff it holds a setpoint whose age ≤ the hold
        horizon ``secondary_hold_s`` (~2 s). Beyond that, or if never delivered,
        the DER is in **droop-fallback**. A microgrid runs SECONDARY iff **all**
        of its DERs are secondary-tracking (aggregate); otherwise it
        falls back to droop.

        **Tolerant default:** if the gate has never seen a setpoint frame and no
        ``DELIVERED_CONTROL`` was published (no setpoint stream configured), the
        microgrid defaults to SECONDARY (healthy) — the existing-scenario no-op.
        """
        # Diagnostic force-on-time: pretend all setpoints are
        # fresh, so the mg always runs coordinated secondary even under the flood.
        if self.force_secondary:
            self._mode_this_tick[mg] = MODE_SECONDARY
            return MODE_SECONDARY

        # Tolerant default: no setpoint stream configured -> healthy/secondary.
        if not self._seen_any_setpoint and (
            world is None or DELIVERED_CONTROL not in world.extra
        ):
            self._mode_this_tick[mg] = MODE_SECONDARY
            return MODE_SECONDARY

        hold_ms = self.secondary_hold_s * 1000.0
        der_ids = [
            d for d in self._ders
            if microgrid_of(d) == mg and self._ders[d].registered
        ]
        if not der_ids:
            # This mg has no registered DERs on the setpoint stream. If a stream
            # exists globally but not for this mg, be tolerant: treat as secondary
            # (it is not being gated by any setpoint), matching existing-scenario
            # intent.
            self._mode_this_tick[mg] = MODE_SECONDARY
            return MODE_SECONDARY

        all_fresh = True
        for der_id in der_ids:
            st = self._ders[der_id]
            # Secondary-tracking iff a held setpoint exists and is within the hold
            # horizon (fresh on-time this tick, or aged ≤ ~2 s = one missed cycle).
            fresh = (
                st.setpoint is not None
                and st.epoch >= 0
                and (st.on_time or st.age_ms <= hold_ms)
            )
            if not fresh:
                all_fresh = False
                break

        mode = MODE_SECONDARY if all_fresh else MODE_DROOP_FALLBACK
        if mode == MODE_DROOP_FALLBACK:
            self._stats.fallback_intervals += 1
        self._mode_this_tick[mg] = mode
        return mode

    # NOTE: the former ``control_quality(mg, base_cq)`` method —
    # v1's ``clamp01(on_time_ratio − 0.5·drop_ratio)`` folded (min) into the cq fed
    # to ``energy.py`` — was REMOVED. Feeding the setpoint-miss cq into the shed-gain
    # + islanding path was the hidden magnitude driver:
    # cq aggregated < ``cq_enter`` → islanding cascade set most of the EENS. The
    # regime switch now drives the shed ALLOCATION instead (see the module docstring
    # + energy.py ``shed_allocation``). The model-A cq law is still reported for the
    # S2.3′ narrative, but computed from ``SETPOINT_STATS`` counts in the regression,
    # never wired into EENS here.

    # ------------------------------------------------------------------ #
    # (3) publish CONTROL_MODE + SETPOINT_STATS
    # ------------------------------------------------------------------ #
    def publish(self, world: WorldState) -> None:
        """Write ``CONTROL_MODE`` (per-tick snapshot) + ``SETPOINT_STATS`` (cumulative)."""
        world.extra[CONTROL_MODE] = dict(self._mode_this_tick)

        issued, on_time, late, dropped = _Stats.totals(self._ders)
        miss = late + dropped
        miss_rate = (miss / issued) if issued > 0 else 0.0
        world.extra[SETPOINT_STATS] = {
            "setpoints_issued": int(issued),
            "setpoints_on_time": int(on_time),
            "setpoints_late": int(late),
            "setpoints_dropped": int(dropped),
            "miss_rate": float(miss_rate),
            "fallback_intervals": int(self._stats.fallback_intervals),
        }

    # ------------------------------------------------------------------ #
    # internals
    # ------------------------------------------------------------------ #
    def _der(self, der_id: str) -> _DerFreshness:
        st = self._ders.get(der_id)
        if st is None:
            st = _DerFreshness()
            self._ders[der_id] = st
        return st

    def begin_tick(self) -> None:
        """Reset the per-tick CONTROL_MODE snapshot (call before ``reduce``).

        Cumulative counters (SETPOINT_STATS, per-DER epoch/on-time/late) persist;
        only the per-tick mode map is cleared so CONTROL_MODE is a fresh snapshot.
        """
        self._mode_this_tick = {}


__all__ = [
    "ControlGate",
    "MODE_SECONDARY",
    "MODE_DROOP_FALLBACK",
]
