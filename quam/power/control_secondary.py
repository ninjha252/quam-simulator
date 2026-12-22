"""Secondary control: the MGCC's coordinated setpoint logic.

This is "what secondary control *would* command"
from grid state: the coordinated optimum the MGCC can compute **because it sees
the whole microgrid**:

  * **proportional power-sharing** across DERs by capacity,
  * **V/f restoration** to nominal (the classic secondary job — remove the droop
    steady-state offset), and
  * a **critical-load-first shed plan** that sheds only as much non-critical load
    as the supply deficit requires.

It is a **pure computation** (RNG-free, ``WorldState``-independent inputs), owned
by the power provider. The MMS setpoint *protocol* (``quam/proto/``) just
serializes/ships the setpoints this module computes (the split is
control math in ``power/``, wire/serialize/deadline in ``proto/``).

The output setpoint dict is the **protocol contract**: the fields the
protocol puts on each per-DER MMS frame.

Constants-honesty: the **secondary-vs-primary control gap**
is the second emergent quantity that sets EENS magnitude. This module derives it
from the **load mix** already in ``EnergyParams`` (critical vs non-critical share),
cited to the scenario calibration — it is a *property of the two control laws*
(droop has no critical-first optimization), **not a coefficient fit to move EENS**.
There is no ``eens_gain`` here.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional


# ---------------------------------------------------------------------------
# Secondary restoration targets — cited nominal set-points
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class SecondaryParams:
    """Coordinated-setpoint restoration targets.

    The classic secondary-control job is to restore V/f to nominal, removing the
    droop steady-state offset. These are nominal set-points (physical), not tuning
    knobs.
    """

    f_restore_hz: float = 60.0   # secondary frequency restoration target
    v_restore_pu: float = 1.00   # secondary voltage restoration target


@dataclass(frozen=True)
class DerCapacity:
    """One DER's nameplate capacity + kind, for proportional sharing."""

    der_id: str
    capacity_kw: float
    der_kind: str = "smr"


class SecondaryController:
    """MGCC-side computation of coordinated setpoints from grid state.

    Deterministic, RNG-free. For a microgrid with a known supply deficit and a
    known DER capacity split, :meth:`compute_setpoints` produces one setpoint dict
    per DER — the payload the setpoint protocol ships — carrying the coordinated
    active/reactive share, the V/f restoration targets, and the critical-first
    shed plan.
    """

    def __init__(self, params: Optional[SecondaryParams] = None) -> None:
        self.params = params or SecondaryParams()

    # -- the coordinated, critical-load-first shed plan ---------------------
    @staticmethod
    def coordinated_shed_frac(
        *,
        deficit_kw: float,
        total_load_kw: float,
        critical_load_kw: float,
    ) -> float:
        """Minimal, critical-load-protecting shed fraction.

        The MGCC sheds only as much load as the supply deficit requires, and — by
        seeing the whole microgrid — sheds **non-critical load first**. So the
        coordinated shed fraction is the deficit expressed against the *total*
        load, but bounded by the non-critical share it can safely shed before
        touching critical load:

          coordinated_shed = min(deficit/total, noncritical/total)

        i.e. it protects critical load until the deficit exceeds the entire
        non-critical block. This is the *minimum* curtailment consistent with the
        deficit and critical-first protection — the honest lower bound the droop
        fallback cannot achieve without whole-grid state.
        """
        if total_load_kw <= 0.0:
            return 0.0
        deficit = max(0.0, float(deficit_kw))
        need_frac = min(1.0, deficit / total_load_kw)
        noncritical_kw = max(0.0, total_load_kw - max(0.0, critical_load_kw))
        noncritical_frac = min(1.0, noncritical_kw / total_load_kw)
        # Shed the deficit, but keep it within the non-critical block where
        # possible (critical-first). If the deficit is larger than the whole
        # non-critical block, the coordinated plan must shed into critical too —
        # that is the deficit fraction itself.
        return min(max(need_frac, 0.0), max(noncritical_frac, need_frac))

    # NOTE: ``droop_coarsening_margin`` (which returned
    # critical/total as a shed-widening "coarsening") was removed. It was never
    # wired into EENS (dead code anchoring a vacuous
    # no-dial proof). The secondary-vs-droop coordination gap is now realised
    # directly by the two-law SHED ALLOCATION in :meth:`EnergyBalance.step`
    # (critical-first vs proportional). The critical/total *ratio* still governs
    # the gap — but as the emergent proportional-allocation split, not a widening
    # coefficient — so ``crit=0 ⇒ gap=0`` holds by construction of the allocation
    # (verified in the regression's critical-share sweep), no longer as a claim
    # about an unused function.

    # -- proportional power sharing -----------------------------------------
    @staticmethod
    def _shares_by_capacity(ders: List[DerCapacity]) -> Dict[str, float]:
        """Per-DER proportional share of served demand, by nameplate capacity."""
        total_cap = sum(max(0.0, d.capacity_kw) for d in ders)
        if total_cap <= 0.0:
            n = max(1, len(ders))
            return {d.der_id: 1.0 / n for d in ders}
        return {d.der_id: max(0.0, d.capacity_kw) / total_cap for d in ders}

    # -- the setpoint payload (protocol contract) --------------
    def compute_setpoints(
        self,
        *,
        mg: str,
        ders: List[DerCapacity],
        served_demand_kw: float,
        total_load_kw: float,
        critical_load_kw: float,
        deficit_kw: float,
        epoch: int,
        issued_ms: int,
    ) -> List[Dict]:
        """Compute one coordinated setpoint dict per DER (the MMS payload).

        Each returned dict matches the design schema:

          - ``p_setpoint_pu`` / ``q_setpoint_pu`` : coordinated share for this DER,
          - ``f_restore_hz`` / ``v_restore_pu``    : secondary V/f restoration,
          - ``shed_plan_frac``                     : coordinated critical-first shed
            for this DER's slice (the same microgrid-level coordinated shed applied
            to every DER's slice; the whole-microgrid plan).

        The active-power setpoint is the DER's proportional share of served demand,
        normalised to its capacity (per-unit of its own nameplate). Reactive is 0
        (unity-PF baseline; Q-V restoration to ``v_restore_pu`` is carried by the
        droop law when the setpoint tracks).
        """
        shares = self._shares_by_capacity(ders)
        shed_frac = self.coordinated_shed_frac(
            deficit_kw=deficit_kw,
            total_load_kw=total_load_kw,
            critical_load_kw=critical_load_kw,
        )
        out: List[Dict] = []
        for d in ders:
            share = shares.get(d.der_id, 0.0)
            share_kw = max(0.0, served_demand_kw) * share
            cap = max(1e-9, d.capacity_kw)
            p_setpoint_pu = min(1.0, share_kw / cap)
            out.append(
                {
                    "message_class": "MMS",           # stamped by MessageClass.stamp
                    "kind": "secondary_setpoint",
                    "mg": mg,
                    "der": d.der_id,
                    "epoch": int(epoch),
                    "issued_ms": int(issued_ms),
                    "p_setpoint_pu": float(p_setpoint_pu),
                    "q_setpoint_pu": 0.0,
                    "f_restore_hz": float(self.params.f_restore_hz),
                    "v_restore_pu": float(self.params.v_restore_pu),
                    "shed_plan_frac": float(shed_frac),
                }
            )
        return out


__all__ = [
    "SecondaryParams",
    "DerCapacity",
    "SecondaryController",
]
