"""Primary control (droop): the autonomous, parameter-free-of-the-network fallback.

Primary (droop) control for the DERs.

When a coordinated secondary setpoint misses its deadline (congestion), a DER
holds its last value and runs on **primary droop only** this interval. This
module is the per-DER *dispatch* law for that regime: given the microgrid's
frequency/voltage deviation, how much real/reactive power each DER contributes
**without any coordinating message**.

It is a **pure library** (no ``WorldState`` dependency, RNG-free, unit-testable),
consumed by the power provider via :mod:`.control_gate`. The aggregate swing/droop
in :mod:`.dynamics` stays as the *frequency* physics; this ``DroopController``
supplies the *dispatch* (how much each DER serves) in the droop-only regime. Both
share the ``droop_pct = 5%`` constant so the frequency law and the dispatch law
are the **same droop**.

Constants-honesty rule: every constant here is a physical value
cited to a standard/paper, **never fit to move an EENS number**. There is no
EENS-magnitude coefficient in this file — the coupling magnitude is emergent
(miss-rate × secondary-vs-droop gap), not a dial.

Standard grid-forming droop laws (cite Rocabert 2012 §III; Guerrero 2011
hierarchical control; IEEE 1547):

  * **Active-power / frequency (P-f) droop** — a grid-forming DER's active-power
    output at a measured frequency deviation is ``P = P* - (1/R_p)·(Δf/f0)``,
    equivalently ``f = f0 - m_p·(P - P*)``.
  * **Reactive-power / voltage (Q-V) droop** — ``Q = Q* - (1/R_q)·(ΔV/V0)``,
    equivalently ``V = V0 - m_q·(Q - Q*)``.
  * **Grid-forming vs grid-following** — dispatchable **SMR/BESS = grid-forming**
    (set droop, form the island V/f); **PV/Wind = grid-following** (MPPT current
    sources that track the formed grid, no P-f droop authority unless curtailing).
    Only grid-forming DERs get droop authority; grid-following DERs contribute
    their available power and follow (Rocabert §III).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Optional


# ---------------------------------------------------------------------------
# der_kind -> grid-forming / grid-following convention
# ---------------------------------------------------------------------------
# Rocabert 2012 §III: dispatchable synchronous / storage inverters FORM the grid
# (droop authority); intermittent MPPT sources FOLLOW it. The DER_CTRL node carries
# params["der_kind"] in {"pv","wind","smr","bess"}.
_GRID_FORMING_KINDS = frozenset({"smr", "bess"})
_GRID_FOLLOWING_KINDS = frozenset({"pv", "wind"})


def is_grid_forming(der_kind: Optional[str]) -> bool:
    """True iff ``der_kind`` forms the grid (has P-f/Q-V droop authority).

    SMR/BESS are grid-forming; PV/Wind are grid-following (Rocabert 2012 §III).
    Unknown kinds default to **grid-following** (conservative: no droop authority
    handed to a DER we can't classify).
    """
    if der_kind is None:
        return False
    return str(der_kind).strip().lower() in _GRID_FORMING_KINDS


@dataclass(frozen=True)
class DroopParams:
    """Literature-standard primary-droop constants.

    Every value is a physical input cited to a standard/paper — **none is fit to
    an EENS target** (constants-honesty rule). The default ranges
    are the values a reviewer checks against the papers.
    """

    # -- P-f droop -----------------------------------------------------------
    # 5% (0.05 pu). IEEE 1547 / UCTE / Rocabert 2012 §III.B — 3-5% is the standard
    # primary droop. Reuses the droop_pct=5.0 already in dynamics.py so the
    # frequency law and this dispatch law are the SAME droop.
    droop_pf_pct: float = 5.0

    # -- Q-V droop -----------------------------------------------------------
    # 3% (0.03 pu). Guerrero 2011 / Rocabert 2012 — Q-V droop 2-5%, typically
    # tighter than P-f.
    droop_qv_pct: float = 3.0

    # -- Frequency governor dead-band ---------------------------------------
    # ±0.02 Hz. NERC BAL-001 / ENTSO-E — governor dead-band before primary
    # response engages.
    freq_deadband_hz: float = 0.02

    # -- Nominal set-points --------------------------------------------------
    f_nominal_hz: float = 60.0   # nominal system frequency
    v_nominal_pu: float = 1.00   # nominal voltage set-point V0

    def __post_init__(self) -> None:
        # Guard against a non-physical (zero/negative) droop that would divide by
        # zero in the law. These are validity clamps, NOT tuning knobs.
        if self.droop_pf_pct <= 0.0:
            raise ValueError("droop_pf_pct must be > 0 (per-unit droop)")
        if self.droop_qv_pct <= 0.0:
            raise ValueError("droop_qv_pct must be > 0 (per-unit droop)")

    # Convenience per-unit droop slopes R = pct/100.
    @property
    def r_pf(self) -> float:
        """P-f per-unit droop ``R_p`` (e.g. 0.05 for 5%)."""
        return self.droop_pf_pct / 100.0

    @property
    def r_qv(self) -> float:
        """Q-V per-unit droop ``R_q`` (e.g. 0.03 for 3%)."""
        return self.droop_qv_pct / 100.0


class DroopController:
    """Per-DER primary droop laws (P-f / Q-V), pure and RNG-free.

    Stateless with respect to the world; holds only its (cited) ``DroopParams``.
    The controller computes, for one DER at a measured frequency/voltage
    deviation, the autonomous active/reactive power it delivers about its base
    dispatch point ``P*`` / ``Q*`` — the "run on droop only" response the
    fallback switches to.
    """

    def __init__(self, params: Optional[DroopParams] = None) -> None:
        self.params = params or DroopParams()

    # -- deadband helper -----------------------------------------------------
    def _deadband(self, delta_hz: float) -> float:
        """Governor dead-band: no primary response for |Δf| ≤ deadband.

        Returns the *effective* frequency deviation after subtracting the
        dead-band (magnitude reduced by the dead-band, sign preserved), so a tiny
        wander does not command droop action (NERC BAL-001 / ENTSO-E).
        """
        db = self.params.freq_deadband_hz
        if abs(delta_hz) <= db:
            return 0.0
        return delta_hz - db if delta_hz > 0.0 else delta_hz + db

    # -- P-f droop -----------------------------------------------------------
    def p_from_frequency(
        self,
        *,
        frequency_hz: float,
        p_star_pu: float,
        der_kind: Optional[str] = None,
        p_available_pu: float = 1.0,
    ) -> float:
        """Active-power output (pu) for a grid-forming DER under P-f droop.

        ``P = P* - (1/R_p)·(Δf/f0)`` with ``Δf = f - f0`` past the dead-band
        (Rocabert 2012 §III.B). Under-frequency (Δf<0 ⇒ deficit) raises P toward
        the DER's available headroom; over-frequency backs it off. Clamped to
        ``[0, p_available_pu]`` — a DER cannot source beyond its available power
        or sink real power here.

        Grid-following DERs (PV/Wind) have **no P-f droop authority** (MPPT
        current sources): they return their available power ``p_available_pu``
        unchanged. ``der_kind=None`` ⇒ treated as grid-forming iff
        the caller does not distinguish (the power provider passes the kind).
        """
        # Grid-following: no droop authority — contribute available power, follow.
        if der_kind is not None and not is_grid_forming(der_kind):
            return max(0.0, float(p_available_pu))

        f0 = self.params.f_nominal_hz
        delta_f = self._deadband(float(frequency_hz) - f0)
        # P = P* - (1/R_p)·(Δf/f0); Δf/f0 is per-unit frequency error.
        p = float(p_star_pu) - (1.0 / self.params.r_pf) * (delta_f / f0)
        return max(0.0, min(float(p_available_pu), p))

    # -- Q-V droop -----------------------------------------------------------
    def q_from_voltage(
        self,
        *,
        voltage_pu: float,
        q_star_pu: float,
        der_kind: Optional[str] = None,
        q_limit_pu: float = 1.0,
    ) -> float:
        """Reactive-power output (pu) for a grid-forming DER under Q-V droop.

        ``Q = Q* - (1/R_q)·(ΔV/V0)`` with ``ΔV = V - V0`` (Guerrero 2011). Under-
        voltage (ΔV<0) raises Q (VAR support); over-voltage absorbs VARs. Clamped
        to ``[-q_limit_pu, +q_limit_pu]`` (a DER can source or sink reactive
        power within its inverter rating).

        Grid-following DERs return their ``q_star_pu`` (typically 0 at unity PF),
        no Q-V droop authority.
        """
        if der_kind is not None and not is_grid_forming(der_kind):
            return max(-float(q_limit_pu), min(float(q_limit_pu), float(q_star_pu)))

        v0 = self.params.v_nominal_pu
        delta_v = float(voltage_pu) - v0
        q = float(q_star_pu) - (1.0 / self.params.r_qv) * (delta_v / v0)
        return max(-float(q_limit_pu), min(float(q_limit_pu), q))

    # NOTE: the earlier ``dispatch_shed_frac`` — which widened the
    # coordinated shed by a "coarsening margin" — was removed. It was never wired
    # into EENS (dead code that anchored a vacuous
    # no-dial proof). The secondary-vs-droop coordination gap is now realised
    # directly in :meth:`EnergyBalance.step` via the two-law SHED ALLOCATION
    # (critical-first vs proportional), gated by :class:`ControlGate` — no shed
    # widening, no magnitude coefficient (see energy.py ``shed_allocation``).


__all__ = [
    "DroopParams",
    "DroopController",
    "is_grid_forming",
]
