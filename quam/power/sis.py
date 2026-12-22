"""Safety-Instrumented-System (SIS) layer + QMA-authenticated programming (Task 1, T1e).

A **new safety layer** for QuAM: a last-line protective controller distinct from normal
control and from the automatic UFLS/IEEE-1547 model. Every prior QuAM attack targets
*control* or *estimation*; TRITON/TRISIS (2017, CISA MAR-17-352-01) targeted the **safety
system** itself — the Triconex SIS — over the TriStation protocol (UDP 1502), to disable
the last line of defence before equipment damage. This module adds that safety layer so
the TRITON attack (``quam.threats.triton``) has something to disable.

The generalized SIS (opt-in ``params["sis"]``) trips on:

* **Frequency / ROCOF** (this file — built first): when the transient frequency falls
  below a HARD safety threshold (``freq_trip_hz``, set past the IEEE-1547 ride-through the
  normal model already covers) or |ROCOF| exceeds ``rocof_trip_hz_s``, the SIS **trips**
  and sheds an emergency load block (``SIS_SHED_KW``) that the power provider subtracts —
  raising ΔP so the island recovers *before* the UF2 must-trip collapse. Latched once
  tripped. It reads the published ``FREQ_STATS`` (one-tick lag) and never the ground truth.
* **Over-current / over-voltage** (added in the T1e follow-on, solver path).

**Defence — the REAL QMA primitive**: the SIS authenticates every
(re)programming command with ``qma_math``'s Wegman-Carter ITS-MAC (``wc_mac_verify``) keyed
by a QKD-derived shared secret. With ``qma_auth`` on, TRITON's **unauthenticated** forged
reprogram fails the MAC and is rejected, so the safety trip stays enabled and the island is
arrested. With ``qma_auth`` off (modelling TriStation's real lack of authentication) the
forged reprogram is accepted and the SIS is disabled -> the disturbance proceeds to collapse.

**Additive / byte-identical.** Absent ``params["sis"]`` nothing is published (``SIS_SHED_KW``
absent -> the power read is -0). No ground-truth peeking: the SIS decides on freq/ROCOF and
verifies a MAC; it never reads ``is_attack``/``attack_label`` (AST-checked).

--------------------------------------------------------------------------------
Cited vs project-own: the ATTACK SURFACE (a safety-instrumented system; TRITON disabling it)
and the QMA authentication are cited. The trip THRESHOLDS (``freq_trip_hz`` 57.5 Hz — above
the 56.5 Hz UF2 must-trip so the SIS acts first; ``rocof_trip_hz_s``) and the emergency
shed MAGNITUDE are PROJECT-OWN modelled inputs, flagged like the UFLS constants.
"""
from __future__ import annotations

import random
from typing import Any, Dict, Optional

from quam.core import Provider, WorldState
from quam.core.loop_keys import (
    ACCEPTED_CONTROL_INTENT, FREQ_STATS, SIS_REPROGRAM, SIS_SHED_KW, SIS_STATS,
)
from quam.core.rng import derive_rng
from quam.quantum.primitives.qma_math import (
    QMA_N_BITS,
    default_poly,
    wc_mac_verify,
)


# PROJECT-OWN modelled thresholds (see module docstring):
# The SIS trips at a last-line band BELOW the final staged-UFLS stage (58.7 Hz) but ABOVE
# the 56.5 Hz IEEE-1547 UF2 must-trip -- so it acts, with margin for its reaction lag, when
# staged UFLS was insufficient, arresting the island before the UF2 collapse.
_SIS_FREQ_TRIP_HZ: float = 58.5
_SIS_ROCOF_TRIP_HZ_S: float = 2.5    # hard ROCOF safety limit (past Cat-II 2.0 ride-through)
_SIS_SHED_FRAC: float = 0.8          # emergency load fraction shed on a trip (drastic, last-line)


def serialize_reprogram(op: str, target: str = "sis") -> bytes:
    """Canonical byte encoding of a SIS (re)programming command (tag input).

    Both the programmer (or attacker) and the SIS verifier must hash byte-identical
    inputs, so the encoding is fixed here and imported by both sides.
    """
    return f"{target}|{op}".encode("utf-8")


class SafetyInstrumentedSystemProvider(Provider):
    """Last-line SIS trip (freq/ROCOF) with QMA-authenticated programming (opt-in, inert by default)."""

    name = "sis"

    def __init__(self) -> None:
        self.active = False
        self.enabled = True              # safety trip armed by default
        self.qma_auth = False            # defence: require a QMA-authenticated reprogram
        self.freq_trip_hz = _SIS_FREQ_TRIP_HZ
        self.rocof_trip_hz_s = _SIS_ROCOF_TRIP_HZ_S
        self.shed_kw = 0.0
        self._tripped = False            # latched once the FREQ/ROCOF safety limit is breached
        # Over-current / over-voltage trip (solver path) — the second protective function.
        self.overcurrent_trip_kw = 0.0   # 0 -> disabled; else a monitored line's |flow| limit
        self.overvoltage_trip_pu = 0.0   # 0 -> disabled; else |vm_pu - 1| hard band
        self.oc_shed_frac = 0.5          # emergency forced-shed fraction on an over-current trip
        self.n_mg = 3
        self._oc_tripped = False         # latched once an over-current/voltage limit is breached
        self.n_bits = QMA_N_BITS
        self._key_x: Optional[bytes] = None
        self._poly: Optional[int] = None
        self._otp: Optional[bytes] = None
        self.stats: Dict[str, Any] = {
            "sis_ticks": 0, "tripped": False, "enabled": True,
            "reprogram_accepted": 0, "reprogram_rejected": 0, "shed_ticks": 0,
        }

    # ------------------------------------------------------------------ #
    def setup(self, scenario, rng: random.Random) -> None:
        p: Dict[str, Any] = dict(getattr(scenario, "params", {}) or {})
        cfg_raw = p.get("sis", None)
        # Presence-based gate: an empty dict {} is falsy but a PRESENT opt-in, so gate on
        # `is not None` (the AuthorityModelProvider precedent), else `sis: {}` would be inert.
        self.active = cfg_raw is not None and (not isinstance(cfg_raw, dict) or cfg_raw.get("enabled_provider", True))
        if not self.active:
            return
        cfg = cfg_raw if isinstance(cfg_raw, dict) else {}
        self.enabled = bool(cfg.get("enabled", True))
        self.qma_auth = bool(cfg.get("qma_auth", False))
        self.freq_trip_hz = float(cfg.get("freq_trip_hz", _SIS_FREQ_TRIP_HZ))
        self.rocof_trip_hz_s = float(cfg.get("rocof_trip_hz_s", _SIS_ROCOF_TRIP_HZ_S))
        self.overcurrent_trip_kw = float(cfg.get("overcurrent_trip_kw", 0.0))
        self.overvoltage_trip_pu = float(cfg.get("overvoltage_trip_pu", 0.0))
        self.oc_shed_frac = float(cfg.get("oc_shed_frac", 0.5))
        self.n_mg = int(getattr(scenario, "n_microgrids", 3) or 3)
        self._tripped = False
        self._oc_tripped = False

        # Emergency shed block: explicit shed_kw, else shed_frac × a nominal load reference.
        n_mg = int(getattr(scenario, "n_microgrids", 3) or 3)
        base = float(p.get("base_load_kw", 120.0))
        flex = float(p.get("ai_load_kw", p.get("flexible_load_kw", 60.0)))
        nominal_load_kw = max(1.0, (base + flex) * n_mg)
        if cfg.get("shed_kw") is not None:
            self.shed_kw = float(cfg["shed_kw"])
        else:
            self.shed_kw = float(cfg.get("shed_frac", _SIS_SHED_FRAC)) * nominal_load_kw

        # QKD-derived shared key for reprogram authentication (the REAL QMA MAC key,
        # same derivation as QMAProvider: both legitimate ends hold identical bytes).
        krng = derive_rng(int(getattr(scenario, "seed", 0)), "sis_qma")
        n_bytes = self.n_bits // 8
        self._poly = default_poly(krng, self.n_bits)
        self._key_x = bytes(krng.getrandbits(8) for _ in range(n_bytes))
        self._otp = bytes(krng.getrandbits(8) for _ in range(n_bytes))
        self.stats.update({"enabled": self.enabled, "qma_auth": self.qma_auth,
                           "freq_trip_hz": self.freq_trip_hz, "shed_kw": round(self.shed_kw, 3)})

    # ------------------------------------------------------------------ #
    def step(self, world: WorldState) -> None:
        if not self.active:
            return
        self.stats["sis_ticks"] = int(self.stats.get("sis_ticks", 0)) + 1

        # 1. Process a pending (re)programming command (from TRITON or a legit operator).
        self._process_reprogram(world)

        # 2. Read the published transient frequency/ROCOF (one-tick lag) + decide the trip.
        fs = world.extra.get(FREQ_STATS, None)
        if isinstance(fs, dict) and self.enabled and not self._tripped:
            # A collapsed island remains unsafe, regardless of the last numeric sample.
            if fs.get("collapsed") or fs.get("island_collapsed"):
                self._tripped = True
            f = fs.get("freq_final_hz")
            rocof = abs(float(fs.get("freq_rocof_05s_hz_s", 0.0) or 0.0))
            if (f is not None and float(f) < self.freq_trip_hz) or rocof > self.rocof_trip_hz_s:
                self._tripped = True

        # 3. If the SIS is enabled and tripped, shed the emergency block (the power
        # provider subtracts SIS_SHED_KW -> freq recovers). Otherwise no shed.
        if self.enabled and self._tripped and self.shed_kw > 0.0:
            world.extra[SIS_SHED_KW] = float(self.shed_kw)
            self.stats["shed_ticks"] = int(self.stats.get("shed_ticks", 0)) + 1
        else:
            world.extra.pop(SIS_SHED_KW, None)

        # 4. The SECOND protective function (solver path): over-current / over-voltage.
        self._step_overcurrent(world)

        self.stats["tripped"] = bool(self._tripped)
        self.stats["oc_tripped"] = bool(self._oc_tripped)
        self.stats["enabled"] = bool(self.enabled)
        world.extra[SIS_STATS] = dict(self.stats)

    # ------------------------------------------------------------------ #
    def _step_overcurrent(self, world: WorldState) -> None:
        """Over-current / over-voltage trip on the solver path.

        Reads the solver's PUBLISHED true grid state (``world.grid.line_flow_kw`` /
        ``bus_voltage_pu``, one-tick lag -- the real solved flow, so unlike the estimator-
        based security binding it cannot be fooled by FDI) and trips beyond a HARD equipment
        limit. It arrests by merging an emergency forced-shed into ``ACCEPTED_CONTROL_INTENT``
        -- the PUBLIC seam the power provider already honours (no solver modification) -- so
        demand falls and the overloaded line drops below its limit. Latched. Byte-identical
        when disabled/untripped (it touches ACCEPTED_CONTROL_INTENT only on a trip).
        """
        if self.overcurrent_trip_kw <= 0.0 and self.overvoltage_trip_pu <= 0.0:
            return
        grid = getattr(world, "grid", None)
        if self.enabled and not self._oc_tripped and grid is not None:
            flows = getattr(grid, "line_flow_kw", None) or {}
            volts = getattr(grid, "bus_voltage_pu", None) or {}
            oc = self.overcurrent_trip_kw > 0.0 and any(
                abs(float(f)) > self.overcurrent_trip_kw for f in flows.values())
            ov = self.overvoltage_trip_pu > 0.0 and any(
                abs(float(v) - 1.0) > self.overvoltage_trip_pu for v in volts.values())
            if oc or ov:
                self._oc_tripped = True
                self.stats["oc_trip_reason"] = "overcurrent" if oc else "overvoltage"

        if self.enabled and self._oc_tripped and self.oc_shed_frac > 0.0:
            # Emergency system-wide forced-shed (merged, not clobbered) -> the solver sheds
            # each microgrid's load -> line flows fall below the hard limit.
            aci = world.extra.setdefault(ACCEPTED_CONTROL_INTENT, {})
            for i in range(self.n_mg):
                ni = aci.setdefault(f"mg{i}", {})
                ni["forced_shed_frac"] = max(float(ni.get("forced_shed_frac", 0.0) or 0.0),
                                             self.oc_shed_frac)
            self.stats["oc_shed_ticks"] = int(self.stats.get("oc_shed_ticks", 0)) + 1

    # ------------------------------------------------------------------ #
    def _process_reprogram(self, world: WorldState) -> None:
        """Apply a SIS_REPROGRAM command, gated by the QMA MAC when qma_auth is on."""
        cmd = world.extra.get(SIS_REPROGRAM, None)
        if not isinstance(cmd, dict):
            return
        op = str(cmd.get("op", ""))
        if op not in ("disable", "enable"):
            return
        if self.qma_auth:
            # Verify the Wegman-Carter ITS-MAC over the reprogram command with the SIS's
            # QKD-derived key. An unauthenticated / wrongly-keyed forgery fails.
            msg = serialize_reprogram(op, str(cmd.get("target", "sis")))
            tag = cmd.get("tag", None)
            ok = (isinstance(tag, (bytes, bytearray)) and self._key_x is not None
                  and wc_mac_verify(msg, bytes(tag), self._key_x, self._poly, self._otp, self.n_bits))
            if not ok:
                self.stats["reprogram_rejected"] = int(self.stats.get("reprogram_rejected", 0)) + 1
                return
        # Accepted (authenticated, or auth disabled -> the TriStation no-auth vulnerability).
        self.enabled = (op == "enable")
        self.stats["reprogram_accepted"] = int(self.stats.get("reprogram_accepted", 0)) + 1


__all__ = ["SafetyInstrumentedSystemProvider", "serialize_reprogram"]
