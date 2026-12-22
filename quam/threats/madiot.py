"""MadIoT — Manipulation of demand via IoT (a load-altering attack on FREQUENCY).

Threat model: Soltan, Mittal, Poor, "BlackIoT: IoT Botnet of High Wattage Devices Can
Disrupt the Power Grid," USENIX Security 2018. An adversary who controls a botnet of
high-wattage IoT loads (ACs, heaters, EV chargers) switches them en-masse to create a
sudden demand SURGE (or an on/off oscillation) that destabilizes grid frequency — the
five MadIoT variants in the paper cause local outages up to large-scale blackouts.

**What this provider does (opt-in, `params["madiot"]`):** during its attack window it
writes an attacker-induced demand surge (kW) to ``world.extra[MADIOT_SURGE_KW]``. On the
dynamics path (``params["dynamics"]``) the power provider adds this surge to the
frequency model's load, so the surge drives a REAL ROCOF / nadir / UFLS transient — the
attack physically bites, instead of being a steady-state footnote.

**The honest breadth (state it loudly):** the QUANTUM COMMUNICATION defenses
(QDS/QMA/QSTT/…) do **NOT** stop MadIoT. It is a *physical demand* attack via compromised
IoT devices — there is no forged control message to reject. Mitigation is PHYSICAL:
under-frequency load shedding (UFLS) + system inertia (both modeled in
``TransientDynamics``). MadIoT is exactly the class of attack the quantum-comms layer does
not address, bounded instead by the physical layer — a deliberately honest counter-point
to the message-integrity primitives.

**Additive / byte-identical.** Absent ``params["madiot"]`` nothing is written and the
power provider's guarded read adds +0 → every existing scenario is byte-for-byte
unchanged. Frequency only moves on an ISLANDED microgrid (grid-tied → the infinite bus
holds frequency); this is physically correct — a grid-connected microgrid rides the surge
on the bulk grid, an islanded one is vulnerable (pair MadIoT with an ``island`` disturbance
or a scenario that islands).

**No ground-truth peeking:** the provider authors its own physical surge; it reads only
``world.clock`` + its own config, never any ``is_attack``/``attack_label`` (AST-checked).

--------------------------------------------------------------------------------
Cited vs project-own:
* The ATTACK CONCEPT (demand manipulation via an IoT botnet → frequency instability) is
  CITED to Soltan et al. 2018.
* The surge MAGNITUDES here are PROJECT-OWN scenario inputs (``surge_frac``/``surge_kw``),
  chosen to produce frequency excursions within the cited ROCOF/UFLS bounds
   — the paper's exact per-grid % is grid-model-specific
  and not reproduced as a hard constant.
"""
from __future__ import annotations

import random
from typing import Any, Dict, Optional

from quam.core import Provider, WorldState
from quam.core.loop_keys import MADIOT_SURGE_KW, MADIOT_STATS


class MadIoTThreatProvider(Provider):
    """IoT-botnet demand-manipulation attack (opt-in, inert by default)."""

    name = "madiot_threat"

    def __init__(self) -> None:
        self.active = False
        self.mode = "step"            # "step" (sustained surge) | "oscillate" (botnet toggling)
        self.surge_kw = 0.0
        self.start_s = 0.0
        self.end_s = 1e18
        self.period_s = 20.0          # oscillate: full on/off cycle (on for the first half)
        self.stats: Dict[str, Any] = {"madiot_ticks": 0, "madiot_on_ticks": 0}

    # ------------------------------------------------------------------ #
    def setup(self, scenario, rng: random.Random) -> None:
        p: Dict[str, Any] = dict(getattr(scenario, "params", {}) or {})
        cfg_raw = p.get("madiot", None)
        self.active = bool(cfg_raw) and (not isinstance(cfg_raw, dict) or cfg_raw.get("enabled", True))
        if not self.active:
            return
        cfg = cfg_raw if isinstance(cfg_raw, dict) else {}
        self.mode = str(cfg.get("mode", "step")).lower()
        self.start_s = float(cfg.get("start_s", p.get("attack_start_s", 0.0)))
        self.end_s = float(cfg.get("end_s", p.get("attack_end_s", 1e18)))
        self.period_s = max(1.0, float(cfg.get("period_s", 20.0)))

        # Surge magnitude: explicit surge_kw, else surge_frac × a nominal-load reference
        # (base+flexible load summed over the microgrids). PROJECT-OWN magnitudes.
        n_mg = int(getattr(scenario, "n_microgrids", 3) or 3)
        base = float(p.get("base_load_kw", 120.0))
        flex = float(p.get("ai_load_kw", p.get("flexible_load_kw", 60.0)))
        nominal_kw = max(1.0, (base + flex) * n_mg)
        if cfg.get("surge_kw") is not None:
            self.surge_kw = float(cfg["surge_kw"])
        else:
            self.surge_kw = float(cfg.get("surge_frac", 0.3)) * nominal_kw
        self.stats.update({"mode": self.mode, "surge_kw": round(self.surge_kw, 3),
                           "nominal_ref_kw": round(nominal_kw, 3)})

    # ------------------------------------------------------------------ #
    def step(self, world: WorldState) -> None:
        if not self.active:
            return
        t_s = float(world.clock.t_s)
        self.stats["madiot_ticks"] = int(self.stats.get("madiot_ticks", 0)) + 1

        if not (self.start_s <= t_s <= self.end_s):
            world.extra.pop(MADIOT_SURGE_KW, None)
            world.extra[MADIOT_STATS] = dict(self.stats)
            return

        if self.mode == "oscillate":
            # Botnet toggling: loads ON for the first half of each period, OFF the second
            # half — a repeated demand shock that keeps exciting the swing dynamics.
            phase = (t_s - self.start_s) % self.period_s
            surge = self.surge_kw if phase < 0.5 * self.period_s else 0.0
        else:
            surge = self.surge_kw  # sustained demand step

        if surge > 0.0:
            world.extra[MADIOT_SURGE_KW] = float(surge)
            self.stats["madiot_on_ticks"] = int(self.stats.get("madiot_on_ticks", 0)) + 1
        else:
            world.extra.pop(MADIOT_SURGE_KW, None)
        self.stats["last_surge_kw"] = round(float(surge), 3)
        world.extra[MADIOT_STATS] = dict(self.stats)
        world.extra.setdefault("threat_stats", {})["madiot"] = dict(self.stats)


__all__ = ["MadIoTThreatProvider"]
