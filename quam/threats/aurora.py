"""Aurora — malicious breaker open/close on a generator (an equipment-damaging attack).

The Aurora vulnerability (demonstrated by Idaho National Laboratory in 2007, where a
diesel generator was physically destroyed): an attacker with access to protective-relay
/ breaker controls rapidly OPENS and RECLOSES a generator's breaker out of synchronism,
so the machine is repeatedly connected to the grid out of phase — producing violent
torque transients that damage the machine and shock system frequency.

**What this provider does (opt-in, ``params["aurora"]``):** during its attack window it
writes a per-tick GENERATION LOSS (kW) to ``world.extra[AURORA_GEN_LOSS_KW]`` — the
generation that drops out while the breaker is open. On the dynamics path
(``params["dynamics"]``) the power provider SUBTRACTS this from the frequency model's
generation, so the breaker attack drives a real ΔP shock: on an islanded microgrid a
severe Aurora event can push frequency past the IEEE-1547 UF2 must-trip (56.5 Hz / 0.16 s)
and COLLAPSE the island. In ``reclose`` mode the breaker toggles open/closed rapidly (the
out-of-synchronism reclosing signature).

**Distinct from MadIoT:** MadIoT manipulates *demand* (IoT botnet) and depresses frequency;
Aurora attacks the *generation/breaker* side and its headline is *collapse* / equipment
damage. Both are physical attacks the quantum COMMS defenses do not stop — the mitigation
is protective-relay coordination (synchronism-check / anti-reclose) + inertia, in the
physical layer.

**Additive / byte-identical.** Absent ``params["aurora"]`` nothing is written and the
power provider's guarded read subtracts −0 → byte-identical. Frequency responds only on an
ISLANDED microgrid (grid-tied → the infinite bus holds frequency), which is physically
correct. **No ground-truth peeking:** authors its own physical event; never reads
``is_attack``/``attack_label`` (AST-checked).

--------------------------------------------------------------------------------
Cited vs project-own: the ATTACK CONCEPT (malicious breaker reclosing → torque/frequency
shock → equipment damage) is CITED to the INL 2007 Aurora demonstration. The generation-
loss MAGNITUDES are PROJECT-OWN scenario inputs, chosen to produce excursions within the
cited ROCOF/UF2 bounds.
"""
from __future__ import annotations

import random
from typing import Any, Dict

from quam.core import Provider, WorldState
from quam.core.loop_keys import AURORA_GEN_LOSS_KW, AURORA_STATS
from quam.threats import wire


# A3 (wire): the generator breaker's IEC-104 IOA for the malicious open/reclose
# single command (a fixed, readable IOA distinct from Industroyer's breaker).
_WIRE_BREAKER_IOA: int = 0x2001


class AuroraThreatProvider(Provider):
    """Malicious breaker open/close on a generator (opt-in, inert by default)."""

    name = "aurora_threat"

    def __init__(self) -> None:
        self.active = False
        self.mode = "open"            # "open" (breaker held open) | "reclose" (rapid toggling)
        self.gen_loss_kw = 0.0
        self.start_s = 0.0
        self.end_s = 1e18
        self.reclose_period_s = 6.0   # reclose: full open/close cycle (open for the first half)
        self._wire = False            # A3: emit byte-accurate frames for capture?
        self._wire_prev_open = False  # A3: breaker state edge-detector for command timing
        self._wire_controller = "mgcc.mg0"   # A3: modeled origin of the breaker command
        self._wire_relay = "ied.mg0.0"       # A3: the generator's protective relay (IEC-104 RTU)
        self.stats: Dict[str, Any] = {"aurora_ticks": 0, "breaker_open_ticks": 0}

    # ------------------------------------------------------------------ #
    def setup(self, scenario, rng: random.Random) -> None:
        p: Dict[str, Any] = dict(getattr(scenario, "params", {}) or {})
        cfg_raw = p.get("aurora", None)
        self.active = bool(cfg_raw) and (not isinstance(cfg_raw, dict) or cfg_raw.get("enabled", True))
        if not self.active:
            return
        cfg = cfg_raw if isinstance(cfg_raw, dict) else {}
        self.mode = str(cfg.get("mode", "open")).lower()
        self.start_s = float(cfg.get("start_s", p.get("attack_start_s", 0.0)))
        self.end_s = float(cfg.get("end_s", p.get("attack_end_s", 1e18)))
        self.reclose_period_s = max(1.0, float(cfg.get("reclose_period_s", 6.0)))
        self._wire = wire.capture_enabled(p)
        self._wire_prev_open = False
        self._wire_controller = str(cfg.get("controller", "mgcc.mg0"))
        self._wire_relay = str(cfg.get("relay", "ied.mg0.0"))

        # Generation lost when the breaker opens: explicit gen_loss_kw, else gen_loss_frac
        # × a nominal generation reference (base+flexible load ~ generation, over the MGs).
        n_mg = int(getattr(scenario, "n_microgrids", 3) or 3)
        base = float(p.get("base_load_kw", 120.0))
        flex = float(p.get("ai_load_kw", p.get("flexible_load_kw", 60.0)))
        nominal_gen_kw = max(1.0, (base + flex) * n_mg)
        if cfg.get("gen_loss_kw") is not None:
            self.gen_loss_kw = float(cfg["gen_loss_kw"])
        else:
            self.gen_loss_kw = float(cfg.get("gen_loss_frac", 0.5)) * nominal_gen_kw
        self.stats.update({"mode": self.mode, "gen_loss_kw": round(self.gen_loss_kw, 3),
                           "nominal_gen_ref_kw": round(nominal_gen_kw, 3)})

    # ------------------------------------------------------------------ #
    def step(self, world: WorldState) -> None:
        if not self.active:
            return
        t_s = float(world.clock.t_s)
        self.stats["aurora_ticks"] = int(self.stats.get("aurora_ticks", 0)) + 1

        if not (self.start_s <= t_s <= self.end_s):
            world.extra.pop(AURORA_GEN_LOSS_KW, None)
            self._wire_prev_open = False   # breaker not commanded open outside the window
            world.extra[AURORA_STATS] = dict(self.stats)
            return

        if self.mode == "reclose":
            # Rapid out-of-synchronism reclosing: breaker OPEN for the first half of each
            # cycle (generation lost), CLOSED the second half — a repeated torque/frequency
            # shock (the Aurora signature).
            phase = (t_s - self.start_s) % self.reclose_period_s
            loss = self.gen_loss_kw if phase < 0.5 * self.reclose_period_s else 0.0
        else:
            loss = self.gen_loss_kw  # breaker held open: sustained generation loss

        if loss > 0.0:
            world.extra[AURORA_GEN_LOSS_KW] = float(loss)
            self.stats["breaker_open_ticks"] = int(self.stats.get("breaker_open_ticks", 0)) + 1
        else:
            world.extra.pop(AURORA_GEN_LOSS_KW, None)
        self.stats["last_gen_loss_kw"] = round(float(loss), 3)

        # A3 wire form: the malicious breaker open/reclose as a direct IEC-104 single
        # command (C_SC_NA_1, OPERATE) recorded at each state EDGE (a real relay sends
        # one command to open, one to reclose -- not a per-tick stream). OPEN=SCS off
        # (on=False), reclose CLOSE=SCS on (on=True).
        now_open = loss > 0.0
        if self._wire and now_open != self._wire_prev_open:
            wire.record_iec104_command(
                world, t_s, self._wire_controller, self._wire_relay, _WIRE_BREAKER_IOA,
                on=(not now_open), select=False, confirm=True,
                label="aurora_breaker_open" if now_open else "aurora_breaker_reclose")
        self._wire_prev_open = now_open
        world.extra[AURORA_STATS] = dict(self.stats)
        world.extra.setdefault("threat_stats", {})["aurora"] = dict(self.stats)


__all__ = ["AuroraThreatProvider"]
