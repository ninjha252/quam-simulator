"""Control-authority model — makes the coordination scheme a REAL security property.

**The problem it fixes:** in the base model, ``coordination`` (centralized / decentralized
/ consensus) only sets the comms *topology*, so a compromised node's attack has the SAME
leverage in every scheme (empirically: EENS ~unchanged across coordinations). But the
control-AUTHORITY structure is exactly what should bound an attacker's reach:

* **Centralized** — one MGCC commands ALL DERs. Compromising the central authority lets the
  attacker command the whole grid (full cross-MG reach) — the classic *single point of
  compromise*.
* **Decentralized** — each microgrid controls only itself. A compromised node has NO
  authority over other microgrids, so a cross-MG forced-shed command does not take effect.
* **Consensus** — a cross-MG command requires a quorum to agree. A lone (or minority)
  forger is out-voted (the BFT / Q-BA premise, generalized): reach only if the attacker
  controls a quorum.

**What this provider does (opt-in, ``params["authority_model"]``):** it runs AFTER the
defense (which produces ``ACCEPTED_CONTROL_INTENT``) and BEFORE power, and scales each
node's accepted ``forced_shed_frac`` by the coordination's **authority reach** — bounding
how far the command actually propagates. So the SAME insider attack causes full harm under
centralized but ~0 under decentralized / consensus. The honest tradeoff (disclosed):
centralized coordination protects critical load better in normal operation (the sim's
existing ``eens_critical`` coordination benefit) but has the larger compromise blast
radius; decentralized/consensus contain the blast radius at the cost of coordination.

**Additive / byte-identical.** Absent ``params["authority_model"]`` this provider is inert.
Under ``centralized`` (reach 1.0) it changes nothing even when armed. **No ground-truth
peeking:** it enforces a STRUCTURAL control-plane rule (a cross-node command requires
authority under the scheme) applied to the forced-shed field itself — it never reads
``is_attack``/``attack_label`` (AST-checked). The "attacker's own node" (whose own-MG shed
is always reachable) is a scenario config, not a label read from message state.
"""
from __future__ import annotations

import random
from typing import Any, Dict, Optional

from quam.core import Provider, WorldState
from quam.core.loop_keys import ACCEPTED_CONTROL_INTENT, AUTHORITY_STATS

_FORCED_SHED_KEYS = ("forced_shed_frac", "shed_frac", "shed")


def authority_reach(coordination: str, colluding_share: float, quorum: float) -> float:
    """Fraction of a CROSS-node forced-shed command that lands, given the scheme.

    centralized -> 1.0 (a compromised central authority commands all — single point of
    compromise); decentralized -> 0.0 (no cross-MG authority); consensus -> 1.0 iff the
    attacker controls a quorum (``colluding_share >= quorum``), else 0.0 (out-voted).
    """
    c = str(coordination).lower()
    if c == "centralized":
        return 1.0
    if c == "decentralized":
        return 0.0
    # consensus (and any other coordinated-but-not-centralized scheme): quorum-gated.
    return 1.0 if float(colluding_share) >= float(quorum) else 0.0


class AuthorityModelProvider(Provider):
    """Bounds attacker reach by the control-authority structure (opt-in, inert by default)."""

    name = "authority_model"

    def __init__(self) -> None:
        self.active = False
        self.reach = 1.0
        self.attacker_node: Optional[str] = None
        self.stats: Dict[str, Any] = {"authority_ticks": 0, "scaled_nodes": 0}

    def setup(self, scenario, rng: random.Random) -> None:
        p: Dict[str, Any] = dict(getattr(scenario, "params", {}) or {})
        # Presence-based gate (an empty dict {} means "on, use defaults"): absent/None or
        # {"enabled": False} -> inert. (Empty-dict is falsy, so we key on presence.)
        cfg_raw = p.get("authority_model", None)
        self.active = cfg_raw is not None and (not isinstance(cfg_raw, dict) or cfg_raw.get("enabled", True))
        if not self.active:
            return
        cfg = cfg_raw if isinstance(cfg_raw, dict) else {}
        coordination = str(getattr(scenario, "coordination", "consensus"))
        n_mg = int(getattr(scenario, "n_microgrids", 3) or 3)
        # A single compromised node by default; the scenario may set a larger colluding
        # share (e.g. an attacker controlling several MGCCs) to reach a consensus quorum.
        colluding_share = float(cfg.get("colluding_share", 1.0 / max(1, n_mg)))
        quorum = float(cfg.get("quorum", 0.5))
        self.reach = authority_reach(coordination, colluding_share, quorum)
        # The attacker's own node (own-MG shed is always reachable); default from the
        # insider config's controller if present. A scenario config, NOT a label read.
        insider = p.get("insider") if isinstance(p.get("insider"), dict) else {}
        self.attacker_node = str(cfg.get("attacker_node", insider.get("controller", ""))) or None
        self.stats.update({"coordination": coordination, "authority_reach": self.reach,
                           "colluding_share": round(colluding_share, 4), "quorum": quorum,
                           "attacker_node": self.attacker_node})

    def step(self, world: WorldState) -> None:
        if not self.active:
            return
        self.stats["authority_ticks"] = int(self.stats.get("authority_ticks", 0)) + 1
        ci = world.extra.get(ACCEPTED_CONTROL_INTENT)
        if not isinstance(ci, dict):
            world.extra[AUTHORITY_STATS] = dict(self.stats)
            return
        if self.reach >= 1.0:                      # centralized: full reach, nothing to bound
            world.extra[AUTHORITY_STATS] = dict(self.stats)
            return

        scaled = 0
        for node, ni in ci.items():
            if not isinstance(ni, dict):
                continue
            if self.attacker_node is not None and str(node) == self.attacker_node:
                continue                            # own-MG shed is always reachable
            for key in _FORCED_SHED_KEYS:
                if key in ni:
                    try:
                        cur = float(ni[key])
                    except (TypeError, ValueError):
                        break
                    if cur > 0.0:
                        ni[key] = cur * self.reach   # bound the cross-authority command
                        scaled += 1
                    break
        self.stats["scaled_nodes"] = int(self.stats.get("scaled_nodes", 0)) + scaled
        world.extra[AUTHORITY_STATS] = dict(self.stats)
        world.extra.setdefault("threat_stats", {})["authority_model"] = dict(self.stats)


__all__ = ["AuthorityModelProvider", "authority_reach"]
