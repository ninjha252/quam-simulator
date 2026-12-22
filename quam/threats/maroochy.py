"""Maroochy-class shared-medium wireless attack — RF jamming + broadcast injection (Task 1, T1d).

The Maroochy Shire incident (Queensland, 2000): a disgruntled insider used stolen SCADA
radio equipment to issue commands over the utility's **shared two-way radio system**,
spilling ~800,000 L of sewage across 46 pumping stations (MIT/Madnick, *Cybersafety
Analysis of the Maroochy Shire Sewage Spill*; cf. MITRE 08_1145). The defining feature is
the **shared broadcast wireless medium** — anyone in range can inject, and the channel can
be jammed — which the analytic point-to-point link model cannot represent.

This provider (opt-in, ``params["maroochy"]``) models the two shared-medium sub-attacks
ns-3-class PHY/MAC fidelity uniquely enables:

* **RF JAMMING** (``mode`` ``"jam"`` / ``"both"``) — publishes the set of field-segment
  link keys to ``world.extra[JAMMED_LINKS]`` during the jam window. The T1a ns-3 comms
  backend drops **every** frame whose routed path crosses a jammed link, **regardless of
  L2 priority** — a physical-layer denial. This is the crucial distinction from the
  T1b/T1c queue floods: strict-priority queuing partly protects a high-priority frame from
  a *congestion* flood, but nothing protects it from a jammed **medium**. Jamming has no
  effect on the analytic ``layered`` backend (which has no RF medium) — so it is another
  packet/PHY fidelity the ns-3 path adds. Absent the param, ``JAMMED_LINKS`` is never
  published and the ns-3 read is a no-op (byte-identical).

* **BROADCAST INJECTION** (``mode`` ``"inject"`` / ``"both"``) — a rogue in-range radio
  emits one forged command that is received by **every** node on the shared segment. The
  provider emits one attack message per segment node (a broadcast fan-out), unlike a
  point-to-point injection that reaches a single victim. Authors its own ``is_attack``.

Default field segment: the target microgrid's edge radio links
(``der_ctrl.mg{t}.{j}`` <-> ``ied.mg{t}.{j}`` and <-> ``mgcc.mg{t}``) — the field RTU /
protection-relay radio, the Maroochy analogue of the pumping-station radios.

--------------------------------------------------------------------------------
Cited vs project-own: the ATTACK (insider-over-shared-radio injection + RF jamming, per
the Maroochy incident) is CITED. The jammed link SET and the injection fan-out are derived
from the topology; the choice of which edge links constitute the "wireless" segment is a
PROJECT-OWN modelling choice (the topology has no explicit wireless link type), flagged
like the other T1b-T1c modelled inputs. **No ground-truth peeking:** authors its own
``is_attack`` labels; never reads another provider's label (AST-checked).
"""
from __future__ import annotations

import random
from typing import Any, Dict, List

from quam.core import Provider, WorldState
from quam.core.loop_keys import JAMMED_LINKS, MAROOCHY_STATS, MESSAGES
from quam.comms.messages import Message, MsgType
from quam.threats import wire
from quam.threats import foothold as _foothold


def _link_key(a: str, b: str) -> str:
    """Canonical undirected link key (matches quam.net Link.key(): sorted, '|'-joined)."""
    return "|".join(sorted((a, b)))


class MaroochyThreatProvider(Provider):
    """Shared-medium wireless RF jamming + broadcast injection (opt-in, inert by default)."""

    name = "maroochy_threat"

    def __init__(self) -> None:
        self.active = False
        self.mode = "both"
        self.target_mg = 0
        self.n_ders = 2
        self.n_pmus = 2
        self.segment_links: List[str] = []
        self.inject_targets: List[str] = []
        self.inject_msgs_per_tick = 1
        self.start_s = 0.0
        self.end_s = 1e18
        self._msg_id = 900_000
        self._wire = False              # A3: emit byte-accurate frames for capture?
        self._wire_sqnum = 0            # A3: GOOSE sequence number for the injected burst
        self.stats: Dict[str, Any] = {"mrq_ticks": 0, "jam_ticks": 0, "inject_msgs": 0}

    # ------------------------------------------------------------------ #
    def setup(self, scenario, rng: random.Random) -> None:
        p: Dict[str, Any] = dict(getattr(scenario, "params", {}) or {})
        self._foothold_params = p  # G8: attacker physical placement
        cfg_raw = p.get("maroochy", None)
        self.active = bool(cfg_raw) and (not isinstance(cfg_raw, dict) or cfg_raw.get("enabled", True))
        if not self.active:
            return
        cfg = cfg_raw if isinstance(cfg_raw, dict) else {}
        self.mode = str(cfg.get("mode", "both")).lower()
        self.target_mg = int(cfg.get("target_mg", 0))
        self.n_pmus = int(cfg.get("n_pmus", 2))
        # The rogue radio sits on the shared segment; its transmission originates from a
        # real in-range node (the segment gateway) so the broadcast actually routes/
        # delivers to each recipient (a bare unknown "rogue" src would just drop at admit).
        self._origin = str(cfg.get("origin", f"mgcc.mg{int(cfg.get('target_mg', 0))}"))
        self.n_ders = int(cfg.get("n_ders", 2))
        self.inject_msgs_per_tick = int(cfg.get("inject_msgs_per_tick", 1))
        self.start_s = float(cfg.get("start_s", p.get("attack_start_s", 0.0)))
        self.end_s = float(cfg.get("end_s", p.get("attack_end_s", 1e18)))
        self._wire = wire.capture_enabled(p)
        self._wire_sqnum = 0

        t = self.target_mg
        # The jammed field-radio segment: explicit override, else the target mg's FIELD
        # TELEMETRY radios -- the PMU field-sensor links (pmu<->pdc) and the PDC uplink
        # (pdc<->mgcc) through which all of the microgrid's field measurements funnel.
        # This is the Maroochy analogue of the pumping-station radios, and (unlike the DER
        # control edge) it carries the mg's real telemetry, so jamming it visibly denies
        # traffic. Over-specified pmu indices that don't exist are harmless (no link,
        # nothing routes there).
        seg = cfg.get("segment", None)
        if isinstance(seg, (list, tuple)) and seg:
            self.segment_links = [str(s) for s in seg]
        else:
            links: List[str] = [_link_key(f"pdc.mg{t}", f"mgcc.mg{t}")]
            for k in range(self.n_pmus):
                links.append(_link_key(f"pmu.mg{t}.{k}", f"pdc.mg{t}"))
            self.segment_links = links
        # Broadcast injection recipients: explicit override, else every field node on
        # the shared segment (a single transmission reaches all of them).
        it = cfg.get("inject_targets", None)
        if isinstance(it, (list, tuple)) and it:
            self.inject_targets = [str(x) for x in it]
        else:
            nodes: List[str] = [f"pdc.mg{t}"]
            for k in range(self.n_pmus):
                nodes.append(f"pmu.mg{t}.{k}")
            for j in range(self.n_ders):
                nodes.append(f"ied.mg{t}.{j}")
            self.inject_targets = nodes
        self.stats.update({"mode": self.mode, "target_mg": t,
                           "n_segment_links": len(self.segment_links),
                           "n_inject_targets": len(self.inject_targets)})

    # ------------------------------------------------------------------ #
    def step(self, world: WorldState) -> None:
        if not self.active:
            return
        self.stats["mrq_ticks"] = int(self.stats.get("mrq_ticks", 0)) + 1
        t_s = float(world.clock.t_s)
        in_window = self.start_s <= t_s <= self.end_s

        # RF jamming: publish the jammed segment during the window; clear it otherwise
        # (so the ns-3 backend's read is empty -> no-op when the jam is off).
        if in_window and self.mode in ("jam", "both"):
            world.extra[JAMMED_LINKS] = list(self.segment_links)
            self.stats["jam_ticks"] = int(self.stats.get("jam_ticks", 0)) + 1
        else:
            world.extra.pop(JAMMED_LINKS, None)

        # Broadcast injection: one forged command per segment node (a broadcast fan-out).
        if in_window and self.mode in ("inject", "both"):
            self._broadcast_inject(world)

        world.extra[MAROOCHY_STATS] = dict(self.stats)
        world.extra.setdefault("threat_stats", {})["maroochy"] = dict(self.stats)

    # ------------------------------------------------------------------ #
    def _broadcast_inject(self, world: WorldState) -> None:
        now_ms = int(round(world.clock.t_s * 1000.0))
        emitted = 0
        for _ in range(max(0, int(self.inject_msgs_per_tick))):
            # A3 wire form: ONE forged GOOSE publication per injection round. On the
            # SHARED medium a single layer-2 multicast frame is received by every
            # subscriber on the segment -- the faithful wire form of the broadcast
            # fan-out (the per-node Messages below model the routed delivery to each
            # recipient; on the wire it is one transmission, not N).
            if self._wire:
                wire.record_goose(world, world.clock.t_s, self._origin, trip=True,
                                  st_num=1, sq_num=self._wire_sqnum, appid=0x0001,
                                  go_id="MAROOCHY", label="maroochy_broadcast_inject")
                self._wire_sqnum += 1
            for node in self.inject_targets:
                self._msg_id += 1
                # A forged control command reaching a shared-medium node. TELEMETRY-typed
                # so it carries no decoded control action on delivery (pure injection-
                # reach demonstration); is_attack is the provider's OWN authored label.
                msg = Message(
                    msg_id=self._msg_id,
                    created_ms=now_ms,
                    src=str(self._origin),
                    dst=str(node),
                    msg_type=MsgType.TELEMETRY,
                    priority=100,
                    deadline_ms=200,
                    size_bytes=128,
                    is_attack=True,
                    attack_label="maroochy_broadcast_inject",
                    payload={"maroochy_inject": True, "broadcast": True},
                )
                world.extra.setdefault(MESSAGES, []).append(
                    _foothold.place(msg, getattr(self, "_foothold_params", {})))
                emitted += 1
        self.stats["inject_msgs"] = int(self.stats.get("inject_msgs", 0)) + emitted


__all__ = ["MaroochyThreatProvider"]
