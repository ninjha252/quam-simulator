"""Protocol-flood DoS on the control backbone, concurrent with a physical attack (Task 1, T1c).

Generalises the Ukraine-2015 comms-denial and the CrashOverride DoS module (ESET/Dragos)
into a distributed, botnet-style packet flood on the **inter-MGCC control backbone**. Its
point is distinct from T1b's single-relay SIPROTEC DoS: it congests the routed
**coordination / recovery channel** so that a legitimate mitigation command — canonically
the QCKA ``restore_coord`` conference multicast, which restores coordinated
control and drops EENS — **cannot get through while the grid is under attack**, so the
harm PERSISTS. This is the concrete "can the operator's mitigation packet get through
under load?" question, which is
answerable only by a real network, not by a per-tick closed-form ``rho``.

**What it does (opt-in, ``params["protocol_flood"]``):** each tick during its window it
emits high-rate ``TELEMETRY`` flood messages between inter-MGCC gateways (``mgcc.mg{i}`` ->
``mgcc.mg{j}``, all pairs by default — a distributed botnet on the control LAN). The flood
routes over the backbone links the coordination traffic rides. On the **ns-3 comms
backend** (T1a) the sustained flood accumulates in the persistent drop-tail queue and
denies the recovery channel COMPLETELY; on the memoryless ``layered`` backend the per-tick
congestion clears intermittently and lets a trickle of recovery multicasts through — so
the *degree* of denial, and thus whether the operator recovers, depends on real
packet-level queue memory. Absent the param the provider is inert (byte-identical).

Concurrency with a physical attack: the flood is designed to run alongside a grid
degradation/attack (elevated QBER, MadIoT, Aurora, an islanding) whose harm a delivered
recovery command would mitigate. With the flood the recovery is denied -> EENS stays
elevated. TELEMETRY (a non-control type) carries no control semantics on delivery, so the
flood is a pure availability attack.

--------------------------------------------------------------------------------
Cited vs project-own: the ATTACK (protocol/link-saturation flood denying the control
channel during a physical event — Ukraine-2015 / CrashOverride DoS module) is CITED. The
flood VOLUME / priority / target set are PROJECT-OWN modeled inputs (flagged like the
Industroyer/Aurora magnitudes). **No ground-truth peeking:** authors its own ``is_attack``
labels on the messages it emits; never reads another provider's label (AST-checked).
"""
from __future__ import annotations

import random
from typing import Any, Dict, List, Tuple

from quam.core import Provider, WorldState
from quam.core.loop_keys import MESSAGES, PROTOCOL_FLOOD_STATS, mgcc_node
from quam.comms.messages import Message, MsgType
from quam.threats import wire
from quam.threats import foothold as _foothold


# A3 (wire): cap on backbone-flood packets captured per tick + an opaque marker
# payload (an indiscriminate saturation flood, not an application protocol).
_WIRE_FLOOD_CAP_PER_TICK: int = 4
_WIRE_FLOOD_PAYLOAD: bytes = b"\x00\x01\x02\x03BACKBONE-FLOOD" + b"\x00" * 16


# PROJECT-OWN modeled inputs (see module docstring):
# High priority so the botnet flood models an indiscriminate saturation that network QoS
# cannot deprioritise below the coordination traffic it is denying.
_FLOOD_PRIORITY: int = 100
_FLOOD_MSGS_PER_PAIR: int = 2
# Per-message size so the default 2 msgs/pair (~512 kB) saturate a 1 Mbps inter-MGCC
# backbone link (125 kB/tick service) on the ns-3 persistent queue.
_FLOOD_SIZE_BYTES: int = 256_000
_FLOOD_DEADLINE_MS: int = 50


class ProtocolFloodThreatProvider(Provider):
    """Distributed botnet flood on the inter-MGCC control backbone (opt-in, inert by default)."""

    name = "protocol_flood_threat"

    def __init__(self) -> None:
        self.active = False
        self.targets: List[Tuple[str, str]] = []
        self.msgs_per_pair = _FLOOD_MSGS_PER_PAIR
        self.size_bytes = _FLOOD_SIZE_BYTES
        self.start_s = 0.0
        self.end_s = 1e18
        self._msg_id = 800_000          # own id space
        self._wire = False              # A3: emit byte-accurate frames for capture?
        self.stats: Dict[str, Any] = {"pf_ticks": 0, "flood_msgs": 0, "flood_bytes": 0}

    # ------------------------------------------------------------------ #
    def setup(self, scenario, rng: random.Random) -> None:
        p: Dict[str, Any] = dict(getattr(scenario, "params", {}) or {})
        self._foothold_params = p  # G8: attacker physical placement
        cfg_raw = p.get("protocol_flood", None)
        self.active = bool(cfg_raw) and (not isinstance(cfg_raw, dict) or cfg_raw.get("enabled", True))
        if not self.active:
            return
        cfg = cfg_raw if isinstance(cfg_raw, dict) else {}
        self.msgs_per_pair = int(cfg.get("msgs_per_pair", _FLOOD_MSGS_PER_PAIR))
        self.size_bytes = int(cfg.get("size_bytes", _FLOOD_SIZE_BYTES))
        self.start_s = float(cfg.get("start_s", p.get("attack_start_s", 0.0)))
        self.end_s = float(cfg.get("end_s", p.get("attack_end_s", 1e18)))
        self._wire = wire.capture_enabled(p)

        # Target link set: explicit "src|dst" pairs, else every inter-MGCC gateway pair
        # (a distributed flood covering the whole control backbone).
        n_mg = int(getattr(scenario, "n_microgrids", 3) or 3)
        explicit = cfg.get("targets", None)
        if isinstance(explicit, (list, tuple)) and explicit:
            self.targets = []
            for t in explicit:
                s = str(t)
                if "|" in s:
                    a, b = s.split("|", 1)
                    self.targets.append((a, b))
        else:
            self.targets = [(mgcc_node(f"mg{i}"), mgcc_node(f"mg{j}"))
                            for i in range(n_mg) for j in range(i + 1, n_mg)]
        self.stats.update({"n_target_pairs": len(self.targets),
                           "msgs_per_pair": self.msgs_per_pair})

    # ------------------------------------------------------------------ #
    def step(self, world: WorldState) -> None:
        if not self.active:
            return
        self.stats["pf_ticks"] = int(self.stats.get("pf_ticks", 0)) + 1
        t_s = float(world.clock.t_s)
        if not (self.start_s <= t_s <= self.end_s):
            world.extra[PROTOCOL_FLOOD_STATS] = dict(self.stats)
            return

        now_ms = int(round(t_s * 1000.0))
        n = max(0, int(self.msgs_per_pair))
        size = max(1, int(self.size_bytes))
        emitted = 0
        wire_captured = 0
        for src, dst in self.targets:
            for _ in range(n):
                self._msg_id += 1
                # A3 wire form: a representative subset of the backbone saturation flood
                # as raw UDP packets (a generic packet storm, not an application protocol).
                if self._wire and wire_captured < _WIRE_FLOOD_CAP_PER_TICK:
                    wire.record_udp(world, t_s, src, dst, wire.PORT_COORD_FLOOD,
                                    _WIRE_FLOOD_PAYLOAD, label="protocol_flood")
                    wire_captured += 1
                # TELEMETRY (non-control): pure high-rate saturation of the backbone,
                # no control semantics on delivery. is_attack is the provider's OWN
                # authored label (never reads another provider's ground truth).
                msg = Message(
                    msg_id=self._msg_id,
                    created_ms=now_ms,
                    src=str(src),
                    dst=str(dst),
                    msg_type=MsgType.TELEMETRY,
                    priority=_FLOOD_PRIORITY,
                    deadline_ms=_FLOOD_DEADLINE_MS,
                    size_bytes=size,
                    is_attack=True,
                    attack_label="protocol_flood",
                    payload={"protocol_flood": True},
                )
                world.extra.setdefault(MESSAGES, []).append(
                    _foothold.place(msg, getattr(self, "_foothold_params", {})))
                emitted += 1
        self.stats["flood_msgs"] = int(self.stats.get("flood_msgs", 0)) + emitted
        self.stats["flood_bytes"] = int(self.stats.get("flood_bytes", 0)) + emitted * size
        world.extra[PROTOCOL_FLOOD_STATS] = dict(self.stats)
        world.extra.setdefault("threat_stats", {})["protocol_flood"] = dict(self.stats)


__all__ = ["ProtocolFloodThreatProvider"]
