"""TRITON / TRISIS — safety-instrumented-system attack over TriStation (Task 1, T1e).

TRITON (a.k.a. TRISIS / HatMan, 2017) is the first known malware to target a **safety
instrumented system**: it reprogrammed Schneider Triconex safety controllers via a custom
implementation of the **TriStation protocol (UDP 1502)** to disable the last-line safety
trip, so an otherwise-survivable process upset could proceed to physical damage (CISA
MAR-17-352-01, *HatMan — Safety System Targeted Malware*).

This provider (opt-in, ``params["triton"]``) models that: during its window it injects a
TriStation-style reprogram command that **disables** the QuAM SIS (``quam.power.sis``),
published as ``world.extra[SIS_REPROGRAM]``. The injected command is **unauthenticated** —
TRITON does not hold the SIS's QKD-derived MAC key, so the tag it forges (from a wrong key)
fails the SIS's Wegman-Carter verification. Therefore:

* SIS ``qma_auth`` OFF (the real TriStation-has-no-authentication case) -> the forged
  reprogram is accepted -> the SIS is DISABLED -> a severe disturbance (pair with Aurora /
  MadIoT) proceeds to the UF2 collapse instead of being arrested.
* SIS ``qma_auth`` ON (the defence: real QMA authentication of SIS programming) ->
  the forged reprogram is REJECTED -> the safety trip stays enabled -> the island is arrested.

**Additive / byte-identical:** absent ``params["triton"]`` nothing is published. **No
ground-truth peeking:** authors its own ``is_attack`` label on the message it emits; never
reads another provider's label (AST-checked).

--------------------------------------------------------------------------------
Cited vs project-own: the ATTACK (TRITON/TRISIS disabling a Triconex SIS over TriStation/
UDP-1502) is CITED. That the forgery is unauthenticated (no valid MAC) is the modelled
mechanism; the wrong-key derivation is a PROJECT-OWN modelling choice.
"""
from __future__ import annotations

import random
from typing import Any, Dict

from quam.core import Provider, WorldState, derive_rng
from quam.core.loop_keys import MESSAGES, SIS_REPROGRAM, TRITON_STATS
from quam.comms.messages import Message, MsgType
from quam.power.sis import serialize_reprogram
from quam.quantum.primitives.qma_math import QMA_N_BITS, default_poly, wc_mac_tag
from quam.threats import wire
from quam.threats import foothold as _foothold


class TritonThreatProvider(Provider):
    """TriStation/UDP-1502 injection that disables the SIS safety trip (opt-in, inert by default)."""

    name = "triton_threat"

    def __init__(self) -> None:
        self.active = False
        self.op = "disable"
        self.start_s = 0.0
        self.end_s = 1e18
        self.n_bits = QMA_N_BITS
        self._msg_id = 950_000
        self._forged_tag: bytes = b""
        self._wire = False              # A3: emit byte-accurate frames for capture?
        self._wire_sent = False         # A3: record the TriStation reprogram once per run
        self._reprogram_bytes: bytes = b""
        self.stats: Dict[str, Any] = {"triton_ticks": 0, "reprogram_injected": 0}

    # ------------------------------------------------------------------ #
    def setup(self, scenario, rng: random.Random) -> None:
        p: Dict[str, Any] = dict(getattr(scenario, "params", {}) or {})
        self._foothold_params = p  # G8: attacker physical placement
        cfg_raw = p.get("triton", None)
        self.active = bool(cfg_raw) and (not isinstance(cfg_raw, dict) or cfg_raw.get("enabled", True))
        if not self.active:
            return
        cfg = cfg_raw if isinstance(cfg_raw, dict) else {}
        self.op = str(cfg.get("op", "disable")).lower()
        self.start_s = float(cfg.get("start_s", p.get("attack_start_s", 0.0)))
        self.end_s = float(cfg.get("end_s", p.get("attack_end_s", 1e18)))

        # Forge a MAC tag from a WRONG key: TRITON does not hold the SIS's QKD-derived
        # secret, so its best forgery cannot pass the SIS's Wegman-Carter verification.
        frng = derive_rng(int(getattr(scenario, "seed", 0)), "triton_forge")
        n_bytes = self.n_bits // 8
        wrong_poly = default_poly(frng, self.n_bits)
        wrong_key = bytes(frng.getrandbits(8) for _ in range(n_bytes))
        wrong_otp = bytes(frng.getrandbits(8) for _ in range(n_bytes))
        msg = serialize_reprogram(self.op, "sis")
        self._forged_tag = wc_mac_tag(msg, wrong_key, wrong_poly, wrong_otp, self.n_bits)
        self._reprogram_bytes = bytes(msg)
        self._wire = wire.capture_enabled(p)
        self._wire_sent = False
        self.stats.update({"op": self.op})

    # ------------------------------------------------------------------ #
    def step(self, world: WorldState) -> None:
        if not self.active:
            return
        self.stats["triton_ticks"] = int(self.stats.get("triton_ticks", 0)) + 1
        t_s = float(world.clock.t_s)
        if not (self.start_s <= t_s <= self.end_s):
            world.extra.pop(SIS_REPROGRAM, None)
            world.extra[TRITON_STATS] = dict(self.stats)
            return

        # Inject the TriStation reprogram (unauthenticated forgery) that disables the SIS.
        world.extra[SIS_REPROGRAM] = {
            "op": self.op, "target": "sis", "tag": self._forged_tag, "authenticated": False,
        }
        self.stats["reprogram_injected"] = int(self.stats.get("reprogram_injected", 0)) + 1

        # A3 wire form: the TriStation reprogram as a UDP/1502 datagram carrying the
        # serialized reprogram bytes (recorded once -- TRITON sends the command a few
        # times, not every tick). TriStation is a PROPRIETARY Triconex protocol with no
        # public dissector, so tshark shows this as UDP data to port 1502 (honest: there
        # is no standard application decode to claim).
        if self._wire and not self._wire_sent:
            wire.record_udp(world, t_s, "attacker", "sis", wire.PORT_TRISTATION,
                            self._reprogram_bytes, label="triton_tristation_reprogram")
            self._wire_sent = True

        # Emit a matching TriStation packet on the bus (traffic visibility; authors its OWN
        # is_attack label — never reads another provider's ground truth).
        self._msg_id += 1
        world.extra.setdefault(MESSAGES, []).append(_foothold.place(Message(
            msg_id=self._msg_id, created_ms=int(round(t_s * 1000.0)),
            src="attacker", dst="sis", msg_type=MsgType.TELEMETRY,
            priority=100, deadline_ms=200, size_bytes=128,
            is_attack=True, attack_label="triton_tristation_reprogram",
            payload={"tristation": True, "udp_port": 1502, "op": self.op},
        ), getattr(self, "_foothold_params", {})))
        world.extra[TRITON_STATS] = dict(self.stats)
        world.extra.setdefault("threat_stats", {})["triton"] = dict(self.stats)


__all__ = ["TritonThreatProvider"]
