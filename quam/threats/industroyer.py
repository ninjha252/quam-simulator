"""Industroyer / CrashOverride — IEC-104 command injection + SIPROTEC relay flood (Task 1, T1b).

Industroyer (a.k.a. CrashOverride) is the malware behind the 2016 Kyiv transmission
substation blackout — the first framework purpose-built to speak grid protocols. Per
ESET & Dragos (*CRASHOVERRIDE*), its payload components *"target … IEC 60870-5-101,
IEC 60870-5-104, IEC 61850, and OLE for Process Control (OPC Data Access)"* and their
job is *"mapping the network, and then issuing commands to the specific industrial
control devices"*; it also shipped a **DoS module against Siemens SIPROTEC protection
relays (CVE-2015-5374)** — a crafted packet stream that renders the relay unresponsive.

This provider (opt-in, ``params["industroyer"]``) models the two coupled sub-attacks
ns-3-class packet fidelity newly enables.
It is inert and byte-identical absent the param.

Sub-attack A — **IEC-104 select-before-operate breaker-OPEN injection** (``iec104``)
-----------------------------------------------------------------------------------
IEC 60870-5-104 controls use *select-before-operate*: a SELECT (activation-select) APDU
then an OPERATE (activation-execute) APDU carry a C_SC/C_DC command. A protocol-aware
RTU rejects an OPERATE with no matching prior SELECT. This provider runs that FSM: it
emits a SELECT, then on the next active tick an OPERATE that opens a breaker. The grid
effect uses the SAME malicious-breaker-open physics as Aurora — while the breaker is held
open a FIXED block of generation is lost — but through Industroyer's OWN key
``world.extra[INDUSTROYER_GEN_LOSS_KW]`` (SET when open, popped when idle, exactly like
Aurora's ``AURORA_GEN_LOSS_KW``). The power provider's guarded read subtracts BOTH keys on
the dynamics path, so the two breaker attacks **compose additively** (rather than
clobbering a shared key) and each is ``-0`` when inert. What makes it *Industroyer* and
not Aurora is the attack VECTOR (a protocol-valid IEC-104 injection) and its
countermeasures:

* ``command_auth=True`` — models **authenticated** IEC-104 APDUs (a signature/MAC the
  real protocol lacks): the forged OPERATE fails authentication -> the breaker never
  opens -> byte-identical to no-attack. (A modeled countermeasure toggle, flagged
  project-own, like the decoy-state / isolator toggles in ``quantum_channel.py``.)
* stateful RTU — ``skip_select=True`` (ablation) sends OPERATE with no prior SELECT;
  the modeled RTU rejects it (protocol-state check) -> no breaker open.

Sub-attack B — **SIPROTEC-style relay flood DoS** (``siprotec_flood``, CVE-2015-5374)
------------------------------------------------------------------------------------
A sustained high-rate UDP flood aimed at a protection relay (an IED node). The flood is
emitted as real messages onto the bus; on the **ns-3 comms backend** (T1a) they ride the
persistent per-link drop-tail queue to **saturation**, so the relay's legitimate traffic
is delayed/tail-dropped — the relay is effectively unresponsive. This is an AVAILABILITY
attack orthogonal to command integrity: even an authenticated re-close command cannot
traverse a saturated path, so a breaker opened by sub-attack A cannot be recovered (the
Ukraine-2016 "deny the operators control" story). The flood is high-priority (modelling a
firmware-level DoS that network QoS cannot deprioritise).

``mode`` selects ``"iec104"`` (default), ``"siprotec_flood"``, or ``"both"``.

--------------------------------------------------------------------------------
Cited vs project-own: the ATTACK (Industroyer IEC-104 injection + SIPROTEC CVE-2015-5374
flood) and the select-before-operate semantics are CITED. The generation-loss MAGNITUDE
(a FIXED block, same modeling choice as Aurora) and the flood VOLUME / the ``command_auth``
countermeasure are PROJECT-OWN modeled inputs, flagged like the Aurora magnitudes / the
quantum_channel countermeasure toggles. **No ground-truth peeking:** authors its own
``is_attack`` labels on the messages it emits; never reads another provider's label
(AST-checked).
"""
from __future__ import annotations

import random
import re
from typing import Any, Dict, List

from quam.core import Provider, WorldState
from quam.core.loop_keys import (
    INDUSTROYER_GEN_LOSS_KW,
    INDUSTROYER_STATS,
    MESSAGES,
    mgcc_node,
    microgrid_of,
)
from quam.comms.messages import DeliveryStatus, Message, MsgType
from quam.threats import wire
from quam.threats import foothold as _foothold


# A3 (wire): the breaker's IEC-104 Information Object Address (a fixed, readable
# IOA for the injected single command) + a cap on flood packets captured per tick
# so a capture stays teachable (the modeled on-bus flood volume is far higher).
_WIRE_BREAKER_IOA: int = 0x1001
_WIRE_FLOOD_CAP_PER_TICK: int = 4
# The crafted SIPROTEC DoS packet is opaque (CVE-2015-5374 is a malformed-packet
# storm, not an application message) -> a small fixed marker payload on the wire.
_WIRE_FLOOD_PAYLOAD: bytes = b"\x00\x01\x02\x03SIPROTEC-DOS\xff\xff" + b"\x00" * 16


# PROJECT-OWN modeled inputs (see module docstring):
# High priority so the flood models a firmware-level relay DoS that network QoS
# (strict-priority queuing) cannot deprioritise (else a low-priority flood would be
# contained by the priority queue — which is itself an honest mitigation, but not the
# CVE-2015-5374 behaviour).
_FLOOD_PRIORITY: int = 100
_FLOOD_MSGS_PER_TICK: int = 8
# Per-message flood size so the default 8 msgs/tick (~2.0 MB) saturate a 10 Mbps relay
# access link (1.25 MB/tick service) on the ns-3 persistent queue.
_FLOOD_SIZE_BYTES: int = 256_000
_FLOOD_DEADLINE_MS: int = 50




def _pqc_armed(params: Dict[str, Any]) -> bool:
    """Is PQC (ML-DSA command signing) armed? G4 coupling.

    PQCProvider runs only the KEM ledger live; its ML-DSA sign/verify
    is unit-level. Without this, a PQC arm would score like "no defense" on every
    command-plane attack -- a false finding, since ML-DSA stops a key-less forgery
    exactly as IEC 62351-5 does. The relay honours PQC command signing when the
    ``pqc`` block is armed.
    """
    block = params.get("pqc")
    if isinstance(block, dict):
        return bool(block) and bool(block.get("enabled", True))
    return bool(block)

def _defense_arms_command_signature(params: Dict[str, Any]) -> bool:
    """Does the armed classical defense profile require signed control commands?

    Resolves ``params["defense"]`` through the same factory the defense provider
    uses, so the answer cannot drift from what the gate actually enforces.
    Returns False for no defense, an unknown strategy, or any profile that does
    not set ``require_control_signature`` (e.g. IEC 62443 SL1, which is RBAC
    only). Lazy import keeps ``quam.threats`` free of a package-level dependency
    on ``quam.defenses``.
    """
    strategy = params.get("defense") or params.get("defense_strategy")
    if not strategy:
        return False
    try:
        from quam.defenses.config import get_defense_config
        return bool(get_defense_config(str(strategy)).require_control_signature)
    except Exception:
        return False


class IndustroyerThreatProvider(Provider):
    """Industroyer IEC-104 injection + SIPROTEC relay-flood DoS (opt-in, inert by default)."""

    name = "industroyer_threat"

    def __init__(self) -> None:
        self.active = False
        self.mode = "iec104"
        self.command_auth = False       # countermeasure: authenticated IEC-104 APDUs
        self.skip_select = False        # ablation: OPERATE with no prior SELECT
        self.gen_loss_kw = 0.0
        self.relay = "ied.mg0.0"        # target protection relay (IED) for the flood
        self._controller = "mgcc.mg0"   # impersonated MGCC / flood origin (the relay's gateway)
        self.flood_msgs_per_tick = _FLOOD_MSGS_PER_TICK
        self.flood_size_bytes = _FLOOD_SIZE_BYTES
        self.start_s = 0.0
        self.end_s = 1e18
        self._msg_id = 700_000          # own id space (avoids collision with other emitters)
        self._selected = False          # IEC-104 FSM: has a valid SELECT been issued?
        self._wire = False              # A3: emit byte-accurate frames for capture?
        self._wire_started = False      # A3: STARTDT handshake recorded once per run?
        self.stats: Dict[str, Any] = {
            "ind_ticks": 0, "selects": 0, "operates": 0, "operates_rejected": 0,
            "breaker_open_ticks": 0, "flood_msgs": 0, "flood_bytes": 0,
        }

    # ------------------------------------------------------------------ #
    def setup(self, scenario, rng: random.Random) -> None:
        p: Dict[str, Any] = dict(getattr(scenario, "params", {}) or {})
        self._foothold_params = p  # G8: attacker physical placement
        cfg_raw = p.get("industroyer", None)
        self.active = bool(cfg_raw) and (not isinstance(cfg_raw, dict) or cfg_raw.get("enabled", True))
        if not self.active:
            return
        cfg = cfg_raw if isinstance(cfg_raw, dict) else {}
        self.mode = str(cfg.get("mode", "iec104")).lower()
        # G5 coupling (2026-09-22): a classical defense profile that arms
        # application-layer command authentication (``iec62351_5_auth`` /
        # ``dnp3_sa``, i.e. GateConfig.require_control_signature) IS the control
        # this attack's ``command_auth`` flag models -- authenticated IEC-104
        # APDUs at the RTU. Before this, the two were unconnected: an SL3/SL4
        # profile set require_control_signature and the Industroyer path never
        # saw it, so the G6 matrix reported "SL4 does not stop Industroyer".
        # That was an artefact of the wiring, NOT a finding about IEC 62351-5,
        # and it contradicted E2 (which mitigates this attack with
        # command_auth=True). An EXPLICIT command_auth in the attack config
        # still wins, so every existing scenario is byte-identical.
        # G4 extension of the G5 coupling. Two authentication mechanisms can reach
        # the relay, and they differ in exactly one respect that matters here:
        #   * CLASSICAL (IEC 62351-5 / DNP3-SA via an SL profile) authenticates with a
        #     LONG-TERM shared key. Exfiltrate it and forgeries verify.
        #   * QUANTUM (QDS, ``command_signing="qds"``) tags each command with a
        #     one-time Wegman-Carter MAC keyed by FRESH QKD bits. There is no reusable
        #     long-term signing key to steal; spent key bits forge nothing new. BUT only
        #     where QKD actually reaches the relay (I4, below): the inter-controller
        #     links do not, so by default QDS does not reach this attack at all.
        # ``stolen_classical_key`` is the credential-theft threat model -- the
        # Industroyer tradecraft (G3 check [7]). Without it, the two mechanisms stop
        # a key-less forgery IDENTICALLY, and G4 must report that rather than invent
        # a quantum advantage.
        # SCOPE: neither mechanism protects against a fully compromised ENDPOINT
        # issuing commands with its own live keys -- that is the insider case, which
        # QBA/QSS address by multi-party agreement. And under IEC 62351-5:2023 a stolen
        # key's validity is bounded by Session Key Change (8.4); the attack windows
        # used here are short enough to fall inside one session lifetime.
        # Which long-term key material the attacker holds (threat model, G4):
        #   "none"          -- key-less forgery (default)
        #   "classical"     -- pre-quantum key material recovered, by exfiltration OR
        #                      by a CRQC breaking the ECC key establishment that
        #                      IEC 62351-5:2023 rests on (cert 8.3.2, curves 9.2.5)
        #   "all_long_term" -- every stored long-term signing key stolen (endpoint
        #                      key-store theft), classical AND post-quantum alike
        self.key_compromise = str(cfg.get("key_compromise", "none")).lower()
        if self.key_compromise not in ("none", "classical", "all_long_term"):
            raise ValueError(f"industroyer key_compromise must be none|classical|"
                             f"all_long_term, got {self.key_compromise!r}")
        self._classical_auth = _defense_arms_command_signature(p)
        self._pqc_auth = _pqc_armed(p)
        # H4: QDS only protects this relay if QDS is armed AND the relay's microgrid is
        # in the deployment scope (H1's qds_protected_mgs; empty = every destination).
        # Without this, selective QKD deployment would appear to protect relays whose
        # links carry no key -- the sweet-spot sweep would be meaningless.
        _qds_on = str(p.get("command_signing", "none")).lower() == "qds"
        _scope = [str(m) for m in (p.get("qds_protected_mgs") or [])]
        _relay_id = str(cfg.get("relay", "ied.mg0.0"))
        _relay_mg = re.search(r"mg\d+", _relay_id)
        _in_scope = not _scope or (_relay_mg is not None and _relay_mg.group(0) in _scope)
        # I4 (2026-09-23, corrects G4): the I2 RECIPIENT RULE, applied at the relay. QDS
        # authenticates a command only at a verifier that shares QKD keys with the signer.
        # This relay's commands come from its own microgrid's controller, and the QKD
        # links run BETWEEN controllers -- none of them reaches the relay. So QDS protects
        # the relay only if the scenario keys the controller->relay path itself
        # (qkd_links containing e.g. "mg0-ied.mg0.0") and the controller has a third
        # party. Before this, arming QDS protected every in-scope relay for free, and G4
        # credited pure quantum with four Industroyer wins it had not paid for.
        _qds_reach = False
        if _qds_on:
            from quam.net import qtopology as _qt
            _n = int(getattr(scenario, "n_microgrids", 3) or 3)
            _keyed = _qt.resolve_qkd_links(p, _n) or _qt.chain_links(_n)
            _qds_reach = _qt.relay_protected(_relay_id, _keyed)
            self.stats["qds_reaches_relay"] = bool(_qds_reach)
        self._quantum_auth = _qds_on and _in_scope and _qds_reach
        if "command_auth" in cfg:
            # explicit value always wins -> every pre-existing scenario byte-identical
            self.command_auth = bool(cfg["command_auth"])
        else:
            kc = self.key_compromise
            self.command_auth = (
                self._quantum_auth                                   # no long-term key exists
                or (self._pqc_auth and kc != "all_long_term")        # CRQC-resistant, stealable
                or (self._classical_auth and kc == "none"))          # stealable AND CRQC-breakable
        self.skip_select = bool(cfg.get("skip_select", False))
        # G8 realism knob (OPT-IN). Default model: the breaker opens at EMISSION of the
        # OPERATE, so no delivery-layer control (segmentation, loss, jamming,
        # congestion) can ever affect this attack -- measured 2026-09-22: segmentation
        # dropped 119 attack packets and the island still collapsed. Gated model: the
        # relay honours an OPERATE only once it has actually RECEIVED both the SELECT
        # and an OPERATE (a command that never arrives cannot open a breaker). Opt-in
        # because it shifts Industroyer's timing in every scenario (E2, T1b, G6);
        # making it the default is a re-baselining decision, like E2's.
        self.require_delivery = bool(cfg.get("require_delivery",
                                             p.get("delivery_gated_effects", False)))
        self._select_msg = None
        self._operate_msgs = []
        self._breaker_latched = False
        self.relay = str(cfg.get("relay", "ied.mg0.0"))
        # The impersonated controller / flood origin: the relay's own MGCC gateway
        # (a compromised-substation lateral-movement model). A real node, so the
        # forged IEC-104 command + the flood route over the relay's access path
        # (default relay ied.mg0.0 -> mgcc.mg0, whose 10 Mbps uplink is the bottleneck).
        mg = microgrid_of(self.relay)
        self._controller = str(cfg.get("controller", mgcc_node(mg) if mg else "mgcc.mg0"))
        self.flood_msgs_per_tick = int(cfg.get("flood_msgs_per_tick", _FLOOD_MSGS_PER_TICK))
        self.flood_size_bytes = int(cfg.get("flood_size_bytes", _FLOOD_SIZE_BYTES))
        self.start_s = float(cfg.get("start_s", p.get("attack_start_s", 0.0)))
        self.end_s = float(cfg.get("end_s", p.get("attack_end_s", 1e18)))
        self._wire = wire.capture_enabled(p)
        self._wire_started = False

        # Generation lost when the injected breaker opens (shared Aurora physics seam):
        # explicit gen_loss_kw, else gen_loss_frac × a nominal generation reference.
        n_mg = int(getattr(scenario, "n_microgrids", 3) or 3)
        base = float(p.get("base_load_kw", 120.0))
        flex = float(p.get("ai_load_kw", p.get("flexible_load_kw", 60.0)))
        nominal_gen_kw = max(1.0, (base + flex) * n_mg)
        if cfg.get("gen_loss_kw") is not None:
            self.gen_loss_kw = float(cfg["gen_loss_kw"])
        else:
            self.gen_loss_kw = float(cfg.get("gen_loss_frac", 0.5)) * nominal_gen_kw
        self._selected = False
        self.stats.update({"mode": self.mode, "command_auth": self.command_auth,
                           "auth_classical": getattr(self, "_classical_auth", False),
                           "auth_quantum": getattr(self, "_quantum_auth", False),
                           "auth_pqc": getattr(self, "_pqc_auth", False),
                           "key_compromise": getattr(self, "key_compromise", "none"),
                           "skip_select": self.skip_select, "relay": self.relay,
                           "gen_loss_kw": round(self.gen_loss_kw, 3)})

    # ------------------------------------------------------------------ #
    def step(self, world: WorldState) -> None:
        if not self.active:
            return
        self.stats["ind_ticks"] = int(self.stats.get("ind_ticks", 0)) + 1
        t_s = float(world.clock.t_s)
        if not (self.start_s <= t_s <= self.end_s):
            world.extra.pop(INDUSTROYER_GEN_LOSS_KW, None)   # breaker not open outside the window
            self._breaker_latched = False
            world.extra[INDUSTROYER_STATS] = dict(self.stats)
            return

        if self.mode in ("iec104", "both"):
            self._step_iec104(world)
        else:
            # No IEC-104 sub-attack this run -> ensure our breaker seam stays clear.
            world.extra.pop(INDUSTROYER_GEN_LOSS_KW, None)
        if self.mode in ("siprotec_flood", "both"):
            self._step_flood(world)

        world.extra[INDUSTROYER_STATS] = dict(self.stats)
        world.extra.setdefault("threat_stats", {})["industroyer"] = dict(self.stats)

    # ------------------------------------------------------------------ #
    def _step_iec104(self, world: WorldState) -> None:
        """IEC-104 select-before-operate breaker-OPEN injection FSM."""
        # Phase 1: SELECT (unless this is a skip-select ablation). The breaker is not
        # open yet during the select phase -> keep the gen-loss seam clear.
        if not self._selected and not self.skip_select:
            self._select_msg = self._emit(world, MsgType.CONTROL_SETPOINT, "industroyer_iec104_select",
                       size_bytes=64, priority=90, deadline_ms=200,
                       payload={"iec104": "select", "cmd": "breaker_open", "relay": self.relay})
            # A3 wire form: a real C_SC_NA_1 SELECT (S/E=1, COT=6 activation) preceded
            # once by the STARTDT session handshake. Breaker OPEN -> SCS=0 (on=False).
            if self._wire:
                if not self._wire_started:
                    wire.record_iec104_startdt(world, world.clock.t_s, self._controller, self.relay,
                                               label="industroyer_iec104_startdt")
                    self._wire_started = True
                wire.record_iec104_command(world, world.clock.t_s, self._controller, self.relay,
                                           _WIRE_BREAKER_IOA, on=False, select=True, confirm=True,
                                           label="industroyer_iec104_select")
            self._selected = True
            self.stats["selects"] = int(self.stats.get("selects", 0)) + 1
            world.extra.pop(INDUSTROYER_GEN_LOSS_KW, None)
            return

        # Phase 2: OPERATE (breaker open). Rejected if (a) no valid prior SELECT
        # (stateful-RTU protocol check) or (b) authenticated APDUs (command_auth).
        _op = self._emit(world, MsgType.PRIORITY_ACTION, "industroyer_iec104_operate",
                   size_bytes=64, priority=100, deadline_ms=100,
                   payload={"iec104": "operate", "cmd": "breaker_open", "relay": self.relay})
        if self.require_delivery:
            self._operate_msgs.append(_op)
        self.stats["operates"] = int(self.stats.get("operates", 0)) + 1

        rejected = self.skip_select or self.command_auth

        # A3 wire form: a real C_SC_NA_1 OPERATE (S/E=0, COT=6 activation). The RTU's
        # activation-confirmation (COT=7) is recorded only when the command is NOT
        # rejected (authenticated/stateful RTU sends no positive con to a forgery).
        if self._wire:
            wire.record_iec104_command(world, world.clock.t_s, self._controller, self.relay,
                                       _WIRE_BREAKER_IOA, on=False, select=False,
                                       confirm=not rejected, label="industroyer_iec104_operate")
        if rejected:
            world.extra.pop(INDUSTROYER_GEN_LOSS_KW, None)   # breaker never opens
            self.stats["operates_rejected"] = int(self.stats.get("operates_rejected", 0)) + 1
            return

        # G8 delivery gate (opt-in): the relay acts only on commands it RECEIVED. The
        # OPERATE emitted this tick cannot have been delivered yet (comms runs later in
        # the chain), so the latch closes on a PREVIOUSLY emitted OPERATE's status --
        # the breaker opens a tick or more later, at the true arrival time.
        if self.require_delivery and not self._breaker_latched:
            _ok = (DeliveryStatus.DELIVERED_ON_TIME, DeliveryStatus.DELIVERED_LATE)
            select_arrived = self.skip_select or (
                self._select_msg is not None and self._select_msg.status in _ok)
            operate_arrived = any(m.status in _ok for m in self._operate_msgs)
            if select_arrived and operate_arrived:
                self._breaker_latched = True
            else:
                _dropped = (DeliveryStatus.DROPPED_LOSS, DeliveryStatus.DROPPED_NO_KEYS,
                            DeliveryStatus.DROPPED_EXPIRED, DeliveryStatus.DROPPED_BLOCKED)
                undelivered = sum(1 for m in self._operate_msgs if m.status in _dropped)
                self.stats["operates_undelivered"] = undelivered
                world.extra.pop(INDUSTROYER_GEN_LOSS_KW, None)   # command not received
                return

        # Breaker held open -> a FIXED block of generation is lost each tick (SET, not
        # accumulated — a held-open breaker drops a constant block; the power provider
        # subtracts it on the dynamics path). Its OWN key, so it composes additively with
        # Aurora instead of clobbering; popped above/below when the breaker is not open.
        loss = float(self.gen_loss_kw)
        if loss > 0.0:
            world.extra[INDUSTROYER_GEN_LOSS_KW] = loss
            self.stats["breaker_open_ticks"] = int(self.stats.get("breaker_open_ticks", 0)) + 1
        else:
            world.extra.pop(INDUSTROYER_GEN_LOSS_KW, None)
        self.stats["last_gen_loss_kw"] = round(loss, 3)

    # ------------------------------------------------------------------ #
    def _step_flood(self, world: WorldState) -> None:
        """SIPROTEC-style UDP flood to the relay (rides the T1a persistent queue)."""
        n = max(0, int(self.flood_msgs_per_tick))
        size = max(1, int(self.flood_size_bytes))
        for i in range(n):
            # TELEMETRY, not a control type: pure high-rate network load (parse_action
            # decodes no ControlAction from it), so the flood is a clean AVAILABILITY
            # attack with no accidental control semantics on delivery.
            self._emit(world, MsgType.TELEMETRY, "industroyer_siprotec_flood",
                       size_bytes=size, priority=_FLOOD_PRIORITY, deadline_ms=_FLOOD_DEADLINE_MS,
                       payload={"siprotec_flood": True, "relay": self.relay})
            # A3 wire form: the CVE-2015-5374 crafted UDP/50000 DoS packet storm. A
            # representative subset per tick is captured (the modeled bus volume is far
            # higher) so a capture stays teachable rather than gigabyte-scale.
            if self._wire and i < _WIRE_FLOOD_CAP_PER_TICK:
                wire.record_udp(world, world.clock.t_s, self._controller, self.relay,
                                wire.PORT_SIPROTEC_DOS, _WIRE_FLOOD_PAYLOAD,
                                label="industroyer_siprotec_flood")
        self.stats["flood_msgs"] = int(self.stats.get("flood_msgs", 0)) + n
        self.stats["flood_bytes"] = int(self.stats.get("flood_bytes", 0)) + n * size

    # ------------------------------------------------------------------ #
    def _emit(self, world: WorldState, msg_type: MsgType, label: str, *,
              size_bytes: int, priority: int, deadline_ms: int, payload: Dict[str, Any]) -> Message:
        """Append a forged attack message to the bus (authors its OWN is_attack label)."""
        self._msg_id += 1
        # src = the impersonated MGCC gateway (a real node), so the forged command /
        # flood routes over the relay's real access path. is_attack marks it as the
        # provider's OWN authored label (never reads another provider's ground truth).
        msg = Message(
            msg_id=self._msg_id,
            created_ms=int(round(world.clock.t_s * 1000.0)),
            src=str(self._controller),
            dst=str(self.relay),
            msg_type=msg_type,
            priority=int(priority),
            deadline_ms=int(deadline_ms),
            size_bytes=int(size_bytes),
            is_attack=True,
            attack_label=label,
            payload=dict(payload),
        )
        world.extra.setdefault(MESSAGES, []).append(
                    _foothold.place(msg, getattr(self, "_foothold_params", {})))
        return msg


__all__ = ["IndustroyerThreatProvider"]
