"""Attack injectors — per-step distillation of v1's simpy attack processes.

Ported (faithfully but distilled) from ``quam_microgrid/quam/threat.py``:

* :class:`SpoofingAttack`        <- v1 ``SpoofingAttack`` (priority-action spoof
  campaign: forged MGCC PRIORITY_ACTION commanding emergency load-shed).
* :class:`KeyExhaustionAttack`   <- v1 ``KeyExhaustionAttack`` (authenticated
  CONTROL_SETPOINT flood that burns the QKD key pool; here we ALSO raise QBER on
  the flooded adjacent quantum link, the stand-in for key drain).
* :class:`InsiderThreatAttack`   <- v1 ``SpoofingAttack`` with ``auth_bypass_prob``
  (an insider who holds valid credentials: forges control signatures / quantum
  tokens and issues *subtle* low-shed commands that evade signature checks).

Structural change vs v1
------------------------
v1 attacks were ``simpy`` processes: a ``_run`` generator that ``yield``-ed
``env.timeout`` between emissions and consulted ``self.env.now``. v2 has no event
loop — the orchestrator calls the :class:`~quam.core.interfaces.ThreatProvider`
once per fixed step at ``world.clock.t_s``. Each attack therefore exposes a
``step(ctx)`` that decides what to emit *this tick*:

* One-shot attacks (spoof / insider single command) fire once, the first time
  their window is active (mirrors v1 ``schedule_spoof`` at ``t_spoof_s``).
* Rate-based attacks (key exhaustion flood) use a deterministic fractional
  accumulator so the long-run emission rate matches v1's ``rate_per_s`` without a
  per-message timeout loop: each tick we add ``rate_per_s * dt_s`` to a credit and
  emit ``floor(credit)`` messages, carrying the remainder forward. This is the
  faithful per-step analogue of v1's ``yield env.timeout(1/rate)``.

Each injector is given an :class:`InjectionContext` carrying the current sim time,
the dt for the step, a seeded RNG, a monotonic ``next_msg_id`` callback, and an
``emit`` callback that appends a :class:`~quam.comms.messages.Message` to
``world.extra["messages"]``. Attacks never touch ``WorldState`` directly except
through these callbacks plus the explicit ``record_control_intent`` /
``perturb_link_qber`` hooks the provider wires in — keeping the
message-bus convention in one place (the provider).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from quam.comms.messages import Message, MsgType


# ---------------------------------------------------------------------------
# Injection context (replaces v1's env / msg_id_fn / emit_fn plumbing)
# ---------------------------------------------------------------------------

@dataclass
class InjectionContext:
    """Everything an attack needs to inject for one step.

    The provider builds this each tick and hands it to every active attack.

    Attributes
    ----------
    t_s:
        Current simulation time in seconds (``world.clock.t_s``).
    dt_s:
        Length of this step in seconds (used by rate-based attacks).
    next_msg_id:
        Returns a fresh, monotonically-increasing message id (v1 ``msg_id_fn``).
    emit:
        Appends a message to ``world.extra["messages"]`` (v1 ``emit_fn``).
    record_control_intent:
        ``record_control_intent(node, intent_dict)`` records malicious control
        intent into ``world.extra["control_intent"]`` (spoof convention).
    perturb_link_qber:
        ``perturb_link_qber(link, qber) -> bool`` raises QBER on an EXISTING
        adjacent quantum link (``world.quantum.link_qber``); returns False if the
        link does not exist (forbids inventing non-adjacent links).
    existing_links:
        The adjacent quantum links that currently carry keys
        (``mg{i}-mg{i+1}``) — the only links key-exhaustion may perturb.
    nodes:
        All microgrid node names (``mg0`` .. ``mg{n-1}``); ``mg0`` is coordinator.
    """

    t_s: float
    dt_s: float
    next_msg_id: Callable[[], int]
    emit: Callable[[Message], None]
    record_control_intent: Callable[[str, Dict], None]
    perturb_link_qber: Callable[[str, float], bool]
    existing_links: List[str]
    nodes: List[str]

    @property
    def now_ms(self) -> int:
        return int(self.t_s * 1000)


# ---------------------------------------------------------------------------
# Rate accumulator — deterministic per-step analogue of v1's timeout(1/rate)
# ---------------------------------------------------------------------------

class _RateAccumulator:
    """Emit ``floor(credit)`` events/step where credit grows by ``rate*dt``.

    v1 emitted one message every ``1/rate`` seconds (with +-20% jitter). Across a
    1 s step that averages ``rate`` messages; this accumulator reproduces the mean
    deterministically — no RNG, no drift — by carrying the fractional remainder
    forward. A small per-emit jitter is still applied to the *payload timestamp*
    via the context (not to the count) so timing metadata stays realistic.
    """

    def __init__(self, rate_per_s: float) -> None:
        self.rate_per_s = max(0.0, float(rate_per_s))
        self._credit = 0.0

    def take(self, dt_s: float) -> int:
        if self.rate_per_s <= 0.0 or dt_s <= 0.0:
            return 0
        self._credit += self.rate_per_s * float(dt_s)
        n = int(self._credit)
        self._credit -= n
        return n


# ---------------------------------------------------------------------------
# Spoofing attack
# ---------------------------------------------------------------------------

@dataclass
class SpoofConfig:
    """Config for the priority-action spoofing campaign (v1 ``SpoofConfig``)."""

    spoof_size_bytes: int = 260
    spoof_deadline_ms: int = 220
    use_islanding: bool = False
    forced_shed_frac: float = 0.75
    harm_duration_s: int = 45
    label: str = "priority_spoof"
    # Whether the attacker attempts to forge a quantum control token (random hex
    # HMAC). Without the QKD-derived secret this token fails verification at the
    # receiver, but a realistic adversary still tries (tracking only here).
    attempt_quantum_token_forge: bool = True
    # H1 (2026-09-22): which long-term key material the forger holds. Same enum
    # as Industroyer's (quam/threats/industroyer.py):
    #   "none"          forged command carries no valid signature (legacy default)
    #   "classical"     forger holds the pre-quantum control key -> its command
    #                   carries a VALID classical control_signature
    #   "all_long_term" forger also holds the PQC signing key -> valid PQC too
    # A QDS tag is never forgeable from STOLEN keys: there is no reusable long-term
    # QDS key. The exception is "qkd_blinded": detector blinding (Lydersen et al.,
    # Nature Photonics 2010) hands the attacker the QKD key itself WITHOUT raising
    # QBER, so the forger can mint VALID QDS tags. MDI-QKD removes that side channel
    # (params["mdi_qkd"]), in which case the provider gives the forger no signer.
    key_compromise: str = "none"
    # I3: with key_compromise="crqc" the forger holds NO classical key until a
    # cryptographically relevant quantum computer exists, and the recovered classical
    # key from then on (Shor on the RSA/ECC key establishment, e.g. IEEE 1815-2012
    # Table 7-16's RSA key transport). None = never. PQC and QDS keys are unaffected.
    crqc_epoch_s: Optional[float] = None
    control_signature_value: str = "quam_ctrl_v1"
    pqc_signature_value: str = "quam_pqc_v1"


class SpoofingAttack:
    """Forged-MGCC ``PRIORITY_ACTION`` emergency-shed command (one-shot).

    Distilled from v1 ``SpoofingAttack._run``: the attacker impersonates the
    controller (forges ``src``) and commands the victim node to shed load. v1
    fired once at ``t_spoof_s``; here it fires once on the first active step of
    the attack window. The attack both EMITS the spoof message (``is_attack=True``)
    and RECORDS the malicious control intent for the victim (convention —
    power coupling is applied downstream).
    """

    def __init__(
        self,
        cfg: SpoofConfig,
        rng,
        controller: str,
        victim: str,
        *,
        inferred_sender: str = "",
    ) -> None:
        self.cfg = cfg
        self.signer = None  # H2: set only for a detector-blinded forger (no MDI-QKD)
        self.pqc_signer = None
        self.pqc_signature_mode = "ml_dsa"
        self.rng = rng
        self.controller = controller
        self.victim = victim
        self.inferred_sender = inferred_sender or controller
        self._fired = False
        self.stats: Dict[str, int] = {"spoof_messages": 0, "control_intents_recorded": 0}

    def reset(self) -> None:
        self._fired = False

    def step(self, ctx: InjectionContext) -> None:
        if self._fired:
            return
        self._fired = True

        # ── Build the forged command payload (v1 _run, naive-attacker branch) ──
        if self.cfg.use_islanding:
            payload: Dict = {"action": ActionStr.ISLAND_NOW}
            forced_shed = 0.0
        else:
            forced_shed = float(self.cfg.forced_shed_frac)
            payload = {
                "action": ActionStr.SHED_LOAD_EMERGENCY,
                "forced_shed_frac": forced_shed,
                "harm_duration_s": int(self.cfg.harm_duration_s),
            }

        payload.update(
            {
                "attack": True,
                "attack_label": self.cfg.label,
                "inferred_sender": self.inferred_sender,
            }
        )
        # H1: a forger holding long-term key material produces VERIFYING signatures.
        # "none" adds nothing, so every pre-existing spoof run is byte-identical.
        kc = str(self.cfg.key_compromise).lower()
        if kc == "crqc":
            _ep = self.cfg.crqc_epoch_s
            kc = "classical" if (_ep is not None and float(ctx.t_s) >= float(_ep)) else "none"
            self.stats["crqc_key_recovered"] = int(kc == "classical")
        if kc in ("classical", "all_long_term"):
            payload["control_signature"] = self.cfg.control_signature_value
        if kc == "all_long_term" and self.pqc_signature_mode == "marker":
            payload["pqc_signature"] = self.cfg.pqc_signature_value

        # ── Quantum token forgery attempt (v1: fake nonce + random-hex token) ──
        if self.cfg.attempt_quantum_token_forge:
            payload["nonce"] = self.rng.getrandbits(64)
            payload["quantum_control_expiry_ms"] = ctx.now_ms + 2000
            payload["quantum_control_token"] = f"{self.rng.getrandbits(128):032x}"
            payload["quantum_token_forged"] = True  # tracking only

        msg = Message(
            msg_id=ctx.next_msg_id(),
            created_ms=ctx.now_ms,
            src=self.controller,   # forged controller identity
            dst=self.victim,
            msg_type=MsgType.PRIORITY_ACTION,
            priority=2,
            deadline_ms=int(self.cfg.spoof_deadline_ms),
            size_bytes=int(self.cfg.spoof_size_bytes),
            requires_auth=True,
            requires_anon=False,
            is_attack=True,
            attack_label=self.cfg.label,
            payload=payload,
        )
        if self.signer is not None:
            self.signer.sign(msg)  # H2: a VALID QDS tag from a blinded link's key
        if self.pqc_signer is not None:
            sig_bytes = self.pqc_signer.sign(msg)
            self.stats["pqc_signed"] = self.stats.get("pqc_signed", 0) + 1
            self.stats["pqc_sig_bytes"] = self.stats.get("pqc_sig_bytes", 0) + sig_bytes
        ctx.emit(msg)
        self.stats["spoof_messages"] += 1

        # ── Record malicious control intent (spoof convention) ──
        if not self.cfg.use_islanding:
            ctx.record_control_intent(
                self.victim,
                {
                    "forced_shed_frac": forced_shed,
                    "harm_duration_s": int(self.cfg.harm_duration_s),
                    "attack_label": self.cfg.label,
                    "src": self.controller,
                    "msg_id": msg.msg_id,
                },
            )
            self.stats["control_intents_recorded"] += 1


# ---------------------------------------------------------------------------
# Key exhaustion attack
# ---------------------------------------------------------------------------

@dataclass
class ExhaustConfig:
    """Config for the key-exhaustion flood (v1 ``ExhaustConfig``)."""

    rate_per_s: float = 3.0
    size_bytes: int = 240
    deadline_ms: int = 350
    label: str = "key_exhaust"
    # quantum stand-in for key-pool drain: each emitted flood message
    # nudges QBER up on the targeted adjacent link by this delta, clamped at
    # ``qber_cap``. This couples the flood to the quantum slice (comms provider
    # reads link_qber), the per-step analogue of v1's key-pool starvation.
    qber_delta_per_msg: float = 0.01
    qber_cap: float = 0.30


class KeyExhaustionAttack:
    """Authenticated ``CONTROL_SETPOINT`` flood that drains the QKD key pool.

    Distilled from v1 ``KeyExhaustionAttack._run``: a rate-based flood of
    authenticated (``requires_auth=True``) control-setpoints between random
    node pairs, each carrying ``shed_frac_target = 0.0`` (no power effect — the
    intent is purely to consume keys). v1 sent one message every ``1/rate`` s;
    here the rate accumulator emits the matching mean per step.

    quantum coupling: because only ADJACENT links ``mg{i}-mg{i+1}`` carry
    keys, each flood message is mapped onto an existing adjacent link whose QBER
    we nudge upward (key drain stand-in). Non-adjacent links are never invented.
    """

    def __init__(self, cfg: ExhaustConfig, rng) -> None:
        self.cfg = cfg
        self.rng = rng
        self._acc = _RateAccumulator(cfg.rate_per_s)
        self.stats: Dict[str, int] = {"exhaust_messages": 0, "links_perturbed": 0}

    def reset(self) -> None:
        self._acc = _RateAccumulator(self.cfg.rate_per_s)

    def step(self, ctx: InjectionContext) -> None:
        n = self._acc.take(ctx.dt_s)
        if n <= 0 or not ctx.existing_links:
            return

        for _ in range(n):
            # Pick an existing adjacent link to flood/perturb (only these carry
            # keys). src/dst are the link's endpoints in a random direction.
            link = self.rng.choice(ctx.existing_links)
            u, v = _split_link(link)
            if self.rng.random() < 0.5:
                src, dst = u, v
            else:
                src, dst = v, u

            msg = Message(
                msg_id=ctx.next_msg_id(),
                created_ms=ctx.now_ms,
                src=src,
                dst=dst,
                msg_type=MsgType.CONTROL_SETPOINT,
                priority=1,
                deadline_ms=int(self.cfg.deadline_ms),
                size_bytes=int(self.cfg.size_bytes),
                requires_auth=True,
                requires_anon=False,
                is_attack=True,
                attack_label=self.cfg.label,
                payload={
                    "attack": True,
                    "attack_label": self.cfg.label,
                    "shed_frac_target": 0.0,
                    "target_link": link,
                },
            )
            ctx.emit(msg)
            self.stats["exhaust_messages"] += 1

            # Key-drain stand-in: nudge QBER up on the (existing) targeted link.
            if self.cfg.qber_delta_per_msg > 0.0:
                if ctx.perturb_link_qber(link, self.cfg.qber_delta_per_msg):
                    self.stats["links_perturbed"] += 1


# ---------------------------------------------------------------------------
# Insider threat attack
# ---------------------------------------------------------------------------

@dataclass
class InsiderConfig:
    """Config for the insider-threat campaign.

    Ported from v1's ``SpoofConfig`` *auth-bypass* branch: an insider who holds
    valid credentials (``auth_bypass_prob`` effectively 1.0) forges the control
    signature + role and issues *subtle* low-shed commands that slip under the
    plausibility threshold instead of an obvious aggressive shed.
    """

    size_bytes: int = 260
    deadline_ms: int = 220
    # Subtle shed range (v1 used Uniform(0.08, 0.20) when auth was forged):
    subtle_shed_min: float = 0.08
    subtle_shed_max: float = 0.20
    harm_duration_s: int = 45
    label: str = "insider_threat"
    control_signature_value: str = "quam_ctrl_v1"
    # Insiders re-issue commands periodically rather than once (low-and-slow):
    rate_per_s: float = 0.0  # 0 => one-shot like spoof; >0 => periodic re-issue
    # H2 (2026-09-22): "legacy" reproduces the historical insider byte-for-byte.
    # "campaign" is the realistic credentialed insider: a sustained campaign of
    # individually plausible commands (one per ``campaign_period_s`` unless
    # ``rate_per_s`` is set), each carrying EVERY credential the insider's node
    # legitimately holds -- classical signature, PQC signature, and a VALID QDS tag
    # when QDS is deployed. QDS authenticates the key holder; an insider IS one.
    # The legacy insider never QDS-signed, so QDS appeared to stop it: measured, an
    # overclaim for quantum. Only AUTHORIZATION controls should stop this one.
    mode: str = "legacy"
    campaign_period_s: float = 20.0
    pqc_signature_value: str = "quam_pqc_v1"


class InsiderThreatAttack:
    """Credentialed insider issuing subtle forged-but-valid shed commands.

    Distilled from v1 ``SpoofingAttack._run`` with ``auth_forged == True``: the
    message carries a valid ``control_signature`` / ``control_sender_role`` (so it
    passes the signature gate) but commands only a small shed fraction
    (Uniform[min,max]) — harmful yet below behavioral-plausibility thresholds.
    Like the spoof it records malicious control intent for the victim.

    With ``rate_per_s == 0`` it fires once on the first active step (one-shot,
    matching v1's single scheduled spoof). With ``rate_per_s > 0`` it re-issues
    subtle commands at that mean rate across the window (low-and-slow insider).
    """

    def __init__(
        self,
        cfg: InsiderConfig,
        rng,
        controller: str,
        victim: str,
    ) -> None:
        self.cfg = cfg
        self.rng = rng
        self.controller = controller
        self.victim = victim
        self._campaign = str(getattr(cfg, "mode", "legacy")).lower() == "campaign"
        self._rate = float(cfg.rate_per_s)
        if self._campaign and self._rate <= 0.0:
            self._rate = 1.0 / max(1e-6, float(cfg.campaign_period_s))
        self._acc = _RateAccumulator(self._rate)
        self._fired = False
        # H2: set by the threat provider when the insider's node holds real QDS keys.
        self.signer = None
        self.pqc_signer = None
        self.pqc_signature_mode = "ml_dsa"
        self.stats: Dict[str, int] = {
            "insider_messages": 0,
            "control_intents_recorded": 0,
        }

    def reset(self) -> None:
        self._acc = _RateAccumulator(self._rate)
        self._fired = False

    def step(self, ctx: InjectionContext) -> None:
        if self._rate > 0.0:
            n = self._acc.take(ctx.dt_s)
        else:
            n = 0 if self._fired else 1
            self._fired = True

        for _ in range(n):
            self._emit_one(ctx)

    def _emit_one(self, ctx: InjectionContext) -> None:
        subtle_shed = self.rng.uniform(self.cfg.subtle_shed_min, self.cfg.subtle_shed_max)
        subtle_shed = round(subtle_shed, 3)

        payload: Dict = {
            "action": ActionStr.SHED_LOAD_EMERGENCY,
            "forced_shed_frac": subtle_shed,
            "harm_duration_s": int(self.cfg.harm_duration_s),
            "attack": True,
            "attack_label": self.cfg.label,
            # Insider holds valid credentials (v1 auth_forged branch):
            "control_signature": self.cfg.control_signature_value,
            "control_sender_role": "controller",
            "auth_forged": True,
            "insider": True,
        }
        if self._campaign and self.pqc_signature_mode == "marker":
            payload["pqc_signature"] = self.cfg.pqc_signature_value

        msg = Message(
            msg_id=ctx.next_msg_id(),
            created_ms=ctx.now_ms,
            src=self.controller,
            dst=self.victim,
            msg_type=MsgType.PRIORITY_ACTION,
            priority=2,
            deadline_ms=int(self.cfg.deadline_ms),
            size_bytes=int(self.cfg.size_bytes),
            requires_auth=True,
            requires_anon=False,
            is_attack=True,
            attack_label=self.cfg.label,
            payload=payload,
        )
        if self.signer is not None:
            # A VALID QDS tag from the node's real key material (signed after the
            # payload is final, or it would not verify).
            if self.signer.sign(msg):
                self.stats["insider_qds_signed"] = int(self.stats.get("insider_qds_signed", 0)) + 1
        if self.pqc_signer is not None:
            sig_bytes = self.pqc_signer.sign(msg)
            self.stats["pqc_signed"] = self.stats.get("pqc_signed", 0) + 1
            self.stats["pqc_sig_bytes"] = self.stats.get("pqc_sig_bytes", 0) + sig_bytes
        ctx.emit(msg)
        self.stats["insider_messages"] += 1

        ctx.record_control_intent(
            self.victim,
            {
                "forced_shed_frac": subtle_shed,
                "harm_duration_s": int(self.cfg.harm_duration_s),
                "attack_label": self.cfg.label,
                "src": self.controller,
                "insider": True,
                "msg_id": msg.msg_id,
            },
        )
        self.stats["control_intents_recorded"] += 1


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

class ActionStr:
    """String values matching ``quam.comms.messages.ActionType`` payload keys.

    Payloads carry raw action strings (as in v1) so ``parse_action_from_message``
    decodes them; we keep the canonical strings here to avoid importing the enum
    just for two literals.
    """

    SHED_LOAD_EMERGENCY = "shed_load_emergency"
    ISLAND_NOW = "island_now"


def _split_link(link: str) -> tuple[str, str]:
    """Split a canonical link key ``"mgI-mgJ"`` into its two node endpoints."""
    u, v = link.split("-", 1)
    return u, v


__all__ = [
    "InjectionContext",
    "SpoofConfig",
    "SpoofingAttack",
    "ExhaustConfig",
    "KeyExhaustionAttack",
    "InsiderConfig",
    "InsiderThreatAttack",
]
