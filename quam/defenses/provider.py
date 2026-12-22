"""Policy-driven defense provider for QuAM v2.

``PolicyDefenseProvider`` is the defense federate. It builds a
:class:`~quam.defenses.gates.PolicyGate` from the scenario's defense strategy,
then on each ``step`` evaluates the control messages emitted this tick, records
an allow/block/ignore verdict per message, and accumulates the integrity KPIs.

Contract (from ``quam.core.interfaces.DefenseProvider``):

* ``setup(scenario, rng)`` — resolve the defense strategy from
  ``scenario.params`` (keys ``defense`` | ``defense_strategy`` | ``strategy``)
  and the degraded threshold (``degraded_threshold``); build the gate.
* ``step(world)`` — for each actionable control message in
  ``world.extra["messages"]``:
    - parse a :class:`ControlAction`;
    - assemble the target node's grid state from ``world.grid`` + ``world.comms``;
    - call the gate; append ``(msg_id, ActionDecision)`` to
      ``world.extra["defense_decisions"]``;
    - tally the verdict against ground truth (``msg.is_attack``).
  The gate's quantum-aware degraded mode is driven by each message's
  ``secret_fraction_path_mean`` payload field (set upstream). When that field is
  absent and the scenario carries QBER on ``world.quantum``, we derive a path
  secret fraction from the analytic BB84 bound so degraded-mode strategies still
  engage. ``world.quantum.link_qber`` also feeds the intrusion detector.

WorldState usage:
  reads  : ``world.extra["delivered_messages"]`` (falling back to
           ``world.extra["messages"]`` before the layered comms lands),
           ``world.extra["control_intent"]`` (raw malicious intent, keyed
           ``mg{i}``), ``world.grid.{shed_kw,served_kw}``,
           ``world.comms.control_quality``, ``world.grid.frequency_hz``,
           ``world.quantum.link_qber``.
  writes : ``world.extra["defense_decisions"]`` (list of ``(msg_id, ActionDecision)``),
           ``world.extra["accepted_control_intent"]`` (raw intent filtered by
           per-message verdict + delivery, keyed ``mg{i}`` — consumed by power),
           ``world.extra["defense_stats"]`` (gate counters),
           ``world.extra["defense_kpis"]`` (cumulative integrity KPIs).

Closed loop: after the gate loop, ``step`` reduces raw
``control_intent`` × the per-message verdicts it just produced × delivery into
``accepted_control_intent``. An intent is accepted iff its producing message
(linked via the intent's ``"msg_id"``) was delivered this tick and its verdict
is ``allow``; otherwise it is omitted. This is the seam that makes a *blocked*
spoof diverge from an *allowed* one in EENS.
"""
from __future__ import annotations

import re

import random
from typing import Any, Dict, List, Optional, Tuple

from ..core.interfaces import DefenseProvider, WorldState
from ..core.loop_keys import (
    ACCEPTED_CONTROL_INTENT,
    CONTROL_INTENT,
    DEFENSE_DECISIONS,
    DELIVERED_MESSAGES,
    MESSAGES,
    QBA_AGREED_DECISION,
)
from ..quantum.analytic import QKDLinkParameters
from ..comms.messages import (
    ActionDecision,
    Message,
    parse_action_from_message,
)

from .config import get_defense_config
from .gates import GateConfig, IntrusionDetector, PolicyGate
from .kpi import IntegrityTally


# Default staleness budget (ms) for the gate's stale-command check, matching v1
# MicrogridParams.staleness_ms. Overridable via scenario.params["staleness_ms"].
_DEFAULT_STALENESS_MS = 2000

# Default effect-window duration (s) for an accepted command whose intent dict
# carries no ``harm_duration_s`` (spoof/insider intents always set it; this is a
# safety default). The accepted command's forced-shed floor persists for this
# many seconds after acceptance (harm-window fix).
_DEFAULT_HARM_DURATION_S = 60


def _resolve_strategy(params: Dict[str, Any]) -> str:
    for key in ("defense", "defense_strategy", "strategy"):
        if key in params and params[key] is not None:
            return str(params[key])
    return "none"


def _link_qber_to_edge(link: str) -> Tuple[str, str]:
    """Split a ``"mgA-mgB"`` link key into an ``(A, B)`` edge tuple."""
    if "-" in link:
        a, b = link.split("-", 1)
        return a, b
    return link, link


def _forced_shed(intent: Dict[str, Any]) -> float:
    """Read ``forced_shed_frac`` from an intent dict (0.0 if absent/malformed)."""
    try:
        return float(intent.get("forced_shed_frac", 0.0))
    except (TypeError, ValueError):
        return 0.0


class PolicyDefenseProvider(DefenseProvider):
    """Classical policy-gate defense federate (quantum-aware degraded mode)."""

    name = "defense"

    def __init__(self) -> None:
        self.rng: random.Random = random.Random()
        self.strategy: str = "none"
        self.degraded_threshold: str = "moderate"
        self.cfg: GateConfig = get_defense_config("none")
        self.intrusion_detector: Optional[IntrusionDetector] = None
        self.gate: Optional[PolicyGate] = None
        self.staleness_ms: int = _DEFAULT_STALENESS_MS

        # Cumulative integrity accounting across the whole run.
        self.integrity = IntegrityTally()

        # If True, derive a per-message secret fraction from world.quantum QBER
        # when the message has no secret_fraction_path_mean (lets degraded-mode
        # strategies engage in self-contained / gate-only test harnesses).
        self.derive_secret_fraction: bool = True

        # Count of actionable control messages the gate has evaluated this run.
        self._messages_seen: int = 0

        # QSS k-of-n catastrophic-command gate (None -> disabled).
        self.qss_authorizer = None
        self.qss_gate: Optional[Dict[str, Any]] = None

        # Q-BA: byzantine-agreement catastrophic-command gate (None -> disabled).
        self.qba_gate: Optional[Dict[str, Any]] = None

        # Accepted-command effect windows, per victim mg{i} (fix).
        # Once a command is accepted (delivered + allow), its power effect must
        # persist for its full ``harm_duration_s`` even though the threat provider
        # emits the spoof (and records control_intent) on ONLY ONE tick. Defense
        # owns the effect window here so power can stay a pure per-tick actuator
        # (its transient floor, C1). Each entry:
        # mg -> {"accepted_at_ms": int, "expires_at_ms": int, "intent": dict}
        # ``expires_at_ms`` is exclusive: active while now_ms < expires_at_ms.
        self._active_cmds: Dict[str, Dict[str, Any]] = {}

    # ------------------------------------------------------------------
    def setup(self, scenario, rng: random.Random) -> None:
        self.rng = rng
        params = dict(getattr(scenario, "params", {}) or {})

        self.strategy = _resolve_strategy(params)
        self.degraded_threshold = str(params.get("degraded_threshold", "moderate"))
        self.staleness_ms = int(params.get("staleness_ms", _DEFAULT_STALENESS_MS))
        self.derive_secret_fraction = bool(params.get("defense_derive_secret_fraction", True))

        self.cfg = get_defense_config(self.strategy, self.degraded_threshold)

        # Allow scenario to inject the legitimate control source(s) for ACL +
        # control-signature value, so hardened profiles don't blanket-block the
        # real coordinator. Defaults match v1's coordinator id (mg0).
        # P1.4: ``authority_acl`` arms ONLY the IEC 62351-8 source ACL (allowed source = the
        # command authority), with no SL profile, for the common-authority sensitivity of
        # pure quantum C. Absent -> unchanged.
        if params.get("authority_acl"):
            self.cfg.enable_control_acl = True
        acl_sources = params.get("defense_allowed_control_sources")
        if acl_sources is not None:
            # I5: "@authority" (the catalog's default) means the command authority's
            # own source(s): mg0 under "cluster" (byte-identical), the DERMS under
            # "utility".
            from ..net.qtopology import authorities, command_authority
            _resolved: list = []
            for _src in acl_sources:
                _src = str(_src)
                _resolved.extend(authorities(command_authority(params)) if _src == "@authority" else [_src])
            self.cfg.allowed_control_sources = tuple(_resolved)
        elif self.cfg.enable_control_acl and not self.cfg.allowed_control_sources:
            # I5: the default allowed source follows the command-authority mode --
            # mg0 under "cluster" (today, byte-identical), the DERMS under "utility".
            from ..net.qtopology import authorities, command_authority
            self.cfg.allowed_control_sources = tuple(authorities(command_authority(params)))
        if "defense_control_signature_value" in params:
            self.cfg.control_signature_value = str(params["defense_control_signature_value"])

        # command_signing = "none" (default) | "qds". Additive/opt-in
        # Absent -> require_qds_signature stays
        # False -> byte-identical existing behavior.
        command_signing = str(params.get("command_signing", "none")).lower()
        self.cfg.require_qds_signature = command_signing == "qds"
        # I3: opt-in PQC command signatures (the PQC-migrated arm). Absent -> False.
        if params.get("pqc_command_signing"):
            self.cfg.require_pqc_signature = True
        self.cfg.pqc_signature_mode = str(params.get("pqc_signature_mode", "ml_dsa")).lower()
        self.cfg.pqc_signature_value = str(params.get("pqc_signature_value", self.cfg.pqc_signature_value))
        if self.cfg.pqc_signature_mode not in ("ml_dsa", "marker"):
            raise ValueError("pqc_signature_mode must be 'ml_dsa' or 'marker'")
        self.pqc_verifier = None
        self.pqc_backend = None
        pqc_armed = (self.cfg.require_pqc_signature or bool(params.get("pqc")) or
                     str(params.get("qkd_failure_policy", "fail_closed")) in
                     ("fallback_pqc", "hybrid_pqc"))
        if pqc_armed:
            if self.cfg.pqc_signature_mode == "marker":
                self.pqc_backend = "marker"
            else:
                from ..crypto.mldsa import CommandVerifier, backend, issuer_keys
                from ..net.qtopology import authorities, command_authority

                self.pqc_backend = backend()
                issuers = {f"mg{i}" for i in range(int(scenario.n_microgrids))}
                issuers.update(authorities(command_authority(params)))
                issuers.update(self.cfg.allowed_control_sources)
                legit = params.get("legit_traffic")
                if legit:
                    default_issuer = "mg1" if command_authority(params) == "cluster" else authorities(command_authority(params))[0]
                    issuers.add(str(legit.get("signer", default_issuer)) if isinstance(legit, dict) else default_issuer)
                seed = int(getattr(scenario, "seed", 0))
                ring = {issuer: issuer_keys(seed, issuer, self.pqc_backend)[0]
                        for issuer in sorted(issuers)}
                self.pqc_verifier = CommandVerifier(ring, self.pqc_backend)
        # H1 -- selective quantum deployment + QKD-failure policy (opt-in; absent ->
        # empty scope + fail_closed -> byte-identical).
        _scope = params.get("qds_protected_mgs")
        if _scope:
            self.cfg.qds_scope_mgs = tuple(str(m) for m in _scope)
        self.cfg.qkd_failure_policy = str(params.get("qkd_failure_policy", "fail_closed"))
        self._outage_rate_eps = float(params.get("qkd_outage_rate_eps_bps", 1e-9))
        self.qds_verifier = None
        if self.cfg.require_qds_signature:
            # Imported lazily (not at module top) so quam.defenses has no
            # HARD import-time dependency on quam.proto for scenarios that
            # never opt in — mirrors the duck-typed collaborator contract
            # gates.py itself documents (Any-typed qds_verifier param).
            from ..proto.quantum.qds import QDSVerifier

            n_mg = int(getattr(scenario, "n_microgrids", 3))
            qds_n_bits = int(params.get("qds_n_bits", 128))
            from ..net.qtopology import resolve_qkd_links  # I2: keyed link set (None = chain)
            self.qds_verifier = QDSVerifier(n_microgrids=n_mg, n_bits=qds_n_bits,
                                            links=resolve_qkd_links(params, n_mg))
            # Deterministic key provisioning from a DEDICATED rng stream (not
            # the shared `self.rng`), so QDS key material doesn't perturb any
            # other defense-provider RNG draw count/order.
            from ..core.rng import derive_rng

            qds_rng = derive_rng(int(getattr(scenario, "seed", 0)), "defense_qds")
            self.qds_verifier.setup_keys(qds_rng)

        # catastrophic_command_threshold = absent (default) |
        # {"forced_shed_frac_min": F, "k": K, "n": N}. Additive/opt-in
        # Absent -> qss_authorizer stays None ->
        # byte-identical existing behavior. Gates ONLY forced_shed_frac
        # magnitude (the one real, already-triggerable lever confirmed by
        # direct codebase read) -- ActionType.ISLAND_NOW wiring is a disclosed,
        # NOT-built scope boundary.
        self.qss_authorizer = None
        self.qss_gate = None
        cct = params.get("catastrophic_command_threshold")
        if cct is not None:
            from ..proto.quantum.qss import QSSAuthorizer

            n_mg = int(getattr(scenario, "n_microgrids", 3))
            k = int(cct.get("k", 2))
            n = int(cct.get("n", n_mg))
            mgccs = [f"mg{i}" for i in range(n)]
            self.qss_gate = {
                "forced_shed_frac_min": float(cct.get("forced_shed_frac_min", 0.5)),
                "k": k,
                "n": n,
            }
            self.qss_authorizer = QSSAuthorizer(mgccs=mgccs, k=k, n=n)
            from ..core.rng import derive_rng as _derive_rng_qss

            qss_rng = _derive_rng_qss(int(getattr(scenario, "seed", 0)), "defense_qss")
            self.qss_authorizer.setup_keys(qss_rng)

        # Q-BA: byzantine_agreement_threshold = absent (default) |
        # {"forced_shed_frac_min": F}. Additive/opt-in:
        # absent -> qba_gate stays None -> byte-
        # identical existing behavior. Gates the SAME forced_shed_frac lever
        # QSS gates (one level up: a committed multi-round agreement instead
        # of a static k-of-n share-check) -- consumes
        # world.extra[QBA_AGREED_DECISION], which quam.scenarios.runner's
        # ByzantineAgreementProvider publishes (a SEPARATE opt-in, params
        # ["byzantine_agreement"] -- both must be armed together for this
        # gate to ever see a committed decision; see qba.py's module
        # docstring for the disclosed "nothing yet drives a legitimate round"
        # limitation).
        self.qba_gate = None
        bat = params.get("byzantine_agreement_threshold")
        if bat is not None:
            self.qba_gate = {
                "forced_shed_frac_min": float(bat.get("forced_shed_frac_min", 0.5)),
            }

        self.intrusion_detector = (
            IntrusionDetector() if self.cfg.block_during_intrusion else None
        )
        from ..quantum.analytic import resolve_hardware
        self._qkd_hw = resolve_hardware(params.get("quantum_hardware"), params)
        self._qkd_dist = params.get("quantum_link_distance_km", 10.0)
        self.gate = PolicyGate(
            self.cfg,
            intrusion_detector=self.intrusion_detector,
            qds_verifier=self.qds_verifier,
            pqc_verifier=self.pqc_verifier,
        )
        self.integrity = IntegrityTally()
        self._messages_seen = 0
        self._active_cmds = {}  # deterministic: no accepted commands at t0

    # ------------------------------------------------------------------
    def step(self, world: WorldState) -> None:
        gate = self.gate
        if gate is None:
            return

        now_s = int(world.clock.t_s)

        # Feed the intrusion detector this tick's QBER samples (per edge).
        if self.intrusion_detector is not None:
            for link, qber in (getattr(world.quantum, "link_qber", {}) or {}).items():
                edge = _link_qber_to_edge(link)
                if edge not in self.intrusion_detector.baselines:
                    hw = self._qkd_hw
                    d = self._qkd_dist.get(link, 10.0) if isinstance(self._qkd_dist, dict) else self._qkd_dist
                    base = 0.0
                    if hw.e_detector is not None:
                        base = QKDLinkParameters.from_hardware(hw, float(d)).effective_qber(hw.e_detector)
                    self.intrusion_detector.baselines[edge] = base
                self.intrusion_detector.record_qber(now_s, edge, float(qber))

        # refill the QDS verifier's per-link key pools from the REAL
        # per-tick world.quantum.link_key_rate_bps
        # — QKDKeyPool is private provider state, so qds.py owns fresh pool
        # instances here, refilled from the published rate every tick).
        if self.qds_verifier is not None:
            rate_map = dict(getattr(world.quantum, "link_key_rate_bps", {}) or {})
            self.qds_verifier.refill(rate_map, float(world.clock.step_s))
            # H1: a destination is in QKD OUTAGE when every chain link touching it
            # publishes ~zero key rate this tick. This is what the QKD endpoints
            # themselves observe about their own links -- and exactly the signal a
            # downgrade attacker manipulates. Never reads ground truth.
            eps = getattr(self, "_outage_rate_eps", 1e-9)
            incident: Dict[str, List[float]] = {}
            for link, rate in rate_map.items():
                for mg in re.findall(r"mg\d+", str(link)):
                    incident.setdefault(mg, []).append(float(rate))
            gate.set_qkd_outage({mg for mg, rs in incident.items() if rs and max(rs) <= eps})

        # Judge *delivered* control. Tolerant read so this works both before AND
        # after the layered comms: once LayeredCommsProvider publishes
        # ``delivered_messages`` the gate judges only what actually arrived this
        # tick; until then it falls back to the raw ``messages`` bus (
        # scaffold semantics).
        messages: List[Message] = list(
            world.extra.get(DELIVERED_MESSAGES, world.extra.get(MESSAGES, [])) or []
        )
        # F3: BusResetProvider is retired from the chain,
        # so nothing clears the per-tick decision log any more. Reset it here at the
        # start of the gate pass so it holds only *this* tick's verdicts -- matching
        # the loop_keys "rewritten each tick" contract and preventing unbounded growth.
        # (Cumulative integrity KPIs live on self.integrity, not this list.)
        world.extra[DEFENSE_DECISIONS] = []
        decisions = world.extra[DEFENSE_DECISIONS]

        # msg_id -> latest ActionDecision decided *this tick* (for the reduction).
        decisions_this_tick: Dict[int, ActionDecision] = {}
        # msg_ids of control messages judged delivered this tick (for the
        # reduction's delivery test — an intent is only accepted if its producing
        # message actually landed).
        delivered_ids: set = set()

        for msg in messages:
            if not getattr(msg, "is_control", False):
                continue  # only actionable control traffic passes the gate

            action = parse_action_from_message(msg)
            if action is None:
                continue

            delivered_ids.add(msg.msg_id)
            self._messages_seen += 1
            # scaffold: messages are evaluated at the on-deliver point
            # (v1 ran the gate from the network's deliver hook). There is no full
            # delivery system yet, so a message surfacing this tick is treated as
            # delivered now if the comms layer hasn't already stamped it. This
            # lets the gate's wall-clock staleness check use real message age
            # instead of rejecting everything as "never delivered".
            if msg.delivered_ms is None:
                msg.delivered_ms = now_s * 1000
            self._ensure_secret_fraction(msg, world)
            grid_state = self._grid_state_for(msg.dst, world)

            decision, _delay_ms = gate.decide(
                now_s=now_s,
                msg=msg,
                action=action,
                staleness_ms=self.staleness_ms,
                grid_state=grid_state,
            )

            decisions.append((msg.msg_id, decision))
            decisions_this_tick[msg.msg_id] = decision
            self.integrity.record(msg, decision)

        # ── The closing move: raw intent × verdict × delivery → accepted,
        #    persisted across each accepted command's harm-duration window ──
        now_ms = now_s * 1000
        world.extra[ACCEPTED_CONTROL_INTENT] = self._reduce_accepted_intent(
            world, decisions_this_tick, delivered_ids, now_ms
        )

        # Publish cumulative snapshots for downstream metrics/inspection.
        world.extra["defense_stats"] = dict(gate.stats)
        kpis = self.integrity.summary()
        if self.pqc_backend is not None:
            threat_stats = world.extra.get("threat_stats", {}) or {}
            sources = (world.extra.get("pqc_legit_signing", {}), threat_stats.get("spoof", {}),
                       threat_stats.get("insider", {}))
            kpis.update({
                "pqc_sig_backend": self.pqc_backend,
                "pqc_sig_signed": sum(int(s.get("pqc_signed", 0)) for s in sources),
                "pqc_sig_verified_ok": self.pqc_verifier.verified_ok if self.pqc_verifier else 0,
                "pqc_sig_verify_fail": self.pqc_verifier.verify_fail if self.pqc_verifier else 0,
                "pqc_sig_replay_blocked": self.pqc_verifier.replay_blocked if self.pqc_verifier else 0,
                "pqc_sig_bytes_total": sum(int(s.get("pqc_sig_bytes", 0)) for s in sources),
            })
        world.extra["defense_kpis"] = kpis

    # ------------------------------------------------------------------
    # Closed-loop reduction: accepted_control_intent (with harm-window fix)
    # ------------------------------------------------------------------
    def _reduce_accepted_intent(
        self,
        world: WorldState,
        decisions_this_tick: Dict[int, ActionDecision],
        delivered_ids: set,
        now_ms: int,
    ) -> Dict[str, dict]:
        """Raw ``control_intent`` × per-message verdict × delivery, **persisted
        across each accepted command's ``harm_duration_s`` window**.

        Two phases:

        **A — admit new acceptances this tick.** For each raw
        ``control_intent[mg]`` (keyed ``mg{i}``, carrying its producing message's
        ``"msg_id"``): accept it iff that message was **delivered this tick** AND
        its gate decision is ``allow`` (including ``allow``-with-delay). Reject
        (never enters) if ``block``/``ignore``, or dropped / never delivered / no
        verdict yet (in flight). An accepted command opens/refreshes an effect
        window ``[now_ms, now_ms + harm_duration_s*1000)`` in ``self._active_cmds``
        (min one clock step, so a 0-duration command still acts on its landing
        tick). Re-acceptance for the same ``mg`` refreshes the window; among
        simultaneously-active commands the **max ``forced_shed_frac``** wins.

        **B — publish the overlay + expire.** Publish every command in
        ``self._active_cmds`` still within its window (``now_ms < expires_at_ms``)
        and drop those past it. Persistence does **not** require re-delivery — the
        overlay is maintained from tracked state until it expires. This is why a
        one-shot spoof (threat records intent on a single tick) sheds for its full
        ``harm_duration_s`` instead of a single tick: defense owns the effect
        window; power stays a pure per-tick actuator (its transient floor, C1).

        A blocked/ignored/dropped command never enters the window (unchanged), so
        the block→low-EENS divergence holds and grows with the window length.
        """
        raw_intent = world.extra.get(CONTROL_INTENT, {}) or {}

        # Minimum window = one clock step, so a delivered+allowed command always
        # actuates at least on its landing tick (guards harm_duration_s <= 0).
        step_ms = max(1, int(round(float(getattr(world.clock, "step_s", 1.0)) * 1000)))

        # ── Phase A: admit new acceptances this tick into the effect windows ──
        for mg, intent in raw_intent.items():
            if not isinstance(intent, dict):
                continue

            msg_id = intent.get("msg_id")
            # No linkage to a producing message → cannot verify it passed the
            # gate; do not actuate an unattributable intent.
            if msg_id is None:
                continue
            # Must have actually been delivered this tick AND have a verdict.
            if msg_id not in delivered_ids:
                continue  # dropped / never delivered / not yet arrived
            decision = decisions_this_tick.get(msg_id)
            if decision is None:
                continue  # in flight — no verdict yet, do not accept
            if str(decision.decision) != "allow":
                continue  # block / ignore → reject (never enters the window)

            # QSS k-of-n gate. A gate-passing message may still carry
            # a catastrophic forced_shed_frac forged by a SINGLE apparent
            # source -- plausibility/signature/ACL checks above are all
            # per-message, with no multi-party concept. Require >= k genuine
            # Shamir co-signer shares before this
            # intent is admitted into the effect-window overlay.
            if self.qss_authorizer is not None and self.qss_gate is not None:
                if _forced_shed(intent) >= self.qss_gate["forced_shed_frac_min"]:
                    if not self.qss_authorizer.verify_cosigned(msg_id, intent.get("qss_shares")):
                        continue  # rejected: insufficient genuine k-of-n co-signers

            # Q-BA: QDS-authenticated detectable-BA gate. A gate-
            # passing catastrophic forced_shed_frac intent is admitted only
            # if a COMMITTED Q-BA decision exists for its request_id (==
            # msg_id, same convention QSS uses) -- reads ONLY the published
            # world.extra[QBA_AGREED_DECISION] map (real observables: a
            # committed/aborted flag from a real QDS-verified agreement
            # round), no ground-truth oracle fields.
            if self.qba_gate is not None:
                if _forced_shed(intent) >= self.qba_gate["forced_shed_frac_min"]:
                    decisions = world.extra.get(QBA_AGREED_DECISION, {}) or {}
                    record = decisions.get(msg_id)
                    if not isinstance(record, dict) or not record.get("committed", False):
                        continue  # rejected: no committed Q-BA agreement for this request

            self._admit_accepted_command(mg, intent, now_ms, step_ms)

        # ── Phase B: publish the still-active overlay; expire the rest ──
        accepted: Dict[str, dict] = {}
        for mg in list(self._active_cmds.keys()):
            rec = self._active_cmds[mg]
            if now_ms >= int(rec["expires_at_ms"]):
                del self._active_cmds[mg]  # window elapsed → command expires
                continue
            accepted[mg] = dict(rec["intent"])  # copy: power must not mutate state
        return accepted

    def _admit_accepted_command(
        self, mg: str, intent: Dict[str, Any], now_ms: int, step_ms: int
    ) -> None:
        """Open/refresh the effect window for a freshly accepted command at ``mg``.

        The window runs ``[now_ms, now_ms + harm_duration_s*1000)`` (min one
        step). If a command is already active for ``mg``, keep the **max**
        ``forced_shed_frac`` (worst accepted command wins) and **extend** the
        window to the later expiry so re-acceptance never truncates an in-progress
        effect.
        """
        try:
            harm_s = int(intent.get("harm_duration_s", _DEFAULT_HARM_DURATION_S))
        except (TypeError, ValueError):
            harm_s = _DEFAULT_HARM_DURATION_S
        window_ms = max(step_ms, harm_s * 1000)
        new_expires = now_ms + window_ms
        candidate = dict(intent)

        existing = self._active_cmds.get(mg)
        if existing is None:
            self._active_cmds[mg] = {
                "accepted_at_ms": now_ms,
                "expires_at_ms": new_expires,
                "intent": candidate,
            }
            return

        # Refresh/extend: worst shed wins, and never shorten the active window.
        chosen_intent = (
            candidate
            if _forced_shed(candidate) >= _forced_shed(existing["intent"])
            else existing["intent"]
        )
        existing["intent"] = chosen_intent
        existing["expires_at_ms"] = max(int(existing["expires_at_ms"]), new_expires)
        existing["accepted_at_ms"] = min(int(existing["accepted_at_ms"]), now_ms)

    # ------------------------------------------------------------------
    # Quantum coupling: secret fraction for degraded-mode hysteresis
    # ------------------------------------------------------------------
    def _ensure_secret_fraction(self, msg: Message, world: WorldState) -> None:
        """If a message lacks ``secret_fraction_path_mean`` but QBER is known,
        fill it from the analytic BB84 bound so degraded-mode logic can engage."""
        if not self.derive_secret_fraction:
            return
        msg.payload = msg.payload or {}
        if "secret_fraction_path_mean" in msg.payload:
            return
        qber_map = getattr(world.quantum, "link_qber", {}) or {}
        if not qber_map:
            return
        # Use the worst (max) QBER on the securing path as a conservative proxy.
        worst_qber = max(float(q) for q in qber_map.values())
        msg.payload["secret_fraction_path_mean"] = _secret_fraction_bb84(worst_qber)

    # ------------------------------------------------------------------
    # Grid-state assembly for the plausibility checker
    # ------------------------------------------------------------------
    def _grid_state_for(self, dst: str, world: WorldState) -> Dict[str, float]:
        """Assemble the plausibility-checker view of node ``dst`` from the world.

        ``shed``           = shed_kw / (served_kw + shed_kw) at the node.
        ``deficit_ratio``  = same shed ratio (served-vs-demand deficit proxy).
        ``control_quality``= world.comms.control_quality[dst].
        ``frequency_hz``   = world.grid.frequency_hz (system-wide).
        """
        served = float((getattr(world.grid, "served_kw", {}) or {}).get(dst, 0.0))
        shed = float((getattr(world.grid, "shed_kw", {}) or {}).get(dst, 0.0))
        demand = served + shed
        shed_frac = (shed / demand) if demand > 0 else 0.0
        cq = float((getattr(world.comms, "control_quality", {}) or {}).get(dst, 1.0))
        freq = float(getattr(world.grid, "frequency_hz", 60.0))
        return {
            "shed": shed_frac,
            "deficit_ratio": shed_frac,
            "control_quality": cq,
            "frequency_hz": freq,
        }

    # ------------------------------------------------------------------
    def teardown(self) -> None:
        """No external resources; KPIs remain readable on ``self.integrity``."""
        return None


# ---------------------------------------------------------------------------
# Local analytic BB84 secret fraction (Shor-Preskill + CASCADE, f_EC = 1.16)
# ---------------------------------------------------------------------------
# Mirrors quam.quantum.analytic.secret_fraction_bb84 but is inlined here so the
# defense package has NO dependency on the quantum package (the gate is
# payload-driven; this is only a convenience proxy for self-contained harnesses).

import math


def _h2(p: float) -> float:
    if p <= 0.0 or p >= 1.0:
        return 0.0
    return -p * math.log2(p) - (1.0 - p) * math.log2(1.0 - p)


def _secret_fraction_bb84(qber: float, f_ec: float = 1.16) -> float:
    q = max(0.0, min(0.5, float(qber)))
    r = 1.0 - _h2(q) - f_ec * _h2(q)
    return max(0.0, r)


__all__ = ["PolicyDefenseProvider"]
