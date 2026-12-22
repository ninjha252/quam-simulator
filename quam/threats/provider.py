"""Analytic threat provider — attack-injection federate for QuAM v2.

``AnalyticThreatProvider`` conforms to
:class:`~quam.core.interfaces.ThreatProvider`. In ``setup`` it reads the attack
configuration out of ``scenario.params`` and builds a list of configured attacks
each paired with an active **time window** ``[start_s, end_s)``. In ``step`` it
injects — for every window that contains ``world.clock.t_s`` — by handing each
active attack an :class:`~quam.threats.attacks.InjectionContext` wired to the
message-bus convention:

* attack messages this tick      -> ``world.extra["messages"]`` (``is_attack=True``)
* spoof/insider control intent   -> ``world.extra["control_intent"][node]``
* key-exhaustion QBER nudges      -> ``world.quantum.link_qber[link]`` (existing
  adjacent links only), with the link's already-published
  ``world.quantum.link_fidelity[link]`` refreshed in the same mutation so the
  (QBER, fidelity) pair stays on the Werner-state curve the quantum backends
  derive it from

and aggregate attack statistics    -> ``world.extra["threat_stats"]``.

This is deliberately *analytic / per-step*: v1's simpy attack processes are
distilled into "what does each attack emit on this step" (see
:mod:`quam.threats.attacks`). No event loop, no full delivery system (that is
the delivery model) — we only emit, record intent, perturb existing links, and stat.

Scenario params (all optional; sensible defaults; under ``scenario.params``)
---------------------------------------------------------------------------
Global::

    attacks                list[str]  which attacks to enable; subset of
                                       {"spoof","key_exhaust","insider"}.
                                       Default: [] (no attacks -> no-op provider).
    attack_start_s         float      default window start for every attack.
    attack_end_s           float      default window end for every attack.
    quantum_noise_model    str        (read, not owned) the scenario-level channel
                                       noise model shared with the quantum
                                       backends, used ONLY to refresh a perturbed
                                       link's ``link_fidelity`` on the same
                                       QBER->fidelity curve they publish with.

Per-attack overrides (each a dict; window keys ``start_s``/``end_s`` optional)::

    spoof:        {start_s,end_s, controller, victim, forced_shed_frac,
                   harm_duration_s, spoof_size_bytes, spoof_deadline_ms,
                   use_islanding, label, attempt_quantum_token_forge}
    key_exhaust:  {start_s,end_s, rate_per_s, size_bytes, deadline_ms, label,
                   qber_delta_per_msg, qber_cap}
    insider:      {start_s,end_s, controller, victim, subtle_shed_min,
                   subtle_shed_max, harm_duration_s, rate_per_s, label,
                   size_bytes, deadline_ms, control_signature_value}

Defaults for ``controller`` / ``victim``: coordinator is ``mg0``; the default
victim is ``mg1`` (first managed node), falling back to ``mg0`` for a 1-node grid.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple
import random

from quam.core.interfaces import ThreatProvider, WorldState
from quam.quantum.analytic import NoiseModel, fidelity_from_qber, resolve_noise_model
from quam.threats import foothold as _foothold
from quam.threats import quantum_signer as _qsig

from .attacks import (
    ExhaustConfig,
    InjectionContext,
    InsiderConfig,
    InsiderThreatAttack,
    KeyExhaustionAttack,
    SpoofConfig,
    SpoofingAttack,
)


# Names recognised in the ``attacks`` list.
_SPOOF = "spoof"
_KEY_EXHAUST = "key_exhaust"
_INSIDER = "insider"
_KNOWN_ATTACKS = (_SPOOF, _KEY_EXHAUST, _INSIDER)


@dataclass
class _Scheduled:
    """One configured attack bound to an active ``[start_s, end_s)`` window."""

    name: str
    attack: Any
    start_s: float
    end_s: float

    def active(self, t_s: float) -> bool:
        return self.start_s <= t_s < self.end_s


class AnalyticThreatProvider(ThreatProvider):
    """Pure-Python attack-injection federate (no new deps, analytic per-step)."""

    name = "threat"

    # Default attack window if the scenario does not specify one.
    _DEFAULT_START_S = 0.0
    _DEFAULT_END_S = 1e18  # effectively "always on" unless overridden

    def __init__(self) -> None:
        self.rng: random.Random = random.Random()
        self.scheduled: List[_Scheduled] = []
        self.nodes: List[str] = []
        self.coordinator: str = "mg0"
        self._msg_id: int = 0
        self._last_t_s: Optional[float] = None
        self._noise_model: NoiseModel = NoiseModel.DEPOLARIZING

    # ------------------------------------------------------------------
    def setup(self, scenario, rng: random.Random) -> None:
        self.rng = rng
        params: Dict[str, Any] = dict(getattr(scenario, "params", {}) or {})
        self._foothold_params = params  # G8: attacker physical placement

        n = max(1, int(getattr(scenario, "n_microgrids", 3)))
        self.nodes = [f"mg{i}" for i in range(n)]
        self.coordinator = self.nodes[0]
        # I5: under the "utility" command authority the DERMS issues commands, so a
        # forger impersonates it by default. "cluster" (default) keeps mg0.
        from quam.net.qtopology import authorities, command_authority
        _mode = command_authority(dict(getattr(scenario, "params", {}) or {}))
        if _mode != "cluster":
            self.coordinator = authorities(_mode)[0]
        default_victim = self.nodes[1] if n > 1 else self.nodes[0]

        # Same scenario-level channel-physics param both quantum backends read
        # (``quantum_noise_model``): needed so a perturbed link's fidelity is
        # refreshed on the SAME QBER->fidelity curve the backends publish with.
        self._noise_model = resolve_noise_model(params.get("quantum_noise_model"))

        default_start = float(params.get("attack_start_s", self._DEFAULT_START_S))
        default_end = float(params.get("attack_end_s", self._DEFAULT_END_S))

        enabled = self._normalize_enabled(params.get("attacks", []))

        self.scheduled = []
        self._msg_id = 0
        self._last_t_s = None

        for name in enabled:
            cfg_dict = dict(params.get(name, {}) or {})
            start_s = float(cfg_dict.get("start_s", default_start))
            end_s = float(cfg_dict.get("end_s", default_end))

            if name == _SPOOF:
                attack = self._build_spoof(cfg_dict, default_victim)
            elif name == _KEY_EXHAUST:
                attack = self._build_key_exhaust(cfg_dict)
            elif name == _INSIDER:
                attack = self._build_insider(cfg_dict, default_victim)
            else:  # pragma: no cover - guarded by _normalize_enabled
                continue

            self.scheduled.append(
                _Scheduled(name=name, attack=attack, start_s=start_s, end_s=end_s)
            )

        # H2 (2026-09-22): hand REAL QDS key material to the two adversaries who hold
        # it. A campaign insider signs with its own node's keys; a detector-blinded
        # forger learned the link key -- unless MDI-QKD is deployed, which removes the
        # detector side channel. See quam/threats/quantum_signer.py. Nothing is
        # attached otherwise, so every pre-existing scenario is byte-identical.
        self._signers = []
        if _qsig.qds_armed(params):
            seed = int(getattr(scenario, "seed", 0))
            for sched in self.scheduled:
                a = sched.attack
                wants = ((isinstance(a, InsiderThreatAttack) and getattr(a, "_campaign", False))
                         or (isinstance(a, SpoofingAttack)
                             and str(a.cfg.key_compromise).lower() == "qkd_blinded"
                             and not _qsig.mdi_qkd(params)))
                if wants:
                    from quam.net.qtopology import resolve_qkd_links  # I2
                    a.signer = _qsig.NodeQDSSigner(n, seed, int(params.get("qds_n_bits", 128)),
                                                   links=resolve_qkd_links(params, n))
                    self._signers.append(a.signer)

    # ------------------------------------------------------------------
    def step(self, world: WorldState) -> None:
        if not self.scheduled:
            return

        t_s = float(world.clock.t_s)
        dt_s = world.clock.step_s if self._last_t_s is None else (t_s - self._last_t_s)
        if dt_s <= 0:
            dt_s = world.clock.step_s
        self._last_t_s = t_s

        # H2: keep attacker key pools fed from the REAL published key rate every tick
        # (like the legitimate sender), so a starved channel starves them too.
        for _sg in getattr(self, "_signers", ()):
            _sg.refill(world)

        active = [s for s in self.scheduled if s.active(t_s)]
        if not active:
            return

        # Adjacent quantum links that currently carry keys (mg{i}-mg{i+1}).
        existing_links = list(getattr(world.quantum, "link_qber", {}) or {})

        ctx = InjectionContext(
            t_s=t_s,
            dt_s=dt_s,
            next_msg_id=self._next_msg_id,
            emit=lambda msg: self._emit(
                world, _foothold.place(msg, getattr(self, "_foothold_params", {}))),
            record_control_intent=lambda node, intent: self._record_intent(world, node, intent),
            perturb_link_qber=lambda link, delta: self._perturb_qber(world, link, delta),
            existing_links=existing_links,
            nodes=list(self.nodes),
        )

        for sched in active:
            sched.attack.step(ctx)

        self._publish_stats(world)

    # ------------------------------------------------------------------
    # message-bus convention helpers
    # ------------------------------------------------------------------
    def _next_msg_id(self) -> int:
        self._msg_id += 1
        return self._msg_id

    @staticmethod
    def _emit(world: WorldState, msg) -> None:
        world.extra.setdefault("messages", []).append(msg)

    @staticmethod
    def _record_intent(world: WorldState, node: str, intent: Dict) -> None:
        world.extra.setdefault("control_intent", {})[node] = dict(intent)

    def _perturb_qber(self, world: WorldState, link: str, delta: float) -> bool:
        """Raise QBER on an EXISTING adjacent link; refuse to invent new links.

        Returns True if the link existed (and was perturbed), False otherwise —
        honouring the limitation that only adjacent chain links carry
        keys.

        The link's published fidelity is refreshed in the SAME mutation
        so providers downstream of ``threat`` in the
        tick order (power, defense, metrics) read the world after this write,
        and both quantum backends derive fidelity from QBER via
        :func:`~quam.quantum.analytic.fidelity_from_qber` under the scenario's
        noise model — so a bumped QBER must carry its matching fidelity within
        the same tick, not one tick late. Refresh-only-if-present: like the
        link rule above, this never invents state a quantum provider hasn't
        published.
        """
        link_qber = getattr(world.quantum, "link_qber", None)
        if not link_qber or link not in link_qber:
            return False
        cap = self._qber_cap_for(link)
        link_qber[link] = min(cap, float(link_qber[link]) + float(delta))
        link_fidelity = getattr(world.quantum, "link_fidelity", None)
        if link_fidelity is not None and link in link_fidelity:
            link_fidelity[link] = fidelity_from_qber(link_qber[link], self._noise_model)
        return True

    def _qber_cap_for(self, link: str) -> float:
        """Per-attack QBER cap for a link's key-exhaustion perturbation."""
        for sched in self.scheduled:
            if sched.name == _KEY_EXHAUST:
                return float(getattr(sched.attack.cfg, "qber_cap", 0.30))
        return 0.30

    def _publish_stats(self, world: WorldState) -> None:
        stats: Dict[str, Dict[str, int]] = {}
        for sched in self.scheduled:
            stats[sched.name] = dict(getattr(sched.attack, "stats", {}))
        world.extra["threat_stats"] = stats

    # ------------------------------------------------------------------
    # Builders
    # ------------------------------------------------------------------
    @staticmethod
    def _normalize_enabled(value: Any) -> List[str]:
        """Coerce the ``attacks`` param into an ordered list of known names."""
        if value is None:
            return []
        if isinstance(value, str):
            items = [value]
        else:
            try:
                items = list(value)
            except TypeError:
                return []
        out: List[str] = []
        for item in items:
            name = str(item).strip().lower()
            if name in _KNOWN_ATTACKS and name not in out:
                out.append(name)
        return out

    def _build_spoof(self, cfg_dict: Dict[str, Any], default_victim: str) -> SpoofingAttack:
        controller = str(cfg_dict.get("controller", self.coordinator))
        victim = str(cfg_dict.get("victim", default_victim))
        cfg = SpoofConfig(
            spoof_size_bytes=int(cfg_dict.get("spoof_size_bytes", SpoofConfig.spoof_size_bytes)),
            spoof_deadline_ms=int(cfg_dict.get("spoof_deadline_ms", SpoofConfig.spoof_deadline_ms)),
            use_islanding=bool(cfg_dict.get("use_islanding", SpoofConfig.use_islanding)),
            forced_shed_frac=float(cfg_dict.get("forced_shed_frac", SpoofConfig.forced_shed_frac)),
            harm_duration_s=int(cfg_dict.get("harm_duration_s", SpoofConfig.harm_duration_s)),
            label=str(cfg_dict.get("label", SpoofConfig.label)),
            key_compromise=str(cfg_dict.get("key_compromise", SpoofConfig.key_compromise)),
            crqc_epoch_s=(None if cfg_dict.get("crqc_epoch_s") is None
                          else float(cfg_dict["crqc_epoch_s"])),
            attempt_quantum_token_forge=bool(
                cfg_dict.get("attempt_quantum_token_forge", SpoofConfig.attempt_quantum_token_forge)
            ),
        )
        return SpoofingAttack(
            cfg,
            self.rng,
            controller=controller,
            victim=victim,
            inferred_sender=str(cfg_dict.get("inferred_sender", controller)),
        )

    def _build_key_exhaust(self, cfg_dict: Dict[str, Any]) -> KeyExhaustionAttack:
        cfg = ExhaustConfig(
            rate_per_s=float(cfg_dict.get("rate_per_s", ExhaustConfig.rate_per_s)),
            size_bytes=int(cfg_dict.get("size_bytes", ExhaustConfig.size_bytes)),
            deadline_ms=int(cfg_dict.get("deadline_ms", ExhaustConfig.deadline_ms)),
            label=str(cfg_dict.get("label", ExhaustConfig.label)),
            qber_delta_per_msg=float(
                cfg_dict.get("qber_delta_per_msg", ExhaustConfig.qber_delta_per_msg)
            ),
            qber_cap=float(cfg_dict.get("qber_cap", ExhaustConfig.qber_cap)),
        )
        return KeyExhaustionAttack(cfg, self.rng)

    def _build_insider(self, cfg_dict: Dict[str, Any], default_victim: str) -> InsiderThreatAttack:
        controller = str(cfg_dict.get("controller", self.coordinator))
        victim = str(cfg_dict.get("victim", default_victim))
        cfg = InsiderConfig(
            size_bytes=int(cfg_dict.get("size_bytes", InsiderConfig.size_bytes)),
            deadline_ms=int(cfg_dict.get("deadline_ms", InsiderConfig.deadline_ms)),
            subtle_shed_min=float(cfg_dict.get("subtle_shed_min", InsiderConfig.subtle_shed_min)),
            subtle_shed_max=float(cfg_dict.get("subtle_shed_max", InsiderConfig.subtle_shed_max)),
            harm_duration_s=int(cfg_dict.get("harm_duration_s", InsiderConfig.harm_duration_s)),
            label=str(cfg_dict.get("label", InsiderConfig.label)),
            control_signature_value=str(
                cfg_dict.get("control_signature_value", InsiderConfig.control_signature_value)
            ),
            rate_per_s=float(cfg_dict.get("rate_per_s", InsiderConfig.rate_per_s)),
            mode=str(cfg_dict.get("mode", InsiderConfig.mode)),
            campaign_period_s=float(cfg_dict.get("campaign_period_s", InsiderConfig.campaign_period_s)),
        )
        return InsiderThreatAttack(cfg, self.rng, controller=controller, victim=victim)


__all__ = ["AnalyticThreatProvider"]
