"""Defense gate primitives + policy/admission gates for QuAM v2.

Faithful port of the *defense* half of v1 ``quam_microgrid/quam/threat.py``
(``GateConfig``, ``AdmissionGate``, ``PolicyGate`` and the behavioral-defense
helper classes). The attack-injection half of v1 ``threat.py`` belongs to the
``quam.threats`` subpackage and is intentionally NOT ported here.

What changed vs v1 (mechanical decoupling only — logic preserved verbatim in
spirit):

  * **No SimPy.** v1 ``PolicyGate.decide`` / ``AdmissionGate.decide`` took a
    ``simpy.Environment`` purely to read ``env.now`` (simulation seconds). Here
    the caller passes ``now_s`` (and the gate derives ``now_ms = now_s * 1000``),
    so this module has zero external dependencies beyond ``quam.comms.messages``.
  * **No quantum import.** v1 imported ``secret_fraction_bb84`` for unrelated
    helpers; the gate itself only ever read the secret fraction from the message
    payload key ``secret_fraction_path_mean`` (set upstream by comms/quantum).
    That payload-driven behavior is preserved exactly; the helper conversions
    live in ``quam.quantum`` and are not needed here.
  * **Grid state is injected.** v1 ``PolicyGate._get_grid_state`` reached into
    live microgrid objects. Here the provider passes a plain
    ``{"shed", "deficit_ratio", "control_quality", "frequency_hz"}`` dict
    (assembled from ``world.grid`` / ``world.comms``), keeping the gate pure.

The ``PolicyGate.decide`` pipeline order, every blocking branch, and every
``stats`` counter are ported unchanged from v1.
"""
from __future__ import annotations

import re

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
import hashlib

from ..comms.messages import (
    ActionDecision,
    ActionType,
    ControlAction,
    Message,
    MsgType,
    should_ignore_as_stale,
)


# ---------------------------------------------------------------------------
# Intrusion detector (QBER-anomaly monitor)
# ---------------------------------------------------------------------------

@dataclass
class IntrusionDetector:
    """Detects quantum-channel attacks via per-edge QBER monitoring.

    Records QBER samples per edge, keeps a sliding ``window_size_s`` window, and
    raises an alert when the windowed mean QBER exceeds ``qber_threshold`` (given
    at least ``min_samples`` samples).
    """

    qber_threshold: float = 0.025          # floor: the legacy fixed value
    qber_margin: float = 0.015             # alarm = hardware baseline + margin (0.025 - 0.010 legacy)
    window_size_s: int = 30
    min_samples: int = 3

    _history: Dict[Tuple[str, str], List[Tuple[int, float]]] = field(default_factory=dict)
    baselines: Dict[Tuple[str, str], float] = field(default_factory=dict)
    alerts: List[Dict[str, Any]] = field(default_factory=list)

    def threshold_for(self, edge: Tuple[str, str]) -> float:
        return max(self.qber_threshold, self.baselines.get(edge, 0.0) + self.qber_margin)

    def record_qber(self, t_s: int, edge: Tuple[str, str], qber: float) -> Optional[Dict[str, Any]]:
        if edge not in self._history:
            self._history[edge] = []
        self._history[edge].append((t_s, qber))

        cutoff = t_s - self.window_size_s
        self._history[edge] = [(t, q) for t, q in self._history[edge] if t >= cutoff]

        recent = [q for _, q in self._history[edge]]
        if len(recent) >= self.min_samples:
            avg_qber = sum(recent) / len(recent)
            thr = self.threshold_for(edge)
            if avg_qber > thr:
                alert = {
                    "t_s": t_s,
                    "edge": f"{edge[0]}-{edge[1]}",
                    "avg_qber": avg_qber,
                    "threshold": thr,
                    "samples": len(recent),
                }
                self.alerts.append(alert)
                return alert
        return None

    def has_recent_alert(self, t_s: int, lookback_s: int = 60) -> bool:
        return any(t_s - a["t_s"] < lookback_s for a in self.alerts)

    def get_recent_alerts(self, t_s: int, lookback_s: int = 60) -> List[Dict[str, Any]]:
        return [a for a in self.alerts if t_s - a["t_s"] < lookback_s]


# ---------------------------------------------------------------------------
# Command signature tracker (replay detection)
# ---------------------------------------------------------------------------

@dataclass
class SignatureTracker:
    """Tracks command signatures to detect repeated/replay attacks."""

    cooldown_s: int = 30
    max_repetitions: int = 2

    _recent: Dict[str, List[int]] = field(default_factory=dict)

    def _compute_signature(self, msg: Message, action: ControlAction) -> str:
        data = (
            f"{msg.src}:{msg.dst}:{action.action_type.value}:"
            f"{action.target_shed_frac}:{action.duration_s}"
        )
        return hashlib.md5(data.encode()).hexdigest()[:16]

    def is_repeated(self, t_s: int, msg: Message, action: ControlAction) -> bool:
        sig = self._compute_signature(msg, action)

        cutoff = t_s - self.cooldown_s
        if sig in self._recent:
            self._recent[sig] = [t for t in self._recent[sig] if t >= cutoff]

        if sig in self._recent and len(self._recent[sig]) >= self.max_repetitions:
            return True

        if sig not in self._recent:
            self._recent[sig] = []
        self._recent[sig].append(t_s)
        return False


# ---------------------------------------------------------------------------
# Per-(src,dst) rate limiter
# ---------------------------------------------------------------------------

@dataclass
class PerSourceRateLimiter:
    """Track message rates per (src, dst) pair instead of a single global counter.

    Prevents an attacker from consuming the global rate budget and rate-limiting
    legitimate messages alongside attack traffic.
    """

    max_rate_per_s: float = 2.0
    window_s: int = 10
    burst_multiplier: float = 3.0
    burst_window_s: int = 2

    _counters: Dict[str, List[int]] = field(default_factory=dict)

    def _key(self, src: str, dst: str) -> str:
        return f"{src}->{dst}"

    def check_and_record(self, t_s: int, src: str, dst: str) -> bool:
        """Returns True if the rate limit is exceeded (should block)."""
        k = self._key(src, dst)
        if k not in self._counters:
            self._counters[k] = []

        cutoff = t_s - self.window_s
        self._counters[k] = [t for t in self._counters[k] if t >= cutoff]

        count = len(self._counters[k])
        allowed_in_window = int(self.max_rate_per_s * self.window_s)

        burst_cutoff = t_s - self.burst_window_s
        burst_count = sum(1 for t in self._counters[k] if t >= burst_cutoff)
        burst_allowed = int(self.max_rate_per_s * self.burst_multiplier * self.burst_window_s)

        self._counters[k].append(t_s)
        return count >= allowed_in_window or burst_count >= burst_allowed


# ---------------------------------------------------------------------------
# Per-source (all-destinations) rate limiter
# ---------------------------------------------------------------------------

@dataclass
class SourceRateLimiter:
    """Track message rates per source across all destinations.

    Catches fan-out floods that evade per-(src,dst) limits by rotating dst.
    """

    max_rate_per_s: float = 2.0
    window_s: int = 10
    burst_multiplier: float = 3.0
    burst_window_s: int = 2

    _counters: Dict[str, List[int]] = field(default_factory=dict)

    def check_and_record(self, t_s: int, src: str) -> bool:
        s = str(src)
        if s not in self._counters:
            self._counters[s] = []

        cutoff = t_s - self.window_s
        self._counters[s] = [t for t in self._counters[s] if t >= cutoff]

        count = len(self._counters[s])
        allowed_in_window = int(self.max_rate_per_s * self.window_s)

        burst_cutoff = t_s - self.burst_window_s
        burst_count = sum(1 for t in self._counters[s] if t >= burst_cutoff)
        burst_allowed = int(self.max_rate_per_s * self.burst_multiplier * self.burst_window_s)

        self._counters[s].append(t_s)
        return count >= allowed_in_window or burst_count >= burst_allowed


# ---------------------------------------------------------------------------
# Behavioral plausibility checker
# ---------------------------------------------------------------------------

@dataclass
class PlausibilityChecker:
    """Validate whether PRIORITY_ACTION shed commands are plausible for the grid.

    V11-tuned thresholds (ported verbatim): relaxed to keep the false-positive
    rate low while still catching the attack profile (large unjustified shed).
    """

    max_shed_step: float = 0.35
    healthy_shed_threshold: float = 0.40
    healthy_deficit_max: float = 0.10

    _cmd_history: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)
    stats: Dict[str, int] = field(default_factory=lambda: {
        "checked": 0,
        "blocked_excessive_step": 0,
        "blocked_implausible": 0,
        "blocked_frequency_mismatch": 0,
        "passed": 0,
    })

    def check(
        self,
        *,
        msg: Message,
        action: ControlAction,
        current_shed: float,
        deficit_ratio: float,
        control_quality: float,
        frequency_hz: float = 60.0,
    ) -> Tuple[bool, str]:
        """Returns (is_plausible, reason)."""
        self.stats["checked"] += 1

        if action.action_type != ActionType.SHED_LOAD_EMERGENCY:
            self.stats["passed"] += 1
            return True, "non_shed_action"

        requested = float(action.target_shed_frac) if action.target_shed_frac is not None else 0.0

        # Check 1: excessive step up from near-zero shedding under healthy conditions.
        step = requested - current_shed
        if step > self.max_shed_step and current_shed < 0.10:
            if control_quality > 0.6 and deficit_ratio < 0.15:
                self.stats["blocked_excessive_step"] += 1
                return False, f"excessive_step({step:.2f}_from_{current_shed:.2f})"

        # Check 2: high shed when the grid is healthy (core implausibility check).
        if (
            requested >= self.healthy_shed_threshold
            and deficit_ratio < self.healthy_deficit_max
            and control_quality > 0.7
        ):
            self.stats["blocked_implausible"] += 1
            return False, f"implausible(shed={requested:.2f}_deficit={deficit_ratio:.2f})"

        # Check 3: frequency-mismatch — high emergency shed with frequency at nominal.
        freq_deviation = abs(frequency_hz - 60.0)
        if (
            requested >= 0.45
            and freq_deviation < 0.5
            and deficit_ratio < 0.08
        ):
            self.stats["blocked_frequency_mismatch"] += 1
            return False, f"freq_mismatch(shed={requested:.2f}_freq_dev={freq_deviation:.2f}Hz)"

        dst = msg.dst
        if dst not in self._cmd_history:
            self._cmd_history[dst] = []
        self._cmd_history[dst].append({
            "t_ms": int(msg.created_ms),
            "shed": requested,
            "src": msg.src,
        })
        self._cmd_history[dst] = self._cmd_history[dst][-20:]

        self.stats["passed"] += 1
        return True, "plausible"


# ---------------------------------------------------------------------------
# Cross-node attack correlator
# ---------------------------------------------------------------------------

@dataclass
class CrossNodeCorrelator:
    """Detect coordinated attacks: one source targeting many nodes quickly."""

    correlation_window_s: int = 30
    max_simultaneous_targets: int = 1
    include_control_setpoint: bool = False

    _recent_priority_actions: List[Dict[str, Any]] = field(default_factory=list)
    _blocked_sources: Dict[str, int] = field(default_factory=dict)
    stats: Dict[str, int] = field(default_factory=lambda: {
        "correlated_attacks_detected": 0,
        "messages_blocked_by_correlation": 0,
    })

    def record_and_check(self, t_s: int, msg: Message) -> Tuple[bool, str]:
        """Returns (is_suspicious, reason). True means block."""
        consider = (msg.msg_type == MsgType.PRIORITY_ACTION) or (
            self.include_control_setpoint and msg.msg_type == MsgType.CONTROL_SETPOINT
        )
        if not consider:
            return False, ""

        if msg.src in self._blocked_sources:
            if t_s < self._blocked_sources[msg.src]:
                self.stats["messages_blocked_by_correlation"] += 1
                return True, "correlated_attack_source"
            del self._blocked_sources[msg.src]

        self._recent_priority_actions.append({"t_s": t_s, "src": msg.src, "dst": msg.dst})
        cutoff = t_s - self.correlation_window_s
        self._recent_priority_actions = [
            r for r in self._recent_priority_actions if r["t_s"] >= cutoff
        ]

        src_targets = set(r["dst"] for r in self._recent_priority_actions if r["src"] == msg.src)
        if len(src_targets) > self.max_simultaneous_targets:
            self._blocked_sources[msg.src] = t_s + self.correlation_window_s
            self.stats["correlated_attacks_detected"] += 1
            return True, f"coordinated_attack({len(src_targets)}_targets)"

        return False, ""


# ---------------------------------------------------------------------------
# Quarantine manager (safe-mode isolation)
# ---------------------------------------------------------------------------

@dataclass
class QuarantineManager:
    """Safe-mode isolation: block external PRIORITY_ACTION, allow CONTROL_SETPOINT."""

    duration_s: int = 120
    cooldown_s: int = 60

    _quarantine_until: Dict[str, int] = field(default_factory=dict)
    _last_trigger: Dict[str, int] = field(default_factory=dict)
    stats: Dict[str, int] = field(default_factory=lambda: {
        "quarantines_activated": 0,
        "messages_blocked_quarantine": 0,
        "legitimate_allowed_during_quarantine": 0,
    })

    def trigger(self, t_s: int, node: str) -> bool:
        if node in self._last_trigger and (t_s - self._last_trigger[node]) < self.cooldown_s:
            return False
        self._quarantine_until[node] = t_s + self.duration_s
        self._last_trigger[node] = t_s
        self.stats["quarantines_activated"] += 1
        return True

    def is_quarantined(self, t_s: int, node: str) -> bool:
        if node not in self._quarantine_until:
            return False
        if t_s >= self._quarantine_until[node]:
            del self._quarantine_until[node]
            return False
        return True

    def check_message(self, t_s: int, msg: Message) -> Tuple[bool, str]:
        """Returns (should_block, reason)."""
        if not self.is_quarantined(t_s, msg.dst):
            return False, ""

        if msg.msg_type == MsgType.CONTROL_SETPOINT:
            self.stats["legitimate_allowed_during_quarantine"] += 1
            return False, ""

        if msg.msg_type == MsgType.PRIORITY_ACTION:
            self.stats["messages_blocked_quarantine"] += 1
            return True, "quarantine_active"

        return False, ""


# ---------------------------------------------------------------------------
# Gate configuration
# ---------------------------------------------------------------------------

@dataclass
class GateConfig:
    """Extended defense configuration with ALL strategies.

    Default ``degraded_secret_fraction`` is moderate (0.50). Ported verbatim from
    v1 ``threat.py:GateConfig`` minus the hardware-timing-jitter knobs, which were
    decorative (SimPy/SPD modeling) and have no effect on the allow/block verdict
    or the integrity KPIs this port targets.
    """

    # Basic verification
    verification_delay_ms: int = 0

    # Quantum-aware degraded mode with hysteresis
    degraded_secret_fraction: float = 0.50          # enter threshold (moderate default)
    degraded_recover_secret_fraction: float = 0.60  # exit threshold
    degraded_recover_hold_s: int = 60               # healthy SF hold before exit
    degraded_verification_delay_ms: int = 120
    block_priority_in_degraded: bool = False

    # Oracle (upper-bound analysis)
    oracle_block_attacks: bool = False

    # Staleness
    enforce_staleness: bool = True

    # Rate limiting (global)
    auth_rate_limit_per_s: float = 0.0  # 0 = disabled
    rate_limit_window_s: int = 5

    # Intrusion detection
    block_during_intrusion: bool = False
    intrusion_lookback_s: int = 60
    intrusion_selective: bool = False  # block only PRIORITY_ACTION, not all auth

    # Adaptive rate limiting
    adaptive_rate_limit: bool = False
    normal_rate_limit_per_s: float = 10.0
    degraded_rate_limit_per_s: float = 2.0

    # Signature-based blocking
    block_repeated_commands: bool = False
    command_cooldown_s: int = 30
    max_command_repetitions: int = 2

    # Legacy quarantine flag (stat-only; superseded by quarantine manager)
    enable_quarantine: bool = False
    quarantine_duration_s: int = 60

    # Per-source rate limiting
    enable_per_source_rate_limit: bool = False
    per_source_max_rate_per_s: float = 2.0
    per_source_window_s: int = 10
    per_source_burst_multiplier: float = 3.0

    # Behavioral plausibility checking
    enable_plausibility_check: bool = False
    plausibility_max_shed_step: float = 0.35
    plausibility_healthy_shed_threshold: float = 0.40
    plausibility_healthy_deficit_max: float = 0.10

    # Cross-node attack correlation
    enable_cross_node_correlation: bool = False
    correlation_window_s: int = 30
    max_simultaneous_targets: int = 1

    # Quarantine manager
    enable_quarantine_manager: bool = False
    quarantine_manager_duration_s: int = 120
    quarantine_manager_cooldown_s: int = 60

    # Control-plane authz (ACL + lightweight app signature)
    enable_control_acl: bool = False
    allowed_control_sources: Tuple[str, ...] = ()
    require_control_signature: bool = False
    control_signature_value: str = "quam_ctrl_v1"

    # Quantum control-token enforcement (QTLS-bound OTP)
    require_quantum_control_token: bool = False

    # QDS (Quantum Digital Signature) verification, additive to the
    # static control_signature check above (NOT a replacement — both may be
    # enabled together). When True, ``PolicyGate.decide`` calls the injected
    # ``qds_verifier.verify(msg, doc)`` (mirrors the ``intrusion_detector``
    # collaborator pattern) instead of/alongside the static-string check.
    # Default False -> byte-identical existing behavior.
    require_qds_signature: bool = False
    # I3 (opt-in): require a valid ML-DSA signature on every priority command,
    # the PQC-migrated counterpart of require_control_signature. Before this, the gate
    # consulted the PQC signature only inside the QDS/QKD-outage fallback, so a
    # "PQC-migrated" arm could not block a forged inter-microgrid command at all.
    # Default False -> byte-identical.
    require_pqc_signature: bool = False
    # "marker" is an explicit non-cryptographic compatibility mode.
    pqc_signature_mode: str = "ml_dsa"

    # Source-level control flood guard (across all destinations)
    enable_source_global_rate_limit: bool = False
    source_global_max_rate_per_s: float = 1.0
    source_global_window_s: int = 10
    source_global_burst_multiplier: float = 2.0

    # Correlation scope extension
    correlation_include_control_setpoint: bool = False

    # G7 -- IEC 62443 FR5 (Restricted data flow). Zones and conduits: the control
    # network is split into enclaves and only declared inter-enclave flows are
    # permitted. The enclave model, its Sandia provenance and the reachability
    # predicate live in ``quam.comms.enclaves``; this flag records whether a
    # profile ARMS that policy. Default False, so every pre-existing profile
    # (including "none") is byte-identical.
    enable_network_segmentation: bool = False

    # H1 (2026-09-22) -- selective quantum deployment + the QKD-failure policy.
    # ``qds_scope_mgs`` empty = QDS (when required) applies to EVERY destination,
    # i.e. today's behaviour. Non-empty = QDS is required only for commands whose
    # destination microgrid is listed; the rest are covered by whatever classical
    # controls the profile arms. That is the "augmented" architecture: quantum
    # where it is deployed, classical elsewhere.
    qds_scope_mgs: Tuple[str, ...] = ()
    # What to do when a QDS-scoped destination is in QKD OUTAGE (observed key rate
    # on its links ~0).
    # fail_closed         block unless QDS still verifies (DEFAULT = today)
    # fallback_classical  accept a valid classical signature (UNSAFE: kept to
    # measure the downgrade attack)
    # fallback_pqc        accept a valid PQC signature
    # hybrid_pqc          require QDS AND PQC while QKD is up; PQC alone in outage
    qkd_failure_policy: str = "fail_closed"
    pqc_signature_value: str = "quam_pqc_v1"  # used only in marker mode


# ---------------------------------------------------------------------------
# Shared degraded-mode + rate-limit mixin
# ---------------------------------------------------------------------------

def _is_authenticated_control(msg: Message) -> bool:
    return bool(
        msg.requires_auth
        and msg.msg_type in (MsgType.CONTROL_SETPOINT, MsgType.PRIORITY_ACTION)
    )


def _is_authenticated_priority(msg: Message) -> bool:
    return bool(msg.requires_auth and msg.msg_type == MsgType.PRIORITY_ACTION)


def _payload_secret_fraction(msg: Message) -> Optional[float]:
    try:
        return float((msg.payload or {}).get("secret_fraction_path_mean"))
    except Exception:
        return None


def _qds_canonical_doc(msg: Message) -> bytes:
    """The exact bytes a QDS signature binds for ``msg``.

    MUST exactly match ``quam.proto.quantum.qds.canonical_doc_bytes`` (kept as
    a parallel, dependency-free copy here rather than an import, per this
    module's own "zero external dependencies beyond quam.comms.messages"
    contract). Binds ``src``, ``dst``, ``msg_type``, and the actionable
    payload fields (action / shed fraction / duration) a tamper would change
    — any difference from what the signer actually signed breaks
    verification (the content-integrity property QDS exists to provide).
    """
    payload = msg.payload or {}
    parts = [
        str(msg.src), str(msg.dst),
        str(msg.msg_type.value if hasattr(msg.msg_type, "value") else msg.msg_type),
        str(payload.get("action", "")),
        str(payload.get("shed_frac_target", payload.get("forced_shed_frac", ""))),
        str(payload.get("duration_s", payload.get("harm_duration_s", ""))),
    ]
    return "|".join(parts).encode("utf-8")


# ---------------------------------------------------------------------------
# Pre-key admission gate
# ---------------------------------------------------------------------------

class AdmissionGate:
    """Lightweight pre-key admission gate.

    Runs before QKD key consumption to stop abusive traffic from burning key
    pools. Metadata-focused, cheap checks only. Ported from v1
    ``threat.py:AdmissionGate``; the ``decide`` signature takes ``now_s`` instead
    of a SimPy environment.
    """

    def __init__(self, cfg: GateConfig, intrusion_detector: Optional[IntrusionDetector] = None):
        self.cfg = cfg
        self.intrusion_detector = intrusion_detector
        self._control_acl_sources = {str(s) for s in (cfg.allowed_control_sources or ())}

        self._win_start_s: Optional[int] = None
        self._auth_count_in_window: int = 0

        self._degraded_active: bool = False
        self._degraded_recover_start_s: Optional[int] = None

        self.per_source_limiter = PerSourceRateLimiter(
            max_rate_per_s=cfg.per_source_max_rate_per_s,
            window_s=cfg.per_source_window_s,
            burst_multiplier=cfg.per_source_burst_multiplier,
        ) if cfg.enable_per_source_rate_limit else None

        self.source_global_limiter = SourceRateLimiter(
            max_rate_per_s=cfg.source_global_max_rate_per_s,
            window_s=cfg.source_global_window_s,
            burst_multiplier=cfg.source_global_burst_multiplier,
        ) if cfg.enable_source_global_rate_limit else None

        self.cross_node_correlator = CrossNodeCorrelator(
            correlation_window_s=cfg.correlation_window_s,
            max_simultaneous_targets=cfg.max_simultaneous_targets,
            include_control_setpoint=cfg.correlation_include_control_setpoint,
        ) if cfg.enable_cross_node_correlation else None

        self.quarantine_mgr = QuarantineManager(
            duration_s=cfg.quarantine_manager_duration_s,
            cooldown_s=cfg.quarantine_manager_cooldown_s,
        ) if cfg.enable_quarantine_manager else None

        self.stats = {
            "checked_total": 0,
            "allowed_total": 0,
            "blocked_total": 0,
            "blocked_prekey_rate_limit": 0,
            "blocked_prekey_per_source_rate": 0,
            "blocked_prekey_intrusion": 0,
            "blocked_prekey_cross_node": 0,
            "blocked_prekey_quarantine_mgr": 0,
            "blocked_prekey_degraded": 0,
            "blocked_prekey_acl": 0,
            "blocked_prekey_signature": 0,
            "blocked_prekey_quantum_token": 0,
            "blocked_prekey_source_global_rate": 0,
            "degraded_mode_triggers": 0,
            "degraded_mode_recovers": 0,
        }

    def _get_effective_rate_limit(self, degraded_active: bool) -> float:
        if not self.cfg.adaptive_rate_limit:
            return self.cfg.auth_rate_limit_per_s
        if degraded_active:
            return self.cfg.degraded_rate_limit_per_s
        return self.cfg.normal_rate_limit_per_s

    def _update_degraded_mode(self, *, now_s: int, sf: Optional[float], requires_auth: bool) -> bool:
        if not requires_auth:
            return self._degraded_active
        if sf is None:
            return self._degraded_active

        enter_sf = float(self.cfg.degraded_secret_fraction)
        exit_sf = max(enter_sf, float(self.cfg.degraded_recover_secret_fraction))
        hold_s = max(1, int(self.cfg.degraded_recover_hold_s))

        if not self._degraded_active:
            if sf < enter_sf:
                self._degraded_active = True
                self._degraded_recover_start_s = None
                self.stats["degraded_mode_triggers"] += 1
            return self._degraded_active

        if sf > exit_sf:
            if self._degraded_recover_start_s is None:
                self._degraded_recover_start_s = now_s
            elif (now_s - self._degraded_recover_start_s) >= hold_s:
                self._degraded_active = False
                self._degraded_recover_start_s = None
                self.stats["degraded_mode_recovers"] += 1
        else:
            self._degraded_recover_start_s = None

        return self._degraded_active

    def _rate_limit_hit(self, now_s: int, msg: Message, degraded_active: bool) -> bool:
        effective_limit = self._get_effective_rate_limit(degraded_active)
        if effective_limit <= 0 or not msg.requires_auth:
            return False

        win = max(1, int(self.cfg.rate_limit_window_s))
        if self._win_start_s is None or now_s - self._win_start_s >= win:
            self._win_start_s = now_s
            self._auth_count_in_window = 0

        self._auth_count_in_window += 1
        allowed = int(effective_limit * win)
        return self._auth_count_in_window > allowed

    def decide(self, now_s: int, msg: Message, path_nodes: Optional[List[str]] = None) -> Tuple[str, int]:
        """Return (decision, delay_ms). ``decision`` in {"allow", "block"}."""
        now_s = int(now_s)
        msg.payload = msg.payload or {}
        self.stats["checked_total"] += 1
        is_control_auth = _is_authenticated_control(msg)
        is_priority_auth = _is_authenticated_priority(msg)

        sf = _payload_secret_fraction(msg)
        degraded_active = self._update_degraded_mode(now_s=now_s, sf=sf, requires_auth=msg.requires_auth)

        # 0) Control-plane authorization checks (ACL + app signature).
        if is_priority_auth and self.cfg.enable_control_acl and self._control_acl_sources:
            if str(msg.src) not in self._control_acl_sources:
                self.stats["blocked_total"] += 1
                self.stats["blocked_prekey_acl"] += 1
                msg.payload["prekey_gate_reason"] = "prekey_control_acl_source"
                msg.payload["prekey_gate_decision"] = "block"
                return "block", 0

        if is_priority_auth and self.cfg.require_control_signature:
            sig = str((msg.payload or {}).get("control_signature", ""))
            if sig != str(self.cfg.control_signature_value):
                self.stats["blocked_total"] += 1
                self.stats["blocked_prekey_signature"] += 1
                msg.payload["prekey_gate_reason"] = "prekey_control_signature_invalid"
                msg.payload["prekey_gate_decision"] = "block"
                return "block", 0

        if is_priority_auth and self.cfg.require_quantum_control_token:
            valid = int((msg.payload or {}).get("quantum_control_token_valid", 0) or 0)
            if valid != 1:
                self.stats["blocked_total"] += 1
                self.stats["blocked_prekey_quantum_token"] += 1
                msg.payload["prekey_gate_reason"] = str(
                    (msg.payload or {}).get(
                        "quantum_control_token_reason",
                        "prekey_quantum_control_token_invalid",
                    )
                )
                msg.payload["prekey_gate_decision"] = "block"
                return "block", 0

        if (
            is_control_auth
            and self.source_global_limiter is not None
            and self.source_global_limiter.check_and_record(now_s, str(msg.src))
        ):
            self.stats["blocked_total"] += 1
            self.stats["blocked_prekey_source_global_rate"] += 1
            msg.payload["prekey_gate_reason"] = "prekey_source_global_rate_limited"
            msg.payload["prekey_gate_decision"] = "block"
            return "block", 0

        # 1) Quarantine manager.
        if self.quarantine_mgr is not None:
            should_block, reason = self.quarantine_mgr.check_message(now_s, msg)
            if should_block:
                self.stats["blocked_total"] += 1
                self.stats["blocked_prekey_quarantine_mgr"] += 1
                msg.payload["prekey_gate_reason"] = reason
                msg.payload["prekey_gate_decision"] = "block"
                return "block", 0

        # 2) Cross-node coordinated-attack correlation.
        if self.cross_node_correlator is not None:
            acl_known_src = bool(self._control_acl_sources and str(msg.src) in self._control_acl_sources)
            if not acl_known_src:
                is_suspicious, reason = self.cross_node_correlator.record_and_check(now_s, msg)
                if is_suspicious:
                    self.stats["blocked_total"] += 1
                    self.stats["blocked_prekey_cross_node"] += 1
                    if self.quarantine_mgr is not None:
                        self.quarantine_mgr.trigger(now_s, msg.dst)
                    msg.payload["prekey_gate_reason"] = reason
                    msg.payload["prekey_gate_decision"] = "block"
                    return "block", 0

        # 3) Per-source rate limiting.
        if (
            self.per_source_limiter is not None
            and is_control_auth
            and self.per_source_limiter.check_and_record(now_s, msg.src, msg.dst)
        ):
            self.stats["blocked_total"] += 1
            self.stats["blocked_prekey_per_source_rate"] += 1
            msg.payload["prekey_gate_reason"] = "prekey_per_source_rate_limited"
            msg.payload["prekey_gate_decision"] = "block"
            return "block", 0

        # 4) Global / adaptive rate limiting.
        if is_control_auth and self._rate_limit_hit(now_s, msg, degraded_active):
            self.stats["blocked_total"] += 1
            self.stats["blocked_prekey_rate_limit"] += 1
            msg.payload["prekey_gate_reason"] = "prekey_auth_rate_limited"
            msg.payload["prekey_gate_decision"] = "block"
            return "block", 0

        # 5) Intrusion selective/full blocking.
        if (
            self.cfg.block_during_intrusion
            and self.intrusion_detector is not None
            and self.intrusion_detector.has_recent_alert(now_s, self.cfg.intrusion_lookback_s)
        ):
            if self.cfg.intrusion_selective:
                if msg.msg_type == MsgType.PRIORITY_ACTION and msg.requires_auth:
                    self.stats["blocked_total"] += 1
                    self.stats["blocked_prekey_intrusion"] += 1
                    if self.quarantine_mgr is not None:
                        self.quarantine_mgr.trigger(now_s, msg.dst)
                    msg.payload["prekey_gate_reason"] = "prekey_intrusion_alert_selective"
                    msg.payload["prekey_gate_decision"] = "block"
                    return "block", 0
            else:
                if msg.requires_auth:
                    self.stats["blocked_total"] += 1
                    self.stats["blocked_prekey_intrusion"] += 1
                    msg.payload["prekey_gate_reason"] = "prekey_intrusion_alert_active"
                    msg.payload["prekey_gate_decision"] = "block"
                    return "block", 0

        # 6) Degraded-mode PRIORITY_ACTION block.
        if (
            degraded_active
            and msg.requires_auth
            and msg.msg_type == MsgType.PRIORITY_ACTION
            and self.cfg.block_priority_in_degraded
        ):
            self.stats["blocked_total"] += 1
            self.stats["blocked_prekey_degraded"] += 1
            if self.quarantine_mgr is not None:
                self.quarantine_mgr.trigger(now_s, msg.dst)
            msg.payload["prekey_gate_reason"] = "prekey_degraded_secret_fraction"
            msg.payload["prekey_gate_decision"] = "block"
            return "block", 0

        self.stats["allowed_total"] += 1
        msg.payload["prekey_gate_reason"] = "prekey_allow"
        msg.payload["prekey_gate_decision"] = "allow"
        return "allow", 0


# ---------------------------------------------------------------------------
# Policy gate (full allow/block/ignore decision)
# ---------------------------------------------------------------------------


def _dst_mg(msg: Message) -> str:
    """The destination microgrid of a message ("mg1" from "mg1" or "mgcc.mg1")."""
    m = re.search(r"mg\d+", str(getattr(msg, "dst", "")))
    return m.group(0) if m else ""

class PolicyGate:
    """Extended PolicyGate with all defense strategies and statistics tracking.

    Ported from v1 ``threat.py:PolicyGate``. The ``decide`` signature takes
    ``now_s`` and a plain ``grid_state`` dict (instead of a SimPy environment and
    a live-microgrid registry); the decision pipeline order and every ``stats``
    counter are unchanged. The hardware-timing-jitter delay model is dropped (it
    only perturbed the *delay*, never the verdict).
    """

    def __init__(
        self,
        cfg: GateConfig,
        intrusion_detector: Optional[IntrusionDetector] = None,
        qds_verifier: Optional[Any] = None,
        pqc_verifier: Optional[Any] = None,
    ):
        self.cfg = cfg
        self.intrusion_detector = intrusion_detector
        # optional QDS verification collaborator (mirrors
        # ``intrusion_detector`` — constructed by ``PolicyDefenseProvider.setup``,
        # consulted here when ``cfg.require_qds_signature``). Duck-typed (an
        # object exposing ``verify(msg, doc) -> bool``) so ``quam.defenses``
        # has no import dependency on ``quam.proto``/``quam.quantum``.
        self.qds_verifier = qds_verifier
        self.pqc_verifier = pqc_verifier
        # H1: destinations currently in QKD outage, pushed in each tick by the
        # defense provider from the OBSERVED key rate (never ground truth).
        self._qkd_outage_mgs: set = set()
        self._control_acl_sources = {str(s) for s in (cfg.allowed_control_sources or ())}

        self.signature_tracker = SignatureTracker(
            cooldown_s=cfg.command_cooldown_s,
            max_repetitions=cfg.max_command_repetitions,
        ) if cfg.block_repeated_commands else None

        # Rate-limiting state.
        self._win_start_s: Optional[int] = None
        self._auth_count_in_window: int = 0

        # Degraded-mode hysteresis state.
        self._degraded_active: bool = False
        self._degraded_recover_start_s: Optional[int] = None

        self.per_source_limiter = PerSourceRateLimiter(
            max_rate_per_s=cfg.per_source_max_rate_per_s,
            window_s=cfg.per_source_window_s,
            burst_multiplier=cfg.per_source_burst_multiplier,
        ) if cfg.enable_per_source_rate_limit else None

        self.source_global_limiter = SourceRateLimiter(
            max_rate_per_s=cfg.source_global_max_rate_per_s,
            window_s=cfg.source_global_window_s,
            burst_multiplier=cfg.source_global_burst_multiplier,
        ) if cfg.enable_source_global_rate_limit else None

        self.plausibility_checker = PlausibilityChecker(
            max_shed_step=cfg.plausibility_max_shed_step,
            healthy_shed_threshold=cfg.plausibility_healthy_shed_threshold,
            healthy_deficit_max=cfg.plausibility_healthy_deficit_max,
        ) if cfg.enable_plausibility_check else None

        self.cross_node_correlator = CrossNodeCorrelator(
            correlation_window_s=cfg.correlation_window_s,
            max_simultaneous_targets=cfg.max_simultaneous_targets,
            include_control_setpoint=cfg.correlation_include_control_setpoint,
        ) if cfg.enable_cross_node_correlation else None

        self.quarantine_mgr = QuarantineManager(
            duration_s=cfg.quarantine_manager_duration_s,
            cooldown_s=cfg.quarantine_manager_cooldown_s,
        ) if cfg.enable_quarantine_manager else None

        self.stats = {
            "total_decisions": 0,
            "allowed": 0,
            "blocked_stale": 0,
            "blocked_oracle": 0,
            "blocked_rate_limit": 0,
            "blocked_degraded": 0,
            "blocked_intrusion": 0,
            "blocked_signature": 0,
            "delayed_degraded": 0,
            "degraded_mode_triggers": 0,
            "degraded_mode_recovers": 0,
            "quarantine_triggered": 0,
            "blocked_per_source_rate": 0,
            "blocked_implausible": 0,
            "blocked_cross_node": 0,
            "blocked_quarantine_mgr": 0,
            "blocked_control_acl": 0,
            "blocked_control_signature": 0,
            "blocked_quantum_control_token": 0,
            "blocked_source_global_rate": 0,
        }

    def _get_effective_rate_limit(self, degraded_active: bool) -> float:
        if not self.cfg.adaptive_rate_limit:
            return self.cfg.auth_rate_limit_per_s
        if degraded_active:
            return self.cfg.degraded_rate_limit_per_s
        return self.cfg.normal_rate_limit_per_s

    def _update_degraded_mode(self, *, now_s: int, sf: Optional[float], requires_auth: bool) -> bool:
        if not requires_auth:
            return self._degraded_active
        if sf is None:
            return self._degraded_active

        enter_sf = float(self.cfg.degraded_secret_fraction)
        exit_sf = max(enter_sf, float(self.cfg.degraded_recover_secret_fraction))
        hold_s = max(1, int(self.cfg.degraded_recover_hold_s))

        if not self._degraded_active:
            if sf < enter_sf:
                self._degraded_active = True
                self._degraded_recover_start_s = None
                self.stats["degraded_mode_triggers"] += 1
            return self._degraded_active

        if sf > exit_sf:
            if self._degraded_recover_start_s is None:
                self._degraded_recover_start_s = now_s
            elif (now_s - self._degraded_recover_start_s) >= hold_s:
                self._degraded_active = False
                self._degraded_recover_start_s = None
                self.stats["degraded_mode_recovers"] += 1
        else:
            self._degraded_recover_start_s = None

        return self._degraded_active

    def _rate_limit_hit(self, now_s: int, msg: Message, degraded_active: bool = False) -> bool:
        effective_limit = self._get_effective_rate_limit(degraded_active)
        if effective_limit <= 0 or not msg.requires_auth:
            return False

        win = max(1, int(self.cfg.rate_limit_window_s))
        if self._win_start_s is None or now_s - self._win_start_s >= win:
            self._win_start_s = now_s
            self._auth_count_in_window = 0

        self._auth_count_in_window += 1
        allowed = int(effective_limit * win)
        return self._auth_count_in_window > allowed

    @staticmethod
    def _default_grid_state() -> Dict[str, float]:
        return {"shed": 0.0, "deficit_ratio": 0.0, "control_quality": 1.0, "frequency_hz": 60.0}

    def set_qkd_outage(self, mgs) -> None:
        """H1: record which destination microgrids are in QKD outage this tick."""
        self._qkd_outage_mgs = {str(m) for m in (mgs or ())}

    def _qds_in_scope(self, msg: Message) -> bool:
        scope = self.cfg.qds_scope_mgs
        return (not scope) or (_dst_mg(msg) in set(scope))

    def decide(
        self,
        *,
        now_s: int,
        msg: Message,
        action: ControlAction,
        staleness_ms: int,
        grid_state: Optional[Dict[str, float]] = None,
    ) -> Tuple[ActionDecision, int]:
        """Make a defense decision with all strategies.

        Pipeline order (ported verbatim from v1):
          1. Staleness
          1b. Control-plane authz (ACL + signature + quantum token + source-global rate)
          2. Oracle
          3. Quarantine manager
          4. Cross-node correlation
          5. Per-source rate limiting
          6. Global rate limiting
          7. Intrusion detection (selective or full)
          8. Behavioral plausibility
          9. Signature replay check
          10. Quantum degraded-mode policy
          11. Allow (with optional verification delay)

        Returns: (ActionDecision, delay_ms).
        """
        now_s = int(now_s)
        now_ms = now_s * 1000
        self.stats["total_decisions"] += 1
        is_control_auth = _is_authenticated_control(msg)
        is_priority_auth = _is_authenticated_priority(msg)

        sf = _payload_secret_fraction(msg)
        degraded_active = self._update_degraded_mode(now_s=now_s, sf=sf, requires_auth=msg.requires_auth)

        # 1. Staleness.
        if self.cfg.enforce_staleness and should_ignore_as_stale(msg, now_ms=now_ms, staleness_ms=staleness_ms):
            self.stats["blocked_stale"] += 1
            return ActionDecision("ignore", "stale_command"), 0

        # 1b. Control-plane authorization checks.
        if is_priority_auth and self.cfg.enable_control_acl and self._control_acl_sources:
            if str(msg.src) not in self._control_acl_sources:
                self.stats["blocked_control_acl"] += 1
                return ActionDecision("block", "control_acl_source"), 0

        if is_priority_auth and self.cfg.require_control_signature:
            sig = str((msg.payload or {}).get("control_signature", ""))
            if sig != str(self.cfg.control_signature_value):
                self.stats["blocked_control_signature"] += 1
                return ActionDecision("block", "control_signature_invalid"), 0

        pqc_result = None
        pqc_checked = False

        def check_pqc() -> Optional[str]:
            nonlocal pqc_result, pqc_checked
            if not pqc_checked:
                pqc_checked = True
                if self.cfg.pqc_signature_mode == "marker":
                    pqc_result = (None if str((msg.payload or {}).get("pqc_signature", ""))
                                  == str(self.cfg.pqc_signature_value) else "pqc_signature_invalid")
                elif self.pqc_verifier is None:
                    pqc_result = "pqc_signature_invalid"
                else:
                    pqc_result = self.pqc_verifier.check(msg, now_ms)
            return pqc_result

        if is_priority_auth and self.cfg.require_pqc_signature:
            reason = check_pqc()
            if reason is not None:
                self.stats["blocked_pqc_signature"] = self.stats.get("blocked_pqc_signature", 0) + 1
                return ActionDecision("block", reason), 0

        # 1c. QDS (Quantum Digital Signature) verification. Additive to
        # the static control_signature check above — both may be enabled
        # together. Reads ONLY the message's own fields (never msg.is_attack /
        # msg.attack_label — no ground-truth peeking) via the injected
        # ``qds_verifier`` collaborator (duck-typed: exposes ``verify(msg, doc)``,
        # constructed in ``quam.proto.quantum.qds`` and passed in by
        # ``PolicyDefenseProvider``, keeping this module free of a
        # ``quam.proto``/``quam.quantum`` import per its own no-deps contract).
        if is_priority_auth and self.cfg.require_qds_signature and self._qds_in_scope(msg):
            if self.qds_verifier is None:
                self.stats["blocked_control_signature"] += 1
                return ActionDecision("block", "qds_verifier_unavailable"), 0
            doc = _qds_canonical_doc(msg)
            qds_ok = bool(self.qds_verifier.verify(msg, doc))
            policy = str(self.cfg.qkd_failure_policy)
            payload = msg.payload or {}
            pqc_reason = None
            outage = _dst_mg(msg) in self._qkd_outage_mgs
            if not outage:
                # QKD up: QDS must verify. The fallback is NOT consulted, so a forger
                # cannot ride it just by omitting the tag.
                if not qds_ok:
                    self.stats["blocked_control_signature"] += 1
                    return ActionDecision("block", "qds_verification_failed"), 0
                if policy == "hybrid_pqc":
                    pqc_reason = check_pqc()
                if policy == "hybrid_pqc" and pqc_reason is not None:
                    self.stats["blocked_control_signature"] += 1
                    return ActionDecision("block", pqc_reason), 0
            else:
                self.stats["qkd_outage_decisions"] = int(self.stats.get("qkd_outage_decisions", 0)) + 1
                if qds_ok:
                    pass                                   # residual key still signed it
                elif policy == "fallback_classical":
                    if str(payload.get("control_signature", "")) != str(self.cfg.control_signature_value):
                        self.stats["blocked_control_signature"] += 1
                        return ActionDecision("block", "outage_fallback_classical_failed"), 0
                    self.stats["outage_fallback_accepts"] = int(self.stats.get("outage_fallback_accepts", 0)) + 1
                elif policy in ("fallback_pqc", "hybrid_pqc"):
                    pqc_reason = check_pqc()
                    if pqc_reason is not None:
                        self.stats["blocked_control_signature"] += 1
                        return ActionDecision("block", pqc_reason), 0
                    self.stats["outage_fallback_accepts"] = int(self.stats.get("outage_fallback_accepts", 0)) + 1
                else:                                      # fail_closed
                    self.stats["blocked_control_signature"] += 1
                    return ActionDecision("block", "qds_verification_failed"), 0

        if is_priority_auth and self.cfg.require_quantum_control_token:
            valid = int((msg.payload or {}).get("quantum_control_token_valid", 0) or 0)
            if valid != 1:
                self.stats["blocked_quantum_control_token"] += 1
                reason = str(
                    (msg.payload or {}).get(
                        "quantum_control_token_reason", "quantum_control_token_invalid"
                    )
                )
                return ActionDecision("block", reason), 0

        if (
            is_control_auth
            and self.source_global_limiter is not None
            and self.source_global_limiter.check_and_record(now_s, str(msg.src))
        ):
            self.stats["blocked_source_global_rate"] += 1
            return ActionDecision("block", "source_global_rate_limited"), 0

        # 2. Oracle attack blocking (upper-bound analysis).
        if self.cfg.oracle_block_attacks and msg.is_attack:
            self.stats["blocked_oracle"] += 1
            return ActionDecision("block", "oracle_attack_label"), 0

        # 3. Quarantine manager.
        if self.quarantine_mgr is not None:
            should_block, reason = self.quarantine_mgr.check_message(now_s, msg)
            if should_block:
                self.stats["blocked_quarantine_mgr"] += 1
                return ActionDecision("block", reason), 0

        # 4. Cross-node correlation.
        if self.cross_node_correlator is not None:
            acl_known_src = bool(self._control_acl_sources and str(msg.src) in self._control_acl_sources)
            if not acl_known_src:
                is_suspicious, reason = self.cross_node_correlator.record_and_check(now_s, msg)
                if is_suspicious:
                    self.stats["blocked_cross_node"] += 1
                    if self.quarantine_mgr is not None:
                        self.quarantine_mgr.trigger(now_s, msg.dst)
                    return ActionDecision("block", reason), 0

        # 5. Per-source rate limiting.
        if (
            self.per_source_limiter is not None
            and is_control_auth
            and self.per_source_limiter.check_and_record(now_s, msg.src, msg.dst)
        ):
            self.stats["blocked_per_source_rate"] += 1
            return ActionDecision("block", "per_source_rate_limited"), 0

        # 6. Global rate limiting.
        if is_control_auth and self._rate_limit_hit(now_s, msg, degraded_active):
            self.stats["blocked_rate_limit"] += 1
            return ActionDecision("block", "auth_rate_limited"), 0

        # 7. Intrusion detection blocking.
        if (
            self.cfg.block_during_intrusion
            and self.intrusion_detector
            and self.intrusion_detector.has_recent_alert(now_s, self.cfg.intrusion_lookback_s)
        ):
            if self.cfg.intrusion_selective:
                if msg.msg_type == MsgType.PRIORITY_ACTION and msg.requires_auth:
                    self.stats["blocked_intrusion"] += 1
                    if self.quarantine_mgr is not None:
                        self.quarantine_mgr.trigger(now_s, msg.dst)
                    return ActionDecision("block", "intrusion_alert_selective"), 0
            else:
                if msg.requires_auth:
                    self.stats["blocked_intrusion"] += 1
                    return ActionDecision("block", "intrusion_alert_active"), 0

        # 8. Behavioral plausibility check.
        if self.plausibility_checker is not None and msg.msg_type == MsgType.PRIORITY_ACTION:
            gs = grid_state or self._default_grid_state()
            is_plausible, reason = self.plausibility_checker.check(
                msg=msg,
                action=action,
                current_shed=float(gs.get("shed", 0.0)),
                deficit_ratio=float(gs.get("deficit_ratio", 0.0)),
                control_quality=float(gs.get("control_quality", 1.0)),
                frequency_hz=float(gs.get("frequency_hz", 60.0)),
            )
            if not is_plausible:
                self.stats["blocked_implausible"] += 1
                return ActionDecision("block", reason), 0

        # 9. Signature-based blocking.
        if (
            self.cfg.block_repeated_commands
            and self.signature_tracker
            and msg.msg_type == MsgType.PRIORITY_ACTION
            and self.signature_tracker.is_repeated(now_s, msg, action)
        ):
            self.stats["blocked_signature"] += 1
            return ActionDecision("block", "repeated_command"), 0

        # 10. Quantum-aware degraded mode.
        if degraded_active and msg.requires_auth:
            if msg.msg_type == MsgType.PRIORITY_ACTION and self.cfg.block_priority_in_degraded:
                self.stats["blocked_degraded"] += 1
                if self.quarantine_mgr is not None:
                    self.quarantine_mgr.trigger(now_s, msg.dst)
                    self.stats["quarantine_triggered"] += 1
                elif self.cfg.enable_quarantine:
                    self.stats["quarantine_triggered"] += 1
                return ActionDecision("block", "degraded_secret_fraction"), 0

            self.stats["delayed_degraded"] += 1
            delay = self.cfg.verification_delay_ms + self.cfg.degraded_verification_delay_ms
            return ActionDecision("allow", "degraded_with_delay"), int(delay)

        # 11. Normal allow.
        self.stats["allowed"] += 1
        return ActionDecision("allow", "policy_allow"), int(self.cfg.verification_delay_ms)


__all__ = [
    "IntrusionDetector",
    "SignatureTracker",
    "PerSourceRateLimiter",
    "SourceRateLimiter",
    "PlausibilityChecker",
    "CrossNodeCorrelator",
    "QuarantineManager",
    "GateConfig",
    "AdmissionGate",
    "PolicyGate",
]
