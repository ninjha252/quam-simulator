"""Defense-strategy configuration factory for QuAM v2.

Faithful port of v1 ``quam_microgrid/quam/threat.py``:
``get_defense_config``, ``DEGRADED_THRESHOLD_PRESETS`` and ``get_degraded_threshold``.
Every named strategy is reproduced verbatim. The factory returns a fully-populated
:class:`~quam.defenses.gates.GateConfig`.

Strategies (contract-required set in bold):

  * **none** — no defenses (baseline; high ``false_allow_rate``).
  * ratelimit, block, delay, intrusion, adaptive, signature, quarantine, all
    — original (v1) single-mechanism strategies.
  * **ratelimit_v2** — per-source rate limiting.
  * **intrusion_v2** — selective intrusion blocking (PRIORITY_ACTION only).
  * **plausibility** — behavioral plausibility checks.
  * **correlation** — cross-node coordinated-attack detection.
  * **quarantine_v2** — actual quarantine safe-mode with selective blocking.
  * **hardened** / hardened_balanced / **hardened_strong** — combined profiles.
  * gate_only / **quantum_only** — ablations.
  * hardened_v2 / hardened_v3 + the *_only behavioral ablations (carried over from v1).
"""
from __future__ import annotations

from .gates import GateConfig


# ---------------------------------------------------------------------------
# Degraded-threshold presets (secret-fraction enter thresholds)
# ---------------------------------------------------------------------------

DEGRADED_THRESHOLD_PRESETS = {
    "paranoid": {
        "secret_fraction": 0.90,
        "qber_approx": 0.010,
        "description": "Ultra-sensitive, may false-alarm on normal noise",
    },
    "conservative": {
        "secret_fraction": 0.85,
        "qber_approx": 0.015,
        "description": "High security, low tolerance for noise",
    },
    "balanced": {
        "secret_fraction": 0.70,
        "qber_approx": 0.030,
        "description": "Balanced security and availability",
    },
    "moderate": {
        "secret_fraction": 0.50,
        "qber_approx": 0.050,
        "description": "Tolerates moderate noise, good availability",
    },
    "permissive": {
        "secret_fraction": 0.20,
        "qber_approx": 0.080,
        "description": "High availability, detects only severe attacks",
    },
    "minimal": {
        "secret_fraction": 0.05,
        "qber_approx": 0.105,
        "description": "Near theoretical limit, maximum availability",
    },
}


def get_degraded_threshold(preset: str) -> float:
    """Resolve a degraded-mode secret-fraction enter threshold from a preset
    name or a numeric string; falls back to the ``moderate`` preset."""
    name = str(preset or "moderate").lower()
    if name in DEGRADED_THRESHOLD_PRESETS:
        return float(DEGRADED_THRESHOLD_PRESETS[name]["secret_fraction"])
    try:
        return float(name)
    except Exception:
        return float(DEGRADED_THRESHOLD_PRESETS["moderate"]["secret_fraction"])


# ---------------------------------------------------------------------------
# Defense config factory
# ---------------------------------------------------------------------------

def get_defense_config(strategy: str, degraded_threshold: str = "moderate") -> GateConfig:
    """Return a :class:`GateConfig` for ``strategy`` (falls back to ``none``)."""
    threshold = get_degraded_threshold(degraded_threshold)
    recover_threshold = min(0.99, threshold + 0.10)
    recover_hold_s = 60

    configs = {
        "none": GateConfig(
            verification_delay_ms=0,
            degraded_secret_fraction=threshold,
            degraded_recover_secret_fraction=recover_threshold,
            degraded_recover_hold_s=recover_hold_s,
            block_priority_in_degraded=False,
            auth_rate_limit_per_s=0.0,
        ),

        "ratelimit": GateConfig(
            verification_delay_ms=0,
            degraded_secret_fraction=threshold,
            degraded_recover_secret_fraction=recover_threshold,
            degraded_recover_hold_s=recover_hold_s,
            block_priority_in_degraded=False,
            auth_rate_limit_per_s=0.2,
            rate_limit_window_s=5,
        ),

        "block": GateConfig(
            verification_delay_ms=0,
            degraded_secret_fraction=threshold,
            degraded_recover_secret_fraction=recover_threshold,
            degraded_recover_hold_s=recover_hold_s,
            block_priority_in_degraded=True,
            auth_rate_limit_per_s=0.0,
        ),

        "delay": GateConfig(
            verification_delay_ms=100,
            degraded_secret_fraction=threshold,
            degraded_recover_secret_fraction=recover_threshold,
            degraded_recover_hold_s=recover_hold_s,
            degraded_verification_delay_ms=200,
            block_priority_in_degraded=False,
            auth_rate_limit_per_s=0.0,
        ),

        "intrusion": GateConfig(
            verification_delay_ms=0,
            degraded_secret_fraction=threshold,
            degraded_recover_secret_fraction=recover_threshold,
            degraded_recover_hold_s=recover_hold_s,
            block_priority_in_degraded=False,
            auth_rate_limit_per_s=0.0,
            block_during_intrusion=True,
            intrusion_lookback_s=60,
        ),

        "adaptive": GateConfig(
            verification_delay_ms=0,
            degraded_secret_fraction=threshold,
            degraded_recover_secret_fraction=recover_threshold,
            degraded_recover_hold_s=recover_hold_s,
            block_priority_in_degraded=False,
            adaptive_rate_limit=True,
            normal_rate_limit_per_s=10.0,
            degraded_rate_limit_per_s=2.0,
        ),

        "signature": GateConfig(
            verification_delay_ms=0,
            degraded_secret_fraction=threshold,
            degraded_recover_secret_fraction=recover_threshold,
            degraded_recover_hold_s=recover_hold_s,
            block_priority_in_degraded=False,
            auth_rate_limit_per_s=0.0,
            block_repeated_commands=True,
            command_cooldown_s=30,
            max_command_repetitions=2,
        ),

        "quarantine": GateConfig(
            verification_delay_ms=0,
            degraded_secret_fraction=threshold,
            degraded_recover_secret_fraction=recover_threshold,
            degraded_recover_hold_s=recover_hold_s,
            block_priority_in_degraded=True,
            auth_rate_limit_per_s=0.0,
            enable_quarantine=True,
            quarantine_duration_s=60,
        ),

        "all": GateConfig(
            verification_delay_ms=50,
            degraded_secret_fraction=threshold,
            degraded_recover_secret_fraction=recover_threshold,
            degraded_recover_hold_s=recover_hold_s,
            degraded_verification_delay_ms=150,
            block_priority_in_degraded=True,
            auth_rate_limit_per_s=0.2,
            rate_limit_window_s=5,
            block_during_intrusion=True,
            intrusion_lookback_s=60,
            adaptive_rate_limit=True,
            normal_rate_limit_per_s=10.0,
            degraded_rate_limit_per_s=2.0,
            block_repeated_commands=True,
            command_cooldown_s=30,
            max_command_repetitions=2,
            enable_quarantine=True,
            quarantine_duration_s=60,
        ),

        # ---- IMPROVED STRATEGIES ----

        "ratelimit_v2": GateConfig(
            verification_delay_ms=0,
            degraded_secret_fraction=threshold,
            degraded_recover_secret_fraction=recover_threshold,
            degraded_recover_hold_s=recover_hold_s,
            block_priority_in_degraded=False,
            enable_per_source_rate_limit=True,
            per_source_max_rate_per_s=0.5,
            per_source_window_s=10,
            per_source_burst_multiplier=2.0,
        ),

        "intrusion_v2": GateConfig(
            verification_delay_ms=0,
            degraded_secret_fraction=threshold,
            degraded_recover_secret_fraction=recover_threshold,
            degraded_recover_hold_s=recover_hold_s,
            block_priority_in_degraded=False,
            block_during_intrusion=True,
            intrusion_lookback_s=60,
            intrusion_selective=True,
        ),

        "plausibility": GateConfig(
            verification_delay_ms=0,
            degraded_secret_fraction=threshold,
            degraded_recover_secret_fraction=recover_threshold,
            degraded_recover_hold_s=recover_hold_s,
            block_priority_in_degraded=False,
            enable_plausibility_check=True,
            plausibility_max_shed_step=0.35,
            plausibility_healthy_shed_threshold=0.40,
            plausibility_healthy_deficit_max=0.10,
        ),

        "correlation": GateConfig(
            verification_delay_ms=0,
            degraded_secret_fraction=threshold,
            degraded_recover_secret_fraction=recover_threshold,
            degraded_recover_hold_s=recover_hold_s,
            block_priority_in_degraded=False,
            enable_cross_node_correlation=True,
            correlation_window_s=30,
            max_simultaneous_targets=1,
        ),

        "quarantine_v2": GateConfig(
            verification_delay_ms=0,
            degraded_secret_fraction=threshold,
            degraded_recover_secret_fraction=recover_threshold,
            degraded_recover_hold_s=recover_hold_s,
            block_priority_in_degraded=True,
            enable_quarantine_manager=True,
            quarantine_manager_duration_s=120,
            quarantine_manager_cooldown_s=60,
        ),

        "hardened_strong": GateConfig(
            verification_delay_ms=50,
            degraded_secret_fraction=threshold,
            degraded_recover_secret_fraction=recover_threshold,
            degraded_recover_hold_s=recover_hold_s,
            degraded_verification_delay_ms=150,
            block_priority_in_degraded=True,
            enable_per_source_rate_limit=True,
            per_source_max_rate_per_s=0.5,
            per_source_window_s=10,
            per_source_burst_multiplier=2.0,
            block_during_intrusion=True,
            intrusion_lookback_s=60,
            intrusion_selective=True,
            adaptive_rate_limit=True,
            normal_rate_limit_per_s=5.0,
            degraded_rate_limit_per_s=1.0,
            block_repeated_commands=True,
            command_cooldown_s=60,
            max_command_repetitions=1,
            enable_plausibility_check=True,
            plausibility_max_shed_step=0.35,
            plausibility_healthy_shed_threshold=0.40,
            plausibility_healthy_deficit_max=0.10,
            enable_cross_node_correlation=True,
            correlation_window_s=30,
            max_simultaneous_targets=1,
            enable_quarantine_manager=True,
            quarantine_manager_duration_s=120,
            quarantine_manager_cooldown_s=60,
            enable_control_acl=True,
            require_control_signature=True,
            enable_source_global_rate_limit=True,
            source_global_max_rate_per_s=1.0,
            source_global_window_s=10,
            source_global_burst_multiplier=2.0,
            correlation_include_control_setpoint=True,
        ),

        "hardened_balanced": GateConfig(
            verification_delay_ms=50,
            degraded_secret_fraction=threshold,
            degraded_recover_secret_fraction=recover_threshold,
            degraded_recover_hold_s=recover_hold_s,
            degraded_verification_delay_ms=150,
            block_priority_in_degraded=True,
            enable_per_source_rate_limit=True,
            per_source_max_rate_per_s=1.5,
            per_source_window_s=10,
            per_source_burst_multiplier=4.0,
            block_during_intrusion=True,
            intrusion_lookback_s=60,
            intrusion_selective=True,
            adaptive_rate_limit=True,
            normal_rate_limit_per_s=8.0,
            degraded_rate_limit_per_s=2.0,
            block_repeated_commands=True,
            command_cooldown_s=60,
            max_command_repetitions=1,
            enable_plausibility_check=True,
            plausibility_max_shed_step=0.35,
            plausibility_healthy_shed_threshold=0.40,
            plausibility_healthy_deficit_max=0.10,
            enable_cross_node_correlation=True,
            correlation_window_s=30,
            max_simultaneous_targets=1,
            enable_quarantine_manager=True,
            quarantine_manager_duration_s=120,
            quarantine_manager_cooldown_s=60,
            enable_control_acl=True,
            require_control_signature=True,
            enable_source_global_rate_limit=True,
            source_global_max_rate_per_s=4.0,
            source_global_window_s=10,
            source_global_burst_multiplier=4.0,
            correlation_include_control_setpoint=False,
        ),

        # "hardened" is the default alias used by existing scripts; maps to the
        # balanced main-paper profile.
        "hardened": GateConfig(
            verification_delay_ms=50,
            degraded_secret_fraction=threshold,
            degraded_recover_secret_fraction=recover_threshold,
            degraded_recover_hold_s=recover_hold_s,
            degraded_verification_delay_ms=150,
            block_priority_in_degraded=True,
            enable_per_source_rate_limit=True,
            per_source_max_rate_per_s=1.5,
            per_source_window_s=10,
            per_source_burst_multiplier=4.0,
            block_during_intrusion=True,
            intrusion_lookback_s=60,
            intrusion_selective=True,
            adaptive_rate_limit=True,
            normal_rate_limit_per_s=8.0,
            degraded_rate_limit_per_s=2.0,
            block_repeated_commands=True,
            command_cooldown_s=60,
            max_command_repetitions=1,
            enable_plausibility_check=True,
            plausibility_max_shed_step=0.35,
            plausibility_healthy_shed_threshold=0.40,
            plausibility_healthy_deficit_max=0.10,
            enable_cross_node_correlation=True,
            correlation_window_s=30,
            max_simultaneous_targets=1,
            enable_quarantine_manager=True,
            quarantine_manager_duration_s=120,
            quarantine_manager_cooldown_s=60,
            enable_control_acl=True,
            require_control_signature=True,
            enable_source_global_rate_limit=True,
            source_global_max_rate_per_s=4.0,
            source_global_window_s=10,
            source_global_burst_multiplier=4.0,
            correlation_include_control_setpoint=False,
        ),

        # Gate-only ablation: same gate hardening as hardened (strong knobs).
        "gate_only": GateConfig(
            verification_delay_ms=50,
            degraded_secret_fraction=threshold,
            degraded_recover_secret_fraction=recover_threshold,
            degraded_recover_hold_s=recover_hold_s,
            degraded_verification_delay_ms=150,
            block_priority_in_degraded=True,
            enable_per_source_rate_limit=True,
            per_source_max_rate_per_s=0.5,
            per_source_window_s=10,
            per_source_burst_multiplier=2.0,
            block_during_intrusion=True,
            intrusion_lookback_s=60,
            intrusion_selective=True,
            adaptive_rate_limit=True,
            normal_rate_limit_per_s=5.0,
            degraded_rate_limit_per_s=1.0,
            block_repeated_commands=True,
            command_cooldown_s=60,
            max_command_repetitions=1,
            enable_plausibility_check=True,
            plausibility_max_shed_step=0.35,
            plausibility_healthy_shed_threshold=0.40,
            plausibility_healthy_deficit_max=0.10,
            enable_cross_node_correlation=True,
            correlation_window_s=30,
            max_simultaneous_targets=1,
            enable_quarantine_manager=True,
            quarantine_manager_duration_s=120,
            quarantine_manager_cooldown_s=60,
            enable_control_acl=True,
            require_control_signature=True,
            enable_source_global_rate_limit=True,
            source_global_max_rate_per_s=1.0,
            source_global_window_s=10,
            source_global_burst_multiplier=2.0,
            correlation_include_control_setpoint=True,
        ),

        # Quantum-only ablation: leave the gate at the baseline/none posture.
        "quantum_only": GateConfig(
            verification_delay_ms=0,
            degraded_secret_fraction=threshold,
            degraded_recover_secret_fraction=recover_threshold,
            degraded_recover_hold_s=recover_hold_s,
            block_priority_in_degraded=False,
            auth_rate_limit_per_s=0.0,
        ),

        # Hardened with multi-protocol quantum layer (v2 profile from v1).
        "hardened_v2": GateConfig(
            verification_delay_ms=50,
            degraded_secret_fraction=threshold,
            degraded_recover_secret_fraction=recover_threshold,
            degraded_recover_hold_s=recover_hold_s,
            degraded_verification_delay_ms=150,
            block_priority_in_degraded=True,
            enable_per_source_rate_limit=True,
            per_source_max_rate_per_s=1.5,
            per_source_window_s=10,
            per_source_burst_multiplier=4.0,
            block_during_intrusion=True,
            intrusion_lookback_s=60,
            intrusion_selective=True,
            adaptive_rate_limit=True,
            normal_rate_limit_per_s=8.0,
            degraded_rate_limit_per_s=2.0,
            block_repeated_commands=True,
            command_cooldown_s=60,
            max_command_repetitions=1,
            enable_plausibility_check=True,
            plausibility_max_shed_step=0.35,
            plausibility_healthy_shed_threshold=0.40,
            plausibility_healthy_deficit_max=0.10,
            enable_cross_node_correlation=True,
            correlation_window_s=30,
            max_simultaneous_targets=3,
            enable_quarantine_manager=True,
            quarantine_manager_duration_s=45,
            quarantine_manager_cooldown_s=30,
            enable_control_acl=True,
            require_control_signature=True,
            enable_source_global_rate_limit=True,
            source_global_max_rate_per_s=4.0,
            source_global_window_s=10,
            source_global_burst_multiplier=4.0,
            correlation_include_control_setpoint=False,
        ),

        # hardened_v3: tuned gate that does NOT block legitimate traffic.
        "hardened_v3": GateConfig(
            verification_delay_ms=50,
            degraded_secret_fraction=threshold,
            degraded_recover_secret_fraction=recover_threshold,
            degraded_recover_hold_s=recover_hold_s,
            degraded_verification_delay_ms=150,
            block_priority_in_degraded=False,
            enable_per_source_rate_limit=True,
            per_source_max_rate_per_s=2.0,
            per_source_window_s=10,
            per_source_burst_multiplier=4.0,
            block_during_intrusion=True,
            intrusion_lookback_s=20,
            intrusion_selective=True,
            adaptive_rate_limit=True,
            normal_rate_limit_per_s=10.0,
            degraded_rate_limit_per_s=4.0,
            block_repeated_commands=True,
            command_cooldown_s=60,
            max_command_repetitions=5,
            enable_plausibility_check=True,
            plausibility_max_shed_step=0.40,
            plausibility_healthy_shed_threshold=0.50,
            plausibility_healthy_deficit_max=0.12,
            enable_cross_node_correlation=True,
            correlation_window_s=20,
            max_simultaneous_targets=8,
            enable_quarantine_manager=True,
            quarantine_manager_duration_s=20,
            quarantine_manager_cooldown_s=20,
            enable_control_acl=True,
            require_control_signature=True,
            enable_source_global_rate_limit=True,
            source_global_max_rate_per_s=6.0,
            source_global_window_s=10,
            source_global_burst_multiplier=4.0,
            correlation_include_control_setpoint=False,
        ),

        # ---- Behavioral ablation presets (isolate one defense) ----

        "plausibility_only": GateConfig(
            verification_delay_ms=50,
            degraded_secret_fraction=threshold,
            degraded_recover_secret_fraction=recover_threshold,
            degraded_recover_hold_s=recover_hold_s,
            degraded_verification_delay_ms=150,
            enable_plausibility_check=True,
            plausibility_max_shed_step=0.35,
            plausibility_healthy_shed_threshold=0.40,
            plausibility_healthy_deficit_max=0.10,
        ),

        "correlator_only": GateConfig(
            verification_delay_ms=50,
            degraded_secret_fraction=threshold,
            degraded_recover_secret_fraction=recover_threshold,
            degraded_recover_hold_s=recover_hold_s,
            degraded_verification_delay_ms=150,
            enable_cross_node_correlation=True,
            correlation_window_s=30,
            max_simultaneous_targets=1,
        ),

        "quarantine_only": GateConfig(
            verification_delay_ms=50,
            degraded_secret_fraction=threshold,
            degraded_recover_secret_fraction=recover_threshold,
            degraded_recover_hold_s=recover_hold_s,
            degraded_verification_delay_ms=150,
            enable_quarantine_manager=True,
            quarantine_manager_duration_s=120,
            quarantine_manager_cooldown_s=60,
        ),

        "all_behavioral": GateConfig(
            verification_delay_ms=50,
            degraded_secret_fraction=threshold,
            degraded_recover_secret_fraction=recover_threshold,
            degraded_recover_hold_s=recover_hold_s,
            degraded_verification_delay_ms=150,
            enable_plausibility_check=True,
            plausibility_max_shed_step=0.35,
            plausibility_healthy_shed_threshold=0.40,
            plausibility_healthy_deficit_max=0.10,
            enable_cross_node_correlation=True,
            correlation_window_s=30,
            max_simultaneous_targets=1,
            enable_quarantine_manager=True,
            quarantine_manager_duration_s=120,
            quarantine_manager_cooldown_s=60,
        ),
    }

    # --- IEC 62443 security levels ---------------------------
    # ADDITIVE: composed from the NAMED controls in ``quam.defenses.controls``,
    # never by renaming a legacy bundle. The ``hardened*`` entries above are
    # UNCHANGED, so every pre-existing regression check stays byte-identical;
    # they are deprecated in favour of these. No equivalence between an SL and a
    # legacy bundle is asserted anywhere -- use ``controls.describe(level)`` to
    # compare control sets and resolved knobs if such a claim is ever needed.
    #
    # The degraded-mode fields are supplied here rather than in a control,
    # because they are this simulator's link-quality plumbing (shared by every
    # profile including ``none``), not a security countermeasure anyone ships.
    from quam.defenses.controls import SECURITY_LEVELS, compose

    for _level, _control_names in SECURITY_LEVELS.items():
        _kwargs = dict(
            verification_delay_ms=50,
            degraded_secret_fraction=threshold,
            degraded_recover_secret_fraction=recover_threshold,
            degraded_recover_hold_s=recover_hold_s,
            degraded_verification_delay_ms=150,
        )
        _kwargs.update(compose(*_control_names))
        configs[_level] = GateConfig(**_kwargs)

    return configs.get(str(strategy), configs["none"])


# Strategy names recognised by the factory (for self-test / discovery).
KNOWN_STRATEGIES = (
    "none", "ratelimit", "block", "delay", "intrusion", "adaptive", "signature",
    "quarantine", "all", "ratelimit_v2", "intrusion_v2", "plausibility",
    "correlation", "quarantine_v2", "hardened", "hardened_balanced",
    "hardened_strong", "gate_only", "quantum_only", "hardened_v2", "hardened_v3",
    "plausibility_only", "correlator_only", "quarantine_only", "all_behavioral",
    # IEC 62443 security levels. These are the names to use;
    # every "hardened*" entry above is DEPRECATED (invented terminology, and
    # opaque about which real control is doing the work).
    "sl1", "sl2", "sl3", "sl4",
)

#: Legacy bundle -> the name that replaces it. Kept working, byte-identical.
#: NOTE these are REPLACEMENTS, not equivalences: an SL profile is composed
#: from named controls and is not knob-for-knob identical to the bundle it
#: supersedes. ``quam.defenses.controls.describe`` shows the difference.
DEPRECATED_STRATEGIES = {
    "hardened": "sl3",
    "hardened_balanced": "sl3",
    "hardened_strong": "sl4",
    "hardened_v2": "sl3",
    "hardened_v3": "sl3",
}


__all__ = [
    "get_defense_config",
    "get_degraded_threshold",
    "DEGRADED_THRESHOLD_PRESETS",
    "KNOWN_STRATEGIES",
    "DEPRECATED_STRATEGIES",
]
