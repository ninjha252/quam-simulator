"""Named classical security controls, composed into IEC 62443 security levels.

WHY THIS MODULE EXISTS
----------------------
The classical arm used to be called ``hardened`` / ``hardened_strong`` /
``hardened_balanced``. No standard and no practitioner uses "hardened" as a
profile name, and the bundles were opaque: a reader could not tell which real
control was doing the work, nor cite any of it.

This module fixes that by separating two things that were conflated:

  * a **control** is a MECHANISM, named for the standard that defines it
    (``iec62351_5_auth``, ``dnp3_sa``, ``iec62351_8_rbac``, ...);
  * a **security level** is a CAPABILITY TARGET, named for the adversary it is
    meant to withstand (``sl1`` .. ``sl4``, IEC 62443-3-3).

That is how 62443 is used in practice: an asset owner procures an SL-T, and
achieves it with a documented set of countermeasures. Here the SL profiles are
literally defined as compositions of named controls, so the mapping is
executable rather than a claim in a document.

THE ADVERSARY LADDER (IEC 62443-3-3)
------------------------------------
  SL1  casual or coincidental violation
  SL2  intentional, simple means, low resources, generic skills, low motivation
  SL3  intentional, sophisticated means, moderate resources, IACS-specific
       skills, moderate motivation
  SL4  intentional, sophisticated means, extended resources, IACS-specific
       skills, high motivation

This matters for the study: the modelled threats sort onto this ladder
(Industroyer and TRITON are textbook SL4 adversaries; Maroochy is an SL2-3
insider; protocol floods are SL1-2). "The classical arm fails" then becomes a
precise claim -- the deployed SL does not match the adversary's capability --
rather than an assertion that classical security is bad.

CITATION STATUS -- READ BEFORE QUOTING ANY OF THIS
--------------------------------------------------
Partially verified 2026-09-21 against user-supplied PDFs. Those turned out to be
the iTeh FREE PREVIEWS (contents, foreword, scope, terms only), so:

VERIFIED from IEC 62443-3-3:2013 -- the seven Foundational Requirements, which may
now be cited by name:

    FR 1  Identification and authentication control
    FR 2  Use control
    FR 3  System integrity
    FR 4  Data confidentiality
    FR 5  Restricted data flow
    FR 6  Timely response to events
    FR 7  Resource availability

FR 1 is clause 5 (p24); the SL-C(IAC) notation is confirmed at 5.1.

STILL UNVERIFIED -- the SL 1-4 definitions as written and the per-SR security-level
mapping tables live in the technical clauses the preview omits. Therefore
``SECURITY_LEVELS`` below remains a DELIBERATE PROJECT-OWN COMPOSITION informed by
the FR list. It is NOT a conformance claim, and no scenario result may be reported
as "achieves SL-n" -- only as "the control set this project assigns to sl-n".

The per-control ``_meta`` strings keep their own NOT-VERBATIM-VERIFIED flags where
the governing clause text has not been read.

RELATIONSHIP TO THE LEGACY NAMES
--------------------------------
The ``hardened*`` profiles in ``config.py`` are UNCHANGED and still resolve to
exactly their historical ``GateConfig``, so every pre-existing regression check
stays byte-identical. They are deprecated in favour of the names here. We do
NOT assert ``hardened == sl2`` or any such equivalence: the SL profiles are
composed deliberately from the control set, not renamed from the old bundles.
Any equivalence claim must be demonstrated by comparing control sets, and
:func:`describe` exists so that comparison can be made from code.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Tuple

__all__ = ["CONTROLS", "SECURITY_LEVELS", "CONTROL_FR", "compose", "describe",
           "controls_for_level", "LEVEL_ADVERSARY"]


#: Each named control -> the ``GateConfig`` keyword arguments that realise it.
#: The ``_meta`` entry is documentation only and is stripped before construction.
CONTROLS: Dict[str, Dict[str, Any]] = {

    "iec62351_8_rbac": {
        "_meta": ("Role-based access control: only enumerated sources may issue "
                  "control. IEC 62351-8 (RBAC for power system management). "
                  "NOT-VERBATIM-VERIFIED."),
        "enable_control_acl": True,
    },

    "network_segmentation": {
        "_meta": ("Zones and conduits: the control network is split into enclaves "
                  "and only declared inter-enclave flows are permitted, so an "
                  "adversary with initial access cannot reach everything. This is "
                  "IEC 62443 **FR 5 (Restricted data flow)** -- the ONLY one of the "
                  "seven Foundational Requirements this control set previously had "
                  "nothing for. Model + provenance in quam.comms.enclaves: Sandia "
                  "SAND2013-5472 reference architecture (Operator / Server / Manager "
                  "enclaves + router backbone), corroborated by SAND2022-15760 "
                  "TRANSITGRID (Purdue model + Enterprise/ICS DMZ). Both are freely "
                  "available DOE documents, so CITED EXACTLY, not structurally."),
        "enable_network_segmentation": True,
    },

    "iec62351_3_tls": {
        "_meta": ("TLS on the IEC-104 TCP profile (IEC 62351-3). Confidentiality + "
                  "integrity + channel authentication. It does NOT authorise an "
                  "individual command: a holder of a valid client certificate speaks "
                  "perfectly valid TLS, which is the Industroyer situation exactly. "
                  "Cost model + the HNDL property live in quam.crypto.tls_math "
                  "(TLS 1.3 mechanics cited to RFC 8446, which is FREE; 62351-3's "
                  "profiling of them NOT-VERBATIM-VERIFIED). Modelled as a channel "
                  "control: it does not set a command-gate knob, so it composes "
                  "without changing gate behaviour."),
    },

    "iec62351_5_auth": {
        "_meta": ("Application-layer authentication of control commands for the "
                  "IEC 60870-5 family. IEC 62351-5. Security is COMPUTATIONAL "
                  "(keyed hash / PKI), which is the property that makes it "
                  "vulnerable to harvest-now-decrypt-later and to key "
                  "compromise -- the contrast QMA is measured against. "
                  "NOT-VERBATIM-VERIFIED."),
        "require_control_signature": True,
    },

    "dnp3_sa": {
        "_meta": ("DNP3 Secure Authentication (challenge-response over DNP3). "
                  "IEEE 1815-2012. Same computational-security caveat as "
                  "iec62351_5_auth; modelled with the same mechanism because "
                  "this simulator's control plane is protocol-agnostic above "
                  "the wire codec. NOT-VERBATIM-VERIFIED."),
        "require_control_signature": True,
    },

    "replay_protection": {
        "_meta": ("Anti-replay: sequence numbers / challenge freshness, so a "
                  "captured-and-replayed valid command is rejected. IEC 62351-5 "
                  "and IEEE 1815-2012 both specify this. NOT-VERBATIM-VERIFIED."),
        "block_repeated_commands": True,
        "command_cooldown_s": 60,
        "max_command_repetitions": 1,
    },

    "ics_firewall_dpi": {
        "_meta": ("Process-aware deep packet inspection: an ICS firewall that "
                  "validates a command against plant state, not just against "
                  "protocol grammar. Vendor mechanism, no single standard."),
        "enable_plausibility_check": True,
        "plausibility_max_shed_step": 0.35,
        "plausibility_healthy_shed_threshold": 0.40,
        "plausibility_healthy_deficit_max": 0.10,
    },

    "traffic_policing": {
        "_meta": ("Per-source and aggregate rate limiting (firewall QoS "
                  "policing) against flooding and command storms."),
        "enable_per_source_rate_limit": True,
        "per_source_max_rate_per_s": 1.5,
        "per_source_window_s": 10,
        "per_source_burst_multiplier": 4.0,
        "enable_source_global_rate_limit": True,
        "source_global_max_rate_per_s": 4.0,
        "source_global_window_s": 10,
        "source_global_burst_multiplier": 4.0,
    },

    "qkd_degraded_mode_policy": {
        "_meta": ("Blocks priority commands and tightens rate limits while a link is in "
                  "'degraded mode' -- and degraded mode is triggered by the QKD SECRET "
                  "FRACTION falling below a threshold. A QUANTUM-LAYER policy. CORRECTED "
                  "2026-09-23: previously 'adaptive_policing' in the CLASSICAL SL4 ladder. "
                  "At the 5% operating QBER it holds the link permanently degraded and "
                  "blocks 100% of legitimate priority commands (measured), which is how it "
                  "gave SL4 a false 'insider closed' win. Same defect class as the QBER "
                  "monitor (qkd_qber_monitor). Removed from the classical ladder."),
        "adaptive_rate_limit": True,
        "normal_rate_limit_per_s": 8.0,
        "degraded_rate_limit_per_s": 2.0,
        "block_priority_in_degraded": True,
    },

    "qkd_qber_monitor": {
        "_meta": ("QKD's OWN channel monitor: alarms when a link's windowed mean QBER "
                  "exceeds a threshold (IntrusionDetector, 2.5% by default) and blocks "
                  "priority commands on alarmed edges. A QUANTUM-LAYER control. "
                  "CORRECTED 2026-09-23: this knob was previously mislabelled "
                  "'ids_integration' and described as backed by the real Suricata/Zeek "
                  "network IDS, and it sat in the CLASSICAL SL3/SL4 ladder. It is neither: "
                  "a classical-only deployment has no QBER to monitor. At the 5% "
                  "operating QBER the scenarios use, it alarms permanently and blocks "
                  "100% of legitimate priority commands -- which is how it produced false "
                  "classical wins (G6/G4 'insider closed at SL3'). Removed from the "
                  "classical ladder; available to quantum arms, where its false-alarm "
                  "cost belongs."),
        "block_during_intrusion": True,
        "intrusion_lookback_s": 60,
        "intrusion_selective": True,
    },

    "siem_correlation": {
        "_meta": ("Cross-node correlation: simultaneous action against many "
                  "targets is treated as one campaign. SIEM correlation rule."),
        "enable_cross_node_correlation": True,
        "correlation_window_s": 30,
        "max_simultaneous_targets": 1,
    },

    "ips_quarantine": {
        "_meta": ("Active response: isolate an offending source for a dwell "
                  "time, then release on cooldown. IPS / NAC quarantine."),
        "enable_quarantine_manager": True,
        "quarantine_manager_duration_s": 120,
        "quarantine_manager_cooldown_s": 60,
    },
}


#: Which IEC 62443-3-3 Foundational Requirement each control primarily serves.
#: The FR names are VERIFIED from the supplied standard; the ASSIGNMENTS are this
#: project's reading, since the per-SR mapping tables are in clauses the free
#: preview omits. FR5 was empty until ``network_segmentation`` was added (G7).
CONTROL_FR: Dict[str, str] = {
    "iec62351_8_rbac": "FR1 Identification and authentication control",
    "iec62351_5_auth": "FR1 Identification and authentication control",
    "dnp3_sa": "FR1 Identification and authentication control",
    "ics_firewall_dpi": "FR2 Use control",
    "replay_protection": "FR3 System integrity",
    "iec62351_3_tls": "FR4 Data confidentiality",
    "network_segmentation": "FR5 Restricted data flow",
    "qkd_qber_monitor": "FR6 Timely response to events",
    "siem_correlation": "FR6 Timely response to events",
    "ips_quarantine": "FR6 Timely response to events",
    "traffic_policing": "FR7 Resource availability",
    "qkd_degraded_mode_policy": "FR7 Resource availability",
}


#: The adversary each level is specified to withstand (IEC 62443-3-3).
LEVEL_ADVERSARY: Dict[str, str] = {
    "sl1": "casual or coincidental violation",
    "sl2": ("intentional violation using simple means, low resources, generic "
            "skills, low motivation"),
    "sl3": ("intentional violation using sophisticated means, moderate "
            "resources, IACS-specific skills, moderate motivation"),
    "sl4": ("intentional violation using sophisticated means, extended "
            "resources, IACS-specific skills, high motivation"),
}


#: Each security level as a DELIBERATE composition of named controls. Each level
#: is a superset of the one below, which is what makes the ladder meaningful:
#: moving up adds countermeasures, it does not swap them.
SECURITY_LEVELS: Dict[str, Tuple[str, ...]] = {
    # SL1 -- casual/coincidental. Access control only: "there is a rule list".
    "sl1": ("iec62351_8_rbac",),

    # SL2 -- simple means, generic skills. The typical real 62351-5 deployment:
    # authenticate control, reject replays, police obvious floods.
    "sl2": ("iec62351_8_rbac", "network_segmentation", "iec62351_3_tls",
            "iec62351_5_auth", "replay_protection", "traffic_policing"),

    # SL3 -- IACS-specific skills. Add process awareness and detection: DPI that
    # knows the plant, IDS state, and campaign-level correlation.
    "sl3": ("iec62351_8_rbac", "network_segmentation", "iec62351_3_tls",
            "iec62351_5_auth", "replay_protection", "traffic_policing",
            "ics_firewall_dpi", "siem_correlation"),

    # SL4 -- extended resources, high motivation. Add active response and
    # degraded-mode policy. This is the practical ceiling of the CLASSICAL
    # stack; everything in it is still computationally secure, which is the
    # limitation the quantum arm is measured against.
    "sl4": ("iec62351_8_rbac", "network_segmentation", "iec62351_3_tls",
            "iec62351_5_auth", "replay_protection", "traffic_policing",
            "ics_firewall_dpi", "siem_correlation",
            "ips_quarantine"),
}


def compose(*control_names: str) -> Dict[str, Any]:
    """Merge named controls into ``GateConfig`` keyword arguments.

    Later controls win on a conflicting key, so composition order is
    meaningful; the SL ladders above are ordered least- to most-restrictive.
    Raises on an unknown control rather than silently ignoring it -- a typo in
    a scenario must fail loud, the same FAIL-LOUD rule C5 established for user
    protocol imports.
    """
    out: Dict[str, Any] = {}
    for name in control_names:
        spec = CONTROLS.get(name)
        if spec is None:
            raise KeyError(
                f"unknown classical control {name!r}; known controls: "
                f"{sorted(CONTROLS)}")
        for key, value in spec.items():
            if key == "_meta":
                continue
            out[key] = value
    return out


def controls_for_level(level: str) -> Tuple[str, ...]:
    """The control names composing a security level."""
    key = str(level).strip().lower()
    if key not in SECURITY_LEVELS:
        raise KeyError(f"unknown security level {level!r}; "
                       f"known levels: {sorted(SECURITY_LEVELS)}")
    return SECURITY_LEVELS[key]


def describe(level: str) -> Dict[str, Any]:
    """Human/audit view of a level: adversary, controls, and resulting knobs.

    Exists so an equivalence claim against a legacy ``hardened*`` bundle can be
    CHECKED by comparing control sets and resolved knobs, never asserted.
    """
    names = controls_for_level(level)
    return {
        "level": str(level).strip().lower(),
        "adversary": LEVEL_ADVERSARY[str(level).strip().lower()],
        "controls": list(names),
        "control_summaries": {n: CONTROLS[n]["_meta"] for n in names},
        "fr_coverage": sorted({CONTROL_FR[n] for n in names if n in CONTROL_FR}),
        "gate_kwargs": compose(*names),
    }
