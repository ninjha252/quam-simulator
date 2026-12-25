"""Machine-readable catalog of QuAM's built-in attacks and defenses.

Every threat/defense in QuAM is armed by writing a block into
``ScenarioConfig.params`` — the historical, and only, public surface. That
vocabulary is powerful but undiscoverable: the block names, their option keys,
their activation semantics and their *hidden requirements* live scattered across
thirty provider ``setup()`` methods. This module declares them **as data**, once,
so that the builder API (:mod:`quam.api`), the validator, the CLI (``quam list``)
and the documentation all read the same source of truth.

Nothing here changes how a scenario runs. A :class:`ComponentSpec` is a
*description* plus a ``build()`` that emits exactly the params block a user would
have hand-written, so::

    Scenario().with_attack("industroyer", mode="iec104", gen_loss_frac=0.6)

produces ``{"industroyer": {"enabled": True, "mode": "iec104", "gen_loss_frac": 0.6}}``
— the same dict the self-tests pass to ``run_scenario`` today.

Two activation conventions exist in the codebase and are recorded per entry:

* **truthy** (every threat provider): the block must be non-empty *and*
  ``block.get("enabled", True)``. An empty ``{}`` is inert — a real trap, which is
  why ``build()`` always writes the enable key explicitly.
* **presence** (:mod:`quam.power.sis`, :mod:`quam.power.authority_model`): the block
  need only be *present*; SIS additionally spells its provider gate
  ``enabled_provider``, reserving ``enabled`` for "is the safety trip armed"
  (TRITON's whole attack is flipping that to ``False``).
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, Tuple

__all__ = [
    "Option", "Requirement", "ComponentSpec",
    "ATTACKS", "DEFENSES", "attack_spec", "defense_spec",
    "attack_names", "defense_names", "armed_components", "PRESENT",
]


@dataclass(frozen=True)
class Option:
    """One configurable key of a component's params block.

    ``default`` is the value the provider falls back to when the key is absent;
    ``None`` means the provider derives it (from the scenario's load, the feeder
    topology, or another param) and there is no static default to quote.
    """

    name: str
    default: Any
    doc: str


@dataclass(frozen=True)
class Requirement:
    """A scenario-level precondition a component silently depends on.

    These are the traps that make a hand-written params dict fail *quietly*: the
    provider disables itself in ``setup()`` and the run completes, green and
    meaningless. ``hard=True`` means the component is fully inert without it;
    ``hard=False`` means it still runs but at reduced fidelity (typically the
    memoryless comms backend not reproducing a queueing effect).
    """

    param: str
    equals: Any
    reason: str
    hard: bool = True

    def satisfied_by(self, params: Mapping[str, Any]) -> bool:
        value = params.get(self.param)
        if self.equals is PRESENT:
            return value is not None and value is not False
        return value == self.equals

    def describe(self) -> str:
        want = "set" if self.equals is PRESENT else repr(self.equals)
        return f"params[{self.param!r}] must be {want}"


class _Present:
    """Sentinel: the requirement is on a param's *presence*, not its value."""

    def __repr__(self) -> str:  # pragma: no cover - display only
        return "<PRESENT>"


PRESENT = _Present()


@dataclass(frozen=True)
class ComponentSpec:
    """A built-in (or user-registered) attack or defense, described as data."""

    name: str
    kind: str                                   # "attack" | "defense"
    summary: str
    params_key: Optional[str] = None            # the params block it writes
    options: Tuple[Option, ...] = ()
    requires: Tuple[Requirement, ...] = ()
    conflicts: Tuple[str, ...] = ()
    citation: str = ""
    module: str = ""
    enable_key: str = "enabled"
    #: ``"truthy"`` (the threat-provider convention: an empty block is inert) or
    #: ``"presence"`` (the SIS/authority-model convention: the key merely has to
    #: be there). See the module docstring.
    activation: str = "truthy"
    #: Overrides the default block-shaped emission for components whose params
    #: are not a single dict (classical attacks use an ``attacks`` list; several
    #: defenses write two cooperating top-level keys).
    builder: Optional[Callable[..., Dict[str, Any]]] = None
    #: Overrides the default "is this armed in these params?" test, for components
    #: that do not arm through a single named block.
    detect: Optional[Callable[[Mapping[str, Any]], bool]] = None

    def is_armed(self, params: Mapping[str, Any]) -> bool:
        """Is this component active in ``params``?

        Mirrors each provider's own ``setup()`` gate, so the validator can tell
        "armed but silently inert" from "not armed at all".
        """
        if self.detect is not None:
            return bool(self.detect(params))
        if self.params_key is None:
            return False
        block = params.get(self.params_key)
        if block is None:
            return False
        if not isinstance(block, dict):
            return bool(block)
        if self.activation == "presence":
            return bool(block.get(self.enable_key, True))
        return bool(block) and bool(block.get(self.enable_key, True))

    def build(self, **kwargs: Any) -> Dict[str, Any]:
        """Emit the params fragment that arms this component."""
        unknown = set(kwargs) - {o.name for o in self.options}
        if unknown:
            known = ", ".join(sorted(o.name for o in self.options)) or "(none)"
            raise TypeError(
                f"{self.kind} {self.name!r}: unknown option(s) "
                f"{sorted(unknown)}; known options: {known}"
            )
        if self.builder is not None:
            return self.builder(**kwargs)
        if self.params_key is None:  # pragma: no cover - guarded at construction
            raise ValueError(f"{self.name!r} has neither params_key nor builder")
        block: Dict[str, Any] = {self.enable_key: True}
        block.update(kwargs)
        return {self.params_key: block}

    def option_names(self) -> Tuple[str, ...]:
        return tuple(o.name for o in self.options)

    def to_dict(self) -> Dict[str, Any]:
        """A JSON-friendly description (used by ``quam list`` and the docs)."""
        return {
            "name": self.name,
            "kind": self.kind,
            "summary": self.summary,
            "params_key": self.params_key,
            "options": {o.name: {"default": o.default, "doc": o.doc} for o in self.options},
            "requires": [
                {"param": r.param, "equals": None if r.equals is PRESENT else r.equals,
                 "presence_only": r.equals is PRESENT, "reason": r.reason, "hard": r.hard}
                for r in self.requires
            ],
            "conflicts": list(self.conflicts),
            "citation": self.citation,
            "module": self.module,
        }


# ---------------------------------------------------------------------------
# Shared requirements
# ---------------------------------------------------------------------------

_NEEDS_SOLVER = Requirement(
    "power_backend", "solver",
    "the attack/defense operates on the WLS state estimator, which only exists on "
    "the pandapower solver path; the provider disables itself otherwise",
)
_NEEDS_NS3 = Requirement(
    "comms_backend", "ns3",
    "the effect is a queueing/medium phenomenon; the memoryless 'layered' backend "
    "cannot reproduce it",
    hard=False,
)
_NEEDS_DYNAMICS = Requirement(
    "dynamics", PRESENT,
    "the harm is a frequency transient; without params['dynamics'] the power model "
    "is a steady-state snapshot and the attack has no dynamic signature",
)

# Options every windowed threat shares (each falls back to the scenario-level
# params['attack_start_s'] / params['attack_end_s']).
_WINDOW = (
    Option("start_s", None, "attack start (default: params['attack_start_s'], else 0)"),
    Option("end_s", None, "attack end (default: params['attack_end_s'], else never)"),
)


def _classical(name: str) -> Callable[..., Dict[str, Any]]:
    """Builder for the three ``AnalyticThreatProvider`` attacks, which arm via the
    ``attacks`` list plus a same-named config block."""

    def build(**kwargs: Any) -> Dict[str, Any]:
        out: Dict[str, Any] = {"attacks": [name]}
        if kwargs:
            out[name] = dict(kwargs)
        return out

    return build


# ---------------------------------------------------------------------------
# Attacks
# ---------------------------------------------------------------------------

_ATTACK_LIST: Tuple[ComponentSpec, ...] = (
    # --- classical control-plane (quam/threats/attacks.py, via AnalyticThreatProvider) ---
    ComponentSpec(
        name="spoof", kind="attack", params_key="spoof",
        summary="Forged PRIORITY_ACTION command injection (replay / MITM class).",
        options=_WINDOW + (
            Option("controller", None, "impersonated controller (default: the coordinator, mg0). NB: under QDS on the default chain the endpoint mg0 has no Charlie, so NO ONE can QDS-sign as mg0; set qkd_topology (e.g. 'star') or qkd_links to give mg0 a second keyed link (I2)"),
            Option("victim", None, "target microgrid (default: mg1)"),
            Option("rate_per_s", None, "injection rate"),
            Option("crqc_epoch_s", None,
                   "with key_compromise='crqc': time a quantum computer recovers the "
                   "classical command key (before it the forger holds none)"),
            Option("forced_shed_frac", None,
                   "shed fraction the forged command orders (default 0.75, which SL4's "
                   "process-aware checks reject as implausible; <=0.35 passes them)"),
            Option("key_compromise", "none",
                   "long-term key material the forger holds: none | classical (valid "
                   "classical signature) | all_long_term (valid classical + PQC) | "
                   "qkd_blinded (detector blinding hands the forger the QKD key without "
                   "raising QBER, so its QDS tags VERIFY; defeated by mdi_qkd). Stolen keys "
                   "never forge a QDS tag: there is no reusable long-term QDS key"),
        ),
        module="quam.threats.attacks:SpoofingAttack",
        builder=_classical("spoof"),
    ),
    ComponentSpec(
        name="key_exhaust", kind="attack", params_key="key_exhaust",
        summary="QKD key-exhaustion: drives QBER up so the secure-key pool starves.",
        options=_WINDOW + (Option("qber_cap", None, "QBER ceiling the attacker forces"),),
        module="quam.threats.attacks:KeyExhaustionAttack",
        builder=_classical("key_exhaust"),
    ),
    ComponentSpec(
        name="insider", kind="attack", params_key="insider",
        summary="Credentialed insider issuing content-varying shed commands "
                "(varies content so replay/signature checks cannot flag a repeat).",
        options=_WINDOW + (
            Option("controller", "mg0", "the compromised controller"),
            Option("victim", None, "target microgrid (default: mg1)"),
            Option("subtle_shed_min", None, "lower bound of the shed fraction range"),
            Option("subtle_shed_max", None, "upper bound of the shed fraction range"),
            Option("rate_per_s", 0.0, "injection rate"),
            Option("mode", "legacy",
                   "'legacy' (historical one-shot insider, byte-identical) | 'campaign' "
                   "(realistic credentialed insider: a sustained campaign of individually "
                   "plausible commands carrying every credential its node holds, including a "
                   "VALID QDS tag -- only authorization controls should stop it)"),
            Option("campaign_period_s", 20.0, "seconds between campaign commands"),
        ),
        module="quam.threats.attacks:InsiderThreatAttack",
        builder=_classical("insider"),
    ),
    # --- estimator-plane ---
    ComponentSpec(
        name="fdi", kind="attack", params_key="fdi",
        summary="False-data injection on the WLS state estimator: a stealthy a=Hc "
                "attack that suppresses protective curtailment while chi-squared stays blind.",
        options=_WINDOW + (
            Option("mode", "hide", "'hide' suppresses curtailment"),
            Option("hide_to_frac", 0.5, "fraction of true congestion left visible"),
            Option("target_bus_idx", None, "monitored bus (default: derived from the feeder)"),
        ),
        requires=(_NEEDS_SOLVER,), conflicts=("gps_spoof", "gps_spoof_multi"),
        module="quam.threats.fdi", citation="Liu-Ning-Reiter 2009",
    ),
    ComponentSpec(
        name="gps_spoof", kind="attack", params_key="gps_spoof",
        summary="GPS/clock spoof on a PMU: a time-offset phase bias that the "
                "chi-squared residual test cannot see inside its stealth budget.",
        options=_WINDOW + (
            Option("mode", "stealthy_budget", "'stealthy_budget' | 'overshoot'"),
            Option("budget_frac", 0.9, "fraction of the chi-squared stealth budget used"),
            Option("overshoot_factor", 2.0, "multiple of break-even offset in 'overshoot' mode"),
            Option("target_bus_idx", None, "spoofed bus (default: derived)"),
        ),
        requires=(_NEEDS_SOLVER,), conflicts=("fdi", "gps_spoof_multi"),
        module="quam.threats.gps_spoof",
    ),
    ComponentSpec(
        name="gps_spoof_multi", kind="attack", params_key="gps_spoof_multi",
        summary="Coordinated N-bus GPS/clock spoof: each bus individually invisible, "
                "the aggregate materially more harmful (the WAN-scale gap QCSN closes).",
        options=_WINDOW + (
            Option("mode", "stealthy_budget", "'stealthy_budget' | 'overshoot'"),
            Option("budget_frac", 0.9, "per-bus stealth-budget fraction"),
            Option("buses", None, "explicit list of bus indices"),
            Option("n_buses", 3, "number of buses to spoof when 'buses' is unset"),
        ),
        requires=(_NEEDS_SOLVER,), conflicts=("fdi", "gps_spoof"),
        module="quam.threats.gps_spoof_multi",
    ),
    # --- documented real-world CPS incidents ---
    ComponentSpec(
        name="industroyer", kind="attack", params_key="industroyer",
        summary="Industroyer/CrashOverride: IEC-104 select-before-operate breaker-open "
                "injection, plus a SIPROTEC-style relay flood (CVE-2015-5374).",
        options=_WINDOW + (
            Option("mode", "iec104", "'iec104' (breaker injection) | 'flood' (relay DoS)"),
            Option("command_auth", False, "authenticated APDUs — neutralises the injection"),
            Option("key_compromise", "none",
                   "long-term key material the attacker holds: 'none' (key-less forgery) | "
                   "'classical' (pre-quantum key recovered by theft or CRQC -> classical auth "
                   "fails, PQC + QDS hold) | 'all_long_term' (every stored signing key stolen "
                   "-> classical + PQC fail, QDS one-time QKD-keyed tags hold)"),
            Option("require_delivery", False,
                   "relay acts only on a SELECT+OPERATE it actually RECEIVED (else the "
                   "breaker opens at emission, untouchable by any network-layer control)"),
            Option("skip_select", False, "skip the SBO select step (a stateful RTU rejects it)"),
            Option("relay", "ied.mg0.0", "targeted relay node"),
            Option("controller", None, "originating controller (default: the mg0 MGCC)"),
            Option("flood_msgs_per_tick", None, "relay-flood intensity"),
            Option("flood_size_bytes", None, "relay-flood frame size"),
            Option("gen_loss_kw", None, "absolute generation lost to the breaker open"),
            Option("gen_loss_frac", 0.5, "fraction of nominal generation lost"),
        ),
        requires=(_NEEDS_NS3,),
        module="quam.threats.industroyer",
        citation="ESET/Dragos 2017 (Industroyer/CrashOverride); CVE-2015-5374",
    ),
    ComponentSpec(
        name="triton", kind="attack", params_key="triton",
        summary="TRITON/TRISIS: a TriStation UDP-1502 reprogram that DISABLES the "
                "safety-instrumented system, so a disturbance runs to collapse.",
        options=_WINDOW + (Option("op", "disable", "'disable' the SIS trip"),),
        requires=(Requirement("sis", PRESENT,
                              "TRITON's payload is disabling the SIS; without a SIS layer "
                              "in the scenario there is nothing to reprogram"),),
        module="quam.threats.triton", citation="CISA MAR-17-352-01",
    ),
    ComponentSpec(
        name="maroochy", kind="attack", params_key="maroochy",
        summary="Maroochy Shire shared-medium radio attack: RF jamming that drops every "
                "frame on the segment regardless of priority, plus broadcast injection "
                "reaching every node from one transmission.",
        options=_WINDOW + (
            Option("mode", "both", "'jam' | 'inject' | 'both'"),
            Option("target_mg", 0, "targeted microgrid index"),
            Option("n_pmus", 2, "PMUs on the jammed segment"),
            Option("n_ders", 2, "DERs on the jammed segment"),
            Option("origin", None, "injecting node (default: the target's MGCC)"),
            Option("inject_msgs_per_tick", 1, "broadcast injection rate"),
            Option("segment", None, "explicit list of segment links"),
            Option("inject_targets", None, "explicit list of injection targets"),
        ),
        requires=(_NEEDS_NS3,),
        module="quam.threats.maroochy", citation="Slay-Miller 2007; MIT/Madnick",
    ),
    ComponentSpec(
        name="industroyer2", kind="attack", params_key="industroyer2",
        summary="Industroyer2 (2022): IEC-104 only, hardcoded IOAs, direct-execute breaker "
                "opens, no relay flood. Needs the provider from quam.threats.industroyer2."
                "extension(), passed to run_scenario(extensions=...).",
        options=_WINDOW + (
            Option("targets", None, "list of {rtu, ioas}; default two RTUs on mg0"),
            Option("commands_per_tick", 1, "IEC-104 commands per tick"),
            Option("gen_loss_frac", 0.5, "fraction of generation lost when all IOAs open"),
        ),
        requires=(_NEEDS_NS3,), conflicts=("industroyer",),
        module="quam.threats.industroyer2",
        citation="ESET, 'Industroyer2' (April 2022); CERT-UA#4435",
    ),
    ComponentSpec(
        name="frostygoop", kind="attack", params_key="frostygoop",
        summary="FrostyGoop (2024): Modbus/TCP holding-register writes, mapped here to a "
                "flexible-load / DER controller (modeling choice). Needs the provider from "
                "quam.threats.frostygoop.extension().",
        options=_WINDOW + (
            Option("controller", "der_ctrl.mg0", "Modbus server node"),
            Option("load_loss_frac", 0.5, "controllable fraction of served load disabled"),
            Option("restore_s", 600.0, "delay before manual restoration (ASSUMED)"),
            Option("secure_modbus", False, "Modbus/TCP Security stand-in: rejects writes"),
        ),
        module="quam.threats.frostygoop",
        citation="Dragos, FrostyGoop/BUSTLEBERM (July 2024)",
    ),
    ComponentSpec(
        name="stuxnet_replay", kind="attack", params_key="stuxnet_replay",
        summary="Stuxnet-style replay of recorded normal data to the operator view while a "
                "physical manipulation runs (governor mode), or an estimator-blind FDI "
                "(estimator mode, needs the solver). Needs the provider from "
                "quam.threats.stuxnet_replay.extension(mode).",
        options=_WINDOW + (
            Option("mode", "governor", "'governor' | 'estimator'"),
            Option("record_s", 30.0, "length of the recorded window replayed"),
            Option("gen_loss_frac", 0.1, "generation ramped out (governor mode)"),
            Option("alarm_band_hz", 0.4, "operator alarm band (governor mode)"),
        ),
        requires=(_NEEDS_DYNAMICS,),
        module="quam.threats.stuxnet_replay",
        citation="Falliere, Murchu, Chien, 'W32.Stuxnet Dossier' (Symantec, 2011)",
    ),
    ComponentSpec(
        name="ukraine2015", kind="attack", params_key="ukraine2015",
        summary="Ukraine 2015 staged campaign: foothold, HMI hijack opening breakers, "
                "comms denial (protocol_flood) and recovery blocking (converter bricking, "
                "wiper, UPS). Use quam.threats.ukraine2015.scenario()/extensions().",
        options=(
            Option("stages", None, "subset of the six stage names (default all)"),
            Option("shed_frac", 1.0, "forced shed per hijacked substation"),
            Option("manual_restore_s", 10800.0, "manual restoration time (ASSUMED 3 h)"),
            Option("brick_frac", 0.5, "fraction of victims with bricked converters (ASSUMED)"),
        ),
        requires=(_NEEDS_NS3,),
        module="quam.threats.ukraine2015",
        citation="E-ISAC/SANS ICS 2016; ICS-CERT IR-ALERT-H-16-056-01",
    ),
    ComponentSpec(
        name="protocol_flood", kind="attack", params_key="protocol_flood",
        summary="Distributed botnet flood on the inter-MGCC control backbone; denies the "
                "operator's recovery channel while the grid is already under attack.",
        options=_WINDOW + (
            Option("msgs_per_pair", None, "flood messages per controller pair per tick"),
            Option("size_bytes", None, "flood frame size"),
            Option("targets", None, "explicit list of (src, dst) node pairs"),
        ),
        requires=(_NEEDS_NS3,),
        module="quam.threats.protocol_flood",
        citation="Ukraine 2015 comms-denial (E-ISAC/SANS)",
    ),
    # --- physical-plane ---
    ComponentSpec(
        name="madiot", kind="attack", params_key="madiot",
        summary="MadIoT: a high-wattage IoT botnet demand surge that drives a real "
                "frequency transient. Not mitigated by quantum comms defenses.",
        options=_WINDOW + (
            Option("mode", "step", "'step' | 'oscillate'"),
            Option("period_s", 20.0, "toggle period in 'oscillate' mode"),
            Option("surge_kw", None, "absolute demand surge"),
            Option("surge_frac", 0.3, "surge as a fraction of nominal load"),
        ),
        requires=(_NEEDS_DYNAMICS,),
        module="quam.threats.madiot", citation="Soltan-Mittal-Poor, USENIX Security 2018",
    ),
    ComponentSpec(
        name="aurora", kind="attack", params_key="aurora",
        summary="Aurora: malicious breaker open/reclose causing generation loss that can "
                "collapse an islanded microgrid through IEEE-1547 UF2.",
        options=_WINDOW + (
            Option("mode", "open", "'open' | 'reclose'"),
            Option("reclose_period_s", 6.0, "reclose toggle period"),
            Option("gen_loss_kw", None, "absolute generation lost"),
            Option("gen_loss_frac", 0.5, "fraction of nominal generation lost"),
        ),
        requires=(_NEEDS_DYNAMICS,),
        module="quam.threats.aurora", citation="INL Aurora Generator Test, 2007",
    ),
    ComponentSpec(
        name="der_fleet", kind="attack", params_key="der_fleet",
        summary="DER-fleet compromise via a trusted aggregator: malicious setpoints pushed "
                "to a microgrid's inverter fleet through its LEGITIMATE, authenticated "
                "management channel, curtailing the target's inverter capacity. Message "
                "authentication (classical, PQC or QDS) admits it; only local limits at the "
                "inverter bound it.",
        options=_WINDOW + (
            Option("target_mg", "mg0", "microgrid whose inverter fleet is compromised"),
            Option("curtail_frac", 0.8, "fraction of the target's inverter capacity curtailed "
                                        "(PROJECT-OWN illustrative default)"),
        ),
        requires=(_NEEDS_DYNAMICS,),
        module="quam.threats.der_fleet",
        citation="MadIoT's generation-side counterpart (Soltan et al., USENIX Security 2018); "
                 "IEEE 2030.5 / SunSpec DER management",
    ),
    # --- quantum-plane ---
    ComponentSpec(
        name="quantum_channel_attack", kind="attack", params_key="quantum_channel_attack",
        summary="Photon-number-splitting and Trojan-horse attacks on the QKD channel. "
                "PNS caps the secure key rate while QBER stays flat — an availability "
                "attack, not a forgery leak.",
        options=_WINDOW + (
            Option("attack", "pns", "'pns' | 'trojan'"),
            Option("decoy_state", False, "decoy-state countermeasure (restores key under PNS)"),
            Option("isolator", False, "optical isolator countermeasure (mitigates Trojan-horse)"),
            Option("pns_key_fraction", None, "residual key fraction under PNS"),
            Option("trojan_qber_leak", None, "QBER raised by the Trojan-horse probe"),
        ),
        module="quam.threats.quantum_channel",
        citation="Brassard-Lutkenhaus-Mor-Sanders 2000 (PNS); Lo-Ma-Chen 2005 (decoy)",
    ),
    ComponentSpec(
        name="hndl", kind="attack", params_key="hndl",
        summary="Harvest-now-decrypt-later: records key-establishment traffic today and "
                "reads it once the applicable break happens. A quantum computer breaks "
                "classical X25519/ECDHE, not ML-KEM; ML-KEM falls only in the opt-in "
                "what-if. Structurally impossible against QKD.",
        options=(Option("crqc_epoch_s", None,
                        "simulation time at which a cryptanalytically relevant quantum "
                        "computer becomes available (breaks classical key exchange)"),
                 Option("pqc_break_epoch_s", None,
                        "opt-in what-if: time at which ML-KEM's hardness assumption fails "
                        "to a cryptanalytic advance (unset = never)"),),
        requires=(Requirement("pqc", PRESENT,
                              "HNDL harvests the key-establishment ledger; set "
                              "pqc.key_exchange='X25519' for today's classical link"),),
        module="quam.threats.hndl", citation="Mosca 2018; Shor 1997; FIPS 203",
    ),
)


# ---------------------------------------------------------------------------
# Defenses
# ---------------------------------------------------------------------------

#: Stands for "the command authority's own source(s)" in defense_allowed_control_sources.
AUTHORITY_PLACEHOLDER = "@authority"


def _classical_policy(strategy: str) -> Callable[..., Dict[str, Any]]:
    def build(allowed_sources: Any = None, degraded_threshold: Any = None,
              staleness_ms: Any = None) -> Dict[str, Any]:
        out: Dict[str, Any] = {"defense": strategy}
        # I5: with no explicit sources, emit the placeholder the defense provider
        # resolves to the scenario's command authority -- ["mg0"] under the default
        # "cluster" mode (byte-identical to the old literal), ["derms"] under "utility".
        out["defense_allowed_control_sources"] = list(allowed_sources or [AUTHORITY_PLACEHOLDER])
        if degraded_threshold is not None:
            out["degraded_threshold"] = degraded_threshold
        if staleness_ms is not None:
            out["staleness_ms"] = int(staleness_ms)
        return out

    return build


def _build_none(**_: Any) -> Dict[str, Any]:
    return {"defense": "none"}


def _build_qds(n_bits: Any = None) -> Dict[str, Any]:
    out: Dict[str, Any] = {"command_signing": "qds"}
    if n_bits is not None:
        out["qds_n_bits"] = int(n_bits)
    return out


def _build_qss(k: int = 2, n: int = 3, forced_shed_frac_min: float = 0.5) -> Dict[str, Any]:
    return {"catastrophic_command_threshold": {
        "k": int(k), "n": int(n), "forced_shed_frac_min": float(forced_shed_frac_min)}}


def _build_qba(f: int = 1, forced_shed_frac_min: float = 0.5) -> Dict[str, Any]:
    return {
        "byzantine_agreement": {"enabled": True, "f": int(f)},
        "byzantine_agreement_threshold": {"forced_shed_frac_min": float(forced_shed_frac_min)},
    }


def _build_qsdc_kak(at_s: Any = None, link: Any = None) -> Dict[str, Any]:
    out: Dict[str, Any] = {"priority_action_protocol": "qsdc_kak"}
    if at_s is not None:
        out["legit_priority_action_at_s"] = float(at_s)
    if link is not None:
        out["legit_priority_action_link"] = str(link)
    return out


_DEFENSE_LIST: Tuple[ComponentSpec, ...] = (
    ComponentSpec(
        name="none", kind="defense", summary="No defense (the baseline arm).",
        module="quam.defenses.provider", builder=_build_none,
    ),
    ComponentSpec(
        name="sl1", kind="defense",
        summary="IEC 62443-3-3 SL1 -- withstands casual or coincidental violation. "
                "Controls: IEC 62351-8 RBAC only.",
        options=(
            Option("allowed_sources", None, "control sources the RBAC policy admits (default: the command authority -- mg0, or the DERMS under command_authority='utility')"),
            Option("degraded_threshold", "moderate", "degraded-mode preset"),
            Option("staleness_ms", None, "maximum accepted command age"),
        ),
        module="quam.defenses.provider",
        citation="IEC 62443-3-3 (SL definition); IEC 62351-8 (RBAC) -- NOT-VERBATIM-VERIFIED",
        builder=_classical_policy("sl1"),
    ),
    ComponentSpec(
        name="sl2", kind="defense",
        summary="IEC 62443-3-3 SL2 -- withstands intentional violation by simple means, "
                "low resources, generic skills. Controls: RBAC + IEC 62351-5 command "
                "authentication + anti-replay + traffic policing.",
        options=(
            Option("allowed_sources", None, "control sources the RBAC policy admits (default: the command authority -- mg0, or the DERMS under command_authority='utility')"),
            Option("degraded_threshold", "moderate", "degraded-mode preset"),
            Option("staleness_ms", None, "maximum accepted command age"),
        ),
        module="quam.defenses.provider",
        citation="IEC 62443-3-3; IEC 62351-5; IEEE 1815-2012 -- NOT-VERBATIM-VERIFIED",
        builder=_classical_policy("sl2"),
    ),
    ComponentSpec(
        name="sl3", kind="defense",
        summary="IEC 62443-3-3 SL3 -- withstands sophisticated means, moderate resources, "
                "IACS-specific skills. Adds process-aware firewall DPI, IDS integration "
                "and SIEM correlation on top of SL2.",
        options=(
            Option("allowed_sources", None, "control sources the RBAC policy admits (default: the command authority -- mg0, or the DERMS under command_authority='utility')"),
            Option("degraded_threshold", "moderate", "degraded-mode preset"),
            Option("staleness_ms", None, "maximum accepted command age"),
        ),
        module="quam.defenses.provider",
        citation="IEC 62443-3-3; IEC 62351-5/-8 -- NOT-VERBATIM-VERIFIED",
        builder=_classical_policy("sl3"),
    ),
    ComponentSpec(
        name="sl4", kind="defense",
        summary="IEC 62443-3-3 SL4 -- withstands sophisticated means, EXTENDED resources, "
                "IACS-specific skills, high motivation (the Industroyer/TRITON class). "
                "Adds IPS quarantine and adaptive degraded-mode policing. This is the "
                "practical ceiling of the CLASSICAL stack: every control in it is "
                "computationally secure, which is the limit the quantum arm is measured "
                "against.",
        options=(
            Option("allowed_sources", None, "control sources the RBAC policy admits (default: the command authority -- mg0, or the DERMS under command_authority='utility')"),
            Option("degraded_threshold", "moderate", "degraded-mode preset"),
            Option("staleness_ms", None, "maximum accepted command age"),
        ),
        module="quam.defenses.provider",
        citation="IEC 62443-3-3; IEC 62351-5/-8 -- NOT-VERBATIM-VERIFIED",
        builder=_classical_policy("sl4"),
    ),
    ComponentSpec(
        name="hardened", kind="defense",
        summary="DEPRECATED (invented name) -- use 'sl3'. Legacy classical policy bundle: "
                "source ACL + static control signature + replay detection. Kept working "
                "byte-identically for historical results; not knob-for-knob equal to sl3.",
        options=(
            Option("allowed_sources", None, "control sources the ACL admits (default: the command authority -- mg0, or the DERMS under command_authority='utility')"),
            Option("degraded_threshold", "moderate",
                   "secret-fraction preset at which the gate enters degraded mode"),
            Option("staleness_ms", None, "maximum accepted command age"),
        ),
        module="quam.defenses.provider", builder=_classical_policy("hardened"),
    ),
    ComponentSpec(
        name="hardened_strong", kind="defense",
        summary="DEPRECATED (invented name) -- use 'sl4'. Legacy strictest classical "
                "profile. Kept working byte-identically for historical results; not "
                "knob-for-knob equal to sl4.",
        options=(
            Option("allowed_sources", None, "control sources the ACL admits (default: the command authority -- mg0, or the DERMS under command_authority='utility')"),
            Option("degraded_threshold", "moderate", "degraded-mode preset"),
            Option("staleness_ms", None, "maximum accepted command age"),
        ),
        module="quam.defenses.provider", builder=_classical_policy("hardened_strong"),
    ),
    ComponentSpec(
        name="der_local_limits", kind="defense",
        summary="Inverter-side cap on remotely commanded curtailment, enforced locally "
                "whoever sends the command -- authenticated or not. The only control that "
                "bounds a compromised TRUSTED aggregator (der_fleet).",
        options=(Option("max_remote_curtail_frac", 0.2,
                        "largest remotely commanded curtailment the inverter accepts "
                        "(PROJECT-OWN illustrative default)"),),
        module="quam.threats.der_fleet",
        builder=lambda max_remote_curtail_frac=0.2: {
            "der_local_limits": {"max_remote_curtail_frac": float(max_remote_curtail_frac)}},
    ),
    ComponentSpec(
        name="mdi_qkd", kind="defense",
        summary="Measurement-device-independent QKD: removes the receiver's detector side "
                "channel, so detector blinding no longer yields the key. Modelled as the "
                "countermeasure only; its (large) key-rate penalty is NOT simulated -- it "
                "enters the sweet-spot cost model as a flagged parameter.",
        module="quam.threats.quantum_signer",
        citation="Lo, Curty, Qi, PRL 108, 130503 (2012); blinding: Lydersen et al., "
                 "Nature Photonics 4, 686 (2010)",
        builder=lambda: {"mdi_qkd": True},
    ),
    ComponentSpec(
        name="qds", kind="defense",
        summary="Quantum digital signatures: one-time universal hashing (Wegman-Carter "
                "ITS-MAC) keyed by real QKD bits, signing every control command.",
        options=(Option("n_bits", 128, "tag length; forgery probability <= 2^-n"),),
        module="quam.proto.quantum.qds", citation="Krawczyk 1994 (universal hashing)",
        builder=_build_qds,
    ),
    ComponentSpec(
        name="qss", kind="defense",
        summary="Quantum secret sharing: a k-of-n co-signing gate on catastrophic "
                "commands, so no single compromised issuer can act alone.",
        options=(
            Option("k", 2, "signatures required"),
            Option("n", 3, "share holders"),
            Option("forced_shed_frac_min", 0.5,
                   "shed fraction above which a command counts as catastrophic"),
        ),
        module="quam.proto.quantum.qss", builder=_build_qss,
    ),
    ComponentSpec(
        name="qba", kind="defense",
        summary="QDS-authenticated detectable Byzantine agreement; rejects an insider "
                "below the classical 3f+1 topology threshold.",
        options=(
            Option("f", 1, "tolerated Byzantine faults"),
            Option("forced_shed_frac_min", 0.5, "catastrophic-command threshold"),
        ),
        module="quam.proto.quantum.qba", builder=_build_qba,
    ),
    ComponentSpec(
        name="qstt", kind="defense", params_key="qstt",
        summary="Quantum-secure time transfer: a trustworthy two-way clock-offset "
                "observable that detects GPS/clock spoofing the chi-squared test misses.",
        options=(Option("target_bus_idx", None, "monitored bus (default: derived)"),),
        requires=(_NEEDS_SOLVER,), module="quam.proto.quantum.qstt",
    ),
    ComponentSpec(
        name="qcsn", kind="defense", params_key="qcsn",
        summary="Networked QSTT: an M-of-N coverage bank with a per-bus subtractive gate, "
                "closing the coordinated multi-bus spoof at WAN scale.",
        options=(Option("covered_buses", None, "bus indices the coverage bank protects"),),
        requires=(_NEEDS_SOLVER,), module="quam.proto.quantum.qcsn",
    ),
    ComponentSpec(
        name="qma", kind="defense", params_key="qma",
        summary="QKD-authenticated measurement integrity: a Wegman-Carter MAC over the "
                "measurement vector, so forged FDI telemetry fails authentication.",
        requires=(_NEEDS_SOLVER,), module="quam.proto.quantum.qma",
    ),
    ComponentSpec(
        name="qcka", kind="defense", params_key="qcka",
        summary="Conference-key agreement from real GHZ fusion: one shared key across "
                "N controllers for inter-MGCC coordination.",
        requires=(Requirement("quantum_ghz_link", PRESENT,
                              "QCKA accounting reads the GHZ-fusion substrate; without a "
                              "configured GHZ link there is no conference key to derive"),),
        module="quam.proto.quantum.qcka",
    ),
    ComponentSpec(
        name="qcka_multicast", kind="defense", params_key="qcka_multicast",
        summary="QCKA-keyed inter-MGCC multicast — the first grid-effect ADMIT closure: a "
                "conference-keyed restore/coordination command every controller can verify.",
        options=(
            Option("op", None, "multicast operation (e.g. 'restore_coord')"),
            Option("period_s", None, "multicast period"),
            Option("proposer", None, "originating controller"),
            Option("target_mg", None, "targeted microgrid"),
            Option("forge", None, "emit a forged multicast instead (for ROC studies)"),
        ),
        # NOT hard: absent a configured GHZ link the provider falls back to an analytic
        # conference-key budget (``analytic_key_bits_per_tick``) and still gates traffic;
        # the real 4-party GHZ substrate is what makes the key rate physical.
        requires=(Requirement("quantum_ghz4_link", PRESENT,
                              "without a 4-party GHZ link the conference key is budgeted "
                              "analytically instead of emerging from the real fusion substrate",
                              hard=False),),
        module="quam.proto.quantum.qcka_multicast",
    ),
    ComponentSpec(
        name="qsdc_kak", kind="defense",
        summary="Kak three-stage keyless quantum direct communication: transports a "
                "priority action with no pre-shared key, surviving key exhaustion.",
        options=(
            Option("at_s", None, "time at which the legitimate priority action is sent"),
            Option("link", None, "link to carry it over"),
        ),
        module="quam.proto.quantum.qsdc_kak", citation="Kak 2006",
        builder=_build_qsdc_kak,
    ),
    ComponentSpec(
        name="pqc", kind="defense", params_key="pqc",
        summary="Post-quantum cryptography baseline (ML-KEM / ML-DSA) with its cited "
                "compute, latency and bandwidth costs — the classical comparator to QKD. "
                "Commands are signed with ML-DSA-65 (the real algorithm when dilithium_py is "
                "installed, otherwise a keyed stand-in; see defense_kpis['pqc_sig_backend']). "
                "The gate verifies those signatures only when pqc_command_signing=True (or a "
                "qkd_failure_policy of fallback_pqc / hybrid_pqc); with the block alone, "
                "commands are signed and costed but not checked, so "
                "defense_kpis['pqc_sig_verified_ok'] stays 0. Sizes and costs are cited.",
        options=(
            Option("kem_paramset", "ML-KEM-768", "FIPS 203 parameter set"),
            Option("sig_paramset", "ML-DSA-65", "FIPS 204 parameter set"),
            Option("handshake_period_s", None, "re-handshake interval"),
            Option("key_exchange", None,
                   "'X25519' records today's pre-migration classical TLS key exchange "
                   "instead of ML-KEM (the link a quantum computer breaks)"),
        ),
        module="quam.crypto.pqc", citation="NIST FIPS 203 / FIPS 204; RFC 8446",
    ),
    ComponentSpec(
        name="sis", kind="defense", params_key="sis", enable_key="enabled_provider",
        activation="presence",
        summary="Safety-instrumented system: a last-line frequency/ROCOF/over-current trip "
                "that sheds an emergency block to arrest a collapse. With qma_auth its "
                "re-programming is quantum-authenticated, defeating TRITON.",
        options=(
            Option("enabled", True, "is the safety trip armed (TRITON flips this to False)"),
            Option("qma_auth", False, "require a QKD-keyed MAC on SIS re-programming"),
            Option("freq_trip_hz", None, "under-frequency trip threshold"),
            Option("rocof_trip_hz_s", None, "rate-of-change-of-frequency trip threshold"),
            Option("overcurrent_trip_kw", 0.0, "monitored-line over-current trip (solver path)"),
            Option("overvoltage_trip_pu", 0.0, "over-voltage trip"),
            Option("oc_shed_frac", 0.5, "shed fraction on an over-current trip"),
            Option("shed_kw", None, "absolute emergency shed block"),
            Option("shed_frac", None, "emergency shed as a fraction of nominal load"),
        ),
        module="quam.power.sis", citation="IEC 61511; IEEE 1547",
    ),
)


ATTACKS: Dict[str, ComponentSpec] = {s.name: s for s in _ATTACK_LIST}
DEFENSES: Dict[str, ComponentSpec] = {s.name: s for s in _DEFENSE_LIST}


# ---------------------------------------------------------------------------
# Detectors for components that do not arm through one named params block
# ---------------------------------------------------------------------------

def _in_attacks(name: str) -> Callable[[Mapping[str, Any]], bool]:
    def detect(params: Mapping[str, Any]) -> bool:
        listed = params.get("attacks") or []
        if isinstance(listed, str):
            listed = [listed]
        try:
            return name in {str(x).strip().lower() for x in listed}
        except TypeError:
            return False

    return detect


def _strategy_is(*names: str) -> Callable[[Mapping[str, Any]], bool]:
    def detect(params: Mapping[str, Any]) -> bool:
        for key in ("defense", "defense_strategy", "strategy"):
            value = params.get(key)
            if value is not None:
                return str(value).strip().lower() in names
        return "none" in names and not params.get("command_signing")

    return detect


def _has_key(key: str) -> Callable[[Mapping[str, Any]], bool]:
    return lambda params: params.get(key) is not None


_DETECTORS: Dict[str, Callable[[Mapping[str, Any]], bool]] = {
    "spoof": _in_attacks("spoof"),
    "key_exhaust": _in_attacks("key_exhaust"),
    "insider": _in_attacks("insider"),
    "none": _strategy_is("none"),
    "hardened": _strategy_is("hardened"),
    "hardened_strong": _strategy_is("hardened_strong"),
    "sl1": _strategy_is("sl1"),
    "sl2": _strategy_is("sl2"),
    "sl3": _strategy_is("sl3"),
    "sl4": _strategy_is("sl4"),
    "qds": lambda p: str(p.get("command_signing", "none")).lower() == "qds",
    "mdi_qkd": lambda p: bool(p.get("mdi_qkd")),
    "der_local_limits": lambda p: bool(p.get("der_local_limits")),
    "qss": _has_key("catastrophic_command_threshold"),
    "qba": _has_key("byzantine_agreement"),
    "qsdc_kak": lambda p: str(p.get("priority_action_protocol", "")).lower() == "qsdc_kak",
}

ATTACKS = {
    name: (spec if name not in _DETECTORS else replace(spec, detect=_DETECTORS[name]))
    for name, spec in ATTACKS.items()
}
DEFENSES = {
    name: (spec if name not in _DETECTORS else replace(spec, detect=_DETECTORS[name]))
    for name, spec in DEFENSES.items()
}


def armed_components(params: Mapping[str, Any]) -> Dict[str, ComponentSpec]:
    """Every built-in attack and defense armed by ``params``, by name."""
    out: Dict[str, ComponentSpec] = {}
    for spec in list(ATTACKS.values()) + list(DEFENSES.values()):
        if spec.name == "none":
            continue
        if spec.is_armed(params):
            out[spec.name] = spec
    return out


def attack_names() -> Tuple[str, ...]:
    return tuple(sorted(ATTACKS))


def defense_names() -> Tuple[str, ...]:
    return tuple(sorted(DEFENSES))


def attack_spec(name: str) -> ComponentSpec:
    try:
        return ATTACKS[str(name).strip().lower()]
    except KeyError:
        raise KeyError(
            f"unknown attack {name!r}; known: {', '.join(attack_names())}"
        ) from None


def defense_spec(name: str) -> ComponentSpec:
    try:
        return DEFENSES[str(name).strip().lower()]
    except KeyError:
        raise KeyError(
            f"unknown defense {name!r}; known: {', '.join(defense_names())}"
        ) from None
