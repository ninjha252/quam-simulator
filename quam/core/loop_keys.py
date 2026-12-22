"""closed loop blackboard contract.

The canonical ``world.extra`` keys exchanged across the closed-loop provider
chain, plus the ``mg{i}`` <-> device-id bridge. Defined
*before* the comms, power and defense layers that use it so all
three agree on key names and the id mapping.

Pure strings + parsing;
deliberately NO dependency on ``quam.net`` (a device's owning microgrid is also
available as ``Node.microgrid_id`` when a caller holds the Node object — this
module is the dependency-free canonical mapping that must agree with it).
"""
from __future__ import annotations

from typing import Optional


# ---------------------------------------------------------------------------
# world.extra keys (authoritative)
# ---------------------------------------------------------------------------
# producer -> consumer(s); lifetime
MESSAGES = "messages"                                 # threat + protocol on_tick/follow-ons -> comms admit; CLEARED by comms each tick
DELIVERED_MESSAGES = "delivered_messages"             # comms deliver pass -> defense; rewritten each tick
CONTROL_INTENT = "control_intent"                     # threat (raw malicious, keyed mg{i}) -> defense; rewritten each active tick
ACCEPTED_CONTROL_INTENT = "accepted_control_intent"   # defense (raw filtered by verdict+delivery) -> power (both backends); rewritten each tick
DEFENSE_DECISIONS = "defense_decisions"               # defense -> metrics/regression; rewritten each tick
DEFENSE_KPIS = "defense_kpis"                         # defense -> metrics; cumulative snapshot
DEFENSE_STATS = "defense_stats"                       # defense -> metrics; cumulative snapshot
THREAT_STATS = "threat_stats"                         # threat -> metrics; cumulative snapshot
COMMS_STATS = "comms_stats"                           # comms -> regression (latency-classed); per-tick snapshot
GRID_MODE = "grid_mode"                               # power -> metrics/regression; per-tick {mg{i}: mode.value}

# --- privacy / QAN re-validation on realistic comms ---
# Payload key ``net_path`` (NOT a loop_keys const) = the routed node list, stamped on
# delivered messages by the comms _admit pass and read by the privacy observer
# so attacker taps operate on the REAL routed links, not the logical (src,dst).
PRIVACY_EVENTS = "privacy_events"   # PrivacyProvider -> metrics/regression; cumulative QAN events + inference
PRIVACY_STATS = "privacy_stats"     # PrivacyProvider -> metrics; cumulative per-scope deanon-report snapshot

# --- real control hierarchy (secondary control over comms; model A) ---
# The honest coupling: MGCC ships MMS setpoints to DERs; a freshness reducer turns delivered
# setpoints into per-DER control-freshness; power tracks the on-time setpoint or falls back to
# primary droop. EENS emerges from deadline misses (delivery physics) — no tuned gain.
DELIVERED_CONTROL = "delivered_control"   # freshness reducer -> power; per-tick {der_id: {epoch,on_time,age_ms,setpoint}}
CONTROL_MODE = "control_mode"             # power -> metrics/regression; per-tick {mg{i}: "secondary"|"droop_fallback"}
SETPOINT_STATS = "setpoint_stats"         # power/comms -> regression; cumulative {issued/on_time/late/dropped, miss_rate, fallback_intervals}

# --- DC state-estimator-in-the-loop (solver path only) ---
MEASUREMENT_FDI = "measurement_fdi"       # threat (T1) -> power estimator; per-tick additive bias on z (a=Hc). EMPTY/absent in shipped scenarios (no-op).
ESTIMATOR_STATS = "estimator_stats"       # power -> metrics/regression; cumulative WLS/χ² stats + binding_curtail_kwh

# --- QSTT (quantum-secure time transfer) ---
# The PHYSICAL two-way clock-offset asymmetry a trustworthy timing channel would
# measure -- NOT a ground-truth attack label. T4 (gps_spoof) writes the actual
# physical Delta-t its spoof applies (a real quantity a real QSTT receiver would
# observe); absent/0.0 when T4 is inactive or
# outside its window, so QSTT correctly reads "no channel asymmetry" then.
QSTT_CHANNEL_DT_S = "qstt_channel_dt_s"   # threat (T4) -> QSTT provider; per-tick {bus_name: physical Delta-t seconds}

# --- Q-BA: QDS-authenticated detectable Byzantine agreement ---
# ByzantineAgreementProvider -> PolicyDefenseProvider's admission gate. Keyed by
# request_id (== the producing message's msg_id, matching QSS's own convention).
# Each entry: {"committed": bool, "decision": <fields or the round's default>}.
# Absent/empty when byzantine_agreement is unarmed (no-op, byte-identical) OR
# when a request_id was never resolved (no agreement round was ever run for it
# -- e.g. an attacker's forged intent, which never attaches Q-BA data at all).
QBA_AGREED_DECISION = "qba_agreed_decision"

# --- QMA: QKD-authenticated measurement integrity ---
# The OPT-IN tagged-telemetry contract rides the MEASUREMENT_FDI slot itself: a
# legitimate additive measurement update MAC'd by a key-holding sensor is a dict
# {"a": <vector>, "qma_tag": <hex>, "otp_id": <id>, "n_bits": <n>} (see
# quam.proto.quantum.qma.QMAAuthorizer.tag). QMAProvider (a drop-in QSTT sibling)
# verifies it and, on MAC-fail (incl. the raw untagged array FDIThreatProvider
# writes), does world.extra.pop(MEASUREMENT_FDI) so the estimator sees clean
# z_true. QMA_STATS is QMA's per-tick cumulative verify/reject/key-starved
# snapshot. Additive: absent params["qma"], QMA is inert and MEASUREMENT_FDI is
# untouched (byte-identical).
QMA_STATS = "qma_stats"

# --- QCKA-N=4: conference-keyed inter-MGCC multicast ---
# The first real MGCC<->MGCC message flow. A proposer MGCC multicasts a
# conference-keyed `restore_coord` command to its N-1 peers; ConferenceMulticastProvider
# (producer + gate) verifies the group-MAC on delivery and, on admit, restores the
# target mg's delivered control_quality (a disclosed modeling abstraction) via
# ACCEPTED_CONTROL_INTENT -> a genuine grid-effect ADMIT closure; a forged/replayed
# multicast fails the MAC and is rejected (DROPPED_BLOCKED). Additive: absent
# params["qcka_multicast"], the provider is inert (byte-identical). The multicast
# payload marker key is "qcka_multicast"; QCKA_GATE_STATS is the per-tick snapshot.
QCKA_GATE_STATS = "qcka_gate_stats"

# --- QCSN: networked QSTT clock-sync (WAN-scale T4) ---
# Extends single-link QSTT to an M-of-N coverage bank over a coordinated
# multi-bus GPS/clock spoof (quam.threats.gps_spoof_multi). QCSNProvider
# reads the (now possibly multi-entry) QSTT_CHANNEL_DT_S dict and, for each
# COVERED+detected bus, SUBTRACTS its reconstructed contribution from
# MEASUREMENT_FDI (a per-bus correction, NOT the single-link QSTTProvider's
# whole-vector pop -- physically dishonest once >1 bus can be spoofed:
# un-covered buses' bias is left in place, a real quantifiable residual).
# QCSN_STATS is QCSN's per-tick coverage/detection/correction snapshot.
# Additive: absent params["qcsn"], the provider is inert and MEASUREMENT_FDI
# is untouched (byte-identical).
QCSN_STATS = "qcsn_stats"

# --- Transient / dynamic stability ---
# The per-tick transient-dynamics snapshot TransientDynamics publishes (nadir, 0.5 s-
# window ROCOF, quasi-steady frequency, UFLS stage/shed, IEEE-1547 trip/collapse flags).
# Written by AnalyticPowerProvider ONLY when params["dynamics"] is set (the guarded
# `if getattr(self.freq,"is_transient",False)` publish); on the legacy path world.extra
# never has it, so summary["freq_stats"]=={} (a dict → ignored by numeric batch
# aggregation → byte-identical, the SETPOINT_STATS/QMA_STATS precedent).
FREQ_STATS = "freq_stats"

# --- Realism: control-authority model (makes coordination a real security property) ---
# AuthorityModelProvider (opt-in params["authority_model"]) bounds how far a compromised
# node's forced-shed COMMAND reaches, by the control-authority structure of the
# coordination scheme: centralized (one MGCC commands ALL -> a compromised central
# authority has full cross-MG reach = single point of compromise); decentralized (each MG
# autonomous -> no cross-MG authority); consensus (a cross-MG command needs a quorum -> a
# lone/minority forger is out-voted). Runs AFTER the defense (reads ACCEPTED_CONTROL_INTENT)
# and BEFORE power, scaling each node's forced_shed_frac by the coordination's authority
# reach. Absent params["authority_model"] it is inert (byte-identical). AUTHORITY_STATS is
# its per-tick snapshot. NOT ground-truth peeking: it enforces a STRUCTURAL control-plane
# rule (cross-node commands require authority), never reads is_attack/attack_label.
AUTHORITY_STATS = "authority_stats"

# --- Realism: MadIoT (Manipulation of demand via IoT) load-altering attack ---
# MadIoTThreatProvider (opt-in params["madiot"]) writes a per-tick attacker-induced
# DEMAND SURGE (kW) — a botnet of high-wattage IoT loads switched en-masse (Soltan et
# al., USENIX Security 2018). The power provider, ONLY on the dynamics path
# (params["dynamics"]), adds this surge to the frequency model's load so the surge
# drives a real ROCOF/nadir/UFLS transient (the attack physically bites). Absent
# params["madiot"] the key is unwritten and the guarded read adds +0 (byte-identical).
# The quantum COMMS defenses do NOT stop MadIoT (it is a physical demand attack, not a
# forged message) — the honest breadth: mitigation is physical (UFLS + inertia).
MADIOT_SURGE_KW = "madiot_surge_kw"
MADIOT_STATS = "madiot_stats"

# --- Realism: Aurora attack (malicious breaker open/close on a generator) ---
# AuroraThreatProvider (opt-in params["aurora"]) writes a per-tick GENERATION LOSS (kW)
# — a breaker maliciously opened (and rapidly reclosed) on a generation block (Idaho
# National Lab 2007 Aurora demonstration). On the dynamics path the power
# provider SUBTRACTS this loss from the frequency model's generation -> a severe ΔP
# shock that can COLLAPSE an islanded microgrid (IEEE 1547 UF2 trip). Distinct from
# MadIoT (generation/breaker surface vs demand; collapse outcome vs depression).
# Absent params["aurora"] the guarded read subtracts -0 (byte-identical).
AURORA_GEN_LOSS_KW = "aurora_gen_loss_kw"
AURORA_STATS = "aurora_stats"

# --- Task 1 (ns-3), T1b: Industroyer / CrashOverride (2016 Ukraine grid malware) ---
# IndustroyerThreatProvider (opt-in params["industroyer"]) models the two coupled
# Industroyer sub-attacks (ESET/Dragos CRASHOVERRIDE):
# * IEC 60870-5-104 select-before-operate breaker-OPEN command injection — a
# protocol-state-aware forged command (SELECT then OPERATE) that opens a breaker.
# Its grid effect uses the SAME malicious-breaker-open physics as Aurora (a FIXED
# block of generation lost while the breaker is open) but via its OWN
# INDUSTROYER_GEN_LOSS_KW key, so the two breaker attacks compose additively in the
# power provider's guarded read. Gated by a modeled command-authentication
# countermeasure (signed APDUs reject the forgery) + a stateful-RTU check (OPERATE
# without a valid prior SELECT is rejected).
# * SIPROTEC-style UDP flood DoS (CVE-2015-5374) — a sustained high-rate packet flood
# to a protection relay (IED) that rides the T1a persistent drop-tail queue to
# saturation, denying the relay's legitimate traffic (availability loss, orthogonal
# to command integrity; even authenticated commands can't traverse a saturated path).
# Absent params["industroyer"] the provider is inert (byte-identical). INDUSTROYER_STATS
# is its per-tick snapshot. No ground-truth peeking: authors its own is_attack labels.
# INDUSTROYER_GEN_LOSS_KW is the per-tick generation lost while the injected breaker is
# held open — Industroyer's OWN key (SET when the breaker is open, popped when idle,
# exactly like AURORA_GEN_LOSS_KW), so the two breaker attacks compose additively in the
# power provider's guarded read instead of clobbering a shared key. On the
# dynamics path the power provider SUBTRACTS it; absent the key (or params["dynamics"])
# the read is -0 -> byte-identical.
INDUSTROYER_STATS = "industroyer_stats"
INDUSTROYER_GEN_LOSS_KW = "industroyer_gen_loss_kw"

# H3 (2026-09-23): generation curtailed by a compromised DER aggregator pushing
# setpoints to an inverter fleet (quam.threats.der_fleet). Its own key, so it
# composes additively with Aurora and Industroyer; absent -> -0 (byte-identical).
DER_FLEET_GEN_LOSS_KW = "der_fleet_gen_loss_kw"
DER_FLEET_STATS = "der_fleet_stats"

# --- Task 1 (ns-3), T1c: protocol-flood DoS concurrent with a physical attack ---
# ProtocolFloodThreatProvider (opt-in params["protocol_flood"]) is a distributed
# botnet-style packet flood on the CONTROL BACKBONE (the inter-MGCC links), generalising
# the Ukraine-2015 comms-denial and the CrashOverride DoS module. Unlike T1b's
# single-relay SIPROTEC DoS, it congests the routed COORDINATION channel so a legitimate
# recovery/mitigation command (e.g. the QCKA restore_coord multicast) cannot get
# through WHILE a physical attack runs -- so harm PERSISTS (the operator's mitigation
# packet is denied). On the T1a ns-3 persistent queue the sustained flood denies the
# recovery channel completely; the memoryless layered backend leaks a trickle -- the
# "can the mitigation packet get through under load?" question answered by a real network,
# not a per-tick formula. Absent params["protocol_flood"] it is inert (byte-identical).
# PROTOCOL_FLOOD_STATS is its per-tick snapshot; authors its own is_attack labels.
PROTOCOL_FLOOD_STATS = "protocol_flood_stats"

# --- Task 1 (ns-3), T1d: Maroochy-class shared-medium wireless attack ---
# MaroochyThreatProvider (opt-in params["maroochy"]) models the Maroochy Shire 2000
# insider-over-radio attack (MIT/Madnick): a rogue in-range node on a SHARED wireless
# field segment. Two sub-attacks the analytic point-to-point model cannot represent:
#   * RF JAMMING — jams the shared medium so ALL traffic on the segment is denied,
#     REGARDLESS of L2 priority (a physical-layer denial, unlike a queue flood which
#     strict-priority queuing partly protects). The provider publishes JAMMED_LINKS (a
#     set of link keys) during the jam window; the T1a ns-3 comms backend drops every
#     frame whose routed path crosses a jammed link. Absent JAMMED_LINKS the ns-3 read
#     is a no-op (byte-identical); jamming has no effect on the analytic layered backend
#     (which does not model an RF medium) -- another packet/PHY fidelity the ns-3 path adds.
#   * BROADCAST INJECTION — one forged command on the shared medium is received by ALL
#     nodes in range (a broadcast), unlike a point-to-point injection hitting one node.
# MAROOCHY_STATS is its per-tick snapshot; authors its own is_attack labels (AST-checked).
MAROOCHY_STATS = "maroochy_stats"
JAMMED_LINKS = "jammed_links"

# --- Task 1 (ns-3), T1e: TRITON / TRISIS + a Safety-Instrumented-System (SIS) layer ---
# A new generalized SIS provider (opt-in params["sis"]) is a LAST-LINE protective
# controller (enabled/disabled) that trips beyond a HARD safety limit the normal control
# does not (freq/ROCOF past IEEE-1547 ride-through; and over-current/over-voltage on the
# solver path) and ARRESTS the disturbance. On the freq path it publishes SIS_SHED_KW —
# the emergency load it sheds when tripped-and-enabled; the power provider's guarded
# is_transient read SUBTRACTS it (raising ΔP -> freq recovers), preventing the UF2 collapse.
# Absent SIS_SHED_KW the read is -0 (byte-identical), like the Aurora/MadIoT realism reads.
# TritonThreatProvider (opt-in params["triton"]) models TRITON/TRISIS (2017, CISA
# MAR-17-352-01): a TriStation/UDP-1502 injection that publishes SIS_REPROGRAM to DISABLE
# the safety trip. With the SIS disabled, a severe disturbance proceeds to collapse. The
# DEFENSE reuses the REAL QMA primitive (qma_math Wegman-Carter ITS-MAC): the SIS
# verifies a QKD-authenticated tag on every reprogram, so TRITON's unauthenticated forgery
# is rejected and the trip stays enabled. SIS_STATS / TRITON_STATS are per-tick snapshots.
# No ground-truth peeking: the SIS verifies the MAC + reads freq, never an is_attack label.
SIS_SHED_KW = "sis_shed_kw"
SIS_STATS = "sis_stats"
SIS_REPROGRAM = "sis_reprogram"
TRITON_STATS = "triton_stats"

# --- Realism: quantum-CHANNEL attacks on the QKD substrate (PNS, Trojan-horse) ---
# QuantumChannelAttackProvider (opt-in params["quantum_channel_attack"]) attacks the QKD
# layer the quantum DEFENSES rely on (unlike MadIoT/Aurora, which the quantum layer does
# not address). It runs AFTER the quantum provider (which publishes link_qber +
# link_key_rate_bps) and BEFORE the key-consuming defenses (QDS/QMA refill from the rate):
#   * PNS (photon-number-splitting): SCALES DOWN link_key_rate_bps (Eve harvests multi-
#     photon key) WITHOUT spiking QBER -> the key-hungry quantum defenses starve while the
#     link looks healthy; the DECOY-STATE countermeasure restores the rate.
#   * Trojan-horse: RAISES link_qber (info leakage from bright-light back-reflections) ->
#     secret fraction / rate fall + detectable; the ISOLATOR countermeasure mitigates it.
# Absent the param it is inert (byte-identical). QUANTUM_CHANNEL_STATS is its snapshot.
QUANTUM_CHANNEL_STATS = "quantum_channel_stats"

# --- PQC baseline + Harvest-Now-Decrypt-Later (HNDL) ---
# PQC_ESTABLISHED is the PQCProvider's per-tick observable KEM ledger: per
# inter-MGCC link, the cumulative established-secret bits + harvestable ciphertext
# bytes (the ``ct`` a passive wiretap records) + handshake wire-bytes/latency cost.
# It carries COUNTS/COSTS only, never a secret value (secrets never touch
# WorldState). HNDLThreatProvider reads this ledger (a legitimately observable wire
# quantity, NOT ground truth), harvests it, and at the CRQC epoch marks the harvested
# PQC secret bits retro-recoverable (computational confidentiality falls) while the
# QKD channel yields 0 recoverable bits STRUCTURALLY (no key-bearing ciphertext ledger
# exists to harvest — information-theoretic forward secrecy). HNDL_STATS is HNDL's
# per-tick snapshot. Additive: absent params["pqc"]/params["hndl"], both providers are
# inert and touch nothing (byte-identical).
PQC_ESTABLISHED = "pqc_established"
HNDL_STATS = "hndl_stats"
# The ledger a QKD channel WOULD expose IF it transmitted key-bearing ciphertext on
# a wire — which it never does (QKD distills its key from measured quantum states;
# the quantum provider publishes only a key RATE, never a recorded ciphertext). NO
# provider ever writes this key, so HNDLThreatProvider's harvest of it is ALWAYS
# empty. That empty harvest — fed through the info-theoretic security property
# (pqc_math.crqc_recoverable_bits("qkd", ...)) — is the STRUCTURAL encoding of QKD's
# information-theoretic forward secrecy (0 recoverable is derived, not typed in).
QKD_CIPHERTEXT_LEDGER = "qkd_ciphertext_ledger"

# --- Task 1 (ns-3), T1a: interim in-repo ns-3-informed comms backend ---
# NS3_STATS is the per-tick snapshot of the ``Ns3CommsProvider`` (opt-in via
# params["comms_backend"]=="ns3"): per-link persistent drop-tail queue backlog
# (bytes), peak backlog, standing queue delay, and overflow-dropped bytes. Unlike
# the base LayeredCommsProvider's stateless per-tick closed-form ``rho`` congestion,
# this backlog PERSISTS across ticks — so a sustained flood accumulates toward
# buffer saturation (congestion collapse) and drains gradually when it stops, the
# packet-queue fidelity the ns-3-enabled attacks (Industroyer relay-flood DoS,
# protocol-flood, Maroochy) layer on. Absent the opt-in the analytic/layered backend
# is constructed verbatim (byte-identical); NS3_STATS is a dict value (ignored by
# run_batch's numeric aggregation, the QMA_STATS precedent).
NS3_STATS = "ns3_stats"


# ---------------------------------------------------------------------------
# mg{i} <-> device-id bridge (string-based; must agree with Node.microgrid_id)
# ---------------------------------------------------------------------------
# quam/net device ids are dotted: "derms", "mgcc.mg0", "pdc.mg0", "der_ctrl.mg0.0".
# The microgrid domains (power/threat/defense) key everything by "mg{i}".
# DERMS (and any unattached node) has no owning microgrid -> None.

def microgrid_of(node_id: Optional[str]) -> Optional[str]:
    """Owning ``mg{i}`` for a topology node id, or ``None`` (e.g. DERMS).

    Accepts a bare ``mg{i}`` (passes through) or a dotted device id
    ``role.mg{i}[.idx]``. Matches the ``quam.net`` ``Node.microgrid_id`` convention.
    """
    if node_id is None:
        return None
    s = str(node_id)
    if s.startswith("mg") and s[2:].isdigit():
        return s  # already an mg{i}
    for part in s.split("."):
        if part.startswith("mg") and part[2:].isdigit():
            return part
    return None  # derms / unattached


def mgcc_node(mg: str) -> str:
    """Network attachment node (the MGCC) for microgrid ``mg{i}``.

    The MGCC is a microgrid's attachment point to the inter-MGCC network, so
    messages addressed to/from a whole microgrid route via its MGCC node.
    """
    return f"mgcc.{mg}"


__all__ = [
    "MESSAGES", "DELIVERED_MESSAGES", "CONTROL_INTENT", "ACCEPTED_CONTROL_INTENT",
    "DEFENSE_DECISIONS", "DEFENSE_KPIS", "DEFENSE_STATS", "THREAT_STATS",
    "COMMS_STATS", "GRID_MODE", "PRIVACY_EVENTS", "PRIVACY_STATS",
    "DELIVERED_CONTROL", "CONTROL_MODE", "SETPOINT_STATS",
    "MEASUREMENT_FDI", "ESTIMATOR_STATS",
    "QSTT_CHANNEL_DT_S",
    "QBA_AGREED_DECISION",
    "QMA_STATS",
    "QCKA_GATE_STATS",
    "QCSN_STATS",
    "FREQ_STATS",
    "AUTHORITY_STATS",
    "MADIOT_SURGE_KW", "MADIOT_STATS",
    "AURORA_GEN_LOSS_KW", "AURORA_STATS",
    "INDUSTROYER_STATS", "INDUSTROYER_GEN_LOSS_KW",
    "DER_FLEET_GEN_LOSS_KW", "DER_FLEET_STATS",
    "PROTOCOL_FLOOD_STATS",
    "MAROOCHY_STATS", "JAMMED_LINKS",
    "SIS_SHED_KW", "SIS_STATS", "SIS_REPROGRAM", "TRITON_STATS",
    "QUANTUM_CHANNEL_STATS",
    "PQC_ESTABLISHED", "HNDL_STATS", "QKD_CIPHERTEXT_LEDGER",
    "NS3_STATS",
    "microgrid_of", "mgcc_node",
]
