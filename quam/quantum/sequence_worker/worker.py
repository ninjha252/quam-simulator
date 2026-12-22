"""SeQUeNCe live co-simulation worker.

Long-lived subprocess, spawned by ``SequenceQuantumLinkProvider`` inside the
dedicated Python 3.12+ venv (``sequence_worker/env``). Owns exactly ONE
persistent SeQUeNCe ``Timeline`` for the lifetime of one scenario run -- BB84
links and, optionally, ONE entanglement-swap/repeater link
-- and is driven tick-by-tick over JSON-lines stdio (see
the wire schema is defined by this module).

Topology: each BB84 ``world.quantum`` link
(``mg{i}-mg{i+1}``) is modelled as an INDEPENDENT point-to-point BB84 link with
its own Alice/Bob ``QKDNode`` pair -- nodes are never shared/reused across
links, which trivially satisfies the constraint that a ``QKDNode`` can be the
Alice-or-Bob of only ONE paired link. This mirrors
``AnalyticQuantumLinkProvider``'s own per-link independence (no shared state
between ``mg{i}-mg{i+1}`` and ``mg{i+1}-mg{i+2}``) -- a modelling
simplification worth stating plainly: a real MGCC's two QKD interfaces are
simulated here as electrically/optically independent.

Entanglement-swap topology (opt-in via the
``entangle_links`` setup field): a link named in ``entangle_links`` is instead
built as ``end0 -- BSM_L -- mid -- BSM_R -- end1`` (plain ``Node``/``BSMNode``/
``MemoryArray``, NOT ``QuantumRouter`` -- direct protocol wiring, mirroring
SeQUeNCe's own ``tests/entanglement_management/`` usage).
A round-management loop (``_EntangleLinkState.step_round``) drives
elementary-pair generation on both half-links, then swaps at ``mid`` once both
pairs are entangled. This requires two mandatory fixes beyond BB84's
self-sustaining loop:

  * round RESOLUTION (success OR failure) must be
    detected via the mid-node's resource-manager-log-entry count, not merely
    "did a swap happen" -- else a routine (~50%) elementary-generation
    failure stalls the link forever.
  * each round's resolved protocol instances MUST be
    removed from every node's ``.protocols`` list after the round resolves,
    or ``Node.receive_message``'s linear scan over an ever-growing list makes
    wall-clock cost scale O(n^2) in round count -- reproduced as a genuine
    near-hang during research, fixed here.

Determinism (MANDATORY): SeQUeNCe v1.0.0's own
``Entity.get_generator()`` seeding mechanism silently falls through to an
UNSEEDED ``numpy.random.default_rng()`` for two component classes that are
never wired via ``node.add_component()``: the ``Detector``/``BeamSplitter``
internal to ``QSDetectorPolarization``, and ``QuantumChannel`` itself. Event/key
COUNTS stay deterministic even when this is unpatched (a trap);
only the QBER/key-rate VALUES leak entropy. ``_patch_rng_ownership``
below fixes this for BB84, verified bit-identical across independent same-seed
runs. The entanglement stack does NOT need this patch (
§3: ``MemoryArray``/``Memory`` and ``BSMNode``'s ``SingleAtomBSM``/``Detector``
are already correctly wired via ``add_component``/direct ``.owner=self``
assignment in SeQUeNCe's own source; ``QuantumChannel.owner`` is still unset
but structurally unreachable for ``single_atom``-encoded photons -- verified
with a positive control during research).

Incremental stepping: ``Timeline.run()``'s kernel loop
reschedules-and-stops on ``event.time >= stop_time`` rather than discarding
pending events, so repeatedly bumping ``tl.stop_time`` upward and calling
``tl.run()`` again resumes correctly -- confirmed empirically, this is what
makes tick-by-tick coupling possible (the ``KeyExhaustionAttack``
perturbs QBER mid-run; the entanglement round-management loop uses the same mechanism
internally between rounds).

RNG ordering (MANDATORY when both stacks are
present): ``Timeline.seed(seed_int)`` seeds numpy's LEGACY GLOBAL RNG
(``sequence/kernel/timeline.py`` does ``from numpy import random``, shadowing
the stdlib module name) -- the SAME global stream ``sequence/qkd/BB84.py``'s
own basis/bit-list draws consume via bare ``numpy.random.choice(...)`` calls,
entirely outside the ``Entity.get_generator()`` mechanism. It MUST be called
exactly once, before constructing ANY node/channel of EITHER stack -- already
true below (called first thing in ``Worker.setup()``, before the BB84 loop
AND before the entanglement-link loop that follows it).
"""
from __future__ import annotations

import json
import math
import sys
import traceback
from typing import Any, Dict, List, Optional

# -- Entanglement-link defaults (cited where the number is a real
# physical constant, honestly flagged where it is a chosen default) ---------
# SeQUeNCe's own MemoryArray default (0.85) makes a single-swap link
# mathematically incapable of ever producing secret key (implied QBER 23.5%,
# more than double the 11% BB84/BBM92 abort threshold.
# 0.98 clears the threshold with comfortable margin (QBER ~6.6%,
# secret fraction ~0.24) -- NOT independently literature-derived the way the
# 0.2 dB/km fiber-loss constant is; a chosen, documented, honestly-caveated
# default, analogous to BB84's own ``_DEFAULT_POLARIZATION_FIDELITY=0.97``.
_DEFAULT_MEMORY_FIDELITY = 0.98
_DEFAULT_SWAP_DEGRADATION = 0.95   # EntanglementSwappingA_Circuit's own default
_DEFAULT_ENTANGLE_MEMORY_FREQUENCY_HZ = 1e6   # not the bottleneck
# One 10 ms micro-tick within each orchestrator tick, used to drive the
# generate-then-maybe-swap round loop incrementally.
_ENTANGLE_ROUND_TICK_PS = int(0.01e12)
# Safety valve for the round loop (a near-hang was found
# this way): bail rather than spin if a single tick needs an implausible
# number of micro-steps (should never trigger in normal operation).
_ENTANGLE_ROUND_MAX_MICROSTEPS_PER_TICK = 200_000


def _patch_rng_ownership(alice, bob, qc_fwd, qc_bwd) -> None:
    """Mandatory RNG-ownership fix.

    Must run AFTER constructing every node/channel, BEFORE ``tl.init()``.
    Without this, ``Entity.get_generator()`` falls through to an unseeded
    ``numpy.random.default_rng()`` for photon-loss sampling, dark-count timing,
    and polarization-noise application, breaking the "same seed -> same trace"
    determinism contract even though key/event COUNTS stay deterministic.
    """
    for node in (alice, bob):
        for comp in node.components.values():
            if hasattr(comp, "detectors"):        # QSDetectorPolarization
                for d in comp.detectors:
                    d.owner = node
            if hasattr(comp, "splitter"):
                comp.splitter.owner = node
    # Owner = the SENDING node for each direction, matching the two other
    # draws on the same transmit() code path (self.sender.get_generator()).
    qc_fwd.owner = alice
    qc_bwd.owner = bob


def _assert_rng_ownership_patched(alice, bob, qc_fwd, qc_bwd) -> None:
    """AT-10 guard: fail loudly at setup if the patch above did not take.

    Every component that calls ``get_generator()`` must resolve to a
    ``QKDNode`` owner (which itself has a seeded generator), not fall through
    to ``Entity``'s unseeded default. A future SeQUeNCe upgrade that fixes the
    ownership wiring upstream would make this assertion trivially still pass.
    """
    objs = [qc_fwd, qc_bwd]
    for node in (alice, bob):
        for comp in node.components.values():
            if hasattr(comp, "detectors"):
                objs.extend(comp.detectors)
            if hasattr(comp, "splitter"):
                objs.append(comp.splitter)
    for obj in objs:
        owner = getattr(obj, "owner", None)
        assert owner is not None and hasattr(owner, "get_generator"), (
            f"RNG-ownership patch missing for {obj!r} (owner={owner!r}) -- "
            "determinism would silently break (see the RNG-ownership patch, AT-10)"
        )


def _apply_detector_params(node, node_name: str, params: Dict[str, Any]) -> None:
    """Set Bob's detector parameters DIRECTLY, bypassing a broken SeQUeNCe API.

    ``QKDNode.update_detector_params`` (``sequence/topology/node.py``) guards on
    ``type(component) is QSDetector``, but ``QSDetector`` is declared
    ``class QSDetector(Entity, ABC)`` -- it is ABSTRACT, so no component is ever
    exactly that type and the guard is unreachable. The method therefore returns
    having silently done nothing, for EVERY detector subclass in SeQUeNCe v1.0.0.

    Left unnoticed, every QKD link ran on SeQUeNCe's own ``Detector`` defaults
    (efficiency 0.9, dark_count 0, time_resolution 150 ps, count_rate 25e6)
    rather than the values configured below -- an optimistic bias, since the
    stock defaults give a better detector and NO dark counts at all.

    Assign onto the ``Detector`` objects directly and then verify, so a future
    SeQUeNCe release that repairs the upstream method cannot silently reintroduce
    the divergence (same defensive posture as ``_assert_rng_ownership_patched``).
    """
    qsd = node.components[node_name + ".qsdetector"]
    for det in qsd.detectors:
        for attr, value in params.items():
            assert hasattr(det, attr), (
                f"detector has no attribute {attr!r} -- SeQUeNCe's Detector API changed"
            )
            setattr(det, attr, value)
    for det in qsd.detectors:
        for attr, value in params.items():
            actual = getattr(det, attr)
            assert actual == value, (
                f"detector param {attr!r} did not take: expected {value!r}, got {actual!r}"
            )


def _build_eavesdropper(spec: Dict[str, Any]):
    """Construct an in-flight eavesdropper from a per-tick perturbation spec (M3).

    Shape: ``{"type": "intercept_resend", "probability": p, "bases": <sel>}``
    where ``bases`` is ``None``/``"bb84"`` (2 BB84 bases), ``"six_state"`` (3
    MUBs), or an explicit list of 2-vector pairs. Imported lazily so a run with
    no eavesdropper attack never touches the SeQUeNCe-dependent module.
    """
    from quam.quantum.noise.eavesdropper import InterceptResendEve, resolve_bases

    etype = str(spec.get("type", "intercept_resend")).lower()
    if etype != "intercept_resend":
        raise ValueError(f"unknown eavesdropper type {etype!r}")
    return InterceptResendEve(
        probability=float(spec.get("probability", 1.0)),
        bases=resolve_bases(spec.get("bases")),
    )


class _SimpleResourceManager:
    """Stand-in resource manager for the entanglement stack.

    Mirrors SeQUeNCe's own test harness: just
    logs ``(memory, state)`` transitions -- required because
    ``EntanglementProtocol.update_resource_manager()`` calls
    ``self.owner.resource_manager.update(...)`` unconditionally on every
    protocol conclusion (success -> "ENTANGLED", failure -> "RAW"). The
    worker's round loop reads ``len(mid.resource_manager.log)`` growth to
    detect round resolution -- it does not need a real rule engine.
    """

    def __init__(self) -> None:
        self.log: List[Any] = []

    def update(self, protocol, memory, state) -> None:
        self.log.append((memory, state))


class LinkState:
    """Per-link topology + baseline params, built once at setup."""

    __slots__ = (
        "link", "alice", "bob", "protocol", "qc_fwd", "qc_bwd",
        "baseline_polarization_fidelity", "perturbed",
        # Live attack-driven physical mechanisms + eavesdropper.
        "baseline_noise_model", "noise_perturbed", "eve_perturbed",
    )

    def __init__(self, link, alice, bob, protocol, qc_fwd, qc_bwd, baseline_pf):
        self.link = link
        self.alice = alice
        self.bob = bob
        self.protocol = protocol           # alice.protocol_stack[0] (role=0)
        self.qc_fwd = qc_fwd               # alice -> bob (carries the qubits)
        self.qc_bwd = qc_bwd               # bob -> alice (unused by BB84, built for symmetry)
        self.baseline_polarization_fidelity = baseline_pf
        self.perturbed = False
        # M2/M3: the setup-time noise model (usually None, or a physical_channel_noise
        # model) to restore to when a live `noise` attack clears; and whether a live
        # `noise` / `eavesdropper` attack is currently applied on qc_fwd.
        self.baseline_noise_model = qc_fwd.noise_model
        self.noise_perturbed = False
        self.eve_perturbed = False


class _EntangleLinkState:
    """Per-link entanglement-swap topology + round-management state.

    Topology: ``end0 -- bsm_l -- mid -- bsm_r --
    end1``, direct protocol wiring (no ``QuantumRouter``/resource-manager).
    ``end0``/``end1`` each hold 1 memory; ``mid`` holds 2 (index 0 = the
    end0-side leg, index 1 = the end1-side leg of the pair to be swapped).

    Round loop (``step_round``, driven from ``Worker.step``'s micro-tick
    loop): start elementary generation on both half-links if none is in
    flight; advance the Timeline by one micro-tick; if the mid node's
    resource-manager log shows BOTH half-links resolved (success OR
    failure, NOT just "did a swap happen"), attempt a swap, record the
    result, reset memories, and remove ALL of this round's protocol
    instances from every node's ``.protocols`` list (a mandatory
    cleanup, or wall-clock cost degrades O(n^2) in round count).
    """

    __slots__ = (
        "link", "end0", "end1", "mid", "bsm_l", "bsm_r",
        "baseline_memory_fidelity", "perturbed",
        "round_id", "in_flight", "pending_round", "pending_protocols",
        "mid_log_len_at_round_start",
        "n_rounds_total", "n_swaps_total", "last_swap_fidelity",
    )

    def __init__(self, link, end0, end1, mid, bsm_l, bsm_r, baseline_memory_fidelity):
        self.link = link
        self.end0 = end0
        self.end1 = end1
        self.mid = mid
        self.bsm_l = bsm_l
        self.bsm_r = bsm_r
        self.baseline_memory_fidelity = baseline_memory_fidelity
        self.perturbed = False

        self.round_id = 0
        self.in_flight = False
        self.pending_round = -1
        self.pending_protocols: List[Any] = []
        self.mid_log_len_at_round_start = 0

        self.n_rounds_total = 0
        self.n_swaps_total = 0
        self.last_swap_fidelity: Optional[float] = None

    # -- perturbation --------------------------
    def apply_memory_fidelity(self, raw_fidelity: float) -> None:
        """Live mutation of every elementary-pair memory's raw_fidelity.

        Chosen over EntanglementSwappingA's ``degradation`` param (no
        persistent swap-protocol object exists across rounds -- a fresh one
        is built every round) and over QuantumChannel.attenuation
        (changes swap SUCCESS RATE, not quality -- a different behavioral
        shape than BB84's own polarization_fidelity proxy).
        """
        for mem in (self.end0.memory_array[0], self.end1.memory_array[0],
                    self.mid.memory_array[0], self.mid.memory_array[1]):
            mem.raw_fidelity = raw_fidelity

    # -- round management ------------------------------------------------
    def _start_round(self, tl, EntanglementGenerationA, Event, Process) -> None:
        mem0 = self.end0.memory_array[0]
        mem_mid_l = self.mid.memory_array[0]
        p0 = EntanglementGenerationA.create(
            self.end0, f"eg_{self.link}_end0[{self.round_id}]",
            middle=self.bsm_l.name, other=self.mid.name, memory=mem0,
        )
        p_mid_l = EntanglementGenerationA.create(
            self.mid, f"eg_{self.link}_mid_l[{self.round_id}]",
            middle=self.bsm_l.name, other=self.end0.name, memory=mem_mid_l,
        )
        self.end0.protocols.append(p0)
        self.mid.protocols.append(p_mid_l)
        p0.set_others(p_mid_l.name, self.mid.name, [mem_mid_l.name])
        p_mid_l.set_others(p0.name, self.end0.name, [mem0.name])

        mem1 = self.end1.memory_array[0]
        mem_mid_r = self.mid.memory_array[1]
        p1 = EntanglementGenerationA.create(
            self.end1, f"eg_{self.link}_end1[{self.round_id}]",
            middle=self.bsm_r.name, other=self.mid.name, memory=mem1,
        )
        p_mid_r = EntanglementGenerationA.create(
            self.mid, f"eg_{self.link}_mid_r[{self.round_id}]",
            middle=self.bsm_r.name, other=self.end1.name, memory=mem_mid_r,
        )
        self.end1.protocols.append(p1)
        self.mid.protocols.append(p_mid_r)
        p1.set_others(p_mid_r.name, self.mid.name, [mem_mid_r.name])
        p_mid_r.set_others(p1.name, self.end1.name, [mem1.name])

        for p in (p0, p_mid_l, p1, p_mid_r):
            tl.schedule(Event(tl.now(), Process(p, "start", [])))

        self.pending_protocols = [
            (self.end0, p0), (self.mid, p_mid_l), (self.end1, p1), (self.mid, p_mid_r),
        ]
        self.mid_log_len_at_round_start = len(self.mid.resource_manager.log)
        self.in_flight = True
        self.pending_round = self.round_id
        self.round_id += 1

    def _try_swap(self, EntanglementSwappingA, EntanglementSwappingB):
        mem_mid_l = self.mid.memory_array[0]
        mem_mid_r = self.mid.memory_array[1]
        if mem_mid_l.entangled_memory["node_id"] != self.end0.name:
            return None, []
        if mem_mid_r.entangled_memory["node_id"] != self.end1.name:
            return None, []
        mem0 = self.end0.memory_array[0]
        mem1 = self.end1.memory_array[0]
        rid = self.pending_round
        es_mid = EntanglementSwappingA.create(
            self.mid, f"es_{self.link}_mid[{rid}]", mem_mid_l, mem_mid_r,
            success_prob=1.0, degradation=_DEFAULT_SWAP_DEGRADATION,
        )
        es_end0 = EntanglementSwappingB.create(self.end0, f"es_{self.link}_end0[{rid}]", mem0)
        es_end1 = EntanglementSwappingB.create(self.end1, f"es_{self.link}_end1[{rid}]", mem1)
        self.mid.protocols.append(es_mid)
        self.end0.protocols.append(es_end0)
        self.end1.protocols.append(es_end1)
        es_end0.set_others(es_mid.name, self.mid.name, [mem_mid_l.name, mem_mid_r.name])
        es_end1.set_others(es_mid.name, self.mid.name, [mem_mid_l.name, mem_mid_r.name])
        es_mid.set_others(es_end0.name, self.end0.name, [mem0.name])
        es_mid.set_others(es_end1.name, self.end1.name, [mem1.name])
        es_mid.start()
        return es_mid, [(self.mid, es_mid), (self.end0, es_end0), (self.end1, es_end1)]

    def step_round(self, tl, deadline_ps: int, module_refs: Dict[str, Any]) -> None:
        """Advance this link's round loop up to ``deadline_ps`` (this tick's
        boundary), never past it. May resolve zero, one, or several rounds
        within one orchestrator tick depending on sizing (realistic
        sizing is ~1-100 swaps/s, i.e. often several
        rounds resolve per 1s tick; at poor sizing, zero may resolve).
        """
        EntanglementGenerationA = module_refs["EntanglementGenerationA"]
        EntanglementSwappingA = module_refs["EntanglementSwappingA"]
        EntanglementSwappingB = module_refs["EntanglementSwappingB"]
        Event = module_refs["Event"]
        Process = module_refs["Process"]

        microsteps = 0
        while tl.time < deadline_ps:
            microsteps += 1
            if microsteps > _ENTANGLE_ROUND_MAX_MICROSTEPS_PER_TICK:
                # Defensive only (a near-hang was found
                # this way) -- should never trigger once the round-resolution
                # fix + protocol-list cleanup are both in place.
                break
            if not self.in_flight:
                self._start_round(tl, EntanglementGenerationA, Event, Process)

            next_stop = min(tl.now() + _ENTANGLE_ROUND_TICK_PS, deadline_ps)
            if next_stop <= tl.time:
                # Already at/past this tick's boundary with a round still in
                # flight -- carry it over to the NEXT tick rather than spin
                # (a round MAY legitimately span an orchestrator tick
                # boundary at low sizing/short micro-tick budgets).
                break
            tl.stop_time = next_stop
            tl.run()

            # MANDATORY: detect round RESOLUTION (success or failure)
            # via the mid node's resource-manager log growing by >= 2 entries
            # (one per half-link's EntanglementGenerationA, each of which
            # calls update_resource_manager exactly once when it concludes,
            # win or lose) -- NOT "did a swap happen". Without this, a round
            # whose elementary generation fails (~50% per half-link, routine)
            # never restarts and the link stalls forever.
            new_log_entries = len(self.mid.resource_manager.log) - self.mid_log_len_at_round_start
            if new_log_entries < 2:
                continue

            self.n_rounds_total += 1
            es, swap_protocols = self._try_swap(EntanglementSwappingA, EntanglementSwappingB)
            if es is not None:
                # es_mid.start() (inside _try_swap) sends the SWAP_RES
                # classical messages synchronously, but they are only
                # DELIVERED after the classical-channel delay elapses -- a
                # re-run at the SAME stop_time as the round-resolution check
                # above is a no-op if tl.time already reached it (found by
                # testing: end0.memory.fidelity read too early returned the
                # ELEMENTARY-pair fidelity, i.e. memory.raw_fidelity, not the
                # swapped fidelity, because EntanglementSwappingB's message
                # had not landed yet). Advance far enough to flush both
                # SWAP_RES deliveries (mid->end0 and mid->end1), capped at
                # the orchestrator tick's own deadline so this never
                # overruns the tick boundary.
                cc_delay_ps = max(
                    self.end0.cchannels[self.mid.name].delay,
                    self.end1.cchannels[self.mid.name].delay,
                )
                flush_stop = min(tl.now() + cc_delay_ps + 1, deadline_ps)
                if flush_stop > tl.time:
                    tl.stop_time = flush_stop
                    tl.run()
                if es.is_success:
                    # Defensive regression guard for the exact bug found
                    # during construction: reading .fidelity before
                    # the SWAP_RES message is delivered silently returns the
                    # ELEMENTARY-pair fidelity (raw_fidelity) instead of the
                    # swapped fidelity. entangled_memory reflects the SAME
                    # received_message() call that sets .fidelity, so if it
                    # shows the swap partner, the flush above worked.
                    assert self.end0.memory_array[0].entangled_memory["node_id"] == self.end1.name, (
                        "swap result not yet delivered to end0 -- "
                        "last_swap_fidelity would be stale"
                    )
                    self.n_swaps_total += 1
                    self.last_swap_fidelity = float(self.end0.memory_array[0].fidelity)
                # MANDATORY: remove the swap protocols too, or they
                # accumulate the same way the generation protocols would.
                for node, p in swap_protocols:
                    if p in node.protocols:
                        node.protocols.remove(p)

            self.end0.memory_array[0].reset()
            self.end1.memory_array[0].reset()
            self.mid.memory_array[0].reset()
            self.mid.memory_array[1].reset()

            # (MANDATORY, the other half of the fix): remove this
            # round's elementary-generation protocol instances from every
            # node's .protocols list. Without this, Node.receive_message's
            # linear scan over an ever-growing list makes wall-clock cost
            # scale O(n^2) in round count -- reproduced as a genuine
            # near-hang during research.
            for node, p in self.pending_protocols:
                if p in node.protocols:
                    node.protocols.remove(p)
            self.pending_protocols = []
            self.in_flight = False


class _GHZLinkState:
    """Per-link 3-node GHZ-fusion topology + round-management state (QCKA).
    Mirrors :class:`_EntangleLinkState` structurally (SAME
    round-resolution detection, SAME protocol-list cleanup discipline,
    SAME classical-channel-delay convention) — the ONE structural difference
    is the fusion step replacing the swap step, per the empirically-verified
    method.

    Topology: ``end0 -- bsm_l -- hub -- bsm_r -- end1``, TWO independent
    elementary Barrett-Kok pairs sharing the ``hub`` node (``end0<->hub[0]``,
    ``end1<->hub[1]`` — ``hub`` holds 2 memories, same shape as
    ``_EntangleLinkState``'s ``mid``).

    Fusion (the ONE hand-derived circuit, NOT shipped by SeQUeNCe,
    structurally the SAME complexity class as SeQUeNCe's own
    ``EntanglementSwappingA_Circuit``): ``CNOT(hub[0] -> hub[1])`` then
    Z-measure ONLY ``hub[1]`` (``quantum_manager.run_circuit`` with a single
    ``.measure()`` call — confirmed via direct source read of
    ``QuantumManagerKet.run_circuit`` that partial measurement correctly
    leaves the unmeasured qubit(s) as part of the collapsed compound state).
    Derivation (verified by hand, matches the prototype's own empirical result):
    starting from ``|Phi+>_{end0,hub0} (x) |Phi+>_{hub1,end1}``, applying
    CNOT(hub0->hub1) then measuring hub1 gives, on the remaining 3 qubits
    (end0, hub0, end1): outcome 0 -> canonical GHZ ``|000>+|111>`` directly;
    outcome 1 -> the SAME GHZ but with end1 bit-flipped (``|001>+|110>``),
    corrected by a single Pauli-X on end1 (applied synchronously here, not
    via a real classical message+delay round-trip — the correction is a
    LOCAL simulator-state fixup, not a physically-timed operation the
    acceptance test's "genuine GHZ" property depends on; a disclosed
    simplification relative to the swap link's careful physical-channel-delay
    discipline, which mattered there because it affected *when a fidelity
    read was valid*, not merely whether the final state is correct).

    **Measurement / conference-key statistics (real Type-1/Type-2
    round structure, scoped for the N=3 minimal/illustrative build):
    each round's freshly-fused GHZ state is measured ONCE, in a basis chosen
    by simple round-parity alternation** (even round_id -> Z-basis "key"
    round; odd -> X-basis "test" round) — a disclosed, project-own choice of
    split (NOT a literature-cited optimal test-fraction; unlike a real
    multi-party deployment, all three "parties" are simulated within ONE
    worker process, so there is no real distributed basis-announcement
    problem to solve for the "does the substrate produce a genuine,
    rate-computable conference key" acceptance bar). Z-round samples
    accumulate a running Z-disagreement count (-> ``Q_Z``); X-round samples
    accumulate a running odd-parity count (-> ``Q_X``) — exactly the two
    quantities ``qcka_math.conference_key_rate`` consumes, each measured
    directly from the REAL fused state (the prototype's own preferred, fully-
    grounded path), not from an unfused/analytic approximation.
    """

    __slots__ = (
        "link", "end0", "end1", "hub", "bsm_l", "bsm_r",
        "baseline_memory_fidelity", "perturbed",
        "round_id", "in_flight", "pending_round", "pending_protocols",
        "hub_log_len_at_round_start",
        "n_rounds_total", "n_fusions_total", "last_ghz_fidelity",
        "n_z_samples", "n_z_disagree", "n_x_samples", "n_x_odd_parity",
    )

    def __init__(self, link, end0, end1, hub, bsm_l, bsm_r, baseline_memory_fidelity):
        self.link = link
        self.end0 = end0
        self.end1 = end1
        self.hub = hub
        self.bsm_l = bsm_l
        self.bsm_r = bsm_r
        self.baseline_memory_fidelity = baseline_memory_fidelity
        self.perturbed = False

        self.round_id = 0
        self.in_flight = False
        self.pending_round = -1
        self.pending_protocols: List[Any] = []
        self.hub_log_len_at_round_start = 0

        self.n_rounds_total = 0
        self.n_fusions_total = 0
        self.last_ghz_fidelity: Optional[float] = None

        self.n_z_samples = 0
        self.n_z_disagree = 0
        self.n_x_samples = 0
        self.n_x_odd_parity = 0

    # -- perturbation (mirrors _EntangleLinkState.apply_memory_fidelity) -----
    def apply_memory_fidelity(self, raw_fidelity: float) -> None:
        for mem in (self.end0.memory_array[0], self.end1.memory_array[0],
                    self.hub.memory_array[0], self.hub.memory_array[1]):
            mem.raw_fidelity = raw_fidelity

    @property
    def q_z(self) -> Optional[float]:
        if self.n_z_samples <= 0:
            return None
        return self.n_z_disagree / self.n_z_samples

    @property
    def q_x(self) -> Optional[float]:
        if self.n_x_samples <= 0:
            return None
        return self.n_x_odd_parity / self.n_x_samples

    # -- round management (structurally identical to _EntangleLinkState) ----
    def _start_round(self, tl, EntanglementGenerationA, Event, Process) -> None:
        mem0 = self.end0.memory_array[0]
        mem_hub_l = self.hub.memory_array[0]
        p0 = EntanglementGenerationA.create(
            self.end0, f"eg_{self.link}_end0[{self.round_id}]",
            middle=self.bsm_l.name, other=self.hub.name, memory=mem0,
        )
        p_hub_l = EntanglementGenerationA.create(
            self.hub, f"eg_{self.link}_hub_l[{self.round_id}]",
            middle=self.bsm_l.name, other=self.end0.name, memory=mem_hub_l,
        )
        self.end0.protocols.append(p0)
        self.hub.protocols.append(p_hub_l)
        p0.set_others(p_hub_l.name, self.hub.name, [mem_hub_l.name])
        p_hub_l.set_others(p0.name, self.end0.name, [mem0.name])

        mem1 = self.end1.memory_array[0]
        mem_hub_r = self.hub.memory_array[1]
        p1 = EntanglementGenerationA.create(
            self.end1, f"eg_{self.link}_end1[{self.round_id}]",
            middle=self.bsm_r.name, other=self.hub.name, memory=mem1,
        )
        p_hub_r = EntanglementGenerationA.create(
            self.hub, f"eg_{self.link}_hub_r[{self.round_id}]",
            middle=self.bsm_r.name, other=self.end1.name, memory=mem_hub_r,
        )
        self.end1.protocols.append(p1)
        self.hub.protocols.append(p_hub_r)
        p1.set_others(p_hub_r.name, self.hub.name, [mem_hub_r.name])
        p_hub_r.set_others(p1.name, self.end1.name, [mem1.name])

        for p in (p0, p_hub_l, p1, p_hub_r):
            tl.schedule(Event(tl.now(), Process(p, "start", [])))

        self.pending_protocols = [
            (self.end0, p0), (self.hub, p_hub_l), (self.end1, p1), (self.hub, p_hub_r),
        ]
        self.hub_log_len_at_round_start = len(self.hub.resource_manager.log)
        self.in_flight = True
        self.pending_round = self.round_id
        self.round_id += 1

    def _try_fuse(self, Circuit) -> bool:
        """Attempt the fusion + measurement once both elementary pairs have
        resolved successfully. Returns True iff a genuine GHZ fusion +
        measurement sample was recorded (False on elementary-pair failure —
        the round still resolved, just with nothing to fuse, mirroring
        ``_EntangleLinkState._try_swap``'s ``None``-return failure path).
        """
        mem_hub_l = self.hub.memory_array[0]
        mem_hub_r = self.hub.memory_array[1]
        if mem_hub_l.entangled_memory["node_id"] != self.end0.name:
            return False
        if mem_hub_r.entangled_memory["node_id"] != self.end1.name:
            return False

        mem0 = self.end0.memory_array[0]
        mem1 = self.end1.memory_array[0]
        qm = self.hub.timeline.quantum_manager

        # Deterministic fidelity formula (mirrors EntanglementSwappingA_Circuit
        # .updated_fidelity's f1*f2*degradation exactly — REUSES the same
        # _DEFAULT_SWAP_DEGRADATION chosen constant for the analogous
        # "one hub-local 2-qubit operation" degradation, not a new invented
        # number). Computed BEFORE the fusion circuit runs (mem0/mem1's own
        # elementary-pair fidelity, matching how the swap link reads left_memo
        # .fidelity/right_memo.fidelity before its own swap circuit runs).
        f_ghz = float(mem0.fidelity) * float(mem1.fidelity) * _DEFAULT_SWAP_DEGRADATION

        # Fusion: CNOT(hub_l -> hub_r), measure ONLY hub_r.
        fusion_circuit = Circuit(2)
        fusion_circuit.cx(0, 1)
        fusion_circuit.measure(1)
        meas_samp = self.hub.get_generator().random()
        meas_res = qm.run_circuit(fusion_circuit, [mem_hub_l.qstate_key, mem_hub_r.qstate_key], meas_samp)
        hub_r_outcome = meas_res[mem_hub_r.qstate_key]

        # Classical Pauli-X correction on end1 iff hub_r measured 1 (derived
        # by hand, matches the prototype's own verified result -- see class
        # docstring). Applied synchronously (see docstring's disclosed
        # simplification).
        if hub_r_outcome == 1:
            x_cir = Circuit(1)
            x_cir.x(0)
            qm.run_circuit(x_cir, [mem1.qstate_key])

        self.n_fusions_total += 1
        self.last_ghz_fidelity = f_ghz

        # Measurement-basis alternation (class docstring): even round -> Z
        # ("key" round), odd -> X ("test" round). Destructive -- this round's
        # GHZ state is consumed by this measurement (the SAME "one round, one
        # sample" structure the real Type-1/Type-2 protocol uses).
        keys = [mem0.qstate_key, mem_hub_l.qstate_key, mem1.qstate_key]
        if self.pending_round % 2 == 0:
            z_circuit = Circuit(3)
            z_circuit.measure(0)
            z_circuit.measure(1)
            z_circuit.measure(2)
            z_samp = self.hub.get_generator().random()
            z_res = qm.run_circuit(z_circuit, keys, z_samp)
            bits = [z_res[k] for k in keys]
            self.n_z_samples += 1
            if not (bits[0] == bits[1] == bits[2]):
                self.n_z_disagree += 1
        else:
            x_circuit = Circuit(3)
            x_circuit.h(0)
            x_circuit.h(1)
            x_circuit.h(2)
            x_circuit.measure(0)
            x_circuit.measure(1)
            x_circuit.measure(2)
            x_samp = self.hub.get_generator().random()
            x_res = qm.run_circuit(x_circuit, keys, x_samp)
            bits = [x_res[k] for k in keys]
            self.n_x_samples += 1
            if (bits[0] ^ bits[1] ^ bits[2]) != 0:
                self.n_x_odd_parity += 1

        return True

    def step_round(self, tl, deadline_ps: int, module_refs: Dict[str, Any]) -> None:
        """Advance this link's round loop up to ``deadline_ps``. Mirrors
        ``_EntangleLinkState.step_round`` exactly (same micro-tick budget,
        same round-resolution/carry-over/cleanup discipline) — the ONE
        difference is calling ``_try_fuse`` instead of ``_try_swap``.
        """
        EntanglementGenerationA = module_refs["EntanglementGenerationA"]
        Circuit = module_refs["Circuit"]
        Event = module_refs["Event"]
        Process = module_refs["Process"]

        microsteps = 0
        while tl.time < deadline_ps:
            microsteps += 1
            if microsteps > _ENTANGLE_ROUND_MAX_MICROSTEPS_PER_TICK:
                break
            if not self.in_flight:
                self._start_round(tl, EntanglementGenerationA, Event, Process)

            next_stop = min(tl.now() + _ENTANGLE_ROUND_TICK_PS, deadline_ps)
            if next_stop <= tl.time:
                break
            tl.stop_time = next_stop
            tl.run()

            # Round-resolution detection (same discipline as above): the
            # hub's resource-manager log grows by >= 2 entries once BOTH
            # elementary pairs have concluded (win or lose).
            new_log_entries = len(self.hub.resource_manager.log) - self.hub_log_len_at_round_start
            if new_log_entries < 2:
                continue

            self.n_rounds_total += 1
            self._try_fuse(Circuit)

            self.end0.memory_array[0].reset()
            self.end1.memory_array[0].reset()
            self.hub.memory_array[0].reset()
            self.hub.memory_array[1].reset()

            # Protocol-list cleanup (mandatory, as above).
            for node, p in self.pending_protocols:
                if p in node.protocols:
                    node.protocols.remove(p)
            self.pending_protocols = []
            self.in_flight = False


class _GHZLinkStateN4:
    """Additive N=4 sibling of :class:`_GHZLinkState` (does
    NOT edit the closed N=3 class above -- opt-in, add-alongside).
    SAME structural discipline
    (round-resolution-by-log-growth, protocol-list cleanup, classical-channel-
    delay convention) as ``_GHZLinkState``; the ONE difference is a THIRD
    Barrett-Kok pair fused via a SECOND, chained fusion step.

    Topology: ``hub`` now holds 3 memories, one per elementary Barrett-Kok
    pair (``end0<->hub[0]``, ``end1<->hub[1]``, ``end2<->hub[2]``), each
    behind its OWN ``BSMNode`` (``bsm0``/``bsm1``/``bsm2``).

    Chained fusion (composes the SAME hand-derived+verified N=3 fusion
    primitive twice; the general fact this relies on -- proved by direct
    calculation, not assumed -- is that fusing a fresh Bell pair ``(a,b)``
    into an EXISTING k-party GHZ state via ``CNOT(control=any GHZ qubit
    q1 -> a)`` then Z-measuring ``a`` yields a genuine (k+1)-party GHZ on the
    original k qubits plus ``b``, with a single-qubit X-correction on ``b``
    iff the measurement outcome is 1 -- independent of the GHZ state's prior
    history, since the derivation only uses that ``q1``/``a`` are each in a
    product of a GHZ-carrying and a fresh-Bell-pair reduced state):

    * Step 1 (identical to ``_GHZLinkState._try_fuse``): ``CNOT(hub[0] ->
      hub[1])``, measure ONLY ``hub[1]``, X-correct ``end1`` iff outcome=1.
      Produces the 3-party GHZ ``|000>+|111>`` on ``(end0, hub[0], end1)``.
    * Step 2 (the new chained step, control ALWAYS ``hub[0]`` -- the one GHZ
      qubit that survives every fusion): ``CNOT(hub[0] -> hub[2])``, measure
      ONLY ``hub[2]``, X-correct ``end2`` iff outcome=1. Produces the 4-party
      GHZ ``|0000>+|1111>`` on ``(end0, hub[0], end1, end2)``.

    Measurement / conference-key statistics: SAME round-parity alternation
    (even round -> Z "key" round measuring all 4 qubits; odd -> X "test"
    round, H then Z-measure all 4, checking the 4-qubit parity stabilizer
    ``X^{(x)}4``) as ``_GHZLinkState``, extended to track PER-PAIR Z-basis
    disagreement (``end0`` = the "Alice" reference party; ``hub[0]``/``end1``/
    ``end2`` = the 3 "Bob_i" parties) -- the ``Q_ABi`` quantities
    ``qcka_n_math.conference_key_rate_n`` consumes directly. ``ghz_qz`` (the
    single scalar this class reports, matching ``_GHZLinkState``'s dict
    shape byte-for-byte so ``QCKAConferenceKey.refill_from_ghz_stats`` and
    the whole N=3 consumer chain work UNMODIFIED) is ``max_i Q_ABi`` -- the
    Step-1 (``qcka_n_math``) reuse identity, since ``h`` is monotonic.
    """

    __slots__ = (
        "link", "end0", "end1", "end2", "hub", "bsm0", "bsm1", "bsm2",
        "baseline_memory_fidelity", "perturbed",
        "round_id", "in_flight", "pending_round", "pending_protocols",
        "hub_log_len_at_round_start",
        "n_rounds_total", "n_fusions_total", "last_ghz_fidelity",
        "n_z_samples", "n_z_disagree_pair", "n_x_samples", "n_x_odd_parity",
    )

    def __init__(self, link, end0, end1, end2, hub, bsm0, bsm1, bsm2, baseline_memory_fidelity):
        self.link = link
        self.end0 = end0
        self.end1 = end1
        self.end2 = end2
        self.hub = hub
        self.bsm0 = bsm0
        self.bsm1 = bsm1
        self.bsm2 = bsm2
        self.baseline_memory_fidelity = baseline_memory_fidelity
        self.perturbed = False

        self.round_id = 0
        self.in_flight = False
        self.pending_round = -1
        self.pending_protocols: List[Any] = []
        self.hub_log_len_at_round_start = 0

        self.n_rounds_total = 0
        self.n_fusions_total = 0
        self.last_ghz_fidelity: Optional[float] = None

        self.n_z_samples = 0
        self.n_z_disagree_pair = [0, 0, 0]  # vs hub[0], end1, end2 (Alice=end0)
        self.n_x_samples = 0
        self.n_x_odd_parity = 0

    # -- perturbation (mirrors _GHZLinkState.apply_memory_fidelity) ---------
    def apply_memory_fidelity(self, raw_fidelity: float) -> None:
        for mem in (self.end0.memory_array[0], self.end1.memory_array[0], self.end2.memory_array[0],
                    self.hub.memory_array[0], self.hub.memory_array[1], self.hub.memory_array[2]):
            mem.raw_fidelity = raw_fidelity

    @property
    def q_abs(self) -> Optional[List[float]]:
        if self.n_z_samples <= 0:
            return None
        return [c / self.n_z_samples for c in self.n_z_disagree_pair]

    @property
    def q_z(self) -> Optional[float]:
        q_abs = self.q_abs
        return None if q_abs is None else max(q_abs)

    @property
    def q_x(self) -> Optional[float]:
        if self.n_x_samples <= 0:
            return None
        return self.n_x_odd_parity / self.n_x_samples

    # -- round management (structurally identical to _GHZLinkState, x3 pairs)
    def _start_round(self, tl, EntanglementGenerationA, Event, Process) -> None:
        pairs = (
            (self.end0, self.hub, 0, self.bsm0),
            (self.end1, self.hub, 1, self.bsm1),
            (self.end2, self.hub, 2, self.bsm2),
        )
        self.pending_protocols = []
        for end, hub, hub_idx, bsm in pairs:
            mem_end = end.memory_array[0]
            mem_hub = hub.memory_array[hub_idx]
            p_end = EntanglementGenerationA.create(
                end, f"eg_{self.link}_end{hub_idx}[{self.round_id}]",
                middle=bsm.name, other=hub.name, memory=mem_end,
            )
            p_hub = EntanglementGenerationA.create(
                hub, f"eg_{self.link}_hub{hub_idx}[{self.round_id}]",
                middle=bsm.name, other=end.name, memory=mem_hub,
            )
            end.protocols.append(p_end)
            hub.protocols.append(p_hub)
            p_end.set_others(p_hub.name, hub.name, [mem_hub.name])
            p_hub.set_others(p_end.name, end.name, [mem_end.name])
            tl.schedule(Event(tl.now(), Process(p_end, "start", [])))
            tl.schedule(Event(tl.now(), Process(p_hub, "start", [])))
            self.pending_protocols.append((end, p_end))
            self.pending_protocols.append((hub, p_hub))

        self.hub_log_len_at_round_start = len(self.hub.resource_manager.log)
        self.in_flight = True
        self.pending_round = self.round_id
        self.round_id += 1

    def _try_fuse(self, Circuit) -> bool:
        """Chained 2-fusion (class docstring). Returns True iff a genuine
        4-party GHZ fusion + measurement sample was recorded (False on any
        elementary-pair failure, mirroring ``_GHZLinkState._try_fuse``)."""
        mem_hub0 = self.hub.memory_array[0]
        mem_hub1 = self.hub.memory_array[1]
        mem_hub2 = self.hub.memory_array[2]
        if mem_hub0.entangled_memory["node_id"] != self.end0.name:
            return False
        if mem_hub1.entangled_memory["node_id"] != self.end1.name:
            return False
        if mem_hub2.entangled_memory["node_id"] != self.end2.name:
            return False

        mem0 = self.end0.memory_array[0]
        mem1 = self.end1.memory_array[0]
        mem2 = self.end2.memory_array[0]
        qm = self.hub.timeline.quantum_manager

        # Deterministic fidelity: one _DEFAULT_SWAP_DEGRADATION factor PER
        # fusion op (two chained fusions here), mirroring _GHZLinkState's
        # single-fusion f1*f2*degradation formula (same reused constant, not
        # a new invented number). Read BEFORE either fusion circuit runs.
        f_ghz = (
            float(mem0.fidelity) * float(mem1.fidelity) * float(mem2.fidelity)
            * _DEFAULT_SWAP_DEGRADATION * _DEFAULT_SWAP_DEGRADATION
        )

        # Step 1: CNOT(hub[0] -> hub[1]), measure ONLY hub[1] (identical to
        # _GHZLinkState._try_fuse). Correction on end1.
        fusion1 = Circuit(2)
        fusion1.cx(0, 1)
        fusion1.measure(1)
        samp1 = self.hub.get_generator().random()
        res1 = qm.run_circuit(fusion1, [mem_hub0.qstate_key, mem_hub1.qstate_key], samp1)
        if res1[mem_hub1.qstate_key] == 1:
            x1 = Circuit(1)
            x1.x(0)
            qm.run_circuit(x1, [mem1.qstate_key])

        # Step 2 (chained, control ALWAYS hub[0]): CNOT(hub[0] -> hub[2]),
        # measure ONLY hub[2]. Correction on end2.
        fusion2 = Circuit(2)
        fusion2.cx(0, 1)
        fusion2.measure(1)
        samp2 = self.hub.get_generator().random()
        res2 = qm.run_circuit(fusion2, [mem_hub0.qstate_key, mem_hub2.qstate_key], samp2)
        if res2[mem_hub2.qstate_key] == 1:
            x2 = Circuit(1)
            x2.x(0)
            qm.run_circuit(x2, [mem2.qstate_key])

        self.n_fusions_total += 1
        self.last_ghz_fidelity = f_ghz

        # 4-qubit measurement (class docstring): even round -> Z ("key");
        # odd -> X ("test"). Destructive, one sample per round.
        keys = [mem0.qstate_key, mem_hub0.qstate_key, mem1.qstate_key, mem2.qstate_key]
        if self.pending_round % 2 == 0:
            z_circuit = Circuit(4)
            for i in range(4):
                z_circuit.measure(i)
            z_samp = self.hub.get_generator().random()
            z_res = qm.run_circuit(z_circuit, keys, z_samp)
            bits = [z_res[k] for k in keys]
            self.n_z_samples += 1
            alice_bit = bits[0]
            for i, bob_bit in enumerate(bits[1:]):  # hub[0], end1, end2 vs Alice=end0
                if bob_bit != alice_bit:
                    self.n_z_disagree_pair[i] += 1
        else:
            x_circuit = Circuit(4)
            for i in range(4):
                x_circuit.h(i)
            for i in range(4):
                x_circuit.measure(i)
            x_samp = self.hub.get_generator().random()
            x_res = qm.run_circuit(x_circuit, keys, x_samp)
            bits = [x_res[k] for k in keys]
            self.n_x_samples += 1
            parity = 0
            for b in bits:
                parity ^= b
            if parity != 0:
                self.n_x_odd_parity += 1

        return True

    def step_round(self, tl, deadline_ps: int, module_refs: Dict[str, Any]) -> None:
        """Mirrors ``_GHZLinkState.step_round`` exactly (same micro-tick
        budget, round-resolution/carry-over/cleanup discipline); the round is
        resolved once the hub's resource-manager log has grown by >= 3
        entries (one per elementary pair, vs >= 2 for the N=3 class)."""
        EntanglementGenerationA = module_refs["EntanglementGenerationA"]
        Circuit = module_refs["Circuit"]
        Event = module_refs["Event"]
        Process = module_refs["Process"]

        microsteps = 0
        while tl.time < deadline_ps:
            microsteps += 1
            if microsteps > _ENTANGLE_ROUND_MAX_MICROSTEPS_PER_TICK:
                break
            if not self.in_flight:
                self._start_round(tl, EntanglementGenerationA, Event, Process)

            next_stop = min(tl.now() + _ENTANGLE_ROUND_TICK_PS, deadline_ps)
            if next_stop <= tl.time:
                break
            tl.stop_time = next_stop
            tl.run()

            new_log_entries = len(self.hub.resource_manager.log) - self.hub_log_len_at_round_start
            if new_log_entries < 3:
                continue

            self.n_rounds_total += 1
            self._try_fuse(Circuit)

            self.end0.memory_array[0].reset()
            self.end1.memory_array[0].reset()
            self.end2.memory_array[0].reset()
            self.hub.memory_array[0].reset()
            self.hub.memory_array[1].reset()
            self.hub.memory_array[2].reset()

            for node, p in self.pending_protocols:
                if p in node.protocols:
                    node.protocols.remove(p)
            self.pending_protocols = []
            self.in_flight = False


class Worker:
    def __init__(self) -> None:
        self.tl = None
        self.links: Dict[str, LinkState] = {}
        self.entangle_links: Dict[str, _EntangleLinkState] = {}
        self.ghz_links: Dict[str, _GHZLinkState] = {}
        self.ghz4_links: Dict[str, _GHZLinkStateN4] = {}
        # Pluggable real QKD protocols: names of links running a
        # generic prepare-and-measure protocol (e.g. B92). These live in
        # ``self.links`` (same as BB84 links) and report through Worker.step's
        # existing per-link loop unchanged; this list only records which ones.
        self.pm_link_names: List[str] = []
        self.step_s: float = 1.0
        self._entangle_module_refs: Dict[str, Any] = {}
        self._ghz_module_refs: Dict[str, Any] = {}

    # -- setup --------------------------------------------------------------
    def setup(self, msg: Dict[str, Any]) -> Dict[str, Any]:
        from sequence.kernel.timeline import Timeline
        from sequence.kernel.event import Event
        from sequence.kernel.process import Process
        from sequence.topology.node import QKDNode
        from sequence.components.optical_channel import QuantumChannel, ClassicalChannel
        from sequence.qkd.BB84 import pair_bb84_protocols

        # Physical channel noise: the QuAM-owned
        # ``NoisyQuantumChannel`` subclass installs a Kraus noise model WITHOUT
        # modifying SeQUeNCe. The worker is spawned as a bare script, so the repo
        # root is not on ``sys.path`` by default -- add it (idempotently) before
        # importing ``quam``; ``import quam`` stays lazy and the noise
        # package's numpy-only core imports cleanly in the 3.12 venv.
        import os as _os
        _repo_root = _os.path.abspath(
            _os.path.join(_os.path.dirname(__file__), "..", "..", ".."))
        if _repo_root not in sys.path:
            sys.path.insert(0, _repo_root)
        from quam.quantum.noise.noisy_channel import NoisyQuantumChannel
        from quam.quantum.noise import NoiseModel

        seed_int = int(msg["seed"])
        links: List[str] = list(msg["links"])
        distance_km: Dict[str, float] = dict(msg.get("distance_km") or {})
        attenuation_db_per_km = float(msg["attenuation_db_per_km"])
        polarization_fidelity = float(msg["polarization_fidelity"])
        frequency_hz = float(msg["frequency_hz"])
        mean_photon_num = float(msg["mean_photon_num"])
        key_length_bits = int(msg["key_length_bits"])
        self.step_s = float(msg.get("step_s", 1.0))
        # links named here are built as
        # entanglement-swap links INSTEAD OF BB84 -- opt-in, empty/absent by
        # default so the BB84-only path (AT-1/AT-W2-1) is byte-identical.
        entangle_links: List[str] = list(msg.get("entangle_links") or [])
        memory_fidelity = float(msg.get("memory_fidelity", _DEFAULT_MEMORY_FIDELITY))
        entangle_frequency_hz = float(
            msg.get("entangle_frequency_hz", _DEFAULT_ENTANGLE_MEMORY_FREQUENCY_HZ)
        )
        # Links named here
        # are built as 3-node GHZ-fusion topologies INSTEAD OF BB84/swap --
        # opt-in, empty/absent by default so every existing path (incl. the
        # byte-identity guarantees of BB84 and swapping) is unchanged.
        ghz_links: List[str] = list(msg.get("ghz_links") or [])
        # Links named here are built as
        # 4-node (3-memory-hub) GHZ-fusion topologies instead of the N=3
        # 2-memory-hub shape above -- opt-in, empty/absent by default so
        # every existing path (incl. the closed N=3 ``ghz_links`` guarantee)
        # is byte-identical. A link may appear in EITHER ``ghz_links`` OR
        # ``ghz4_links``, never both (ghz4 takes precedence if misconfigured).
        ghz4_links: List[str] = list(msg.get("ghz4_links") or [])
        # Pluggable real QKD protocols:
        # links named here run a QuAM-owned generic prepare-and-measure
        # protocol (``PrepareMeasureProtocol``, e.g. B92) on stock SeQUeNCe
        # hardware INSTEAD OF stock BB84 -- opt-in, empty/absent by default so
        # the BB84-only path is byte-identical (C1). ``pm_protocols`` maps each
        # link name to its declarative protocol definition
        # (``{"kind":"declarative","name":"b92"}``). MANDATORY caveat:
        # a pm_link consumes the SHARED legacy-global RNG stream that
        # BB84's own basis/bit draws ride, so byte-identity of pre-existing
        # links holds ONLY when ``pm_links`` is EMPTY (unlike entangle/ghz which
        # never touch that stream) -- the correct and sufficient guarantee.
        pm_links: List[str] = [
            link for link in (msg.get("pm_links") or [])
            if link not in entangle_links and link not in ghz_links
            and link not in ghz4_links
        ]
        pm_protocols: Dict[str, Any] = dict(msg.get("pm_protocols") or {})
        self.pm_link_names = list(pm_links)
        # Per-BB84-link Kraus
        # noise, OPT-IN and ABSENT by default so every link is byte-identical to
        # the stock ``QuantumChannel`` path (M0's guarantee). Shape:
        # ``{link|"default": {"per_km": bool, "mechanisms": {mechanism: strength}}}``.
        # M2 populates this from a scenario parameter; today the provider sends
        # nothing, so ``physical_channel_noise`` is empty and every link's
        # ``noise_model`` resolves to ``None`` -> stock behaviour. (Distinct from
        # the analytic provider's ``quantum_noise_model`` QBER map -- a different
        # concept in a different backend.)
        physical_channel_noise: Dict[str, Any] = dict(msg.get("physical_channel_noise") or {})

        # E2 -- per-link real (non-oracle) error estimation. ABSENT/empty =>
        # every pm link keeps the legacy oracle QBER and stays byte-identical.
        # A link's entry (or the "default" entry) is handed straight to
        # PrepareMeasureProtocol as its ``error_estimation`` config.
        pm_error_estimation: Dict[str, Any] = dict(msg.get("pm_error_estimation") or {})

        # Global legacy RNG (BB84.py's own bit/basis draws) -- FIRST, before
        # constructing ANY node/channel of EITHER stack
        # (this call seeds numpy's legacy
        # GLOBAL RNG via timeline.py's own `from numpy import random` shadow
        # import, the SAME stream BB84.py's bare numpy.random.choice() calls
        # consume, so ordering matters once a second stack is added below).
        Timeline.seed(seed_int)

        self.tl = Timeline(0)
        self.tl.show_progress = False

        bb84_links = [
            link for link in links
            if link not in entangle_links and link not in ghz_links
            and link not in ghz4_links and link not in pm_links
        ]
        for idx, link in enumerate(bb84_links):
            a, b = link.split("-", 1)
            alice_name = f"{a}_R__{link}"
            bob_name = f"{b}_L__{link}"

            distance_m = float(distance_km.get(link, 10.0)) * 1000.0
            attenuation_db_per_m = attenuation_db_per_km / 1000.0

            # Resolve this link's physical noise model (per-link override, else
            # "default", else none). ``from_spec`` returns None for an
            # absent/empty/inactive spec, so with nothing configured (M0) the
            # subclass is constructed with ``noise_model=None`` and its
            # ``transmit`` delegates to the stock method BYTE-FOR-BYTE. The
            # forward channel carries the qubits; the backward channel is unused
            # by BB84 (built for symmetry), so it never carries a noise model.
            _noise_spec = physical_channel_noise.get(
                link, physical_channel_noise.get("default"))
            _nm_fwd = NoiseModel.from_spec(_noise_spec)

            qc_fwd = NoisyQuantumChannel(
                f"qc_{link}_fwd", self.tl, distance=distance_m,
                polarization_fidelity=polarization_fidelity,
                attenuation=attenuation_db_per_m,
                noise_model=_nm_fwd,
            )
            qc_bwd = NoisyQuantumChannel(
                f"qc_{link}_bwd", self.tl, distance=distance_m,
                polarization_fidelity=polarization_fidelity,
                attenuation=attenuation_db_per_m,
                noise_model=None,
            )
            cc_fwd = ClassicalChannel(f"cc_{link}_fwd", self.tl, distance=distance_m)
            cc_bwd = ClassicalChannel(f"cc_{link}_bwd", self.tl, distance=distance_m)
            # Extra fixed processing delay (ps), matching the verified smoke
            # test exactly (SeQUeNCe's own bb84_logging.py example convention).
            cc_fwd.delay += 1e9
            cc_bwd.delay += 1e9

            alice = QKDNode(alice_name, self.tl, stack_size=1)
            alice.set_seed(seed_int + 2 * idx)
            alice.update_lightsource_params("frequency", frequency_hz)
            alice.update_lightsource_params("mean_photon_num", mean_photon_num)

            bob = QKDNode(bob_name, self.tl, stack_size=1)
            bob.set_seed(seed_int + 2 * idx + 1)
            detector_params = {
                "efficiency": float(msg.get("detector_efficiency", 0.8)),
                "dark_count": float(msg.get("dark_count_hz", 10)),
                "time_resolution": 10, "count_rate": 50e6,
            }
            # NOT bob.update_detector_params(...): that SeQUeNCe API is a silent
            # no-op (see _apply_detector_params). Assign directly and verify.
            _apply_detector_params(bob, bob_name, detector_params)

            qc_fwd.set_ends(alice, bob.name)
            qc_bwd.set_ends(bob, alice.name)
            cc_fwd.set_ends(alice, bob.name)
            cc_bwd.set_ends(bob, alice.name)
            pair_bb84_protocols(alice.protocol_stack[0], bob.protocol_stack[0])

            _patch_rng_ownership(alice, bob, qc_fwd, qc_bwd)
            _assert_rng_ownership_patched(alice, bob, qc_fwd, qc_bwd)

            protocol = alice.protocol_stack[0]
            process = Process(protocol, "push", [key_length_bits, math.inf, math.inf])
            self.tl.schedule(Event(0, process))

            self.links[link] = LinkState(
                link=link, alice=alice, bob=bob, protocol=protocol,
                qc_fwd=qc_fwd, qc_bwd=qc_bwd,
                baseline_pf=polarization_fidelity,
            )

        # -- Pluggable real QKD protocol link(s) ----------------------------
        # A pm_link is built EXACTLY like a BB84 link (same NoisyQuantumChannel
        # from the noise model so pm+noise integrates for free, same detector
        # params, same +1e9 cc processing delay, same RNG-ownership patch --
        # PrepareMeasureProtocol adds NO new get_generator() consumer, so the
        # existing patch covers it), then the stock BB84 at protocol_stack[0] is
        # swapped for the generic engine via QKDNode.set_protocol_layer BEFORE
        # pairing/tl.init() (QKDNode.init asserts protocol_stack[0].role != -1).
        # The link is stored in ``self.links``, so Worker.step reports its
        # error_rates/throughputs through the SAME per-link loop as BB84, with
        # no wire-response change. When ``pm_links`` is empty this
        # whole block is skipped (pm_protocol is not even imported) -> the
        # BB84-only run is byte-identical (C1).
        if pm_links:
            from pm_protocol import (
                PrepareMeasureProtocol, pair_pm_protocols, build_spec,
                MultiBasisBeamSplitter)
            for idx, link in enumerate(pm_links):
                a, b = link.split("-", 1)
                alice_name = f"{a}_R__{link}"
                bob_name = f"{b}_L__{link}"

                distance_m = float(distance_km.get(link, 10.0)) * 1000.0
                attenuation_db_per_m = attenuation_db_per_km / 1000.0

                spec_def = pm_protocols.get(link)
                if not spec_def:
                    raise ValueError(
                        f"pm_link {link!r} has no entry in pm_protocols")
                spec = build_spec(spec_def)

                _noise_spec = physical_channel_noise.get(
                    link, physical_channel_noise.get("default"))
                _nm_fwd = NoiseModel.from_spec(_noise_spec)
                qc_fwd = NoisyQuantumChannel(
                    f"qc_{link}_fwd", self.tl, distance=distance_m,
                    polarization_fidelity=polarization_fidelity,
                    attenuation=attenuation_db_per_m, noise_model=_nm_fwd,
                )
                qc_bwd = NoisyQuantumChannel(
                    f"qc_{link}_bwd", self.tl, distance=distance_m,
                    polarization_fidelity=polarization_fidelity,
                    attenuation=attenuation_db_per_m, noise_model=None,
                )
                cc_fwd = ClassicalChannel(f"cc_{link}_fwd", self.tl, distance=distance_m)
                cc_bwd = ClassicalChannel(f"cc_{link}_bwd", self.tl, distance=distance_m)
                cc_fwd.delay += 1e9
                cc_bwd.delay += 1e9

                # Distinct per-node seed block, offset past BB84 + entangle
                # (+1000) + ghz (+2000) + ghz4 (+3000) ranges (2 seeds/link).
                pseed = seed_int + 4000 + 2 * idx
                alice = QKDNode(alice_name, self.tl, stack_size=1)
                alice.set_seed(pseed)
                alice.update_lightsource_params("frequency", frequency_hz)
                alice.update_lightsource_params("mean_photon_num", mean_photon_num)

                bob = QKDNode(bob_name, self.tl, stack_size=1)
                bob.set_seed(pseed + 1)
                _apply_detector_params(bob, bob_name, {
                    "efficiency": float(msg.get("detector_efficiency", 0.8)),
                    "dark_count": float(msg.get("dark_count_hz", 10)),
                    "time_resolution": 10, "count_rate": 50e6,
                })

                # C3 (six-state): a spec declaring MORE than the 2 stock
                # polarization bases needs the QuAM-owned MultiBasisBeamSplitter
                # (stock BeamSplitter.get raises IndexError on a 3rd basis --
                # prototype). Swap it in on BOB (the measuring end) in place of
                # the stock 2-basis splitter, BEFORE _patch_rng_ownership below,
                # so the patch's existing splitter branch sets its .owner exactly
                # as for the stock one and _assert_rng_ownership_patched still
                # covers this get_generator() consumer (NO new
                # unpatched consumer). BB84/B92/SARG04 have meas_basis_vectors is
                # None and keep the stock splitter untouched (byte-identical).
                if spec.meas_basis_vectors is not None:
                    qsd = bob.components[bob_name + ".qsdetector"]
                    _old_splitter = qsd.splitter
                    _det_receivers = list(_old_splitter._receivers)
                    # remove the stock splitter from the timeline registry so the
                    # replacement can reuse its exact name (add_entity asserts on
                    # a duplicate name); its two detectors stay registered.
                    self.tl.remove_entity_by_name(_old_splitter.name)
                    _mbs = MultiBasisBeamSplitter(
                        _old_splitter.name, self.tl, fidelity=_old_splitter.fidelity)
                    for _d in _det_receivers:
                        _mbs.add_receiver(_d)
                    _mbs.set_basis_vectors(spec.meas_basis_vectors)
                    qsd.splitter = _mbs
                    qsd.components = [_mbs] + qsd.detectors

                # Swap the stock BB84 (auto-built by QKDNode) for the generic
                # engine on BOTH ends, same spec object.
                _ee = pm_error_estimation.get(
                    link, pm_error_estimation.get("default"))
                alice.set_protocol_layer(0, PrepareMeasureProtocol(
                    alice, f"{alice_name}.pm",
                    alice_name + ".lightsource", alice_name + ".qsdetector", spec,
                    error_estimation=_ee))
                bob.set_protocol_layer(0, PrepareMeasureProtocol(
                    bob, f"{bob_name}.pm",
                    bob_name + ".lightsource", bob_name + ".qsdetector", spec,
                    error_estimation=_ee))

                qc_fwd.set_ends(alice, bob.name)
                qc_bwd.set_ends(bob, alice.name)
                cc_fwd.set_ends(alice, bob.name)
                cc_bwd.set_ends(bob, alice.name)
                pair_pm_protocols(alice.protocol_stack[0], bob.protocol_stack[0])

                _patch_rng_ownership(alice, bob, qc_fwd, qc_bwd)
                _assert_rng_ownership_patched(alice, bob, qc_fwd, qc_bwd)

                protocol = alice.protocol_stack[0]
                process = Process(protocol, "push", [key_length_bits, math.inf, math.inf])
                self.tl.schedule(Event(0, process))

                self.links[link] = LinkState(
                    link=link, alice=alice, bob=bob, protocol=protocol,
                    qc_fwd=qc_fwd, qc_bwd=qc_bwd,
                    baseline_pf=polarization_fidelity,
                )

        # -- entanglement-swap link(s) --
        # Built BEFORE tl.init() (same requirement as the BB84 loop above):
        # MemoryArray.init() -- invoked by tl.init() for every registered
        # Entity -- is what sets memory.owner = self.owner for each Memory,
        # so the .owner chain resolves correctly for get_generator() only
        # after tl.init() runs (§3 of the design: this wiring is automatic
        # in this SeQUeNCe version, unlike the BB84 QSDetectorPolarization bug,
        # but still requires tl.init() to have actually happened).
        if entangle_links or ghz_links or ghz4_links:
            from sequence.topology.node import Node, BSMNode
            from sequence.components.memory import MemoryArray
            from sequence.components.circuit import Circuit
            from sequence.entanglement_management.generation import EntanglementGenerationA
            from sequence.entanglement_management.swapping import (
                EntanglementSwappingA, EntanglementSwappingB,
            )

            self._entangle_module_refs = {
                "EntanglementGenerationA": EntanglementGenerationA,
                "EntanglementSwappingA": EntanglementSwappingA,
                "EntanglementSwappingB": EntanglementSwappingB,
                "Event": Event,
                "Process": Process,
            }
            # GHZ-fusion links reuse EntanglementGenerationA
            # (the SAME elementary-pair primitive) + Circuit (the fusion
            # circuit's own low-level API).
            self._ghz_module_refs = {
                "EntanglementGenerationA": EntanglementGenerationA,
                "Circuit": Circuit,
                "Event": Event,
                "Process": Process,
            }

            class _EndRouter(Node):
                """Minimal end/repeater node: one MemoryArray, forwards
                photons to the qchannel -- mirrors the test suite's own
                FakeRouter."""

                def __init__(self, name, tl, num_memories, frequency, fidelity):
                    super().__init__(name, tl)
                    self.memory_array = MemoryArray(
                        f"{name}.marr", tl, num_memories=num_memories,
                        frequency=frequency, fidelity=fidelity,
                    )
                    self.add_component(self.memory_array)
                    self.memory_array.add_receiver(self)
                    self.resource_manager = _SimpleResourceManager()

                def get(self, photon, **kwargs):
                    self.send_qubit(kwargs["dst"], photon)

            for idx, link in enumerate(entangle_links):
                distance_m = float(distance_km.get(link, 10.0)) * 1000.0
                attenuation_db_per_m = attenuation_db_per_km / 1000.0
                # Distinct seed block per entanglement link, offset well past
                # the BB84 links' own per-node seed range (2 seeds/link there).
                eseed = seed_int + 1000 + 10 * idx

                end0 = _EndRouter(f"{link}__ent_end0", self.tl, 1, entangle_frequency_hz, memory_fidelity)
                end1 = _EndRouter(f"{link}__ent_end1", self.tl, 1, entangle_frequency_hz, memory_fidelity)
                mid = _EndRouter(f"{link}__ent_mid", self.tl, 2, entangle_frequency_hz, memory_fidelity)
                end0.set_seed(eseed + 0)
                end1.set_seed(eseed + 1)
                mid.set_seed(eseed + 2)

                bsm_l = BSMNode(f"{link}__ent_bsm_l", self.tl, [end0.name, mid.name])
                bsm_r = BSMNode(f"{link}__ent_bsm_r", self.tl, [end1.name, mid.name])
                bsm_l.set_seed(eseed + 3)
                bsm_r.set_seed(eseed + 4)

                qc_e0_bl = QuantumChannel(
                    f"qc_{link}_ent_e0bl", self.tl, attenuation=attenuation_db_per_m, distance=distance_m,
                )
                qc_mid_bl = QuantumChannel(
                    f"qc_{link}_ent_midbl", self.tl, attenuation=attenuation_db_per_m, distance=distance_m,
                )
                qc_e0_bl.set_ends(end0, bsm_l.name)
                qc_mid_bl.set_ends(mid, bsm_l.name)
                qc_mid_br = QuantumChannel(
                    f"qc_{link}_ent_midbr", self.tl, attenuation=attenuation_db_per_m, distance=distance_m,
                )
                qc_e1_br = QuantumChannel(
                    f"qc_{link}_ent_e1br", self.tl, attenuation=attenuation_db_per_m, distance=distance_m,
                )
                qc_mid_br.set_ends(mid, bsm_r.name)
                qc_e1_br.set_ends(end1, bsm_r.name)

                # MANDATORY: use ClassicalChannel's own PHYSICAL default
                # delay (distance / speed_of_light_in_fiber) -- NOT the BB84
                # `+= 1e9` (1 ms) convention above, which models BB84's real
                # classical sifting/reconciliation compute time and has no
                # equivalent meaning for these short negotiate/ack/measurement
                # -result control messages. Using it here understates
                # achievable round-attempt throughput by ~15x.
                nodes_l = [end0, bsm_l, mid]
                nodes_r = [end1, bsm_r, mid]
                all_pairs = set()
                for group in (nodes_l, nodes_r):
                    for a in group:
                        for b in group:
                            if a.name != b.name:
                                all_pairs.add((a.name, b.name))
                name_to_node = {n.name: n for n in (end0, end1, mid, bsm_l, bsm_r)}
                for src_name, dst_name in all_pairs:
                    cc = ClassicalChannel(f"cc_{link}_ent_{src_name}_{dst_name}", self.tl, distance_m)
                    cc.set_ends(name_to_node[src_name], dst_name)

                self.entangle_links[link] = _EntangleLinkState(
                    link=link, end0=end0, end1=end1, mid=mid, bsm_l=bsm_l, bsm_r=bsm_r,
                    baseline_memory_fidelity=memory_fidelity,
                )

            # -- GHZ-fusion link(s) --
            # SAME topology-construction pattern as entangle_links above (the
            # "hub" node plays _EntangleLinkState's "mid" role: 2 memories,
            # one per elementary pair) -- reuses _EndRouter defined above.
            for idx, link in enumerate(ghz_links):
                distance_m = float(distance_km.get(link, 10.0)) * 1000.0
                attenuation_db_per_m = attenuation_db_per_km / 1000.0
                # Distinct seed block, offset past BOTH the BB84 AND the
                # entangle_links seed ranges:
                # "+2000" block, mirroring entangle_links' own "+1000").
                gseed = seed_int + 2000 + 10 * idx

                end0 = _EndRouter(f"{link}__ghz_end0", self.tl, 1, entangle_frequency_hz, memory_fidelity)
                end1 = _EndRouter(f"{link}__ghz_end1", self.tl, 1, entangle_frequency_hz, memory_fidelity)
                hub = _EndRouter(f"{link}__ghz_hub", self.tl, 2, entangle_frequency_hz, memory_fidelity)
                end0.set_seed(gseed + 0)
                end1.set_seed(gseed + 1)
                hub.set_seed(gseed + 2)

                bsm_l = BSMNode(f"{link}__ghz_bsm_l", self.tl, [end0.name, hub.name])
                bsm_r = BSMNode(f"{link}__ghz_bsm_r", self.tl, [end1.name, hub.name])
                bsm_l.set_seed(gseed + 3)
                bsm_r.set_seed(gseed + 4)

                qc_e0_bl = QuantumChannel(
                    f"qc_{link}_ghz_e0bl", self.tl, attenuation=attenuation_db_per_m, distance=distance_m,
                )
                qc_hub_bl = QuantumChannel(
                    f"qc_{link}_ghz_hubbl", self.tl, attenuation=attenuation_db_per_m, distance=distance_m,
                )
                qc_e0_bl.set_ends(end0, bsm_l.name)
                qc_hub_bl.set_ends(hub, bsm_l.name)
                qc_hub_br = QuantumChannel(
                    f"qc_{link}_ghz_hubbr", self.tl, attenuation=attenuation_db_per_m, distance=distance_m,
                )
                qc_e1_br = QuantumChannel(
                    f"qc_{link}_ghz_e1br", self.tl, attenuation=attenuation_db_per_m, distance=distance_m,
                )
                qc_hub_br.set_ends(hub, bsm_r.name)
                qc_e1_br.set_ends(end1, bsm_r.name)

                # Real ClassicalChannel physical delay (SAME discipline
                # as entangle_links -- no fusion-result message actually needs
                # this in the current build, since the Pauli-X correction is
                # applied synchronously in-process, but the channels are wired
                # for topology completeness / future real-message use).
                nodes_l = [end0, bsm_l, hub]
                nodes_r = [end1, bsm_r, hub]
                all_pairs = set()
                for group in (nodes_l, nodes_r):
                    for a in group:
                        for b in group:
                            if a.name != b.name:
                                all_pairs.add((a.name, b.name))
                name_to_node = {n.name: n for n in (end0, end1, hub, bsm_l, bsm_r)}
                for src_name, dst_name in all_pairs:
                    cc = ClassicalChannel(f"cc_{link}_ghz_{src_name}_{dst_name}", self.tl, distance_m)
                    cc.set_ends(name_to_node[src_name], dst_name)

                self.ghz_links[link] = _GHZLinkState(
                    link=link, end0=end0, end1=end1, hub=hub, bsm_l=bsm_l, bsm_r=bsm_r,
                    baseline_memory_fidelity=memory_fidelity,
                )

            # -- N=4 GHZ-fusion link(s) --
            # SAME construction pattern as ghz_links above, extended to a
            # 3-memory hub + 3 elementary Barrett-Kok pairs (3 BSMNodes).
            for idx, link in enumerate(ghz4_links):
                distance_m = float(distance_km.get(link, 10.0)) * 1000.0
                attenuation_db_per_m = attenuation_db_per_km / 1000.0
                # Distinct seed block, offset past BB84 + entangle_links +
                # ghz_links' own ranges ("+3000" block, mirroring ghz_links'
                # "+2000" offset past entangle_links' "+1000").
                g4seed = seed_int + 3000 + 10 * idx

                end0 = _EndRouter(f"{link}__ghz4_end0", self.tl, 1, entangle_frequency_hz, memory_fidelity)
                end1 = _EndRouter(f"{link}__ghz4_end1", self.tl, 1, entangle_frequency_hz, memory_fidelity)
                end2 = _EndRouter(f"{link}__ghz4_end2", self.tl, 1, entangle_frequency_hz, memory_fidelity)
                hub = _EndRouter(f"{link}__ghz4_hub", self.tl, 3, entangle_frequency_hz, memory_fidelity)
                end0.set_seed(g4seed + 0)
                end1.set_seed(g4seed + 1)
                end2.set_seed(g4seed + 2)
                hub.set_seed(g4seed + 3)

                bsm0 = BSMNode(f"{link}__ghz4_bsm0", self.tl, [end0.name, hub.name])
                bsm1 = BSMNode(f"{link}__ghz4_bsm1", self.tl, [end1.name, hub.name])
                bsm2 = BSMNode(f"{link}__ghz4_bsm2", self.tl, [end2.name, hub.name])
                bsm0.set_seed(g4seed + 4)
                bsm1.set_seed(g4seed + 5)
                bsm2.set_seed(g4seed + 6)

                ends = (end0, end1, end2)
                bsms = (bsm0, bsm1, bsm2)
                for i, (end, bsm) in enumerate(zip(ends, bsms)):
                    qc_e_b = QuantumChannel(
                        f"qc_{link}_ghz4_e{i}b{i}", self.tl,
                        attenuation=attenuation_db_per_m, distance=distance_m,
                    )
                    qc_hub_b = QuantumChannel(
                        f"qc_{link}_ghz4_hubb{i}", self.tl,
                        attenuation=attenuation_db_per_m, distance=distance_m,
                    )
                    qc_e_b.set_ends(end, bsm.name)
                    qc_hub_b.set_ends(hub, bsm.name)

                # Real ClassicalChannel physical delay (SAME discipline
                # as ghz_links -- topology completeness / future real-message
                # use; the Pauli-X correction is applied synchronously here).
                all_pairs = set()
                for end, bsm in zip(ends, bsms):
                    group = [end, bsm, hub]
                    for a in group:
                        for b in group:
                            if a.name != b.name:
                                all_pairs.add((a.name, b.name))
                name_to_node = {n.name: n for n in (end0, end1, end2, hub, bsm0, bsm1, bsm2)}
                for src_name, dst_name in all_pairs:
                    cc = ClassicalChannel(f"cc_{link}_ghz4_{src_name}_{dst_name}", self.tl, distance_m)
                    cc.set_ends(name_to_node[src_name], dst_name)

                self.ghz4_links[link] = _GHZLinkStateN4(
                    link=link, end0=end0, end1=end1, end2=end2, hub=hub,
                    bsm0=bsm0, bsm1=bsm1, bsm2=bsm2,
                    baseline_memory_fidelity=memory_fidelity,
                )

        self.tl.init()
        return {
            "ok": True, "cmd": "setup",
            "n_links": len(self.links), "n_entangle_links": len(self.entangle_links),
            "n_ghz_links": len(self.ghz_links), "n_ghz4_links": len(self.ghz4_links),
            "n_pm_links": len(self.pm_link_names),
        }

    # -- per-tick step --------------------------------------------------------
    def step(self, msg: Dict[str, Any]) -> Dict[str, Any]:
        t_s = float(msg["t_s"])
        perturbations: Dict[str, Any] = dict(msg.get("perturbations") or {})

        # Apply/clear per-link perturbations BEFORE advancing.
        # Three INDEPENDENT, additive channels, each with the same set/restore
        # discipline (present -> apply + mark; absent-but-was-applied -> restore):
        # (a) polarization_fidelity -- the scalar proxy for
        # KeyExhaustionAttack's abstract QBER-delta (unchanged);
        # (b) noise  -- M2: an attack raises a NAMED physical Kraus mechanism;
        # (c) eavesdropper -- M3: an attack attaches an intercept-resend MITM
        # whose QBER EMERGES from the physics (the physical model the
        # proxy was explicitly NOT).
        # With none of these keys present (every pre-existing scenario) no branch
        # fires and the channel is byte-identical to the stock path.
        for link, ls in self.links.items():
            spec = perturbations.get(link) or {}
            # (a) legacy polarization_fidelity proxy (KeyExhaustion's
            # abstract QBER-delta) -- unchanged. Absent -> restore baseline.
            if "polarization_fidelity" in spec:
                ls.qc_fwd.polarization_fidelity = float(spec["polarization_fidelity"])
                ls.perturbed = True
            elif ls.perturbed:
                ls.qc_fwd.polarization_fidelity = ls.baseline_polarization_fidelity
                ls.perturbed = False
            # (b) M2: an attack raises a NAMED PHYSICAL MECHANISM (amplitude
            # damping / dephasing / bit-or-phase flip / depolarizing) on the
            # channel, instead of moving the fidelity scalar. ``noise`` is a Kraus
            # spec ({"per_km": bool, "mechanisms": {name: strength}} or a bare
            # {name: strength}); a channel-degradation/jamming attack maps to a
            # raised ``depolarizing``, a targeted tamper to ``bit_flip``/
            # ``phase_flip``. Absent ->
            # restore the setup-time model (usually None -> byte-identical).
            if "noise" in spec:
                from quam.quantum.noise import NoiseModel as _NM
                ls.qc_fwd.noise_model = _NM.from_spec(spec["noise"])
                ls.noise_perturbed = True
            elif ls.noise_perturbed:
                ls.qc_fwd.noise_model = ls.baseline_noise_model
                ls.noise_perturbed = False
            # (c) M3: an attack attaches an intercept-resend eavesdropper on the
            # channel; the QBER then EMERGES from the measurement physics (~25%
            # BB84, ~1/3 six-state) -- nothing sets it. Absent -> detach (None).
            if "eavesdropper" in spec:
                ls.qc_fwd.eavesdropper = _build_eavesdropper(spec["eavesdropper"])
                ls.eve_perturbed = True
            elif ls.eve_perturbed:
                ls.qc_fwd.eavesdropper = None
                ls.eve_perturbed = False

        # Same perturbation-proxy application for entanglement links:
        # a live Memory.raw_fidelity mutation
        # on the persistent per-node MemoryArray objects -- chosen over
        # EntanglementSwappingA's degradation (no persistent object across
        # rounds) and QuantumChannel.attenuation (changes success RATE, not
        # quality, a different behavioral shape than the BB84 proxy).
        for link, els in self.entangle_links.items():
            spec = perturbations.get(link)
            if spec and "raw_fidelity" in spec:
                els.apply_memory_fidelity(float(spec["raw_fidelity"]))
                els.perturbed = True
            elif els.perturbed:
                els.apply_memory_fidelity(els.baseline_memory_fidelity)
                els.perturbed = False

        # Same perturbation-proxy application for GHZ-fusion links
        # (reuses the
        # EXISTING perturbations dict's raw_fidelity mechanism unchanged --
        # the fusion input pairs ARE Memory objects, so the same live
        # Memory.raw_fidelity mutation degrades the fused-GHZ fidelity
        # identically to how it degrades a swap link's fidelity).
        for link, gls in self.ghz_links.items():
            spec = perturbations.get(link)
            if spec and "raw_fidelity" in spec:
                gls.apply_memory_fidelity(float(spec["raw_fidelity"]))
                gls.perturbed = True
            elif gls.perturbed:
                gls.apply_memory_fidelity(gls.baseline_memory_fidelity)
                gls.perturbed = False

        # Same perturbation-proxy application for N=4 GHZ-fusion links
        # (mirrors the N=3 loop above exactly).
        for link, gls4 in self.ghz4_links.items():
            spec = perturbations.get(link)
            if spec and "raw_fidelity" in spec:
                gls4.apply_memory_fidelity(float(spec["raw_fidelity"]))
                gls4.perturbed = True
            elif gls4.perturbed:
                gls4.apply_memory_fidelity(gls4.baseline_memory_fidelity)
                gls4.perturbed = False

        deadline_ps = int(round(t_s * 1e12))

        # Drive each entanglement link's own round-management loop up to this
        # tick's deadline FIRST (the mixed-topology probe showed that
        # this ordering, then a final tl.run() to the same stop_time for the
        # BB84 stack, was verified to produce correct concurrent output for
        # both stacks on one shared Timeline).
        for els in self.entangle_links.values():
            els.step_round(self.tl, deadline_ps, self._entangle_module_refs)

        # Drive each GHZ-fusion link's round loop the SAME way.
        for gls in self.ghz_links.values():
            gls.step_round(self.tl, deadline_ps, self._ghz_module_refs)

        # Drive each N=4 GHZ-fusion link's round loop the SAME way
        # (reuses the identical module_refs dict, since _try_fuse only
        # needs Circuit and _start_round only needs EntanglementGenerationA/
        # Event/Process -- no new SeQUeNCe imports required).
        for gls4 in self.ghz4_links.values():
            gls4.step_round(self.tl, deadline_ps, self._ghz_module_refs)

        self.tl.stop_time = deadline_ps
        self.tl.run()

        link_qber: Dict[str, Optional[float]] = {}
        link_key_rate_bps: Dict[str, float] = {}
        n_keys_total: Dict[str, int] = {}
        for link, ls in self.links.items():
            rates = ls.protocol.error_rates
            throughputs = ls.protocol.throughputs
            n = len(rates)
            n_keys_total[link] = n
            if n == 0:
                link_qber[link] = None
                link_key_rate_bps[link] = 0.0
            else:
                link_qber[link] = float(rates[-1])
                link_key_rate_bps[link] = float(throughputs[-1])

        # Entanglement links report RAW swap fidelity + cumulative swap count
        # only (the "worker reports raw, parent
        # converts" division of labor, mirroring the BB84 worker/provider
        # split -- fidelity_to_qber/secret_fraction_bb84 live in analytic.py,
        # imported by the PARENT, not reimplemented here).
        entangle_link_fidelity: Dict[str, Optional[float]] = {}
        entangle_swaps_total: Dict[str, int] = {}
        entangle_rounds_total: Dict[str, int] = {}
        for link, els in self.entangle_links.items():
            entangle_link_fidelity[link] = els.last_swap_fidelity
            entangle_swaps_total[link] = els.n_swaps_total
            entangle_rounds_total[link] = els.n_rounds_total

        # GHZ-fusion links report RAW measured quantities only (SAME "worker
        # reports raw, parent converts" division of labor as entangle_links --
        # qcka_math.conference_key_rate lives in the primitives package,
        # imported by the PARENT, not reimplemented here). ghz_fidelity is the
        # deterministic f1*f2*degradation formula value (diagnostic/structural
        # guard, mirrors entangle_link_fidelity); ghz_qz/ghz_qx are the REAL
        # measured running error-rate estimates from the fused state's own
        # Z-correlation/X-parity samples (None until >=1 sample of that basis
        # exists -- honest ZOH/cold-start, matching entangle_link_fidelity's
        # own None-until-first-swap convention).
        ghz_fidelity: Dict[str, Optional[float]] = {}
        ghz_qz: Dict[str, Optional[float]] = {}
        ghz_qx: Dict[str, Optional[float]] = {}
        ghz_completions_total: Dict[str, int] = {}
        ghz_rounds_total: Dict[str, int] = {}
        for link, gls in self.ghz_links.items():
            ghz_fidelity[link] = gls.last_ghz_fidelity
            ghz_qz[link] = gls.q_z
            ghz_qx[link] = gls.q_x
            ghz_completions_total[link] = gls.n_fusions_total
            ghz_rounds_total[link] = gls.n_rounds_total

        # N=4 GHZ-fusion links report into the SAME dicts, keyed by link name
        # (a link is EITHER in ``ghz_links`` OR ``ghz4_links``,
        # never both, so no key collision -- and this keeps
        # ``get_ghz_stats``/``QCKAConferenceKey.refill_from_ghz_stats`` (and
        # the whole downstream consumer chain) UNMODIFIED, per the Step-1
        # reuse identity (``ghz_qz`` here is already ``max_i Q_ABi``, class
        # docstring). ``q_abs`` (the per-pair list) is diagnostic-only, not
        # part of this wire contract -- the pool only ever needs the max.
        for link, gls4 in self.ghz4_links.items():
            ghz_fidelity[link] = gls4.last_ghz_fidelity
            ghz_qz[link] = gls4.q_z
            ghz_qx[link] = gls4.q_x
            ghz_completions_total[link] = gls4.n_fusions_total
            ghz_rounds_total[link] = gls4.n_rounds_total

        return {
            "ok": True, "cmd": "step", "t_s": t_s,
            "link_qber": link_qber,
            "link_key_rate_bps": link_key_rate_bps,
            "n_keys_total": n_keys_total,
            "entangle_link_fidelity": entangle_link_fidelity,
            "entangle_swaps_total": entangle_swaps_total,
            "ghz_fidelity": ghz_fidelity,
            "ghz_qz": ghz_qz,
            "ghz_qx": ghz_qx,
            "ghz_completions_total": ghz_completions_total,
            "ghz_rounds_total": ghz_rounds_total,
            "entangle_rounds_total": entangle_rounds_total,
        }


def main() -> int:
    stdin = sys.stdin
    stdout = sys.stdout
    worker = Worker()

    first_line = stdin.readline()
    if not first_line:
        return 1
    try:
        msg = json.loads(first_line)
        if msg.get("cmd") != "setup":
            raise ValueError(f"expected first message cmd='setup', got {msg.get('cmd')!r}")
        resp = worker.setup(msg)
    except Exception as exc:  # noqa: BLE001 - report, never raise past the boundary
        traceback.print_exc(file=sys.stderr)
        stdout.write(json.dumps({"ok": False, "cmd": "setup", "error": repr(exc)}) + "\n")
        stdout.flush()
        return 1
    stdout.write(json.dumps(resp) + "\n")
    stdout.flush()

    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception as exc:  # noqa: BLE001
            stdout.write(json.dumps({"ok": False, "cmd": "unknown", "error": repr(exc)}) + "\n")
            stdout.flush()
            continue

        cmd = msg.get("cmd")
        if cmd == "shutdown":
            stdout.write(json.dumps({"ok": True, "cmd": "shutdown"}) + "\n")
            stdout.flush()
            return 0
        elif cmd == "step":
            try:
                resp = worker.step(msg)
            except Exception as exc:  # noqa: BLE001
                traceback.print_exc(file=sys.stderr)
                resp = {"ok": False, "cmd": "step", "error": repr(exc)}
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()
        else:
            stdout.write(json.dumps({"ok": False, "cmd": cmd, "error": f"unknown cmd {cmd!r}"}) + "\n")
            stdout.flush()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
