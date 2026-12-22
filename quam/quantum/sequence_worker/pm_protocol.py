"""Generic *executable* prepare-and-measure QKD protocol layer.

This module lives INSIDE the SeQUeNCe worker venv (Python 3.12) and imports
``sequence.*`` -- it is imported only by ``worker.py`` (and the protocol
self-test, which spawns the venv interpreter). It must NEVER be imported from
the main Python 3.11 process: it has no analytic fallback and no numpy-only
core.

The design was proved -- with a working negative control -- that a
generic parameterised prepare-and-measure ``StackProtocol`` reproduces
SeQUeNCe's stock ``sequence.qkd.BB84`` BIT-IDENTICALLY when configured as BB84,
because the engine issues exactly BB84's legacy-global draw calls (Alice
basis, Alice symbol, Bob basis) with exactly BB84's alphabet sizes, in exactly
BB84's order, at exactly BB84's simulated times. The reproduction here is a
faithful structural generalisation of ``sequence/qkd/BB84.py`` -- SeQUeNCe is
NOT modified; this is a QuAM-owned ``StackProtocol`` subclass.

What is generic (the three parts a protocol supplies):
  1. STATE PREPARATION -- ``draw_preparation(n) -> (bases, symbols)`` (the
     legacy-global draws, in order) and ``state_for(basis, symbol)`` (the
     2-vector handed to ``LightSource.emit``).
  2. MEASUREMENT -- ``draw_measurement(n) -> meas_bases`` (Bob's one
     legacy-global basis draw); the per-pulse outcome is read via the stock
     ``QKDNode.get_bits`` (detector 0 -> 0, detector 1 -> 1, -1 lost/ambiguous),
     which caps a polarization protocol at two outcomes per pulse (fine for
     BB84 / B92 / SARG04; six-state's extra basis is C3, not here).
  3. CLASSICAL SIFTING -- ``announce(basis, symbol)`` (what Alice publishes per
     pulse), ``sift_bob(announcement, bob_basis, outcome) -> keybit|None``, and
     ``sift_alice(basis, symbol) -> keybit`` for an index Bob kept.

The four-message flow (BEGIN_PHOTON_PULSE, RECEIVED_QUBITS, ANNOUNCEMENT,
MATCHING_INDICES) and the whole pulse/block schedule reproduce BB84's exactly,
on real ``ClassicalChannel`` latency, so metrics land in the SAME
``error_rates`` / ``throughputs`` shape ``worker.Worker.step`` already reads --
a ``pm_link`` therefore stores in the existing ``LinkState`` and reports
through the existing per-link loop with NO wire-response change.

Determinism / RNG contract (MANDATORY):
  * Basis/symbol lists draw ONLY from numpy's legacy global stream
    (``numpy.random.*``), the same stream ``Timeline.seed`` seeds and stock
    BB84 consumes. Never reseed, never a bare ``default_rng()``.
  * Only the alphabet *length* changes the stream; relabelling symbols is free.
  * Because that stream is SHARED across every QKD link on the Timeline,
    byte-identity of pre-existing BB84 links holds ONLY when the opt-in
    ``pm_links`` list is empty (the default). A non-empty ``pm_links`` legally
    perturbs every other link's *values* (not counts). This is the correct and
    sufficient guarantee.
  * ``PrepareMeasureProtocol`` sets no new ``get_generator()`` consumer, so the
    worker's existing ``_patch_rng_ownership`` (which patches the shared
    QSDetectorPolarization detectors/splitter + QuantumChannel) covers a
    pm_link unchanged.

Message dispatch: ``QKDNode.receive_message`` dispatches with
``getattr(protocol, "protocol_type", None) or type(protocol) == msg.protocol_type``.
The protocol instance keeps ``protocol_type`` falsy (StackProtocol's ``""``),
and each message carries ``protocol_type = type(sending_protocol)`` so the
class-comparison branch matches -- and a future user subclass (C5) on both ends
dispatches correctly too.

C3-C5 (BUILT):
  * C3 six-state (:func:`six_state_spec`): a spec with a length-3 ``meas_bases``
    + ``meas_basis_vectors``; the worker installs the additive
    :class:`MultiBasisBeamSplitter` in place of the stock 2-basis splitter BEFORE
    the RNG-ownership patch, so the existing ``_assert_rng_ownership_patched``
    splitter branch covers this ``get_generator()`` consumer.
    ``get_bits`` is unchanged (its detector-index mapping is basis-agnostic). The
    complex Y basis is conjugated QuAM-side (:func:`_conj_basis`) to defeat the
    ``measure_state_with_cache`` conjugate-basis defect.
  * C4 SARG04 (:func:`sarg04_spec`): a new ``announce``/``sift_bob``/
    ``sift_alice`` triple ONLY, no new hardware and no new draw -- it slots
    straight into ``build_spec`` as another declarative built-in,
    the generality test of the three-part decomposition.
  * C5 user extension (:func:`_resolve_import_spec`): ``build_spec`` resolves an
    ``"import"`` kind by importing a user module inside the venv and validating
    it is (or returns) a :class:`PrepareMeasureSpec` -- the documented escape
    hatch, FAIL-LOUD on any error so the provider never
    silently substitutes the analytic curve. A user who instead subclasses
    :class:`PrepareMeasureProtocol` with NEW hardware (a new ``get_generator()``
    consumer) must extend ``_assert_rng_ownership_patched`` to cover it.
"""
from __future__ import annotations

import importlib
import math
import random
import sys
from collections import deque
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import numpy

# E2: pure-stdlib QuAM module (no numpy/SeQUeNCe deps), safe to import
# inside the worker venv -- same cross-boundary pattern as
# quam.quantum.noise.*
from quam.quantum import finite_key as fk

from sequence.message import Message
from sequence.protocol import StackProtocol
from sequence.kernel.event import Event
from sequence.kernel.process import Process
from sequence.utils import log
from sequence.utils.encoding import polarization
from sequence.components.photon import Photon
from sequence.components.beam_splitter import BeamSplitter


# ---------------------------------------------------------------------------
# Message
# ---------------------------------------------------------------------------
class PMMsgType(Enum):
    """Message types for the generic prepare-and-measure flow.

    One-to-one with BB84's own four messages, renamed only where the semantics
    generalise: ``ANNOUNCEMENT`` is BB84's ``BASIS_LIST`` (Alice -> Bob), and
    carries whatever ``spec.announce`` publishes per pulse (Alice's basis for
    BB84; a content-free constant for B92).
    """

    BEGIN_PHOTON_PULSE = auto()
    RECEIVED_QUBITS = auto()
    ANNOUNCEMENT = auto()
    MATCHING_INDICES = auto()


class PrepareMeasureMessage(Message):
    """Message for :class:`PrepareMeasureProtocol`.

    No ``__slots__`` (like ``BB84Message``): a subclass without ``__slots__``
    gets a ``__dict__``, so the per-type payload attributes can be attached
    freely even though the abstract base declares slots.
    """

    def __init__(self, msg_type: PMMsgType, receiver: str, protocol_type, **kwargs):
        super().__init__(msg_type, receiver)
        # MUST be the concrete sending/receiving protocol class,
        # NOT a base class -- else QKDNode.receive_message's class comparison
        # would never match and the node would swallow the message.
        self.protocol_type = protocol_type
        if msg_type is PMMsgType.BEGIN_PHOTON_PULSE:
            self.frequency = kwargs["frequency"]
            self.light_time = kwargs["light_time"]
            self.start_time = kwargs["start_time"]
            self.wavelength = kwargs["wavelength"]
        elif msg_type is PMMsgType.RECEIVED_QUBITS:
            pass
        elif msg_type is PMMsgType.ANNOUNCEMENT:
            self.announcements = kwargs["announcements"]
        elif msg_type is PMMsgType.MATCHING_INDICES:
            self.indices = kwargs["indices"]
        else:  # pragma: no cover - defensive
            raise ValueError(f"invalid PrepareMeasure message type {msg_type}")


# ---------------------------------------------------------------------------
# Spec
# ---------------------------------------------------------------------------
def _bb84_draw_preparation(prep_bases, prep_symbols):
    def draw(num_pulses: int):
        # BB84 order EXACTLY: Alice basis list, then Alice symbol list.
        basis_list = numpy.random.choice(prep_bases, num_pulses)
        symbol_list = numpy.random.choice(prep_symbols, num_pulses)
        return basis_list, symbol_list
    return draw


def _default_draw_measurement(meas_bases):
    def draw(num_pulses: int):
        return numpy.random.choice(meas_bases, num_pulses)
    return draw


@dataclass
class PrepareMeasureSpec:
    """The protocol-specific parts of a prepare-and-measure QKD protocol.

    Everything invariant across the family (hardware wiring, the pulse/block
    schedule, the four-message exchange, block/key accounting, the
    ``error_rates``/``throughputs`` metrics) lives in
    :class:`PrepareMeasureProtocol`; only the fields below vary per protocol.
    """

    name: str
    prep_bases: Sequence[int]
    prep_symbols: Sequence[int]
    meas_bases: Sequence[int]
    # (basis, symbol) -> 2-vector handed to LightSource.emit.
    state_table: Dict[Tuple[int, int], Tuple[complex, complex]]
    announce: Callable[[int, int], Any]
    sift_bob: Callable[[Any, int, int], Optional[int]]
    sift_alice: Callable[[int, int], int]
    # Overridable draws. Default preparation = BB84's two ordered legacy-global
    # draws; default measurement = one basis draw over ``meas_bases``.
    draw_preparation: Optional[Callable[[int], Tuple[Sequence[int], Sequence[int]]]] = None
    draw_measurement: Optional[Callable[[int], Sequence[int]]] = None
    # C3 (six-state): measurement basis 2-vectors, index-aligned with
    # ``meas_bases``, handed to the QuAM-owned :class:`MultiBasisBeamSplitter`
    # when a protocol needs MORE than the 2 stock polarization bases (stock
    # ``BeamSplitter`` raises IndexError on a 3rd basis -- prototype). ``None``
    # (BB84 / B92 / SARG04) leaves the stock 2-basis splitter untouched. These
    # are the vectors passed to ``Photon.measure`` and MUST already carry the
    # conjugate-basis-defect fix for any complex (Y) basis (see the class).
    meas_basis_vectors: Optional[Sequence[Sequence[Tuple[complex, complex]]]] = None

    def __post_init__(self):
        if self.draw_preparation is None:
            self.draw_preparation = _bb84_draw_preparation(
                list(self.prep_bases), list(self.prep_symbols))
        if self.draw_measurement is None:
            self.draw_measurement = _default_draw_measurement(list(self.meas_bases))

    def state_for(self, basis: int, symbol: int) -> Tuple[complex, complex]:
        return self.state_table[(int(basis), int(symbol))]


# -- built-in declarative specs ---------------------------------------------
def bb84_spec() -> PrepareMeasureSpec:
    """Stock BB84, expressed generically. Configured this way the engine
    reproduces ``sequence.qkd.BB84`` bit-for-bit -- used as the
    C1 guard-rail equivalence check."""
    bases = polarization["bases"]
    state_table = {
        (0, 0): bases[0][0], (0, 1): bases[0][1],
        (1, 0): bases[1][0], (1, 1): bases[1][1],
    }

    def announce(basis: int, symbol: int) -> int:
        return int(basis)

    def sift_bob(announcement: int, bob_basis: int, outcome: int) -> Optional[int]:
        # Keep iff Bob measured in Alice's announced basis and got a real click.
        if outcome != -1 and int(bob_basis) == int(announcement):
            return int(outcome)
        return None

    def sift_alice(basis: int, symbol: int) -> int:
        return int(symbol)

    return PrepareMeasureSpec(
        name="bb84",
        prep_bases=[0, 1], prep_symbols=[0, 1], meas_bases=[0, 1],
        state_table=state_table,
        announce=announce, sift_bob=sift_bob, sift_alice=sift_alice,
    )


def b92_spec() -> PrepareMeasureSpec:
    """B92 (Bennett 1992) -- two non-orthogonal states on stock hardware.

    Alice sends |0> for raw bit 0 and |+> for raw bit 1. Bob measures Z or X.
    A conclusive detection is the anti-correlated click (detector 1) in EITHER
    basis, because that outcome is impossible for one of Alice's two states:
      * Bob Z, click |1> (outcome 1) -> Alice cannot have sent |0>, so she sent
        |+> -> key bit 1.
      * Bob X, click |-> (outcome 1) -> Alice cannot have sent |+>, so she sent
        |0> -> key bit 0.
    i.e. conclusive iff ``outcome == 1``; Bob's key bit is ``1 - bob_basis``.
    Alice's key bit is her raw bit, which equals her basis (0->|0>, 1->|+>).
    Expected conclusive fraction 1/4 -> sifting yield ~0.25. Alice
    announces nothing informative (Bob sifts from his own detector alone), so
    the announcement is a content-free constant.
    """
    bases = polarization["bases"]
    # (basis, symbol) with symbol fixed at 0: basis 0 -> |0>, basis 1 -> |+>.
    state_table = {
        (0, 0): bases[0][0],   # |0>
        (1, 0): bases[1][0],   # |+>
    }

    def draw_preparation(num_pulses: int):
        # ONE legacy-global draw: Alice's raw bit == which of the two states.
        raw = numpy.random.choice([0, 1], num_pulses)   # 0 -> |0>, 1 -> |+>
        symbols = numpy.zeros(num_pulses, dtype=int)     # symbol always 0
        return raw, symbols

    def announce(basis: int, symbol: int) -> int:
        return 0  # content-free: B92 leaks no basis; Bob sifts from his click

    def sift_bob(announcement: int, bob_basis: int, outcome: int) -> Optional[int]:
        if int(outcome) == 1:                 # the anti-correlated (conclusive) click
            return 1 - int(bob_basis)         # Z-click|1> -> bit 1, X-click|-> -> bit 0
        return None

    def sift_alice(basis: int, symbol: int) -> int:
        return int(basis)                     # raw bit == state == basis index

    return PrepareMeasureSpec(
        name="b92",
        prep_bases=[0, 1], prep_symbols=[0], meas_bases=[0, 1],
        state_table=state_table,
        announce=announce, sift_bob=sift_bob, sift_alice=sift_alice,
        draw_preparation=draw_preparation,
    )


def _conj_basis(basis):
    """Elementwise complex-conjugate of a 2-vector basis pair -- the prototype
    conjugate-basis-defect fix (see :class:`MultiBasisBeamSplitter`). A no-op for
    the real Z/X bases; flips the sign of ``i`` for the Y basis so
    ``kernel/quantum_utils.measure_state_with_cache``'s ``outer(u.conj(), u)``
    projector lands on the intended vector instead of its conjugate."""
    return tuple(tuple(complex(c).conjugate() for c in vec) for vec in basis)


def six_state_spec() -> PrepareMeasureSpec:
    """Six-state protocol (Bruss PRL 81:3018, 1998; Lo QIC 1:81, 2001) -- 6
    states in 3 mutually-unbiased bases (Z, X, Y), executed on stock hardware
    PLUS a QuAM-owned :class:`MultiBasisBeamSplitter`. Sifting keeps
    only matched-basis pulses; with 3 bases that is 1/3 of detections, i.e.
    absolute sifting ~1/3 (the prototype measured 0.336 vs the cited 0.3333). The
    announce/sift shape is BB84's (a matched basis is a real click keyed to the
    outcome); only the basis alphabet grows to length 3 and a complex Y basis is
    added, which is exactly why the multi-basis splitter and the conjugate-basis
    fix are required.
    """
    r = math.sqrt(0.5)
    z0, z1 = (complex(1), complex(0)), (complex(0), complex(1))
    xp, xm = (complex(r), complex(r)), (complex(-r), complex(r))
    # Y basis: |+i> = (|0> + i|1>)/sqrt(2), |-i> = (|0> - i|1>)/sqrt(2).
    yp, ym = (complex(r), complex(0, r)), (complex(r), complex(0, -r))
    state_table = {
        (0, 0): z0, (0, 1): z1,   # Z: |0>, |1>
        (1, 0): xp, (1, 1): xm,   # X: |+>, |->
        (2, 0): yp, (2, 1): ym,   # Y: |+i>, |-i>
    }
    # Measurement bases handed to the MultiBasisBeamSplitter, index-aligned with
    # meas_bases. Ordered (symbol0_state, symbol1_state) so Alice's symbol s maps
    # to Bob's detector s in a matched basis (same convention as BB84); each is
    # pre-conjugated for the measure_state_with_cache defect -- a no-op for the
    # real Z/X bases, essential for the complex Y basis.
    meas_basis_vectors = [
        _conj_basis((z0, z1)),
        _conj_basis((xp, xm)),
        _conj_basis((yp, ym)),
    ]

    def announce(basis: int, symbol: int) -> int:
        return int(basis)

    def sift_bob(announcement: int, bob_basis: int, outcome: int) -> Optional[int]:
        # Keep iff Bob measured in Alice's announced basis and got a real click.
        if outcome != -1 and int(bob_basis) == int(announcement):
            return int(outcome)
        return None

    def sift_alice(basis: int, symbol: int) -> int:
        return int(symbol)

    return PrepareMeasureSpec(
        name="six_state",
        prep_bases=[0, 1, 2], prep_symbols=[0, 1], meas_bases=[0, 1, 2],
        state_table=state_table,
        announce=announce, sift_bob=sift_bob, sift_alice=sift_alice,
        meas_basis_vectors=meas_basis_vectors,
    )


def sarg04_spec() -> PrepareMeasureSpec:
    """SARG04 (Scarani-Acin-Ribordy-Gisin PRL 92:057901, 2004) -- BB84's four
    states with a DIFFERENT sifting. The generality test of the
    announce/sift_bob/sift_alice decomposition: no new hardware, no new draw --
    only a new sifting triple, so it slots straight into the engine
    as a declarative built-in.

    Alice announces her SYMBOL, which names the non-orthogonal pair
    {state(0, symbol), state(1, symbol)} (one state from each basis). Bob is
    CONCLUSIVE only when his click is orthogonal -- in his own basis -- to the
    announced member there. The announced member in Bob's basis is
    state(bob_basis, symbol), whose deterministic outcome in that basis is
    ``symbol``; so Bob is conclusive iff his outcome == ``1 - symbol``, and he
    then infers Alice used the OTHER basis (= ``1 - bob_basis``) and keys on it.
    The matched-basis case is DISCARDED (unlike BB84), so a matched-basis
    detector flip becomes a WRONG key bit -- SARG04's QBER runs ~2x BB84's;
    sifting ~1/4 (cited 0.25; the prototype measured 0.258).
    """
    bases = polarization["bases"]
    state_table = {
        (0, 0): bases[0][0], (0, 1): bases[0][1],
        (1, 0): bases[1][0], (1, 1): bases[1][1],
    }

    def announce(basis: int, symbol: int) -> int:
        return int(symbol)   # the announced non-orthogonal pair is symbol-indexed

    def sift_bob(announcement: int, bob_basis: int, outcome: int) -> Optional[int]:
        if int(outcome) == -1:
            return None
        symbol = int(announcement)
        # Conclusive iff Bob's click is orthogonal (in his own basis) to the
        # announced member state(bob_basis, symbol), whose own outcome is `symbol`.
        if int(outcome) == 1 - symbol:
            return 1 - int(bob_basis)   # Alice's basis = the OTHER basis
        return None

    def sift_alice(basis: int, symbol: int) -> int:
        return int(basis)               # Alice's key bit is her basis index

    return PrepareMeasureSpec(
        name="sarg04",
        prep_bases=[0, 1], prep_symbols=[0, 1], meas_bases=[0, 1],
        state_table=state_table,
        announce=announce, sift_bob=sift_bob, sift_alice=sift_alice,
    )


# name -> zero-arg spec factory. C3 (six-state) is the length-3 meas_bases +
# meas_basis_vectors entry; C4 (SARG04) is the new-sifting-triple entry. C5 adds
# no built-in -- a user protocol arrives via the ``import`` kind in build_spec.
PM_BUILTINS: Dict[str, Callable[[], PrepareMeasureSpec]] = {
    "bb84": bb84_spec,
    "b92": b92_spec,
    "six_state": six_state_spec,
    "sarg04": sarg04_spec,
}


def _resolve_import_spec(definition: Dict[str, Any]) -> PrepareMeasureSpec:
    """C5 escape hatch: import a USER module (inside the venv) and resolve its
    executable :class:`PrepareMeasureSpec`.

    Contract (all validated, FAIL LOUD -- a bad import/attr/type raises here, so
    ``Worker.setup`` returns ``{"ok": False}`` and the provider refuses to run;
    it must NEVER be swallowed into a silent analytic fallback):
      * ``module``  (required): dotted module name importable by the worker venv.
      * ``sys_path`` (optional): extra ``sys.path`` entries prepended before the
        import (the venv has neither ``quam`` nor the user's dir on its path).
      * ``attr``    (optional, default ``"build_spec"``): the module attribute to
        use. If callable it is invoked (with ``params`` if given) and must RETURN
        a ``PrepareMeasureSpec``; otherwise it must already BE one.
      * ``params``  (optional): kwargs passed to a callable ``attr``.

    Note (prototype / worker ``_assert_rng_ownership_patched``): a
    ``PrepareMeasureSpec`` reuses the stock LightSource/QSDetector, so it adds no
    new ``get_generator()`` consumer. A user who instead ships a
    ``PrepareMeasureProtocol`` SUBCLASS with NEW hardware must extend
    ``_assert_rng_ownership_patched`` to cover it -- that is the documented,
    heavier extension point, not this spec-only path.
    """
    for path_entry in definition.get("sys_path") or []:
        p = str(path_entry)
        if p and p not in sys.path:
            sys.path.insert(0, p)
    module_name = definition.get("module")
    if not module_name:
        raise ValueError("pm import protocol requires a 'module' field")
    try:
        mod = importlib.import_module(str(module_name))
    except Exception as exc:  # import failure -> LOUD (never silent fallback)
        raise ImportError(
            f"pm import protocol module {module_name!r} failed to import: {exc!r} "
            f"(sys_path={list(definition.get('sys_path') or [])})") from exc
    attr = str(definition.get("attr", "build_spec"))
    if not hasattr(mod, attr):
        raise AttributeError(
            f"pm import module {module_name!r} has no attribute {attr!r} "
            f"(set 'attr' to the PrepareMeasureSpec factory or instance)")
    obj = getattr(mod, attr)
    params = definition.get("params") or {}
    result = obj(**params) if callable(obj) else obj
    if not isinstance(result, PrepareMeasureSpec):
        raise TypeError(
            f"pm import {module_name}.{attr} must be (or return) a PrepareMeasureSpec, "
            f"got {type(result).__name__}")
    return result


def build_spec(definition: Dict[str, Any]) -> PrepareMeasureSpec:
    """Resolve a wire ``pm_protocols[link]`` definition to a spec.

    * ``{"kind": "declarative", "name": <built-in>}`` -> a built-in spec
      (bb84 / b92 / six_state / sarg04).
    * ``{"kind": "import", "module": ..., "attr": ..., "sys_path": [...],
      "params": {...}}`` -> the C5 user-extension escape hatch
      (:func:`_resolve_import_spec`), the single seam by which a user's OWN
      executable protocol runs on the substrate, selected like a built-in.

    Any failure raises (unknown kind/name, failed import, wrong type) so the
    worker's setup handshake fails cleanly and the provider FAILS LOUD rather
    than silently substituting the analytic curve (prototype M4).
    """
    kind = str(definition.get("kind", "declarative")).lower()
    if kind == "import":
        return _resolve_import_spec(definition)
    if kind != "declarative":
        raise ValueError(f"unknown pm protocol kind {kind!r}")
    name = str(definition.get("name", "")).lower()
    if name not in PM_BUILTINS:
        raise ValueError(
            f"unknown declarative pm protocol {name!r}; "
            f"built-ins: {sorted(PM_BUILTINS)}")
    return PM_BUILTINS[name]()


# ---------------------------------------------------------------------------
# Pairing (mirrors sequence.qkd.BB84.pair_bb84_protocols)
# ---------------------------------------------------------------------------
def pair_pm_protocols(sender: "PrepareMeasureProtocol",
                      receiver: "PrepareMeasureProtocol") -> None:
    """Pair Alice (sender, role 0) and Bob (receiver, role 1). Must run before
    ``tl.init()`` (``QKDNode.init`` asserts ``protocol_stack[0].role != -1``)."""
    sender.another = receiver
    receiver.another = sender
    sender.role = 0
    receiver.role = 1


# ---------------------------------------------------------------------------
# C3: multi-basis measurement hardware (additive, QuAM-owned)
# ---------------------------------------------------------------------------
class MultiBasisBeamSplitter(BeamSplitter):
    """Additive, QuAM-owned polarization beamsplitter that measures in an
    ARBITRARY number of bases (SeQUeNCe is NOT modified -- prototype).

    Stock ``sequence.components.beam_splitter.BeamSplitter.get`` hardcodes
    ``polarization["bases"][self.basis_list[index]]``, and ``polarization["bases"]``
    has length 2, so any third measurement basis raises ``IndexError`` there.
    This subclass carries its OWN basis table (:attr:`basis_vectors`) and indexes
    THAT, so a length-3 ``meas_bases`` (six-state's Z/X/Y) measures cleanly.
    Everything else -- the ``fidelity`` transmit gate, the ``get_generator()``
    draw, the detector-index -> receiver mapping, and ``set_basis_list`` -- is
    INHERITED unchanged. So ``QKDNode.get_bits``'s basis-agnostic detector->bit
    mapping still applies, and this remains a single ``get_generator()`` consumer
    covered by ``worker._assert_rng_ownership_patched``'s existing splitter
    branch (the worker installs it in place of the stock splitter BEFORE the
    RNG-ownership patch, so ``.owner`` is set exactly as for the stock one).

    CONJUGATE-BASIS DEFECT (MANDATORY for any complex basis): stock
    ``kernel/quantum_utils.measure_state_with_cache`` builds the projector as
    ``M0 = outer(u.conj(), u)`` -- i.e. it projects onto ``u*`` (the CONJUGATE of
    the basis vector), not ``u``. For the real Z/X bases ``u* == u`` so this is
    invisible; for a complex basis (Y) it INVERTS every outcome (the prototype saw a
    34% QBER collapse to 1.37% once the basis was conjugated). The fix is applied
    QuAM-side, never in SeQUeNCe: the stored measurement bases are pre-conjugated
    (see :func:`_conj_basis` / :func:`six_state_spec`), so ``Photon.measure``
    receives ``u*`` and its own internal ``.conj()`` restores the intended
    projector. A future SeQUeNCe release that fixes the projector upstream would
    re-invert Y -- the six-state self-test's measured-QBER assertion is the
    tripwire that would catch it.
    """

    def __init__(self, name: str, timeline, fidelity: float = 1) -> None:
        super().__init__(name, timeline, fidelity)
        self.basis_vectors: Optional[List[Tuple[Tuple[complex, complex], Tuple[complex, complex]]]] = None

    def set_basis_vectors(self, basis_vectors) -> None:
        """Store the per-basis measurement 2-vectors, index-aligned with the
        basis indices that appear in ``basis_list`` (i.e. ``spec.meas_bases``).
        Vectors are expected to ALREADY carry the conjugate-basis-defect fix."""
        self.basis_vectors = [
            tuple(tuple(complex(c) for c in vec) for vec in basis)
            for basis in basis_vectors
        ]

    def get(self, photon, **kwargs) -> None:
        assert photon.encoding_type["name"] == "polarization", \
            "MultiBasisBeamSplitter should only be used with polarization."
        assert self.basis_vectors is not None, \
            "MultiBasisBeamSplitter.set_basis_vectors was never called"
        # Structurally identical to stock BeamSplitter.get, except the basis is
        # looked up in self.basis_vectors (arbitrary length) not the length-2
        # polarization["bases"]. Same fidelity gate + same generator draws, in
        # the same order, so BB84/B92/SARG04 (which never use this class) are
        # untouched and six-state's determinism is preserved.
        if self.get_generator().random() < self.fidelity:
            index = int((self.timeline.now() - self.start_time) * self.frequency * 1e-12)
            if 0 > index or index >= len(self.basis_list):
                return
            basis = self.basis_vectors[self.basis_list[index]]
            res = Photon.measure(basis, photon, self.get_generator())
            self._receivers[res].get(photon)


# ---------------------------------------------------------------------------
# The generic engine
# ---------------------------------------------------------------------------
class PrepareMeasureProtocol(StackProtocol):
    """Generic executable prepare-and-measure QKD protocol.

    A faithful structural generalisation of ``sequence.qkd.BB84`` (SeQUeNCe
    unmodified). Reproduces BB84's exact pulse/block schedule and legacy-global
    draw order; the protocol-specific parts come from a
    :class:`PrepareMeasureSpec`.
    """

    def __init__(self, owner, name: str, lightsource: str, qsdetector: str,
                 spec: PrepareMeasureSpec, role: int = -1,
                 error_estimation: Optional[dict] = None):
        if owner is None:  # unit-test escape hatch, mirroring BB84
            return
        super().__init__(owner, name)
        self.ls_name = lightsource
        self.qsd_name = qsdetector
        self.spec = spec
        self.role = role

        self.working = False
        self.ready = True
        self.light_time = 0
        self.ls_freq = 0
        self.start_time = 0
        self.photon_delay = 0
        self.key = 0
        self.key_bits: List[int] = []
        self.another: Optional["PrepareMeasureProtocol"] = None
        self.key_lengths: List[int] = []
        self.keys_left_list: List[int] = []
        self.end_run_times: List[int] = []

        # Alice-side block bookkeeping: prepared blocks awaiting announcement,
        # then awaiting the matching-indices reply (kept as (bases, symbols)
        # so sift_alice can recover her key bit at the reply). Bob-side: his
        # measurement bases (pre-loaded, may lead outcomes by one block) and
        # his per-block outcomes; zipped at ANNOUNCEMENT time.
        self._alice_pending_announce: deque = deque()
        self._alice_pending_match: deque = deque()
        self._bob_pending_basis: deque = deque()
        self._bob_pending_outcomes: deque = deque()

        # metrics -- SAME names/shape Worker.step reads from a BB84 protocol.
        self.latency = 0
        self.last_key_time = 0
        self.throughputs: List[float] = []
        self.error_rates: List[float] = []

        # E2 -- real (non-oracle) error estimation. ABSENT (None) => the legacy
        # oracle path runs unchanged and every prior tally stays byte-identical;
        # that is the guard rail, exactly as C1 did for the engine itself.
        # PRESENT => the protocol sacrifices a public random subset of each
        # sifted block, learns the QBER from THAT SUBSET ONLY, discards those
        # bits (they are public now), and pays the finite-key penalty.
        self.error_estimation = error_estimation
        self.finite_key_results: List[dict] = []
        self.qber_estimates: List[float] = []
        # Public, shared, deterministic: BOTH ends must sacrifice the SAME
        # positions, so the subset is drawn from a seed derived from public
        # round bookkeeping, never from either party's secret bits.
        self._ee_round = 0

    # -- StackProtocol abstract surface --------------------------------------
    def pop(self, *args, **kwargs) -> None:  # unused (no upper protocols)
        assert 0

    def push(self, length: int, key_num: int, run_time=math.inf) -> None:
        if self.role != 0:
            raise AssertionError("generate key must be called from Alice")
        log.logger.info(self.name + f" generating keys, keylen={length}, keynum={key_num}")
        self.key_lengths.append(length)
        self.another.key_lengths.append(length)
        self.keys_left_list.append(key_num)
        end_run_time = run_time + self.owner.timeline.now()
        self.end_run_times.append(end_run_time)
        self.another.end_run_times.append(end_run_time)
        if self.ready:
            self.ready = False
            self.working = True
            self.another.working = True
            self.start_protocol()

    # -- schedule (mirrors BB84 start_protocol/begin/end) --------------------
    def start_protocol(self) -> None:
        if len(self.key_lengths) > 0:
            self._alice_pending_announce.clear()
            self._alice_pending_match.clear()
            self.another._bob_pending_basis.clear()
            self.another._bob_pending_outcomes.clear()
            self.key_bits = []
            self.another.key_bits = []
            self.latency = 0
            self.another.latency = 0
            self.working = True
            self.another.working = True

            ls = self.owner.components[self.ls_name]
            self.ls_freq = ls.frequency
            self.light_time = self.key_lengths[0] / (self.ls_freq * ls.mean_photon_num)

            self.start_time = int(self.owner.timeline.now()) + round(
                self.owner.cchannels[self.another.owner.name].delay)
            message = PrepareMeasureMessage(
                PMMsgType.BEGIN_PHOTON_PULSE, self.another.name, type(self),
                frequency=self.ls_freq, light_time=self.light_time,
                start_time=self.start_time, wavelength=ls.wavelength)
            self.owner.send_message(self.another.owner.name, message)

            process = Process(self, "begin_photon_pulse", [])
            event = Event(self.start_time, process)
            self.owner.timeline.schedule(event)
            self.last_key_time = self.owner.timeline.now()
        else:
            self.ready = True

    def begin_photon_pulse(self) -> None:
        if self.working and self.owner.timeline.now() < self.end_run_times[0]:
            self.owner.destination = self.another.owner.name

            # num_pulses uses round() here -- EXACTLY as BB84.begin_photon_pulse.
            num_pulses = round(self.light_time * self.ls_freq)
            basis_list, symbol_list = self.spec.draw_preparation(num_pulses)

            lightsource = self.owner.components[self.ls_name]
            state_list = [self.spec.state_for(basis_list[i], symbol_list[i])
                          for i in range(len(basis_list))]
            lightsource.emit(state_list)

            self._alice_pending_announce.append((basis_list, symbol_list))

            self.start_time = self.owner.timeline.now()
            process = Process(self, "begin_photon_pulse", [])
            event = Event(self.start_time + int(round(self.light_time * 1e12)), process)
            self.owner.timeline.schedule(event)
        else:
            self.working = False
            self.another.working = False
            self.key_lengths.pop(0)
            self.keys_left_list.pop(0)
            self.end_run_times.pop(0)
            self.another.key_lengths.pop(0)
            self.another.end_run_times.pop(0)
            time = self.owner.timeline.now() + \
                self.owner.qchannels[self.another.owner.name].delay + 1
            process = Process(self, "start_protocol", [])
            event = Event(time, process)
            self.owner.timeline.schedule(event)

    def set_measure_basis_list(self) -> None:
        # num_pulses uses int() here -- EXACTLY as BB84.set_measure_basis_list.
        num_pulses = int(self.light_time * self.ls_freq)
        basis_list = self.spec.draw_measurement(num_pulses)
        self._bob_pending_basis.append(basis_list)
        self.owner.components[self.qsd_name].set_basis_list(
            basis_list, self.start_time, self.ls_freq)

    def end_photon_pulse(self) -> None:
        if self.working and self.owner.timeline.now() < self.end_run_times[0]:
            outcomes = self.owner.get_bits(
                self.light_time, self.start_time, self.ls_freq, self.qsd_name)
            self._bob_pending_outcomes.append(outcomes)
            self.start_time = self.owner.timeline.now()
            self.set_measure_basis_list()

            if self.owner.timeline.now() + self.light_time * 1e12 - 1 < self.end_run_times[0]:
                process = Process(self, "end_photon_pulse", [])
                event = Event(self.start_time + int(round(self.light_time * 1e12) - 1), process)
                self.owner.timeline.schedule(event)

            message = PrepareMeasureMessage(
                PMMsgType.RECEIVED_QUBITS, self.another.name, type(self))
            self.owner.send_message(self.another.owner.name, message)

    # -- classical sifting (mirrors BB84 received_message) -------------------
    def received_message(self, src: str, msg: "Message") -> None:
        if not (self.working and self.owner.timeline.now() < self.end_run_times[0]):
            return

        if msg.msg_type is PMMsgType.BEGIN_PHOTON_PULSE:  # Bob: start receiving
            self.ls_freq = msg.frequency
            self.light_time = msg.light_time
            self.start_time = int(msg.start_time) + self.owner.qchannels[src].delay
            self.set_measure_basis_list()
            process = Process(self, "end_photon_pulse", [])
            event = Event(self.start_time + round(self.light_time * 1e12) - 1, process)
            self.owner.timeline.schedule(event)

        elif msg.msg_type is PMMsgType.RECEIVED_QUBITS:  # Alice: publish announcement
            bases, symbols = self._alice_pending_announce.popleft()
            announcements = [self.spec.announce(int(bases[i]), int(symbols[i]))
                             for i in range(len(bases))]
            self._alice_pending_match.append((bases, symbols))
            message = PrepareMeasureMessage(
                PMMsgType.ANNOUNCEMENT, self.another.name, type(self),
                announcements=announcements)
            self.owner.send_message(self.another.owner.name, message)

        elif msg.msg_type is PMMsgType.ANNOUNCEMENT:  # Bob: sift + reply indices
            announcements = msg.announcements
            bob_bases = self._bob_pending_basis.popleft()
            outcomes = self._bob_pending_outcomes.popleft()
            indices: List[int] = []
            for i, ann in enumerate(announcements):
                keybit = self.spec.sift_bob(ann, int(bob_bases[i]), int(outcomes[i]))
                if keybit is not None:
                    indices.append(i)
                    self.key_bits.append(int(keybit))
            message = PrepareMeasureMessage(
                PMMsgType.MATCHING_INDICES, self.another.name, type(self),
                indices=indices)
            self.owner.send_message(self.another.owner.name, message)

        elif msg.msg_type is PMMsgType.MATCHING_INDICES:  # Alice: build key + QBER
            indices = msg.indices
            bases, symbols = self._alice_pending_match.popleft()
            for i in indices:
                self.key_bits.append(int(self.spec.sift_alice(int(bases[i]), int(symbols[i]))))

            if len(self.key_bits) >= self.key_lengths[0]:
                throughput = self.key_lengths[0] * 1e12 / (
                    self.owner.timeline.now() - self.last_key_time)
                while len(self.key_bits) >= self.key_lengths[0] and self.keys_left_list[0] > 0:
                    log.logger.info(self.name + " generated a valid key")
                    self.set_key()
                    self._pop(info=self.key)
                    self.another.set_key()
                    self.another._pop(info=self.another.key)
                    if self.latency == 0:
                        self.latency = (self.owner.timeline.now() - self.last_key_time) * 1e-12
                    self.throughputs.append(throughput)

                    if self.error_estimation is None:
                        # LEGACY ORACLE PATH (unchanged, byte-identical).
                        key_diff = self.key ^ self.another.key
                        num_errors = 0
                        while key_diff:
                            key_diff &= key_diff - 1
                            num_errors += 1
                        self.error_rates.append(num_errors / self.key_lengths[0])
                    else:
                        self._estimate_error_rate()
                    self.keys_left_list[0] -= 1
                self.last_key_time = self.owner.timeline.now()

            if self.keys_left_list[0] < 1:
                self.working = False
                self.another.working = False

    def _estimate_error_rate(self) -> None:
        """E2: learn the QBER the way a real protocol can -- from a sacrifice.

        Called INSTEAD of the oracle XOR. The two ends hold index-aligned key
        material for the block just formed; Alice publicly announces a random
        subset, both compare those positions only, and those bits are burned.

        What is legitimately read here: both parties' bits at the SACRIFICED
        positions (a real public comparison). What is never read: either
        party's bits at the retained positions. The reported number therefore
        carries sampling noise, which is the honest cost of not having an
        oracle -- see ``quam/quantum/_selftest_finite_key.py`` [2].
        """
        cfg = self.error_estimation or {}
        frac = float(cfg.get("sacrifice_fraction", fk.DEFAULT_SACRIFICE_FRACTION))
        eps = float(cfg.get("epsilon", fk.DEFAULT_EPSILON))
        f_ec = float(cfg.get("f_ec", fk.DEFAULT_F_EC))
        seed = int(cfg.get("seed", 0))

        klen = self.key_lengths[0]
        a_bits = [(self.key >> (klen - 1 - i)) & 1 for i in range(klen)]
        b_bits = [(self.another.key >> (klen - 1 - i)) & 1 for i in range(klen)]

        # PUBLIC subset choice: seeded only from public round bookkeeping.
        rng = random.Random((seed, self._ee_round, klen).__hash__())
        self._ee_round += 1

        m = int(round(klen * frac))
        m = max(1, min(m, klen - 1)) if klen > 1 else 0
        sacrificed = fk.sample_indices(klen, m, rng)
        errors, q_obs = fk.observed_error_rate(a_bits, b_bits, sacrificed)
        n_ret = klen - m
        q_ub = fk.qber_upper_bound(errors, m, n_ret, epsilon=eps)
        ell, leak = fk.finite_key_length(n_ret, q_ub, q_obs, f_ec=f_ec,
                                         eps_cor=eps, eps_pa=eps)

        # The REPORTED QBER is now the estimate, not the oracle. Downstream
        # consumers (worker.step -> link_qber) see a real protocol observable.
        self.error_rates.append(q_obs)
        self.qber_estimates.append(q_obs)
        self.finite_key_results.append({
            "n_sifted": klen, "n_sacrificed": m, "n_retained": n_ret,
            "errors_observed": errors, "qber_observed": q_obs,
            "qber_upper": q_ub, "secret_bits": ell,
            "secret_fraction": (ell / klen) if klen else 0.0,
            "leak_ec": leak,
        })

    def set_key(self) -> None:
        key_bits = self.key_bits[0:self.key_lengths[0]]
        del self.key_bits[0:self.key_lengths[0]]
        self.key = int("".join(str(x) for x in key_bits), 2)
