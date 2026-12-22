"""QDS (Quantum Digital Signatures) — the ``Protocol`` wiring layer.

Wires the pure OTUH-QDS math (``quam.quantum.primitives.qds_math``) into
QuAM's real message flow:

* **Signer** = the message's ``src`` (e.g. ``mg0``, the coordinator issuing a
  ``CONTROL_SETPOINT``/``PRIORITY_ACTION``). **Bob** (primary verifier) = the
  message's ``dst``. **Charlie** (the mandatory 3rd verifier — NOT optional)
  = the signer's OTHER adjacent MGCC on the
  quantum-link chain ``mg{i}-mg{i+1}`` (the same link set
  ``AnalyticThreatProvider``/both quantum providers use — see
  :func:`charlie_for`).
* **Key material**: each real chain link ``mg{i}-mg{i+1}`` carries ONE
  pairwise QKD key (both endpoints hold identical bytes, as real QKD
  produces). A signer's "combined key" for a specific (Bob, Charlie) pair is
  the XOR of the signer's own two direct pairwise keys (with Bob and with
  Charlie); Bob's and Charlie's shares are simply their own copies of the
  respective pairwise keys — combining them reconstructs the signer's
  combined key exactly, satisfying the ``X_a = X_b XOR X_c`` relation
  structurally (see :meth:`QDSVerifier.setup_keys`). Consumption is tracked
  separately via EACH of the two pairwise links' own freshly-instantiated
  :class:`quam.quantum.analytic.QKDKeyPool` (
  ``QKDKeyPool`` is private per-quantum-provider state, NOT exposed on
  ``WorldState``, so this module owns its own pool instances rather than
  reaching into the quantum provider). Pools refill each tick from the
  published ``world.quantum.link_key_rate_bps[link]`` (already
  secret-fraction-adjusted) and drain
  ``qds_key_bits_required()`` (384) bits from EACH pool per signature.
* **Verification** lives in :class:`QDSVerifier`, a small stateful helper
  (mirrors the existing ``IntrusionDetector`` pattern: constructed by
  ``PolicyDefenseProvider.setup``, threaded into ``PolicyGate`` as an
  optional collaborator) rather than inside the ``Protocol`` subclass itself
  — ``PolicyGate.decide`` judges ONE message at a time and has no natural
  slot for a ``Protocol`` instance, so the verifier is the seam the gate
  actually calls, while :class:`QDSSignProtocol` is the ``on_tick``/
  ``on_message`` driven side that manages key-pool refill and produces
  signatures for outgoing commands. Both share one ``QDSKeyPools`` object so
  accounting stays consistent.

No ground-truth peeking: verification NEVER reads ``msg.is_attack`` /
``msg.attack_label`` — only the message's ``payload["qds_sig"]`` (the
transmitted ``{Sig, p_masked, Doc}`` bundle) and the verifier's own
(genuine, QKD-derived) key-share state.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
import random

from ...comms.messages import Message
from ...quantum.analytic import QKDKeyPool, QKDLinkParameters
from ...quantum.primitives.qds_math import (
    QDSKeyShare,
    QDSSignature,
    combine_shares,
    qds_key_bits_required,
    qds_sign,
    qds_verify,
)
from ..protocol import Protocol, register_protocol


# ---------------------------------------------------------------------------
# Topology helper: who is "Charlie" for a given signer?
# ---------------------------------------------------------------------------

def _mg_index(mg: str) -> Optional[int]:
    """Parse the integer index out of an ``mg{i}`` id, or ``None``."""
    s = str(mg)
    if s.startswith("mg") and s[2:].isdigit():
        return int(s[2:])
    return None


def chain_link(a: str, b: str) -> str:
    """Canonical link key for a pair (either order): ``mg{lo}-mg{hi}``.

    I2: pairs involving a non-microgrid node (the QKD witness ``qw``) are ordered
    microgrids-first, so ``chain_link("qw", "mg0") == "mg0-qw"``. Previously such a pair
    returned the arguments verbatim (not canonical); no chain scenario ever formed one,
    so every legacy key is unchanged. Same rule as ``quam.net.qtopology.link_key``.
    """
    from ...net.qtopology import link_key
    return link_key(a, b)


def charlie_for(signer_mg: str, bob_mg: str, n_microgrids: int,
                links: Optional[List[str]] = None) -> Optional[str]:
    """The mandatory 3rd-party verifier for a ``signer_mg -> bob_mg`` signature.

    I2: with ``links`` (the keyed QKD link set of a star / ring / mesh / witness
    architecture, ``quam.net.qtopology``), Charlie is the signer's lowest-ordered keyed
    neighbour other than Bob. Without it, the legacy chain rule below, unchanged (on a
    chain the two rules agree exactly; the I2 self-test checks every pair).

    Charlie = the signer's OTHER adjacent MGCC on the
    ``mg{i}-mg{i+1}`` quantum-link chain (reuses an EXISTING keyed link,
    needs no new topology). Chosen deterministically as
    ``mg{signer_index +/- 1}`` excluding Bob; if the signer has only one
    neighbour and that neighbour IS Bob (e.g. a 2-microgrid chain, or the
    signer is a chain endpoint with Bob as its only neighbour), there is no
    valid 3rd party and this returns ``None`` (the caller must then refuse
    to sign/verify — QDS's tripartite requirement is NOT optional:
    we do not silently degrade to a 2-party scheme).
    """
    if links is not None:
        from ...net.qtopology import charlie_for_links
        return charlie_for_links(signer_mg, bob_mg, links)
    si = _mg_index(signer_mg)
    if si is None:
        return None
    candidates: List[str] = []
    if si - 1 >= 0:
        candidates.append(f"mg{si - 1}")
    if si + 1 <= n_microgrids - 1:
        candidates.append(f"mg{si + 1}")
    for c in candidates:
        if c != bob_mg:
            return c
    return None


def bundle_material_bytes(bundle: Dict[str, Any]) -> int:
    """Binary signature material in an emitted bundle: Sig + p_masked (48 B at n = 128)."""
    return len(bytes.fromhex(str(bundle["sig"]))) + len(bytes.fromhex(str(bundle["p_masked"])))


def bundle_serialized_bytes(bundle: Dict[str, Any]) -> int:
    """Size of the bundle AS IMPLEMENTED: compact JSON of the hex fields, the endpoint
    names and the hex copy of the document. A measured serialization, not a protocol
    minimum; reported apart from the 48 B of signature material."""
    import json
    return len(json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode())


# ---------------------------------------------------------------------------
# Key-pool accounting — fresh instances owned by THIS module
# ---------------------------------------------------------------------------

@dataclass
class QDSKeyPools:
    """Per-(signer, verifier)-pair key pools, refilled from the published rate.

    One :class:`QKDKeyPool` per unordered ``mg{i}-mg{j}`` pair actually used
    by a QDS signature (signer<->Bob, signer<->Charlie). Capacity is large
    (never the bottleneck we're modeling — the interesting quantity is the
    REFILL rate tracking real QBER-driven key generation, not an arbitrary
    cap); refilled once per tick with ``link_key_rate_bps * dt_s`` bits
    (the published rate is already secret-fraction-adjusted per
    ``AnalyticQuantumLinkProvider.step`` — so we add bits
    directly via ``add_bits``, bypassing ``refill()``'s own secret_fraction
    parameter to avoid double-applying it).
    """

    # Generous capacity: large enough that pool exhaustion reflects genuine
    # rate starvation (e.g. under KeyExhaustionAttack-raised QBER), not an
    # arbitrary modeling cap unrelated to any real hardware/protocol limit.
    capacity_bits: float = 10_000_000.0

    _pools: Dict[str, QKDKeyPool] = field(default_factory=dict)

    def _pool_for(self, link: str) -> QKDKeyPool:
        pool = self._pools.get(link)
        if pool is None:
            pool = QKDKeyPool(
                capacity_bits=self.capacity_bits,
                base_refill_bits_per_s=0.0,  # unused: we add_bits() directly (see refill_from_rate)
                init_fill_ratio=0.0,          # cold start: no free key material before real QKD runs
                link_params=QKDLinkParameters(),
            )
            self._pools[link] = pool
        return pool

    def refill_from_rate(self, link: str, key_rate_bps: float, dt_s: float) -> None:
        """Add ``key_rate_bps * dt_s`` bits to ``link``'s pool (one tick's worth)."""
        pool = self._pool_for(link)
        pool.add_bits(max(0.0, float(key_rate_bps)) * max(0.0, float(dt_s)))

    def can_consume(self, link: str, bits: int) -> bool:
        return self._pool_for(link).can_consume(bits)

    def consume(self, link: str, bits: int) -> bool:
        return self._pool_for(link).consume(bits)

    def level_bits(self, link: str) -> float:
        return self._pool_for(link).level_bits


# ---------------------------------------------------------------------------
# Verifier — the seam PolicyGate actually calls (mirrors IntrusionDetector)
# ---------------------------------------------------------------------------

@dataclass
class QDSVerifier:
    """Stateful QDS verification helper, threaded into ``PolicyGate`` like
    ``IntrusionDetector`` (constructed once by ``PolicyDefenseProvider.setup``,
    consulted per-message during ``decide``).

    Owns the REAL key-share state for every MGCC acting as signer/Bob/Charlie
    (derived once, deterministically, from the scenario RNG — mirrors how a
    real deployment would provision each pairwise QKD link once and then draw
    down the pool per signature). ``verify(msg)`` reads ONLY
    ``msg.payload["qds_sig"]`` + ``msg.src``/``msg.dst`` + its own key-share
    state — never ``msg.is_attack``/``msg.attack_label`` (no ground-truth
    peeking).
    """

    n_microgrids: int
    n_bits: int = 128
    pools: QDSKeyPools = field(default_factory=QDSKeyPools)
    # I2: the keyed QKD link set (``quam.net.qtopology.resolve_qkd_links``). ``None`` =
    # the legacy chain ``mg{i}-mg{i+1}``, provisioned in the same order with the same RNG
    # draws, so every existing scenario is byte-identical.
    links: Optional[List[str]] = None

    # Canonical chain-link key -> (x, y) real pairwise QKD key bytes, ONE per
    # link (both endpoints share the identical bytes — see setup_keys()).
    _link_keys: Dict[str, Tuple[bytes, bytes]] = field(default_factory=dict)
    _rng: Optional[random.Random] = None

    stats: Dict[str, int] = field(default_factory=lambda: {
        "verify_attempts": 0,
        "verify_ok": 0,
        "verify_failed_no_charlie": 0,
        "verify_failed_insufficient_key": 0,
        "verify_failed_bad_signature": 0,
        "verify_failed_no_sig_present": 0,
        "signatures_issued": 0,
        "signatures_denied_no_charlie": 0,
        "signatures_denied_insufficient_key": 0,
    })

    def setup_keys(self, rng: random.Random) -> None:
        """Provision ONE real pairwise QKD key per chain link ``mg{i}-mg{i+1}``.

        Real QKD produces an IDENTICAL shared secret at both endpoints of a
        pairwise link (that is the whole point of key distribution) — so we
        draw one ``(x, y)`` pair per chain link and store it once, indexed by
        the canonical link key; both endpoints read the SAME bytes (this is
        physically honest: it is what BB84 actually produces, not a
        modeling shortcut).

        The XOR-share relation the protocol needs (
        ``X_a = X_b XOR X_c``) is then constructed ON THE FLY per signature
        from these direct pairwise keys, not pre-baked into a fixed
        per-signer share:

        * Alice's (the signer's) combined key for a specific (Bob, Charlie)
          pair = her direct pairwise key with Bob XOR her direct pairwise
          key with Charlie.
        * Bob's share = his own copy of the Alice-Bob pairwise key.
        * Charlie's share = his own copy of the Alice-Charlie pairwise key.
        * Combining ``Bob's share XOR Charlie's share`` therefore reconstructs
          exactly Alice's combined key — the required relation holds
          structurally, for ANY (Bob, Charlie) pair chosen from the signer's
          real pairwise links, matching how each independent QKD link
          "just works" in the real protocol (*"Two
          point-to-point quantum key distribution links are built between
          Alice and Bob and Alice and Charlie"*).

        Deterministic given ``rng`` (two same-seed runs get bit-identical
        key material).
        """
        self._rng = rng
        self._link_keys = {}
        n_bytes = self.n_bits // 8
        for link in self._keyed_links():
            x = bytes(rng.getrandbits(8) for _ in range(n_bytes))
            y = bytes(rng.getrandbits(8) for _ in range(2 * n_bytes))
            self._link_keys[link] = (x, y)

    def _keyed_links(self) -> List[str]:
        """The links carrying QKD key: ``links`` if given, else the legacy chain."""
        if self.links is not None:
            return [chain_link(*lk.split("-", 1)) for lk in self.links]
        return [chain_link(f"mg{i}", f"mg{i + 1}") for i in range(self.n_microgrids - 1)]

    def _pairwise_key(self, a: str, b: str) -> Optional[Tuple[bytes, bytes]]:
        """The real, shared pairwise QKD key on the chain link between ``a`` and ``b``.

        Returns ``None`` if ``a``/``b`` are not chain-adjacent (no real QKD
        link exists between them — we never invent key material on a link
        that doesn't carry it).
        """
        if self.links is not None:
            return self._link_keys.get(chain_link(a, b))
        if abs((_mg_index(a) or 0) - (_mg_index(b) or 0)) != 1:
            return None
        return self._link_keys.get(chain_link(a, b))

    def refill(self, link_key_rate_bps: Dict[str, float], dt_s: float) -> None:
        """Advance every tracked pairwise pool by one tick's worth of key material."""
        for link in self._keyed_links():
            rate = float(link_key_rate_bps.get(link, 0.0))
            self.pools.refill_from_rate(link, rate, dt_s)

    def sign(self, src: str, dst: str, doc: bytes) -> Optional[Dict[str, Any]]:
        """Attempt to produce a QDS signature bundle for ``src -> dst`` over ``doc``.

        Returns a JSON-safe payload dict (hex-encoded bundle fields) ready to
        attach as ``msg.payload["qds_sig"]``, or ``None`` if signing is not
        possible (no valid Charlie for this signer, or insufficient key
        material on either pairwise pool — draws bits from BOTH pools only
        on success, never partially).
        """
        charlie = charlie_for(src, dst, self.n_microgrids, self.links)
        if charlie is None:
            self.stats["signatures_denied_no_charlie"] += 1
            return None

        link_bob = chain_link(src, dst)
        link_charlie = chain_link(src, charlie)
        need = qds_key_bits_required(self.n_bits)
        if not (self.pools.can_consume(link_bob, need) and self.pools.can_consume(link_charlie, need)):
            self.stats["signatures_denied_insufficient_key"] += 1
            return None

        key_with_bob = self._pairwise_key(src, dst)
        key_with_charlie = self._pairwise_key(src, charlie)
        if key_with_bob is None or key_with_charlie is None:
            self.stats["signatures_denied_no_charlie"] += 1
            return None

        # Alice's combined key = XOR of her two real pairwise keys (§A.1 relation).
        x_a = combine_shares(key_with_bob[0], key_with_charlie[0])
        y_a = combine_shares(key_with_bob[1], key_with_charlie[1])
        alice_key = QDSKeyShare(x=x_a, y=y_a)

        # Consume both pools atomically (already confirmed can_consume above).
        self.pools.consume(link_bob, need)
        self.pools.consume(link_charlie, need)

        sign_rng = random.Random(self._rng.getrandbits(32)) if self._rng is not None else random.Random(0)
        sig = qds_sign(doc, alice_key, sign_rng, n_bits=self.n_bits)
        self.stats["signatures_issued"] += 1
        return {
            "sig": sig.sig.hex(),
            "p_masked": sig.p_masked.hex(),
            "doc": sig.doc.hex(),
            "n_bits": sig.n_bits,
            "signer": src,
            "bob": dst,
            "charlie": charlie,
        }

    def verify(self, msg: Message, doc: bytes) -> bool:
        """Bob's (the message recipient's) verification of an attached QDS signature.

        Reads ONLY ``msg.payload["qds_sig"]`` + ``msg.src``/``msg.dst`` + this
        verifier's own key-share state. Never reads ``msg.is_attack`` /
        ``msg.attack_label`` (no ground-truth peeking — this is the exact
        property that matters most here).
        """
        self.stats["verify_attempts"] += 1
        bundle = (msg.payload or {}).get("qds_sig")
        if not isinstance(bundle, dict):
            self.stats["verify_failed_no_sig_present"] += 1
            return False

        src, dst = str(msg.src), str(msg.dst)
        charlie = bundle.get("charlie")
        if not charlie or charlie != charlie_for(src, dst, self.n_microgrids, self.links):
            self.stats["verify_failed_no_charlie"] += 1
            return False
        charlie = str(charlie)

        # Bob's own share = his copy of the (real) Alice-Bob pairwise key.
        bob_key = self._pairwise_key(dst, src)
        # Charlie's share = his copy of the (real) Alice-Charlie pairwise key
        # (Bob "requests" it over an authenticated classical channel per the
        # protocol — modeled here as this verifier already holding both
        # parties' key state, since it represents the whole trusted-party
        # key-material store, not a single node's local memory).
        charlie_key = self._pairwise_key(charlie, src)
        if bob_key is None or charlie_key is None:
            self.stats["verify_failed_insufficient_key"] += 1
            return False

        try:
            kx = combine_shares(bob_key[0], charlie_key[0])
            ky = combine_shares(bob_key[1], charlie_key[1])
            # Security parameters belong to the verifier, never the sender.
            if type(bundle.get("n_bits")) is not int or bundle["n_bits"] != self.n_bits:
                raise ValueError("signature width mismatch")
            n_bits = self.n_bits
            widths = {"sig": (2 * n_bits + 7) // 8,
                      "p_masked": (n_bits + 7) // 8, "doc": len(doc)}
            for field, size in widths.items():
                value = bundle[field]
                if not isinstance(value, str) or len(value) != 2 * size:
                    raise ValueError("noncanonical field length")
                if len(bytes.fromhex(value)) != size:
                    raise ValueError("noncanonical hex encoding")
            signature = QDSSignature(
                sig=bytes.fromhex(str(bundle["sig"])),
                p_masked=bytes.fromhex(str(bundle["p_masked"])),
                doc=bytes.fromhex(str(bundle["doc"])),
                n_bits=n_bits,
            )
        except (KeyError, ValueError, TypeError):
            self.stats["verify_failed_bad_signature"] += 1
            return False

        # Reject unused high bits for widths that are not byte aligned.
        if (int.from_bytes(signature.sig, "big") >= 1 << (2 * self.n_bits)
                or int.from_bytes(signature.p_masked, "big") >= 1 << self.n_bits):
            self.stats["verify_failed_bad_signature"] += 1
            return False
        ok = qds_verify(signature, doc, kx, ky, n_bits=self.n_bits)
        if ok:
            self.stats["verify_ok"] += 1
        else:
            self.stats["verify_failed_bad_signature"] += 1
        return ok


# ---------------------------------------------------------------------------
# Protocol subclass — the on_tick-driven refill side
# ---------------------------------------------------------------------------

def canonical_doc_bytes(msg: Message) -> bytes:
    """The exact bytes QDS signs/verifies for a control message.

    Delegates to ``quam.defenses.gates._qds_canonical_doc`` so the SIGNING
    side (here) and the VERIFYING side (``PolicyGate.decide``, QDS branch)
    can never drift apart into two independently-maintained copies of the
    same binding logic — a real risk this module flagged during development
    (an early version had one), fixed by making this the
    single source of truth's *caller*, not a second copy. Binds ``src``,
    ``dst``, ``msg_type``, and the actionable payload fields a tamper would
    change (shed fraction / action / duration) — mirroring what
    ``SignatureTracker._compute_signature`` already hashes for replay
    detection, but here the binding is CRYPTOGRAPHIC (Toeplitz-hashed +
    OTP-signed), not just an MD5 fingerprint used for repeat-counting. Any
    change to any of these fields changes the signed document, which — per
    the bit-flip-sensitivity property proven in ``_selftest_qds_math.py`` —
    breaks verification.
    """
    from ...defenses.gates import _qds_canonical_doc
    return _qds_canonical_doc(msg)


@register_protocol("qds_sign")
class QDSSignProtocol(Protocol):
    """Periodic driver: refills every tracked pairwise key pool from the real,
    per-tick ``world.quantum.link_key_rate_bps``.

    Signing itself happens synchronously wherever a command is emitted (see
    ``QDSVerifier.sign``, called by the scenario wiring in
    ``quam/scenarios/runner.py`` when ``command_signing="qds"``) rather than
    via this protocol's ``on_message`` — QDS signs OUTGOING commands at
    emission time, it does not react to delivered messages. This class's
    only job is the ``on_tick`` key-pool refill, kept as a real ``Protocol``
    subclass (per the plan's architecture) so it is driven the same way
    every other periodic protocol is, and so its refill cadence is provably
    tied to the real simulation clock, not an ad hoc timer.
    """

    name = "qds_sign"

    def __init__(self, verifier: QDSVerifier, name: Optional[str] = None) -> None:
        super().__init__(name=name)
        self.verifier = verifier
        self._last_t_s: Optional[float] = None

    def on_tick(self, t_s: float, net: Any, world: Any) -> List[Message]:
        dt_s = float(world.clock.step_s) if self._last_t_s is None else (float(t_s) - self._last_t_s)
        if dt_s <= 0:
            dt_s = float(getattr(world.clock, "step_s", 1.0))
        rate_map = dict(getattr(world.quantum, "link_key_rate_bps", {}) or {})
        self.verifier.refill(rate_map, dt_s)
        self._last_t_s = float(t_s)
        return []

    def reset(self) -> None:
        super().reset()
        self._last_t_s = None


__all__ = [
    "chain_link",
    "charlie_for",
    "QDSKeyPools",
    "QDSVerifier",
    "canonical_doc_bytes",
    "QDSSignProtocol",
]
