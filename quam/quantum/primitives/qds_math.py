"""Pure math for One-Time-Universal-Hashing Quantum Digital Signatures (OTUH-QDS).

Implements exactly the pinned protocol
(cited to NSR 2023 nwac228 +
arXiv 2301.01132, both fetched full-text):

* **Three parties**: Alice (signer), Bob and Charlie (verifiers). Alice holds
  key material ``(X_a, Y_a)``; Bob and Charlie each hold one XOR-share
  (``X_b``/``Y_b`` and ``X_c``/``Y_c``) satisfying ``X_a = X_b ^ X_c`` and
  ``Y_a = Y_b ^ Y_c`` — this asymmetry (Alice holds the combined key directly;
  Bob/Charlie must combine their two shares to reconstruct it) is what makes
  the scheme non-repudiable, not merely unforgeable.
* **LFSR-based Toeplitz universal hashing**: an irreducible-polynomial-derived
  Toeplitz matrix ``H`` hashes the document to an ``n``-bit digest,
  concatenated with the polynomial encoding, then one-time-pad-masked with a
  ``2n``-bit key.
* **384-bit signature** (``n = 128``): 128-bit hash + 128-bit polynomial
  encoding + 128-bit one-time-pad share = 384 bits total, matching the cited
  NSR figure (*"we just need to use a 384-bit key to sign documents of
  lengths up to 2^64 with a security bound of 10^-19"*) — this is a CITED
  constant, not a free parameter; :func:`qds_key_bits_required` returns it
  and callers should not retune ``n`` without re-deriving the citation.

This module is deliberately pure: no ``WorldState``, no ``Protocol``, no I/O.
Bit-level operations use Python ``int`` as an arbitrary-precision bit vector
(bit ``i`` = the coefficient of ``x^i``), which is the natural representation
for GF(2) polynomial/Toeplitz arithmetic and keeps the module dependency-free.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional
import random


# ---------------------------------------------------------------------------
# Cited constants (NSR 2023 nwac228 / arXiv 2301.01132 — see module docstring)
# ---------------------------------------------------------------------------

# Hash/polynomial half-width in bits. NSR's own worked example uses n=128
# (-> 384-bit total signature, security bound 1e-19 for documents up to 2^64
# bits). This is a CITED choice, not tuned to any QuAM-internal metric.
QDS_N_BITS: int = 128

# Total per-signature key consumption in bits: n (hash) + n (polynomial) +
# 2n (one-time pad) = 4n... but the cited NSR figure is 384 = 3n for n=128
# (128 hash + 128 polynomial + 128 OTP-of-the-*combined*-digest). We follow
# the cited accounting exactly: Dig (n bits) || p_a (n bits) = a 2n-bit
# digest block, one-time-padded by the 2n-bit key Y_a -> the transmitted
# {Sig, p XOR X_a} carries n (masked polynomial) + 2n (masked digest) = 3n
# bits of key-derived material = 384 bits for n=128. See qds_sign/qds_verify.
QDS_SIGNATURE_KEY_BITS: int = 3 * QDS_N_BITS  # = 384 for n=128


def qds_key_bits_required(n_bits: int = QDS_N_BITS) -> int:
    """Total key bits ONE party's signature operation consumes (cited: 384 for n=128).

    A full QDS signing operation draws this many
    bits from EACH of the two pairwise QKD pools (signer<->Bob,
    signer<->Charlie) — an explicit, flagged conservative modeling choice
    made because the fetched sources do not give a precise per-link split.
    """
    return 3 * int(n_bits)


#: A signature draws from TWO pairwise pools, signer<->Bob and signer<->Charlie (above).
QDS_POOLS_PER_SIGNATURE: int = 2


def qds_signature_material_bytes(n_bits: int = QDS_N_BITS) -> int:
    """Binary signature material one bundle carries: Sig (2n bits) + p XOR X_a (n bits).

    48 B at n = 128. This is the cryptographic payload only. The implemented bundle's
    serialization (hex, JSON field names, endpoint names and a copy of the document) is
    larger and is measured separately (``quam.proto.quantum.qds.bundle_serialized_bytes``).
    """
    return (3 * int(n_bits)) // 8


def qds_aggregate_key_bits(n_bits: int = QDS_N_BITS) -> int:
    """Key bits one signature consumes across both pools: 2 x 3n = 768 at n = 128."""
    return QDS_POOLS_PER_SIGNATURE * qds_key_bits_required(n_bits)


# ---------------------------------------------------------------------------
# GF(2) polynomial helpers
# ---------------------------------------------------------------------------

def _deg(poly: int) -> int:
    """Degree of a GF(2) polynomial represented as a bit-packed int (bit i = x^i)."""
    return poly.bit_length() - 1 if poly else -1


def _gf2_mulmod(a: int, b: int, modulus: int) -> int:
    """Multiply two GF(2) polynomials mod ``modulus`` (a degree-``d`` irreducible)."""
    d = _deg(modulus)
    result = 0
    while b:
        if b & 1:
            result ^= a
        b >>= 1
        a <<= 1
        if _deg(a) >= d:
            a ^= modulus
    return result


def _gf2_mod(a: int, modulus: int) -> int:
    """``a mod modulus`` over GF(2) (polynomial long division remainder)."""
    dm = _deg(modulus)
    da = _deg(a)
    while da >= dm and a:
        a ^= modulus << (da - dm)
        da = _deg(a)
    return a


def _gf2_pow_mod(base: int, exp: int, modulus: int) -> int:
    """``base ** exp mod modulus`` over GF(2), square-and-multiply.

    ``exp`` is used as a Python int (may be astronomically large, e.g.
    ``2**64``), but square-and-multiply is O(exp.bit_length()) squarings —
    NOT O(exp) — so this stays fast regardless of how large ``exp`` is.
    """
    result = 1
    base = _gf2_mod(base, modulus)
    while exp > 0:
        if exp & 1:
            result = _gf2_mulmod(result, base, modulus)
        base = _gf2_mulmod(base, base, modulus)
        exp >>= 1
    return result


def _gf2_gcd(a: int, b: int) -> int:
    """``gcd(a, b)`` over GF(2)[x] via the Euclidean algorithm."""
    while b:
        a, b = b, _gf2_mod(a, b)
    return a


def _prime_factors(n: int) -> list:
    """Distinct prime factors of the small integer ``n`` (trial division).

    ``n`` here is a polynomial DEGREE (<= a few hundred for any realistic
    QDS key size), not a candidate polynomial itself, so trial division up
    to ``sqrt(n)`` is cheap and appropriate — this is NOT the same class of
    cost as testing polynomial irreducibility (see ``_is_irreducible``).
    """
    factors = []
    d, remaining = 2, n
    while d * d <= remaining:
        if remaining % d == 0:
            factors.append(d)
            while remaining % d == 0:
                remaining //= d
        d += 1
    if remaining > 1:
        factors.append(remaining)
    return factors


def _is_irreducible(poly: int, degree: int) -> bool:
    """Rabin's irreducibility test over GF(2) (Rabin, 1980) — polynomial-time.

    A degree-``d`` polynomial ``f`` is irreducible over GF(2) iff:
      1. ``x**(2**d) == x  (mod f)``, AND
      2. ``gcd(x**(2**(d // p)) - x, f) == 1`` for every prime ``p`` dividing ``d``.

    **Replaces an earlier trial-division implementation that was O(2**(d/2))
    candidate-divisor checks — correct, but only fast up to roughly
    degree<=32** (empirically confirmed fast at the module's own n=16/32 test
    sizes). At degree=64 (this project's own QDS determinism self-test used
    ``n_bits=64``) that is over 2**32 divisor checks *per random candidate*,
    which does not hang in the literal infinite-loop sense — it terminates —
    but not within any practical wall-clock budget (reproduced: >10 CPU-hours,
    still not done). Degree=128 (the production QDS size) was never exposed
    to this because it uses the hardcoded ``_KNOWN_IRREDUCIBLE`` polynomial,
    bypassing the search entirely — degree=64 fell into the untested gap
    between "small enough for trial division" and "hardcoded." Rabin's test
    is O(d) modular exponentiations, each O(d) multiplications, each O(d) bit
    operations — O(d**3) total, i.e. instant at d=64 (confirmed empirically
    after this fix, see ``_selftest_qds_math.py``).
    """
    if _deg(poly) != degree:
        return False
    x = 2  # the GF(2) polynomial "x" (bit 1 set -> degree 1)
    if _gf2_pow_mod(x, 1 << degree, poly) != x:
        return False
    for p in _prime_factors(degree):
        term = _gf2_pow_mod(x, 1 << (degree // p), poly) ^ x
        if _gf2_gcd(term, poly) != 1:
            return False
    return True


# Known irreducible GF(2) polynomials at cryptographically-relevant degrees,
# used as the default/fast path (avoids a slow brute-force search at n=128).
# x^128 + x^7 + x^2 + x + 1 is the standard AES/GCM field polynomial
# (NIST SP 800-38D), a well-known irreducible degree-128 GF(2) polynomial —
# reused here (not re-derived) purely as a fixed, citable degree-128
# irreducible polynomial; QDS does not need AES/GCM's specific field, only
# *an* irreducible polynomial of the right degree.
_KNOWN_IRREDUCIBLE = {
    128: (1 << 128) | (1 << 7) | (1 << 2) | (1 << 1) | 1,
}


def irreducible_polynomial(degree: int, rng: random.Random) -> int:
    """Return a degree-``degree`` irreducible GF(2) polynomial as a bit-packed int.

    Uses a fixed, cited degree-128 polynomial (§ module docstring) when
    ``degree == 128`` (the production QDS size); for other degrees (unit
    tests use small n for speed) searches randomly with a trial-division
    irreducibility check, reseeded from ``rng`` for determinism.
    """
    if degree in _KNOWN_IRREDUCIBLE:
        return _KNOWN_IRREDUCIBLE[degree]
    if degree < 1:
        raise ValueError(f"degree must be >= 1, got {degree}")
    # Small-degree random search (test-only path): odd low bit + odd high bit
    # (x^0 and x^degree terms set) is necessary for irreducibility.
    attempts = 0
    while True:
        attempts += 1
        if attempts > 100_000:
            raise RuntimeError(f"failed to find an irreducible degree-{degree} polynomial")
        mid_bits = rng.getrandbits(max(0, degree - 1))
        candidate = (1 << degree) | (mid_bits << 1) | 1
        if _is_irreducible(candidate, degree):
            return candidate


# ---------------------------------------------------------------------------
# Bit-vector <-> bytes helpers
# ---------------------------------------------------------------------------

def _bytes_to_int(b: bytes) -> int:
    return int.from_bytes(b, "big")


def _int_to_bytes(x: int, n_bits: int) -> bytes:
    n_bytes = (n_bits + 7) // 8
    return int(x).to_bytes(n_bytes, "big")


def _doc_to_bits(doc: bytes) -> int:
    return _bytes_to_int(doc)


# ---------------------------------------------------------------------------
# LFSR-based Toeplitz universal hash (arXiv 2301.01132 §III.2.1)
# ---------------------------------------------------------------------------

def toeplitz_hash(doc: bytes, key_x: bytes, poly: int, n_bits: int = QDS_N_BITS) -> bytes:
    """LFSR-based Toeplitz-matrix universal hash of ``doc`` to an ``n_bits`` digest.

    Construction (cited to arXiv 2301.01132 §III.2.1): the
    Toeplitz matrix ``H`` is generated from the irreducible polynomial
    ``poly`` (defines the LFSR feedback / the GF(2^n) field) and the key
    ``key_x`` (the LFSR's initial state / the matrix's defining vector). The
    hash is the GF(2) matrix-vector product ``H @ Doc``, computed here via
    the equivalent (and standard) LFSR-Toeplitz shortcut: treat ``key_x`` as
    a field element ``k``, the document as a sequence of ``n_bits``-wide
    blocks ``m_1, m_2, ..., m_L`` (each interpreted as a GF(2^n) element via
    ``poly``), and compute the Horner-style evaluation
    ``Dig = m_1*k^L + m_2*k^(L-1) + ... + m_L*k`` in GF(2^n) mod ``poly`` —
    this is the standard LFSR-Toeplitz-hash construction (a Toeplitz-matrix
    product is exactly a polynomial evaluation of the message blocks at the
    key point ``k`` in GF(2^n); Krawczyk 1994, "LFSR-based Hashing and
    Authentication", CRYPTO'94 — the canonical reference for this equivalence,
    reused here as the standard efficient realization of the Toeplitz
    construction the QDS papers cite, not a QuAM-invented shortcut).

    Returns an ``n_bits``-wide digest as bytes.
    """
    k = _bytes_to_int(key_x) % (1 << n_bits)
    if k == 0:
        k = 1  # a zero key degenerates the hash to always-0; guard (should not
                # occur with real QKD-derived key material, kept defensive).

    doc_int = _doc_to_bits(doc) if doc else 0
    doc_bit_len = max(1, doc_int.bit_length() if doc else 1)
    n_blocks = max(1, (doc_bit_len + n_bits - 1) // n_bits)

    digest = 0
    kpow = k  # k^1
    mask = (1 << n_bits) - 1
    for i in range(n_blocks):
        block = (doc_int >> (i * n_bits)) & mask
        term = _gf2_mulmod(block, kpow, poly)
        digest ^= term
        kpow = _gf2_mulmod(kpow, k, poly)

    return _int_to_bytes(digest, n_bits)


# ---------------------------------------------------------------------------
# OTUH-QDS sign / verify (arXiv 2301.01132 §III.2.1)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class QDSKeyShare:
    """One party's key-share pair ``(X, Y)`` — n-bit and 2n-bit strings.

    Alice holds ``(X_a, Y_a)`` directly (the combined key). Bob holds
    ``(X_b, Y_b)``; Charlie holds ``(X_c, Y_c)``; the secret-sharing relation
    ``X_a = X_b ^ X_c`` and ``Y_a = Y_b ^ Y_c`` must hold across the three
    shares for verification to succeed (enforced by the caller wiring real
    QKD-derived bits, not by this dataclass).
    """

    x: bytes  # n_bits
    y: bytes  # 2*n_bits


@dataclass(frozen=True)
class QDSSignature:
    """The transmitted signature bundle ``{Sig, p XOR X_a, Doc}`` (step 6)."""

    sig: bytes          # 2n-bit one-time-pad-masked digest (Dig || p_a) XOR Y_a
    p_masked: bytes      # n-bit masked polynomial encoding: p XOR X_a
    doc: bytes           # the signed document (sent alongside, not secret)
    n_bits: int = QDS_N_BITS


def qds_sign(
    doc: bytes,
    key_a: QDSKeyShare,
    rng: random.Random,
    n_bits: int = QDS_N_BITS,
) -> QDSSignature:
    """Alice's signing algorithm (steps 1-6).

    1. Generate an irreducible polynomial ``p(x)`` of degree ``n_bits``
       (quantum randomness in the paper; ``rng`` here — the caller may pass
       an RNG seeded from real QRNG/QKD material if available, or the
       scenario's deterministic RNG for reproducibility).
    2-3. Toeplitz-hash the document: ``Dig = H(key_x_a, p) @ Doc``.
    4. Form the digest block ``Dig || p`` (2n bits).
    5. One-time-pad mask with ``Y_a``: ``Sig = (Dig || p) XOR Y_a``.
    6. Mask the polynomial encoding with ``X_a``: ``p_masked = p XOR X_a``.

    Returns the transmitted ``{Sig, p_masked, Doc}`` bundle.
    """
    poly = irreducible_polynomial(n_bits, rng)
    digest = toeplitz_hash(doc, key_a.x, poly, n_bits)

    poly_bits = poly & ((1 << n_bits) - 1)  # drop the implicit leading x^n_bits term
    digest_block = (_bytes_to_int(digest) << n_bits) | poly_bits  # Dig || p, 2n bits

    y_a_int = _bytes_to_int(key_a.y) % (1 << (2 * n_bits))
    sig_int = digest_block ^ y_a_int

    x_a_int = _bytes_to_int(key_a.x) % (1 << n_bits)
    p_masked_int = poly_bits ^ x_a_int

    return QDSSignature(
        sig=_int_to_bytes(sig_int, 2 * n_bits),
        p_masked=_int_to_bytes(p_masked_int, n_bits),
        doc=bytes(doc),
        n_bits=n_bits,
    )


def qds_verify(
    signature: QDSSignature,
    doc: bytes,
    key_share_x: bytes,
    key_share_y: bytes,
    n_bits: Optional[int] = None,
) -> bool:
    """A verifier's (Bob's or Charlie's) independent check (
    the SAME function serves both verifiers, since the construction is
    symmetric).

    ``key_share_x``/``key_share_y`` MUST already be the party's COMBINED key
    (``K_X = X_b XOR X_c``, ``K_Y = Y_b XOR Y_c`` — i.e. the caller has
    already combined its own share with the other verifier's forwarded
    share; this function does not do the XOR-combination itself, so it can
    be reused identically by Bob and Charlie regardless of which one is
    doing the combining).

    Also independently re-checks that ``doc`` matches the document embedded
    in the signature bundle (``signature.doc``) — a mismatched ``doc``
    argument is itself a verification failure, which is what gives QDS its
    content-integrity property (any bit-flip in the signed payload changes
    either the recomputed hash or fails this equality, breaking
    verification either way).
    """
    n = int(n_bits) if n_bits is not None else signature.n_bits
    if bytes(doc) != bytes(signature.doc):
        return False

    kx_int = _bytes_to_int(key_share_x) % (1 << n)
    ky_int = _bytes_to_int(key_share_y) % (1 << (2 * n))

    p_masked_int = _bytes_to_int(signature.p_masked) % (1 << n)
    poly_bits = p_masked_int ^ kx_int
    poly = poly_bits | (1 << n)  # restore the implicit leading x^n_bits term

    sig_int = _bytes_to_int(signature.sig) % (1 << (2 * n))
    expected_digest_block = sig_int ^ ky_int
    expected_poly_bits = expected_digest_block & ((1 << n) - 1)
    expected_digest = _int_to_bytes(expected_digest_block >> n, n)

    if expected_poly_bits != poly_bits:
        return False

    actual_digest = toeplitz_hash(doc, key_share_x, poly, n)
    return actual_digest == expected_digest


def combine_shares(share_b: bytes, share_c: bytes) -> bytes:
    """XOR-combine two verifier shares into the reconstructed key material.

    Used by a verifier to compute ``K_X = X_b XOR X_c`` / ``K_Y = Y_b XOR
    Y_c`` from its own share plus the other verifier's forwarded share
    (verification step 2). Requires equal-length inputs.
    """
    if len(share_b) != len(share_c):
        raise ValueError(
            f"share length mismatch: {len(share_b)} vs {len(share_c)} bytes"
        )
    b_int = _bytes_to_int(share_b)
    c_int = _bytes_to_int(share_c)
    return _int_to_bytes(b_int ^ c_int, len(share_b) * 8)


def derive_key_shares(
    x_a: bytes, y_a: bytes, rng: random.Random, n_bits: int = QDS_N_BITS
) -> tuple[QDSKeyShare, QDSKeyShare, QDSKeyShare]:
    """Build a consistent ``(alice, bob, charlie)`` triple of :class:`QDSKeyShare`.

    Alice's key is given directly (``x_a``, ``y_a`` — her real combined QKD
    key material). Bob's share ``X_b``/``Y_b`` is drawn uniformly at random;
    Charlie's share is then FORCED to ``X_c = X_a XOR X_b`` / ``Y_c = Y_a XOR
    Y_b`` so the required relation ``X_a = X_b XOR X_c`` holds exactly. This
    is a test/simulation convenience — in the real protocol each pairwise
    QKD link independently produces its own key and the XOR relation is a
    property the key-generation protocol establishes structurally (
    *"Two point-to-point quantum key distribution links are built
    between Alice and Bob and Alice and Charlie"*); this helper reproduces
    that CONSTRAINT for callers (like the Protocol wiring) that draw
    independent pairwise keys and must derive Alice's combined key
    accordingly — see ``qss.py`` sibling module docstring for the analogous
    note on Shamir shares.
    """
    n_bytes = (n_bits + 7) // 8
    x_b = bytes(rng.getrandbits(8) for _ in range(n_bytes))
    y_b = bytes(rng.getrandbits(8) for _ in range(2 * n_bytes))
    x_c = combine_shares(x_a[:n_bytes], x_b)
    y_c = combine_shares(y_a[: 2 * n_bytes], y_b)
    alice = QDSKeyShare(x=x_a[:n_bytes], y=y_a[: 2 * n_bytes])
    bob = QDSKeyShare(x=x_b, y=y_b)
    charlie = QDSKeyShare(x=x_c, y=y_c)
    return alice, bob, charlie


__all__ = [
    "QDS_N_BITS",
    "QDS_SIGNATURE_KEY_BITS",
    "qds_key_bits_required",
    "irreducible_polynomial",
    "toeplitz_hash",
    "QDSKeyShare",
    "QDSSignature",
    "qds_sign",
    "qds_verify",
    "combine_shares",
    "derive_key_shares",
]
