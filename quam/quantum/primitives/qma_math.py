"""Pure math for QMA — QKD-authenticated measurement integrity.

A **2-party Wegman–Carter information-theoretically-secure MAC** over the WLS
state-estimator's measurement vector, keyed by real QKD bits. It is the
**measurement-integrity analogue of QDS** (which authenticates commands): a
sensor tags its telemetry with a MAC; the operator verifies before feeding the
estimator, so a false-data-injection (FDI) bias fails the MAC and is rejected
**before the estimator is fooled** — rather than trying to out-detect a stealthy
``a ∈ range(H)`` injection with the χ² residual test (which T1 shows is blind).

Construction (Wegman & Carter, "New hash functions and their use in
authentication and set equality," J. Comput. Syst. Sci. 22, 265–279, 1981):

    tag(m) = H_k(m)  XOR  otp

* ``H_k`` is an ε-almost-strongly-universal₂ hash — here the **reused**
  LFSR-based Toeplitz universal hash from :mod:`quam.quantum.primitives.qds_math`
  (``toeplitz_hash``, Krawczyk "LFSR-based Hashing and Authentication", CRYPTO'94),
  keyed by the reusable secret ``key_x`` (the LFSR initial state / Toeplitz
  defining vector) plus the field polynomial ``poly``. This is exactly the
  established GF(2) machinery QDS's signature is built on — QMA reuses
  the CORE, not the 3-party ``qds_sign``/``qds_verify`` wrapper (measurement
  integrity is 2-party data-origin authentication, not a non-repudiable signature).
* ``otp`` is a **fresh one-time pad per message** (``n`` bits). The reusable hash
  key ``(key_x, poly)`` is provisioned once per (sensor, operator) link (WC-1981
  "multiple authentication" — the hash key is reusable across messages); only the
  small OTP is per-message, which is what makes the key budget cheap.

**Security:** unconditional (information-theoretic) — substitution/impersonation
forgery probability ≤ ε ≈ 2⁻ⁿ, independent of the adversary's compute. Any
bit-flip in the measurement vector (the FDI bias ``a ≠ 0``) changes ``H_k(z)`` →
tag mismatch → reject, *independent of statistical stealth*. This is why QMA
closes what χ² cannot: χ² tests statistical consistency (blind to
``a ∈ range(H)``); the MAC tests cryptographic integrity (blind to nothing an
unkeyed attacker can do).

--------------------------------------------------------------------------------
HONEST SCOPE / project-own flags (these
mirror the ``kak_math.QBER_eff`` / ``qcka_math`` / Q-BA-FDI-mapping discipline):

* **The WC-MAC-over-WLS-measurements-vs-FDI security argument is THIS PROJECT'S
  OWN reasoning**, adapting the general Wegman–Carter ITS-MAC (WC-1981) and the
  QKD-authenticated-SCADA field precedent (Alshowkan, Evans, Starke, Earl,
  Peters, "Authentication of smart grid communications using quantum key
  distribution," Sci. Rep. 12, article **12731** (2022), DOI
  10.1038/s41598-022-16090-w, arXiv:2110.03516) to this codebase's WLS-estimator
  FDI threat surface. It is **NOT** a CPS-specific result from the cited
  literature: Alshowkan 2022 demonstrates QKD-keyed authentication of grid SCADA
  M2M comms on deployed utility fiber — it does **not** address a Wegman–Carter
  MAC specifically nor any false-data-injection / measurement-integrity argument
  (full text paywalled; the arXiv abstract confirms only "the first use of QKD
  keys in the authentication of smart grid communications"). Cite WC-1981 for the
  MAC *mechanism* and Alshowkan 2022 only as *field precedent*.
* **The numeric forgery bound + the 128-bit-OTP-per-measurement budget + the
  fixed-point serialization of ``z`` are project-own modeling choices.** The
  forgery constant *inherits* ``qds_math``'s cited figure for the same n=128
  LFSR-Toeplitz core (NSR 2023 nwac228: "a 384-bit key … security bound of
  10⁻¹⁹"); the per-measurement key accounting and canonical fixed-point encoding
  have no external per-telemetry-vector cite (the fetched sources give no such
  split) — flagged exactly as ``qds_key_bits_required`` flags its "conservative
  modeling choice."
* QMA authenticates the **DC measurement vector** ``z`` the estimator consumes
  (``quam.power.estimator``), not the raw physical synchrophasor stream — faithful
  to *this simulator's* T1 threat surface (which operates on ``z``,
  ``quam.threats.fdi``), but a modeling abstraction of "authenticate telemetry at
  origin."

Deliberately pure: no ``WorldState``, no ``Protocol``, no I/O — mirrors
``qds_math.py``. Bit-level ops delegate to the reused ``qds_math`` GF(2) core.
"""
from __future__ import annotations

from quam.quantum.primitives.qds_math import (
    QDS_N_BITS,
    irreducible_polynomial,
    toeplitz_hash,
)

import random

# ---------------------------------------------------------------------------
# Cited / project-own constants
# ---------------------------------------------------------------------------

# MAC width in bits. Reuses qds_math's n=128 (the cited NSR-2023 worked example;
# see qds_math.QDS_N_BITS). Forgery probability ≤ ε ≈ 2⁻ⁿ ≈ 2.9e-16 for n=128;
# the numeric bound INHERITS qds_math's cited figure for the identical Toeplitz
# core (NSR 2023: 384-bit key -> 1e-19 for documents up to 2^64 bits) — NOT a
# QMA-invented constant.
QMA_N_BITS: int = QDS_N_BITS  # = 128

# PROJECT-OWN modeling choice (see module docstring): fixed-point quantization
# scale for serializing the float measurement vector to canonical bytes. 2^20
# gives ~1e-6-MW/pu resolution — far finer than any physically meaningful FDI
# bias, so the quantization never masks an attack, while making the serialization
# deterministic (sensor and verifier hash byte-identical inputs) and free of
# float-representation subtleties (-0.0/NaN/denormal). No external per-vector cite.
QMA_FIXED_POINT_SCALE: int = 1 << 20


def qma_key_bits_required(n_bits: int = QMA_N_BITS) -> int:
    """Fresh one-time-pad bits consumed per authenticated measurement (= ``n``).

    The reusable hash key ``(key_x, poly)`` is amortized across messages
    (WC-1981 "multiple authentication") — provisioned once per link, NOT
    per-tick — so only the ``n``-bit OTP is drawn per measurement. Strictly
    cheaper than QDS (384 bits × 2 pools), appropriate for 2-party data-origin
    authentication with no non-repudiation requirement.

    **PROJECT-OWN budget** (flagged, module docstring): the fetched sources give
    no per-telemetry-vector key split; this mirrors ``qds_key_bits_required``'s
    own explicit "conservative modeling choice" note.
    """
    return int(n_bits)


# ---------------------------------------------------------------------------
# Byte helpers (local — keeps this module's public surface self-contained)
# ---------------------------------------------------------------------------

def _xor_bytes(a: bytes, b: bytes) -> bytes:
    """XOR two byte strings up to the shorter length."""
    n = min(len(a), len(b))
    return bytes(x ^ y for x, y in zip(a[:n], b[:n]))


def const_time_eq(a: bytes, b: bytes) -> bool:
    """Constant-time byte-string equality (no early exit on first mismatch).

    A MAC verifier must not leak *where* a forged tag first differs via timing —
    the standard defensive discipline for tag comparison. Length mismatch is an
    immediate ``False`` (a length difference is not secret).
    """
    if len(a) != len(b):
        return False
    acc = 0
    for x, y in zip(a, b):
        acc |= x ^ y
    return acc == 0


# ---------------------------------------------------------------------------
# Canonical measurement serialization (deterministic, project-own encoding)
# ---------------------------------------------------------------------------

def serialize_measurement(z, scale: int = QMA_FIXED_POINT_SCALE) -> bytes:
    """Deterministic fixed-point big-endian encoding of a float vector ``z``.

    Each element is quantized to a signed 64-bit fixed-point integer
    (``round(v * scale)``) and packed big-endian. Determinism is load-bearing:
    the sensor and the verifier must hash byte-identical inputs, so the encoding
    must not depend on platform float formatting, ``-0.0`` vs ``0.0``, or NaN
    bit patterns. **PROJECT-OWN modeling choice** (module docstring / ``scale``).

    ``z`` may be any iterable of floats (a numpy array, list, or a scalar). A
    non-finite value is a malformed measurement and raises ``ValueError`` (a
    legitimate DC measurement vector is always finite).
    """
    import math

    try:
        iterator = iter(z)
    except TypeError:
        iterator = iter([z])
    out = bytearray()
    for v in iterator:
        fv = float(v)
        if not math.isfinite(fv):
            raise ValueError(f"non-finite measurement element: {fv!r}")
        q = int(round(fv * scale))
        # 64-bit signed fixed-point: |v| < 2^43 at scale 2^20 — orders of
        # magnitude above any physical pu/MW measurement, so this never overflows
        # for a real z; a malformed out-of-range vector raises (OverflowError).
        out += q.to_bytes(8, "big", signed=True)
    return bytes(out)


# ---------------------------------------------------------------------------
# Wegman–Carter 2-party ITS-MAC (WC-1981)
# ---------------------------------------------------------------------------

def wc_mac_tag(
    msg: bytes,
    key_x: bytes,
    poly: int,
    otp: bytes,
    n_bits: int = QMA_N_BITS,
) -> bytes:
    """Wegman–Carter MAC tag: ``H_k(msg) XOR otp`` (WC-1981).

    ``H_k`` is the reused LFSR-Toeplitz universal hash (``qds_math.toeplitz_hash``,
    Krawczyk CRYPTO'94) keyed by the secret ``key_x`` + field polynomial ``poly``.
    ``otp`` is a **fresh** ``n_bits``-wide one-time pad (reusing it across messages
    breaks the information-theoretic security, WC-1981 — see :func:`qma_key_bits_required`).
    Returns the ``n_bits``-wide tag as bytes.
    """
    digest = toeplitz_hash(msg, key_x, poly, n_bits)
    n_bytes = (n_bits + 7) // 8
    if len(otp) < n_bytes:
        raise ValueError(
            f"otp too short: need >= {n_bytes} bytes for an {n_bits}-bit tag, got {len(otp)}"
        )
    return _xor_bytes(digest, otp[:n_bytes])


def wc_mac_verify(
    msg: bytes,
    tag: bytes,
    key_x: bytes,
    poly: int,
    otp: bytes,
    n_bits: int = QMA_N_BITS,
) -> bool:
    """Verify a Wegman–Carter MAC tag (constant-time).

    Recomputes ``wc_mac_tag(msg, key_x, poly, otp)`` from the verifier's own key
    state + the received payload ONLY (never any ground-truth attack label) and
    compares constant-time. Returns ``True`` iff the tag authenticates ``msg``.
    """
    n_bytes = (n_bits + 7) // 8
    if len(otp) < n_bytes:
        return False
    expected = wc_mac_tag(msg, key_x, poly, otp, n_bits)
    return const_time_eq(tag, expected)


def default_poly(rng: random.Random, n_bits: int = QMA_N_BITS) -> int:
    """The field polynomial for the reusable hash key.

    Delegates to ``qds_math.irreducible_polynomial`` — at the production n=128
    this returns the fixed, cited degree-128 irreducible (the AES/GCM field
    polynomial; public, not the secret). The SECRET is ``key_x`` + the per-message
    ``otp``; the polynomial choice is shared, exactly as QDS uses it at n=128.
    """
    return irreducible_polynomial(n_bits, rng)


__all__ = [
    "QMA_N_BITS",
    "QMA_FIXED_POINT_SCALE",
    "qma_key_bits_required",
    "serialize_measurement",
    "const_time_eq",
    "wc_mac_tag",
    "wc_mac_verify",
    "default_poly",
]
