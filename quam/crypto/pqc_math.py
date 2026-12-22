"""Pure cost + security-property model for NIST post-quantum cryptography.

The classical-crypto analogue of ``quam.quantum.primitives.qds_math`` — it models
the two things the QuAM comparison needs about ML-KEM (FIPS 203) and ML-DSA
(FIPS 204):

  1. **COST** — the standardized key/ciphertext/signature sizes (bandwidth) and the
     representative compute latency (from published cycle-count benchmarks). These
     are the numbers the QKD-vs-PQC scorecard is built from.
  2. **SECURITY PROPERTY** — which break exposes recorded traffic. Classical key
     exchange (ECDHE/RSA, today's IEC 62351-3 TLS) falls to a cryptographically-
     relevant quantum computer (CRQC) running Shor's algorithm. ML-KEM does NOT: no
     known quantum algorithm breaks Module-LWE, and FIPS 203 states it "is believed
     to be secure, even against adversaries who possess a quantum computer". PQC is
     still *computational* (it rests on a hardness assumption), so it falls only if
     that assumption fails to a future cryptanalytic advance, modeled as an opt-in
     what-if (precedent: SIKE, broken classically in 2022). A QKD-distilled key leaves
     no harvestable ciphertext and is *information-theoretic*.

     ERRATUM (2026-09-23): this model originally had a CRQC breaking ML-KEM.
     That was wrong and made QKD look better than PQC for a reason that does not hold.


Like ``qds_math``/``qma_math`` this module is deliberately PURE: no ``WorldState``,
no ``Protocol``, no I/O.

--------------------------------------------------------------------------------
HONESTY BAR (this mirrors ``qds_math``'s
cited-constant discipline and ``qma_math``'s project-own flags):

* **NO real lattice arithmetic is computed here.** We model the *cost* (cited
  sizes + latencies) and the *property* (retro-breakability), exactly as the
  quantum primitives model consequences (``secret_fraction_bb84`` models "QBER →
  key scarcity", not raw qubit states). Any "shared secret" / "ciphertext" bytes
  this module produces are simulator BOOKKEEPING, explicitly flagged NOT ML-KEM
  output. This is stated on every function that produces such bytes.
* **Every numeric constant is CITED (with the verbatim FIPS/pq-crystals snippet
  in-comment) or flagged PROJECT-OWN**, with
   the full fetched snippets + URLs (tags C1–C3), checked against the primary
  sources.
* **Sizes vs cycle-count provenance (a real, verified subtlety):** the *sizes* are
  the FIPS 203/204 final-standard values. The *cycle counts* are the CRYSTALS
  round-3 project benchmarks (Kyber-768 / Dilithium-3), used as CITED-representative
  for ML-KEM-768 / ML-DSA-65. ML-KEM sizes are byte-identical to Kyber (cross-check:
  Kyber-768 pk 1184 / ct 1088 == FIPS 203 Table 3). ML-DSA sizes match Dilithium
  for the public key (1952) but the **signature grew 3293 → 3309 bytes** from
  round-3 Dilithium-3 to FIPS-204 ML-DSA-65 — so this module uses the FIPS value
  (3309) for the size and flags the round-3 provenance of the cycle count. (This
   correction was found during independent re-verification; an
  earlier note that "sizes are identical" was wrong for the signature.)
"""
from __future__ import annotations

import hashlib
from typing import Dict, Tuple
import random


# ===========================================================================
# §1  CITED SIZES  (bytes)
# ===========================================================================

# ML-KEM (FIPS 203 Table 3). [CITED: C1 FIPS 203, NIST.FIPS.203.pdf Table 3 —
# "ML-KEM-512 800 1632 768 32 / ML-KEM-768 1184 2400 1088 32 /
#  ML-KEM-1024 1568 3168 1568 32"] (columns: encapsulation key, decapsulation
# key, ciphertext, shared secret). Re-verified: ML-KEM-768 1184/2400/1088/32
# cross-checked against pq-crystals Kyber-768 (pk 1184, sk 2400, ct 1088).
ML_KEM_SIZES: Dict[str, Dict[str, int]] = {
    "ML-KEM-512":  {"ek": 800,  "dk": 1632, "ct": 768,  "ss": 32},
    "ML-KEM-768":  {"ek": 1184, "dk": 2400, "ct": 1088, "ss": 32},
    "ML-KEM-1024": {"ek": 1568, "dk": 3168, "ct": 1568, "ss": 32},
}

# ML-DSA (FIPS 204 Table 2). [CITED: C2 FIPS 204, NIST.FIPS.204.pdf Table 2 —
# "ML-DSA-44 2560 1312 2420 / ML-DSA-65 4032 1952 3309 / ML-DSA-87 4896 2592 4627"]
# (columns as printed: Private Key, Public Key, Signature). Re-mapped here to
# pk/sk/sig. NOTE the signature value 3309 is the FIPS-204 figure, NOT round-3
# Dilithium-3's 3293 (see module docstring / the cycle-count provenance flag).
ML_DSA_SIZES: Dict[str, Dict[str, int]] = {
    "ML-DSA-44": {"pk": 1312, "sk": 2560, "sig": 2420},
    "ML-DSA-65": {"pk": 1952, "sk": 4032, "sig": 3309},
    "ML-DSA-87": {"pk": 2592, "sk": 4896, "sig": 4627},
}

# NIST claimed security categories. [CITED: C1 FIPS 203 — "ML-KEM-512 ... category 1,
# ML-KEM-768 ... category 3, ML-KEM-1024 ... category 5"; C2 FIPS 204 — "ML-DSA-44 ...
# category 2, ML-DSA-65 ... category 3, ML-DSA-87 ... category 5"].
ML_KEM_CATEGORY: Dict[str, int] = {"ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5}
ML_DSA_CATEGORY: Dict[str, int] = {"ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5}


# ===========================================================================
# §2  CITED COMPUTE COST  (CPU cycles, AVX2)
# ===========================================================================

# ML-KEM cycle counts. [CITED: C3a pq-crystals.org/kyber "Performance" — Kyber
# benchmarks "obtained on one core of an Intel Core-i7 4770K (Haswell)"; AVX2:
# Kyber-768 "gen: 52732 / enc: 67624 / dec: 53156"]. Verified verbatim against the
# published page. Keyed by op name: keygen / encaps / decaps.
ML_KEM_CYCLES_AVX2: Dict[str, Dict[str, int]] = {
    "ML-KEM-512":  {"keygen": 33856, "encaps": 45200, "decaps": 34572},
    "ML-KEM-768":  {"keygen": 52732, "encaps": 67624, "decaps": 53156},
    "ML-KEM-1024": {"keygen": 73544, "encaps": 97324, "decaps": 79128},
}

# ML-DSA cycle counts. [CITED: C3b pq-crystals.org/dilithium "Performance" —
# platform "Intel Core-i7 6600U (Skylake)"; AVX2: Dilithium3 "gen: 256403 /
# sign: 529106 / verify: 179424"]. Verified verbatim against the published page.
# PROVENANCE FLAG: these are round-3 Dilithium benchmarks used as CITED-representative
# for ML-DSA (FIPS 204 differs only in minor tweaks; the sign figure is a
# representative median — ML-DSA sign is variable-time, FIPS 204 Table 1 lists
# "Repetitions ... 5.1" for ML-DSA-65). Keyed by op: keygen / sign / verify.
ML_DSA_CYCLES_AVX2: Dict[str, Dict[str, int]] = {
    "ML-DSA-44": {"keygen": 124031, "sign": 333013, "verify": 118412},
    "ML-DSA-65": {"keygen": 256403, "sign": 529106, "verify": 179424},
    "ML-DSA-87": {"keygen": 298050, "sign": 642192, "verify": 279936},
}

# Cycle→seconds conversion clocks. [PROJECT-OWN: the cycle counts are the citable
# primitive; converting to wall-clock latency assumes a CPU clock. We use each
# benchmark source's own base clock rather than inventing a single unifying clock
# Haswell i7-4770K base 3.5 GHz for the KEM, Skylake i7-6600U base
# 2.6 GHz for the signature. Latency is therefore representative, not a FIPS-measured
# figure.]
CPU_HZ_KEM: float = 3.5e9   # Haswell i7-4770K base clock (the C3a source CPU)
CPU_HZ_SIG: float = 2.6e9   # Skylake i7-6600U base clock (the C3b source CPU)


# ===========================================================================
# §3  MODELING CONSTANTS  (mostly PROJECT-OWN)
# ===========================================================================

# NIST's own default recommendation. [CITED: C1 FIPS 203 — "NIST recommends using
# ML-KEM-768 as the default parameter set, as it provides a large security margin
# at a reasonable performance cost."] ML-DSA-65 is the category-matched signature.
DEFAULT_KEM: str = "ML-KEM-768"
DEFAULT_SIG: str = "ML-DSA-65"

# Shared-secret width. [CITED: C1 FIPS 203 — shared secret = 32 bytes] = 256 bits,
# independent of parameter set (all three ML-KEM sets share a 32-byte secret).
PQC_SHARED_SECRET_BITS: int = 8 * ML_KEM_SIZES[DEFAULT_KEM]["ss"]  # = 256

# How often a PQC session re-keys (one ML-KEM handshake per link per period).
# [PROJECT-OWN: matches the 1 s sim tick and the QDS/QMA key-refill cadence; tunable
# via params["pqc"]["handshake_period_s"].]
PQC_HANDSHAKE_PERIOD_S: float = 1.0


# ===========================================================================
# §4  COST-MODEL API  (pure functions over the cited tables)
# ===========================================================================

def _require(paramset: str, table: Dict[str, Dict[str, int]]) -> Dict[str, int]:
    if paramset not in table:
        raise KeyError(f"unknown PQC parameter set {paramset!r}; known: {sorted(table)}")
    return table[paramset]


def kem_op_latency_s(op: str, paramset: str = DEFAULT_KEM) -> float:
    """Representative latency (seconds) of one ML-KEM op = cited_cycles / CPU_HZ_KEM.

    ``op`` in {"keygen", "encaps", "decaps"}. Cycle count is [CITED: C3a]; the clock
    is [PROJECT-OWN]. A KEM *handshake* is keygen+encaps+decaps (see
    :func:`kem_handshake_latency_s`).
    """
    cycles = _require(paramset, ML_KEM_CYCLES_AVX2)
    if op not in cycles:
        raise KeyError(f"unknown KEM op {op!r}; known: {sorted(cycles)}")
    return cycles[op] / CPU_HZ_KEM


def sig_op_latency_s(op: str, paramset: str = DEFAULT_SIG) -> float:
    """Representative latency (seconds) of one ML-DSA op = cited_cycles / CPU_HZ_SIG.

    ``op`` in {"keygen", "sign", "verify"}. Cycle count is [CITED: C3b]; the clock
    is [PROJECT-OWN]. ``sign`` is a variable-time median (see the C3b flag).
    """
    cycles = _require(paramset, ML_DSA_CYCLES_AVX2)
    if op not in cycles:
        raise KeyError(f"unknown signature op {op!r}; known: {sorted(cycles)}")
    return cycles[op] / CPU_HZ_SIG


def kem_handshake_latency_s(paramset: str = DEFAULT_KEM) -> float:
    """Total compute latency of one KEM handshake = keygen + encaps + decaps."""
    return (kem_op_latency_s("keygen", paramset)
            + kem_op_latency_s("encaps", paramset)
            + kem_op_latency_s("decaps", paramset))


def kem_handshake_wire_bytes(paramset: str = DEFAULT_KEM) -> int:
    """Bytes on the wire for one KEM handshake = encapsulation key + ciphertext.

    [CITED: C1] — the initiator sends its encapsulation (public) key ``ek``; the
    responder returns the ``ct``. The 32-byte shared secret is NEVER transmitted.
    """
    s = _require(paramset, ML_KEM_SIZES)
    return s["ek"] + s["ct"]


def kem_harvestable_ciphertext_bytes(paramset: str = DEFAULT_KEM) -> int:
    """The bytes a PASSIVE WIRETAP records to decrypt-later = the KEM ciphertext ``ct``.

    [CITED: C1] The ``ek`` is public (carries no secret); the ``ct`` is the object
    that encapsulates the shared secret — so it is exactly what a harvest-now-
    decrypt-later adversary records. This is a *legitimately
    observable wire quantity*, NOT a ground-truth attack label.
    """
    return _require(paramset, ML_KEM_SIZES)["ct"]


def sig_message_overhead_bytes(paramset: str = DEFAULT_SIG) -> int:
    """Per-signed-message bandwidth overhead = the ML-DSA signature size [CITED: C2].

    The public key (amortized, sent once per epoch) is :func:`sig_public_key_bytes`.
    """
    return _require(paramset, ML_DSA_SIZES)["sig"]


def sig_public_key_bytes(paramset: str = DEFAULT_SIG) -> int:
    """ML-DSA public-key size (amortized per epoch, not per message) [CITED: C2]."""
    return _require(paramset, ML_DSA_SIZES)["pk"]


def shared_secret_bits(paramset: str = DEFAULT_KEM) -> int:
    """Established shared-secret width in bits [CITED: C1] (= 256 for every ML-KEM set)."""
    return 8 * _require(paramset, ML_KEM_SIZES)["ss"]


def pqc_established_bps(paramset: str = DEFAULT_KEM,
                        handshake_period_s: float = PQC_HANDSHAKE_PERIOD_S) -> float:
    """Modeled PQC key-establishment rate (shared-secret bits/s).

    ``shared_secret_bits / handshake_period_s``, but never faster than compute allows
    (``shared_secret_bits / handshake_latency``). Unlike QKD's
    ``secret_fraction_bb84``-bounded rate, this is INDEPENDENT of distance and QBER —
    the honest reading is that PQC's establishment rate is not the
    interesting axis (it is trivially high, CPU/bandwidth-bounded); latency,
    bandwidth, forward-security and DoS-robustness are.
    """
    period = max(1e-12, float(handshake_period_s))
    by_period = shared_secret_bits(paramset) / period
    by_compute = shared_secret_bits(paramset) / max(1e-12, kem_handshake_latency_s(paramset))
    return min(by_period, by_compute)


# ===========================================================================
# §4b  CLASSICAL KEY EXCHANGE  (the pre-migration baseline, I1)
# ===========================================================================
#
# What a utility's IEC 62351-3 TLS 1.3 link negotiates TODAY, before any PQC
# migration: ephemeral X25519. It is the key exchange a CRQC actually breaks, so the
# HNDL comparison needs it as its own column (next to ML-KEM and QKD).
#
# [CITED: RFC 8446 §4.2.8.2 — "For X25519 and X448, the contents of the public
#  value are the byte string inputs and outputs of the corresponding functions
#  defined in [RFC7748]: 32 bytes for X25519 and 56 bytes for X448."]
# [CITED: RFC 7748 §5 — "the inputs and outputs are 32-byte strings (for X25519)"]
# so each key share is 32 B and the shared secret is 32 B (256 bits).
X25519_PUBLIC_BYTES: int = 32
X25519_SHARED_SECRET_BYTES: int = 32
CLASSICAL_KEX: Tuple[str, ...] = ("X25519",)


def kex_family(scheme: str) -> str:
    """``"classical"`` | ``"pqc"`` | ``"qkd"`` for a key-establishment scheme name.

    Accepts concrete names (``"X25519"``, ``"ML-KEM-768"``) and the family words
    older call sites use (``"pqc"``, ``"qkd"``, ``"classical"``/``"ecdhe"``/``"rsa"``).
    Unknown names raise, so a typo cannot silently pick a break model.
    """
    s = str(scheme).strip().lower()
    if s in {c.lower() for c in CLASSICAL_KEX} or s in (
            "classical", "ecdhe", "dhe", "rsa", "ecdh", "secp256r1", "p-256"):
        return "classical"
    if s in {k.lower() for k in ML_KEM_SIZES} or s in ("pqc", "ml-kem", "kem"):
        return "pqc"
    if s in ("qkd", "bb84", "quantum"):
        return "qkd"
    raise ValueError(f"unknown key-establishment scheme {scheme!r}")


def kex_harvestable_bytes(scheme: str) -> int:
    """Key-bearing bytes a passive wiretap records per handshake.

    ML-KEM: the ciphertext ``ct`` [CITED: C1]. X25519: both 32-byte key shares
    (a CRQC solves the discrete log of either share, then recomputes the secret).
    """
    if kex_family(scheme) == "classical":
        return 2 * X25519_PUBLIC_BYTES
    return kem_harvestable_ciphertext_bytes(scheme)


def kex_wire_bytes(scheme: str) -> int:
    """Handshake bytes on the wire. X25519: two 32 B shares. ML-KEM: ``ek + ct``."""
    if kex_family(scheme) == "classical":
        return 2 * X25519_PUBLIC_BYTES
    return kem_handshake_wire_bytes(scheme)


def kex_secret_bits(scheme: str) -> int:
    """Established shared-secret width in bits (256 for X25519 and every ML-KEM set)."""
    if kex_family(scheme) == "classical":
        return 8 * X25519_SHARED_SECRET_BYTES
    return shared_secret_bits(scheme)


def kex_handshake_latency_s(scheme: str) -> float:
    """Compute latency of one handshake. NOT MODELED for X25519 (returns 0.0).

    No cycle count for X25519 is cited in this project and no comparison reads it,
    so rather than invent a number the classical ledger carries 0.0 and says so.
    """
    if kex_family(scheme) == "classical":
        return 0.0
    return kem_handshake_latency_s(scheme)


# ===========================================================================
# §5  SECURITY-PROPERTY MODEL  (which break exposes recorded traffic)
# ===========================================================================
#
# These predicates encode the property the HNDL comparison turns on. They are
# grounded in cited literature, NOT computed from any crypto:
#
#   * CLASSICAL key exchange falls to a CRQC. [CITED: Shor, SIAM J. Comput. 26(5)
#     1484-1509, 1997 (arXiv quant-ph/9508027): polynomial-time quantum algorithms
#     for factoring and discrete logarithms.] ECDHE, RSA and finite-field DH all rest
#     on those two problems, so a CRQC retroactively recovers the secret from any
#     recorded handshake (harvest-now-decrypt-later; Mosca's X+Y>Z, [CITED: C4]).
#   * ML-KEM does NOT fall to a CRQC. [CITED: FIPS 203 abstract — "ML-KEM is
#     believed to be secure, even against adversaries who possess a quantum
#     computer."] It is still COMPUTATIONAL [CITED: C5a — "The security of ML-KEM is
#     related to the computational difficulty of the Module Learning with Errors
#     problem."], so it falls only if that assumption fails to a cryptanalytic
#     advance nobody has found. Modeled as an OPT-IN what-if, never a default.
#     [Precedent, CITED: Castryck & Decru, "An efficient key recovery attack on
#     SIDH", ePrint 2022/975 — "Our Magma implementation breaks SIKEp434, which aims
#     at security level 1, in about ten minutes on a single core." SIKE was a NIST
#     round-4 candidate.]
#   * QKD confidentiality is INFORMATION-THEORETIC. [CITED: C5b] The key is distilled
#     from measured quantum states; there is NO key-bearing ciphertext on any wire to
#     harvest, so neither break recovers anything. (Conditional on an authenticated
#     classical channel + a non-aborted link — the project already models the abort
#     at QBER≳0.11 via secret_fraction_bb84; this is stated, not overclaimed.)
#
# ERRATUM (I1): until 2026-09-23 this section said "a future CRQC that inverts
# Module-LWE" and crqc_recoverable_bits returned every harvested ML-KEM bit. No known
# quantum algorithm does that; the scorecard's "QKD wins forward secrecy vs CRQC" row
# was therefore wrong against PQC (it is right against the classical baseline).

def confidentiality_is_computational(scheme: str) -> bool:
    """Does ``scheme``'s confidentiality rest on a hardness assumption?

    Classical (ECDHE/RSA) and PQC (ML-KEM) → True; QKD → False. This says nothing
    about WHICH break defeats it; see :func:`broken_by_crqc` and
    :func:`broken_by_pqc_cryptanalysis`.
    """
    return kex_family(scheme) in ("classical", "pqc")


def broken_by_crqc(scheme: str) -> bool:
    """Does a CRQC (Shor) recover secrets established under ``scheme``?

    Classical → True. ML-KEM → False (FIPS 203). QKD → False.
    """
    return kex_family(scheme) == "classical"


def broken_by_pqc_cryptanalysis(scheme: str) -> bool:
    """Does the opt-in what-if "Module-LWE's hardness assumption fails" expose ``scheme``?

    Only ML-KEM. (Classical is already exposed by a CRQC; QKD rests on no assumption.)
    """
    return kex_family(scheme) == "pqc"


def recoverable_bits(scheme: str, harvested_secret_bits: int, *,
                     crqc_active: bool, pqc_broken: bool = False) -> int:
    """Harvested bits of ``scheme`` traffic an adversary can read right now.

    All of them once the break that applies to ``scheme`` has happened, else 0.
    Retroactive by construction: the argument is the whole harvest, not only the
    traffic recorded after the break.
    """
    exposed = ((crqc_active and broken_by_crqc(scheme))
               or (pqc_broken and broken_by_pqc_cryptanalysis(scheme)))
    return int(harvested_secret_bits) if exposed else 0


def crqc_recoverable_bits(scheme: str, harvested_secret_bits: int) -> int:
    """Bits a CRQC alone recovers from ``harvested_secret_bits`` of ``scheme`` traffic.

    Classical: all of them. ML-KEM: 0. QKD: 0 — there is
    no harvestable key-bearing ciphertext, and this returns 0 regardless as the
    explicit encoding of information-theoretic immunity.
    """
    return recoverable_bits(scheme, harvested_secret_bits, crqc_active=True)


# ===========================================================================
# §6  MODELED CONFIDENTIALITY  (unit-level demonstration ONLY — see the flag)
# ===========================================================================
#
# A small, deterministic toy used ONLY by the self-tests to give the harvest-now-
# decrypt-later break GENUINE TEETH (the adversary recovers the EXACT confidential
# payload once the applicable break has happened, and structurally cannot for QKD)
# — rather than only asserting a counter contrast. The real, toy-key-size break of
# classical RSA/ECDH lives in ``quam.crypto.crqc`` (I3); this section stays the
# scheme-agnostic bookkeeping version. It is NEVER used in a live scenario and NEVER placed
# on the shared blackboard, so it cannot leak a secret onto WorldState and cannot
# perturb the byte-identical regression.
#
# HONESTY FLAG (loud): this is NOT ML-KEM. ``otp_keystream`` is a real deterministic
# PRG (SHA-256 in counter mode) used as a one-time pad; ``kem_ciphertext_seal`` /
# ``recover_secret_after_break`` model "a recorded key-establishment message
# determines the shared secret, recoverable once the scheme's hardness assumption
# has fallen" as a documented reversible transform. The HARDNESS before the break is
# represented by the HNDL adversary's decrypt-later POLICY (it only applies
# recover_secret_after_break once the break applying to that scheme has happened:
# a CRQC for classical, the opt-in cryptanalysis what-if for ML-KEM), NOT by any real
# hardness. No Module-LWE arithmetic exists here.

# A fixed, PUBLIC pad (PROJECT-OWN, arbitrary constant) that makes the modeled KEM
# ciphertext token differ from the raw secret bytes, so a harvested token is never
# literally the secret. recover_secret_after_break applies the same public pad to invert.
_KEM_SEAL_PAD: bytes = hashlib.sha256(b"quam-v2/stage12/modeled-ml-kem-seal").digest()


def otp_keystream(secret: bytes, n_bytes: int) -> bytes:
    """Deterministic keystream from ``secret`` (SHA-256 counter mode). A real PRG.

    Used as a one-time pad for the unit-level confidentiality demonstration.
    Deterministic so the sender/recovery agree byte-for-byte.
    """
    out = bytearray()
    counter = 0
    while len(out) < n_bytes:
        out += hashlib.sha256(secret + counter.to_bytes(8, "big")).digest()
        counter += 1
    return bytes(out[:n_bytes])


def otp_encrypt(payload: bytes, secret: bytes) -> bytes:
    """XOR ``payload`` with ``otp_keystream(secret)`` (modeled symmetric encryption)."""
    ks = otp_keystream(secret, len(payload))
    return bytes(p ^ k for p, k in zip(payload, ks))


def otp_decrypt(ciphertext: bytes, secret: bytes) -> bytes:
    """Inverse of :func:`otp_encrypt` (XOR is its own inverse)."""
    return otp_encrypt(ciphertext, secret)


def kem_ciphertext_seal(secret: bytes) -> bytes:
    """Modeled ML-KEM ciphertext token that ENCAPSULATES ``secret`` (§6 flag).

    Returns a token from which :func:`recover_secret_after_break` recovers ``secret`` — the
    faithful part being "a real ML-KEM ciphertext determines the encapsulated
    secret." NOT ML-KEM; a documented reversible public transform (XOR with a fixed
    public pad). Used only at unit level; never on the blackboard.
    """
    pad = otp_keystream(_KEM_SEAL_PAD, len(secret))
    return bytes(b ^ p for b, p in zip(secret, pad))


def recover_secret_after_break(kem_ciphertext_token: bytes) -> bytes:
    """The MODELED break: recover the encapsulated secret from a recorded token.

    Inverts :func:`kem_ciphertext_seal`. Represents the capability an adversary gains
    once the scheme's hardness assumption has fallen: a CRQC for classical ECDHE/RSA,
    or the opt-in cryptanalysis what-if for ML-KEM (a CRQC alone does NOT give it for
    ML-KEM, §5). Its infeasibility BEFORE the break is modeled by the adversary only
    calling it after the applicable break, NOT by real hardness (§6 flag). Renamed
    from ``crqc_recover_secret`` because that name asserted the wrong break.
    """
    pad = otp_keystream(_KEM_SEAL_PAD, len(kem_ciphertext_token))
    return bytes(b ^ p for b, p in zip(kem_ciphertext_token, pad))


def modeled_kem_encapsulate(rng: random.Random,
                            paramset: str = DEFAULT_KEM) -> Tuple[bytes, bytes]:
    """Model one KEM encapsulation: draw a bookkeeping secret, return (secret, kem_ct).

    ``secret`` = ``shared_secret_bits/8`` RNG bytes — simulator BOOKKEEPING, explicitly
    NOT ML-KEM output (§6 flag). ``kem_ct`` = :func:`kem_ciphertext_seal` of the secret
    (the harvestable object). Deterministic given ``rng``. Unit-level only.
    """
    n = shared_secret_bits(paramset) // 8
    secret = bytes(rng.getrandbits(8) for _ in range(n))
    return secret, kem_ciphertext_seal(secret)


# ===========================================================================
# §7  CROSS-CHECKS  (self-consistency; asserted by the self-test)
# ===========================================================================

def sizes_consistent_with_kyber_dilithium() -> Dict[str, bool]:
    """Sanity cross-checks the self-test asserts (independently-verifiable identities).

    * ML-KEM-768 ek/ct == Kyber-768 pk/ct (1184/1088) — the size cross-check that
      justifies reusing the Kyber cycle counts for ML-KEM.
    * ML-DSA-65 pk == Dilithium-3 pk (1952), but sig 3309 != Dilithium-3's 3293 —
      the FIPS-vs-round-3 signature-growth subtlety (module docstring).
    """
    return {
        "ml_kem_768_ek_1184": ML_KEM_SIZES["ML-KEM-768"]["ek"] == 1184,
        "ml_kem_768_ct_1088": ML_KEM_SIZES["ML-KEM-768"]["ct"] == 1088,
        "ml_dsa_65_pk_1952": ML_DSA_SIZES["ML-DSA-65"]["pk"] == 1952,
        "ml_dsa_65_sig_is_fips_3309_not_round3_3293":
            ML_DSA_SIZES["ML-DSA-65"]["sig"] == 3309 and 3309 != 3293,
    }


__all__ = [
    # sizes / categories
    "ML_KEM_SIZES", "ML_DSA_SIZES", "ML_KEM_CATEGORY", "ML_DSA_CATEGORY",
    # cycles / clocks
    "ML_KEM_CYCLES_AVX2", "ML_DSA_CYCLES_AVX2", "CPU_HZ_KEM", "CPU_HZ_SIG",
    # modeling constants
    "DEFAULT_KEM", "DEFAULT_SIG", "PQC_SHARED_SECRET_BITS", "PQC_HANDSHAKE_PERIOD_S",
    # cost-model API
    "kem_op_latency_s", "sig_op_latency_s", "kem_handshake_latency_s",
    "kem_handshake_wire_bytes", "kem_harvestable_ciphertext_bytes",
    "sig_message_overhead_bytes", "sig_public_key_bytes", "shared_secret_bits",
    "pqc_established_bps",
    # classical key exchange (pre-migration baseline, I1)
    "X25519_PUBLIC_BYTES", "X25519_SHARED_SECRET_BYTES", "CLASSICAL_KEX",
    "kex_family", "kex_harvestable_bytes", "kex_wire_bytes", "kex_secret_bits",
    "kex_handshake_latency_s",
    # security-property model
    "confidentiality_is_computational", "broken_by_crqc", "broken_by_pqc_cryptanalysis",
    "recoverable_bits", "crqc_recoverable_bits",
    # modeled confidentiality (unit-level demonstration only)
    "otp_keystream", "otp_encrypt", "otp_decrypt", "kem_ciphertext_seal",
    "recover_secret_after_break", "modeled_kem_encapsulate",
    # cross-checks
    "sizes_consistent_with_kyber_dilithium",
]
