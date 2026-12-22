"""I3 layer 2 -- break a toy RSA key transport end to end from its public transcript, then forge.

WHAT THIS SHOWS
---------------
The chain a quantum computer breaks in today's grid authentication, run end to end with
genuine cryptography at a deliberately tiny RSA size, so the factoring step is feasible on
a laptop:

  1. The outstation has an RSA key pair. The master sends a new Update Key protected by the
     outstation's RSA public key. DNP3-SA's asymmetric Update Key Change does this with
     RSAES-OAEP-2048 (IEEE 1815-2012 method <68>). This module does NOT implement that
     method or OAEP: at a factorable toy size an OAEP block cannot carry a 16-byte key
     (RFC 8017 7.1.1 needs a modulus of at least 82 octets). It uses the RSA-KEM structure
     of RFC 5990 Appendix A instead, as an illustrative adaptation: a uniformly random
     integer z modulo n is encrypted in ONE fixed-width RSA block, and the 16-byte Update
     Key is derived from z with HKDF-SHA-256 under a domain-separation label and the
     exchange context (version, endpoints, key-change sequence number).
  2. The Update Key wraps a Session Key with AES Key Wrap (RFC 3394), as DNP3-SA
     distributes session keys. REAL AES (``cryptography``), full size.
  3. The Session Key authenticates commands with HMAC-SHA-256 truncated to 16 octets
     (IEEE 1815-2012 clause 7.6.1.1, networked links). REAL HMAC, full size.

  The adversary records the key change today. When a quantum computer exists it factors the
  modulus (Shor). Here ``sympy.factorint`` stands in for the quantum computer, which is
  honest ONLY because the modulus is tiny. Everything after the factoring is real: recover
  the private key, decapsulate z, derive the Update Key, unwrap the Session Key, and forge a
  command whose 16-octet MAC the outstation accepts.

THE ATTACKER SEES ONLY THE WIRE (P1.2, 2026-09-28)
--------------------------------------------------
The first version had two ways in that skipped factoring:
  * it RSA-encrypted the Update Key ONE BYTE PER BLOCK with deterministic textbook RSA, so a
    256-entry table of public encryptions recovered the key; and
  * it drew the RSA primes and the keys from ``random.Random(7)``, a documented seed, so
    anyone could regenerate the private key.
Both are gone from the demonstration. The demonstration draws the RSA key, the
encapsulated secret and the Session Key from the operating system's cryptographic random
source (``secrets``), independent of any simulation seed. Seeded runs survive only as
explicitly labelled FIXTURES for the regression gate. The attacker function takes the
recorded wire bytes (``PublicTranscript.to_wire``) and nothing else; ground truth lives in
a separate object that only the acceptance check reads. The old bytewise transport is kept
as a NEGATIVE CONTROL: the lookup table breaks it without factoring and fails on the new
transcript.

  Claim wording: factoring is the demonstrated practical recovery route after the identified
  shortcuts are removed. It is NOT a proof that factoring is necessary, and a 96-bit RSA
  modulus is not secure against anything.

WHAT IS TOY AND WHAT IS REAL (say this before quoting it)
--------------------------------------------------------
* TOY: the RSA modulus (96 bits, so ``sympy.factorint`` returns in well under a second), the
  classical factoriser standing in for a quantum computer, and the RSA-KEM adaptation in
  place of RSAES-OAEP. Real DNP3-SA uses RSA-2048/3072, which no classical computer factors
  and which needs < 1M noisy qubits / < 1 week on the best quantum estimate (Gidney, arXiv
  2505.15917, 2025). ``quam.crypto.shor_demo`` runs the quantum algorithm at N = 15.
* REAL: the RSA math over the true modulus, HKDF-SHA-256 (RFC 5869), AES Key Wrap (RFC 3394)
  and the HMAC-SHA-256 command MAC, all via ``cryptography``.

WHY IT MATTERS FOR THE GRID (not just confidentiality)
------------------------------------------------------
Harvest-now-decrypt-later (``quam.threats.hndl``) is a confidentiality loss: recorded
traffic is read later. THIS is worse: the recovered Update Key lets the attacker mint
Session Keys and forge AUTHENTICATED commands for as long as that Update Key stays in
service. Under IEC 62351-5:2023 that window is bounded by Session Key Change (8.4); under a
static-key DNP3-SA deployment it is open until the Update Key is rotated by other means.

Skip-green if ``cryptography`` or ``sympy`` is absent.

Run:  python3 -m quam.crypto.crqc
"""

from __future__ import annotations

import hashlib
import hmac
import random
import secrets
import struct
import sys
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

MAC_TRUNC_BYTES_NETWORKED = 16   # IEEE 1815-2012 clause 7.6.1.1 (networked links)
UPDATE_KEY_BYTES = 16            # AES-128 Update Key
SESSION_KEY_BYTES = 16           # AES-128 Session Key
_DEFAULT_RSA_BITS = 96           # TOY: two 48-bit primes, factored in well under a second
_RSA_E = 65537
KDF_LABEL = b"QuAM toy RSA-KEM v1 | DNP3-SA Update Key"   # HKDF domain separation
CONTEXT_VERSION = 1
_MALICIOUS = b"OPERATE g12v1 index=0 code=LATCH_ON  # breaker trip"


# --------------------------------------------------------------------------- randomness
def demo_rng() -> random.SystemRandom:
    """The DEMONSTRATION's randomness: the OS cryptographic source, blind to any seed."""
    return random.SystemRandom()


def fixture_rng(seed: int) -> random.Random:
    """A seeded FIXTURE stream for the regression gate ONLY. Anyone who knows the seed can
    regenerate everything drawn from it, so a fixture is never the public demonstration."""
    return random.Random(seed)


def _randbytes(rng: random.Random, k: int) -> bytes:
    if isinstance(rng, random.SystemRandom):
        return secrets.token_bytes(k)
    return rng.randbytes(k)


# --------------------------------------------------------------------------- RSA
@dataclass(frozen=True)
class ToyRSAKey:
    """A genuine RSA key pair at a TOY modulus size (see the module honesty note)."""
    n: int
    e: int
    d: int
    p: int
    q: int

    @property
    def bits(self) -> int:
        return self.n.bit_length()

    @property
    def k(self) -> int:
        """Modulus length in octets: every encapsulation is exactly this wide."""
        return (self.n.bit_length() + 7) // 8

    @property
    def public(self) -> Tuple[int, int]:
        return (self.n, self.e)


def _prime_with_top_bits(bits: int, rng: random.Random) -> int:
    import sympy
    while True:
        # Top two bits set, so the product of two such primes has exactly 2 * bits bits.
        cand = int(sympy.nextprime(rng.randrange(3 << (bits - 2), 1 << bits)))
        if cand.bit_length() == bits:
            return cand


def generate_rsa(bits: int = _DEFAULT_RSA_BITS, rng: Optional[random.Random] = None) -> ToyRSAKey:
    """RSA key pair with an exactly ``bits``-bit modulus and e = 65537.

    ``rng`` defaults to the OS cryptographic source (the demonstration); pass
    ``fixture_rng(seed)`` only for a labelled regression fixture.
    """
    if bits % 2 or bits < 64:
        raise ValueError("toy RSA needs an even modulus size of at least 64 bits")
    rng = rng if rng is not None else demo_rng()
    while True:
        p = _prime_with_top_bits(bits // 2, rng)
        q = _prime_with_top_bits(bits // 2, rng)
        phi = (p - 1) * (q - 1)
        if p != q and _gcd(_RSA_E, phi) == 1:
            return ToyRSAKey(n=p * q, e=_RSA_E, d=pow(_RSA_E, -1, phi), p=p, q=q)


def _gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b
    return a


def i2osp(x: int, k: int) -> bytes:
    """RFC 8017 I2OSP: fixed-width big-endian, leading zero octets kept."""
    if x < 0 or x >= 1 << (8 * k):
        raise ValueError("integer too large for the requested width")
    return x.to_bytes(k, "big")


def os2ip(b: bytes) -> int:
    return int.from_bytes(b, "big")


def factor_modulus(n: int) -> Tuple[int, int]:
    """Factor the toy modulus (the step a quantum computer would do at full size)."""
    import sympy
    fs = sympy.factorint(n)
    primes = [p for p, m in fs.items() for _ in range(m)]
    if len(primes) != 2:
        raise ValueError(f"expected a semiprime, got {fs}")
    return int(primes[0]), int(primes[1])


def recover_private_exponent(n: int, e: int) -> int:
    p, q = factor_modulus(n)
    return pow(e, -1, (p - 1) * (q - 1))


# --------------------------------------------------------------------------- RSA-KEM
def exchange_context(master: str = "master", outstation: str = "outstation", ksq: int = 1,
                     version: int = CONTEXT_VERSION) -> bytes:
    """Public exchange context bound into the KDF: version, both endpoints, key-change seq."""
    m, o = master.encode(), outstation.encode()
    return struct.pack(">HH", version, len(m)) + m + struct.pack(">H", len(o)) + o + \
        struct.pack(">I", ksq)


def derive_update_key(z_octets: bytes, context: bytes) -> bytes:
    """HKDF-SHA-256 (RFC 5869): 16-byte Update Key from the encapsulated secret."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(algorithm=hashes.SHA256(), length=UPDATE_KEY_BYTES, salt=None,
                info=KDF_LABEL + b" | " + context).derive(z_octets)


def encapsulate(public: Tuple[int, int], context: bytes,
                rng: Optional[random.Random] = None) -> Tuple[bytes, bytes, int]:
    """RSA-KEM (RFC 5990 Appendix A structure): z uniform in [0, n), one RSA block.

    Returns (encapsulation, update_key, z). The encapsulation is exactly k octets wide.
    """
    n, e = public
    k = (n.bit_length() + 7) // 8
    rng = rng if rng is not None else demo_rng()
    z = rng.randrange(0, n)
    return i2osp(pow(z, e, n), k), derive_update_key(i2osp(z, k), context), z


def decapsulate(n: int, d: int, encapsulation: bytes, context: bytes) -> bytes:
    k = (n.bit_length() + 7) // 8
    if len(encapsulation) != k:
        raise ValueError(f"encapsulation must be exactly {k} octets")
    c = os2ip(encapsulation)
    if c >= n:
        raise ValueError("encapsulation out of range")
    return derive_update_key(i2osp(pow(c, d, n), k), context)


def command_mac(session_key: bytes, command: bytes) -> bytes:
    """DNP3-SA command MAC: HMAC-SHA-256 truncated to 16 octets (IEEE 1815 7.6.1.1)."""
    return hmac.new(session_key, command, hashlib.sha256).digest()[:MAC_TRUNC_BYTES_NETWORKED]


def outstation_accepts(session_key: bytes, command: bytes, mac: bytes) -> bool:
    """The outstation's real check: recompute the MAC and compare (constant time)."""
    return hmac.compare_digest(command_mac(session_key, command), mac)


# --------------------------------------------------------------------------- transcripts
@dataclass(frozen=True)
class PublicTranscript:
    """Everything a wiretap records from one key change, and nothing else."""
    n: int
    e: int
    context: bytes
    encapsulation: bytes          # one fixed-width RSA block
    wrapped_session_key: bytes    # Session Key, AES-wrapped under the Update Key

    def to_wire(self) -> bytes:
        k = (self.n.bit_length() + 7) // 8
        parts = [i2osp(self.n, k), i2osp(self.e, 4), self.context, self.encapsulation,
                 self.wrapped_session_key]
        return b"".join(struct.pack(">H", len(p)) + p for p in parts)

    @classmethod
    def from_wire(cls, wire: bytes) -> "PublicTranscript":
        """Strict parse: exactly five length-prefixed fields, each length matching the bytes
        actually present, nothing left over. A malformed transcript raises ``ValueError``."""
        parts, i = [], 0
        while i < len(wire):
            if len(wire) - i < 2:
                raise ValueError("truncated length prefix")
            (ln,) = struct.unpack(">H", wire[i:i + 2])
            if ln > len(wire) - i - 2:
                raise ValueError("declared field length exceeds the remaining bytes")
            parts.append(wire[i + 2:i + 2 + ln])
            i += 2 + ln
        if len(parts) != 5:
            raise ValueError(f"expected 5 transcript fields, got {len(parts)}")
        n, e, ctx, enc, wrapped = parts
        return cls(n=os2ip(n), e=os2ip(e), context=ctx, encapsulation=enc,
                   wrapped_session_key=wrapped)


@dataclass(frozen=True)
class GroundTruth:
    """Held by the two endpoints. The attacker never receives it; only the acceptance check
    reads it, to confirm that what the attacker derived is exact."""
    rsa: ToyRSAKey
    z: int
    update_key: bytes
    session_key: bytes


def legitimate_key_change(rsa: ToyRSAKey, context: Optional[bytes] = None,
                          rng: Optional[random.Random] = None
                          ) -> Tuple[PublicTranscript, GroundTruth]:
    """Master -> outstation: encapsulate a fresh Update Key, wrap a fresh Session Key."""
    from cryptography.hazmat.primitives.keywrap import aes_key_wrap
    rng = rng if rng is not None else demo_rng()
    context = exchange_context() if context is None else context
    enc, update_key, z = encapsulate(rsa.public, context, rng)
    session_key = _randbytes(rng, SESSION_KEY_BYTES)
    wire = PublicTranscript(n=rsa.n, e=rsa.e, context=context, encapsulation=enc,
                            wrapped_session_key=aes_key_wrap(update_key, session_key))
    return wire, GroundTruth(rsa=rsa, z=z, update_key=update_key, session_key=session_key)


@dataclass(frozen=True)
class ForgedCommand:
    command: bytes
    mac: bytes
    recovered_d: int
    recovered_update_key: bytes
    recovered_session_key: bytes


def crqc_forge(wire: bytes, malicious_command: bytes = _MALICIOUS) -> ForgedCommand:
    """The break, from the recorded wire bytes ALONE: factor n, decapsulate, unwrap, MAC.

    The only input is what a wiretap recorded. The private key comes from factoring, the
    step a quantum computer performs at full size.
    """
    from cryptography.hazmat.primitives.keywrap import aes_key_unwrap
    t = PublicTranscript.from_wire(wire)
    d = recover_private_exponent(t.n, t.e)
    update_key = decapsulate(t.n, d, t.encapsulation, t.context)
    session_key = aes_key_unwrap(update_key, t.wrapped_session_key)
    return ForgedCommand(command=malicious_command, mac=command_mac(session_key, malicious_command),
                         recovered_d=d, recovered_update_key=update_key,
                         recovered_session_key=session_key)


# --------------------------------------------------------------------------- negative control
def legacy_bytewise_transport(update_key: bytes, n: int, e: int) -> List[int]:
    """NEGATIVE CONTROL: the first version's transport, one byte per textbook-RSA block.

    Kept only to show the lookup shortcut works here and not on the RSA-KEM transcript.
    """
    if n <= 256:
        raise ValueError("toy modulus too small to carry a byte")
    return [pow(b, e, n) for b in update_key]


def lookup_table(n: int, e: int) -> Dict[int, int]:
    """256 public encryptions: every possible single byte under (n, e). No private key."""
    return {pow(b, e, n): b for b in range(256)}


def lookup_attack_bytewise(blocks: List[int], n: int, e: int) -> Optional[bytes]:
    """Recover a bytewise-transported key from public values alone (no factoring)."""
    table = lookup_table(n, e)
    try:
        return bytes(table[c] for c in blocks)
    except KeyError:
        return None


def lookup_attack_kem(wire: bytes) -> Optional[bytes]:
    """The same 256-entry lookup against the RSA-KEM transcript: it recovers z only if z is a
    single byte (probability 256 / n), and the Update Key only through z."""
    t = PublicTranscript.from_wire(wire)
    z = lookup_table(t.n, t.e).get(os2ip(t.encapsulation))
    if z is None:
        return None
    k = (t.n.bit_length() + 7) // 8
    return derive_update_key(i2osp(z, k), t.context)


def try_unwrap(update_key: Optional[bytes], wrapped: bytes) -> Optional[bytes]:
    from cryptography.hazmat.primitives.keywrap import InvalidUnwrap, aes_key_unwrap
    if update_key is None:
        return None
    try:
        return aes_key_unwrap(update_key, wrapped)
    except InvalidUnwrap:
        return None


# --------------------------------------------------------------------------- runs
def run_break(bits: int = _DEFAULT_RSA_BITS, rng: Optional[random.Random] = None,
              context: Optional[bytes] = None) -> Dict[str, object]:
    """One end-to-end break. The attacker gets ``wire`` only; ``truth`` is read here, after the
    attack, to confirm exact recovery. ``rng=None`` is the OS-random demonstration."""
    rsa = generate_rsa(bits=bits, rng=rng)
    transcript, truth = legitimate_key_change(rsa, context=context, rng=rng)
    wire = transcript.to_wire()
    forged = crqc_forge(wire)
    return {
        "rsa_bits": rsa.bits,
        "n": rsa.n,
        "wire": wire,
        "d_recovered_correct": forged.recovered_d == truth.rsa.d,
        "update_key_recovered": forged.recovered_update_key == truth.update_key,
        "session_key_recovered": forged.recovered_session_key == truth.session_key,
        "forged_command_accepted": outstation_accepts(truth.session_key, forged.command,
                                                      forged.mac),
    }


def run_negative_control(rng: Optional[random.Random] = None) -> Dict[str, bool]:
    """Lookup vs legacy bytewise transport (breaks it) and vs RSA-KEM (does not)."""
    from cryptography.hazmat.primitives.keywrap import aes_key_wrap
    rsa = generate_rsa(rng=rng)
    transcript, truth = legitimate_key_change(rsa, rng=rng)
    # Legacy: the same Update Key and wrapped Session Key, transported bytewise.
    blocks = legacy_bytewise_transport(truth.update_key, rsa.n, rsa.e)
    uk_legacy = lookup_attack_bytewise(blocks, rsa.n, rsa.e)
    sk_legacy = try_unwrap(uk_legacy, aes_key_wrap(truth.update_key, truth.session_key))
    legacy_forged = sk_legacy is not None and outstation_accepts(
        truth.session_key, _MALICIOUS, command_mac(sk_legacy, _MALICIOUS))
    # RSA-KEM: the lookup finds nothing, so the attacker has no Session Key; its best
    # forgery (a guessed key) is rejected.
    uk_kem = lookup_attack_kem(transcript.to_wire())
    sk_kem = try_unwrap(uk_kem, transcript.wrapped_session_key)
    guess = sk_kem if sk_kem is not None else bytes(SESSION_KEY_BYTES)
    kem_forged = outstation_accepts(truth.session_key, _MALICIOUS, command_mac(guess, _MALICIOUS))
    return {"legacy_key_recovered": uk_legacy == truth.update_key,
            "legacy_forgery_accepted": legacy_forged,
            "kem_key_recovered": uk_kem is not None and uk_kem == truth.update_key,
            "kem_forgery_accepted": kem_forged}


FIXTURE_SEEDS = (7, 11, 23)


def main() -> int:
    try:
        import cryptography  # noqa: F401
        import sympy  # noqa: F401
    except Exception:
        print("  SKIPPED: cryptography or sympy not installed (skip-green)")
        print("CRQC KEY-TRANSPORT BREAK SELFTEST OK")
        return 0
    # The checks below seed the GLOBAL ``random`` to show the demonstration ignores it; the
    # regression gate runs self-tests in one process, so restore the caller's state after.
    state = random.getstate()
    try:
        return _selftest()
    finally:
        random.setstate(state)


def _selftest() -> int:
    ok = True

    # [1]-[3] THE DEMONSTRATION: OS randomness, attacker reads the wire only.
    random.seed(7)   # a known simulation seed must not influence the demonstration
    r = run_break()
    ok1 = bool(r["d_recovered_correct"])
    print(f"  [{'PASS' if ok1 else 'FAIL'}] [1] KEY RECOVERY FROM THE WIRE: factoring the "
          f"{r['rsa_bits']}-bit toy modulus in the recorded transcript (the step a quantum "
          f"computer does at 2048 bits) recovers the exact private exponent; key material "
          f"drawn from the OS cryptographic source, not a seed")
    ok &= ok1
    ok2 = bool(r["update_key_recovered"]) and bool(r["session_key_recovered"])
    print(f"  [{'PASS' if ok2 else 'FAIL'}] [2] UNWRAP CHAIN (REAL crypto): the recovered key "
          f"decapsulates the one-block RSA-KEM secret, HKDF-SHA-256 gives the Update Key, which "
          f"AES-unwraps the Session Key (RFC 3394) -- both exact")
    ok &= ok2
    ok3 = bool(r["forged_command_accepted"])
    print(f"  [{'PASS' if ok3 else 'FAIL'}] [3] FORGERY ACCEPTED: a breaker-trip command MACed "
          f"with the recovered Session Key (HMAC-SHA-256, 16 octets, IEEE 1815 7.6.1.1) passes "
          f"the outstation's real verification")
    ok &= ok3

    # [4] NEGATIVE CONTROL: the lookup shortcut.
    nc = run_negative_control()
    ok4 = (nc["legacy_key_recovered"] and nc["legacy_forgery_accepted"]
           and not nc["kem_key_recovered"] and not nc["kem_forgery_accepted"])
    print(f"  [{'PASS' if ok4 else 'FAIL'}] [4] NEGATIVE CONTROL: a 256-entry table of public "
          f"encryptions recovers a bytewise-transported Update Key and forges an accepted "
          f"command WITHOUT factoring (the first version's shortcut); against the RSA-KEM "
          f"transcript it recovers nothing and its forgery is rejected")
    ok &= ok4

    # [5] FIXTURES vs DEMONSTRATION randomness.
    fx = [run_break(rng=fixture_rng(s))["wire"] for s in FIXTURE_SEEDS]
    fx_again = [run_break(rng=fixture_rng(s))["wire"] for s in FIXTURE_SEEDS]
    random.seed(7)
    demo_a = run_break()["n"]
    random.seed(7)
    demo_b = run_break()["n"]
    ok5 = fx == fx_again and len(set(fx)) == len(fx) and demo_a != demo_b \
        and r["n"] not in (demo_a, demo_b)
    print(f"  [{'PASS' if ok5 else 'FAIL'}] [5] FIXTURES ARE FIXTURES: seeded regression "
          f"fixtures (seeds {list(FIXTURE_SEEDS)}) reproduce byte for byte; the demonstration "
          f"ignores the simulation seed (three runs after random.seed(7), three different "
          f"moduli)")
    ok &= ok5

    print("  [note] TOY: the 96-bit modulus, the classical factoriser, and RSA-KEM (RFC 5990 "
          "structure, illustrative) in place of DNP3-SA method <68> RSAES-OAEP. REAL: RSA math, "
          "HKDF, AES Key Wrap, HMAC. Factoring is the demonstrated practical recovery route "
          "after the identified shortcuts are removed; RSA-2048 needs a quantum computer that "
          "does not exist (Gidney 2025); quam.crypto.shor_demo runs Shor at N=15")
    print("CRQC KEY-TRANSPORT BREAK SELFTEST " + ("OK" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
