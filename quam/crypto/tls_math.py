"""IEC 62351-3 / TLS 1.3 cost model for the IEC-104 TCP profile (G2).

WHY THIS MODULE EXISTS
----------------------
TLS is the single most widely deployed real security control on an IEC 60870-5-104
link -- IEC 62351-3 profiles it for the TCP/IP transport profile -- and this
simulator did not model it AT ALL. Every "classical baseline" arm was therefore
missing the control a real utility is most likely to actually have switched on.

WHAT IT GIVES, AND WHAT IT DOES NOT
-----------------------------------
TLS supplies confidentiality + integrity + (with mutual certs) authentication of the
CHANNEL. It does not authorise an individual command: an attacker who holds a valid
client certificate, or who has compromised an engineering workstation that already
holds one, speaks perfectly valid TLS. That is precisely the Industroyer situation
(A5: a protocol-valid C_SC_NA_1 is byte-indistinguishable from a legitimate operator
command), and it is why TLS is modelled here as a SEPARATE control from
``iec62351_5_auth``.

Its security is COMPUTATIONAL. A TLS 1.3 session keyed by classical ECDHE (X25519 /
secp256r1, the 62351-3 profile's usual choice) is retroactively breakable by a
cryptographically-relevant quantum computer, so recorded ciphertext is exposed under
harvest-now-decrypt-later. That is the same limitation established for PQC's
predecessors and is the property the quantum arm is measured against.

CITATION STATUS
---------------
Split deliberately, because the two halves have different availability:

  * TLS 1.3 record/handshake MECHANICS -- RFC 8446, which is FREELY available and
    is cited here by section. These constants are verifiable by anyone.
  * IEC 62351-3's PROFILING of TLS (mandated cipher suites, certificate handling,
    renegotiation rules) -- PAYWALLED IEC standard, cited structurally only and
    flagged NOT-VERBATIM-VERIFIED, exactly as ``quam/defenses/controls.py`` does.

Do not attribute a specific number to 62351-3 from this module without checking the
purchased standard.
"""

from __future__ import annotations

import math
from typing import Dict, Tuple

__all__ = [
    "RECORD_HEADER_BYTES", "INNER_CONTENT_TYPE_BYTES", "AEAD_TAG_BYTES",
    "MAX_RECORD_PLAINTEXT_BYTES", "CIPHER_SUITES", "DEFAULT_CIPHER_SUITE",
    "record_overhead_bytes", "records_for_payload", "wrap_overhead_bytes",
    "handshake_rtts", "handshake_latency_s", "session_overhead_ratio",
    "confidentiality_is_computational", "harvestable_bytes",
]

#: TLSCiphertext header: opaque_type(1) + legacy_record_version(2) + length(2).
#: CITED: RFC 8446 section 5.2 ("Record Payload Protection").
RECORD_HEADER_BYTES = 5

#: TLSInnerPlaintext appends the real content type after the payload.
#: CITED: RFC 8446 section 5.2.
INNER_CONTENT_TYPE_BYTES = 1

#: AEAD authentication tag length for every TLS 1.3 mandatory-to-implement suite
#: (AES-GCM and ChaCha20-Poly1305 all use a 16-byte tag).
#: CITED: RFC 8446 section 5.2 + the AEAD definitions it references.
AEAD_TAG_BYTES = 16

#: Maximum TLSPlaintext fragment: 2^14 bytes.
#: CITED: RFC 8446 section 5.1 ("Record Layer").
MAX_RECORD_PLAINTEXT_BYTES = 1 << 14

#: TLS 1.3 cipher suites, with a nominal per-byte AEAD cost.
#: The BYTE COUNTS are RFC 8446 facts. The ``aead_ns_per_byte`` figures are
#: PROJECT-OWN order-of-magnitude placeholders for software AEAD on an embedded
#: SCADA gateway -- they are NOT measured and NOT from any standard. They exist so
#: latency is not silently zero; flag them if a reported number depends on them.
CIPHER_SUITES: Dict[str, Dict[str, float]] = {
    "TLS_AES_128_GCM_SHA256": {"tag_bytes": 16, "aead_ns_per_byte": 3.0},
    "TLS_AES_256_GCM_SHA384": {"tag_bytes": 16, "aead_ns_per_byte": 4.0},
    "TLS_CHACHA20_POLY1305_SHA256": {"tag_bytes": 16, "aead_ns_per_byte": 5.0},
}

DEFAULT_CIPHER_SUITE = "TLS_AES_128_GCM_SHA256"


def record_overhead_bytes(cipher_suite: str = DEFAULT_CIPHER_SUITE) -> int:
    """Bytes added to ONE TLS record beyond its plaintext.

    header(5) + inner content type(1) + AEAD tag(16) = 22 bytes for every
    TLS 1.3 suite. RFC 8446 section 5.2.
    """
    suite = CIPHER_SUITES.get(cipher_suite)
    if suite is None:
        raise KeyError(f"unknown cipher suite {cipher_suite!r}; "
                       f"known: {sorted(CIPHER_SUITES)}")
    return RECORD_HEADER_BYTES + INNER_CONTENT_TYPE_BYTES + int(suite["tag_bytes"])


def records_for_payload(payload_bytes: int) -> int:
    """How many TLS records a payload occupies (2^14 plaintext limit)."""
    if payload_bytes <= 0:
        return 0
    return math.ceil(payload_bytes / MAX_RECORD_PLAINTEXT_BYTES)


def wrap_overhead_bytes(payload_bytes: int,
                        cipher_suite: str = DEFAULT_CIPHER_SUITE) -> int:
    """Total TLS byte overhead for a payload of ``payload_bytes``."""
    return records_for_payload(payload_bytes) * record_overhead_bytes(cipher_suite)


def session_overhead_ratio(payload_bytes: int,
                           cipher_suite: str = DEFAULT_CIPHER_SUITE) -> float:
    """Overhead as a FRACTION of the payload.

    This is the number that matters for SCADA and the reason this model earns its
    place: an IEC-104 control APDU is tiny (a C_SC_NA_1 APDU is on the order of
    16 bytes), so a fixed 22-byte record overhead more than DOUBLES it. TLS is
    cheap on bulk transfer and expensive on telegram-sized control traffic.
    """
    if payload_bytes <= 0:
        return 0.0
    return wrap_overhead_bytes(payload_bytes, cipher_suite) / payload_bytes


def handshake_rtts(resumption: bool = False, early_data: bool = False) -> float:
    """Round trips before application data may flow.

    CITED: RFC 8446 section 2 -- TLS 1.3's full handshake is 1-RTT; PSK resumption
    with early data is 0-RTT. (TLS 1.2, which 62351-3 editions have also permitted,
    is 2-RTT; not modelled here -- this module is TLS 1.3 only and says so.)
    """
    if resumption and early_data:
        return 0.0
    return 1.0


def handshake_latency_s(rtt_s: float, resumption: bool = False,
                        early_data: bool = False) -> float:
    """Wall-clock delay before the first protected APDU can be sent."""
    return handshake_rtts(resumption, early_data) * float(rtt_s)


def confidentiality_is_computational(key_exchange: str = "ecdhe") -> bool:
    """Is this session's confidentiality only computationally secure?

    True for classical key exchange (ECDHE over X25519/secp256r1) -- the usual
    62351-3 profile -- which a CRQC breaks retroactively, so recorded traffic is
    exposed under harvest-now-decrypt-later. A hybrid PQC key exchange removes the
    retroactive break but replaces it with PQC's own assumptions, and is
    still not information-theoretic. Mirrors
    ``quam.crypto.pqc_math.confidentiality_is_computational``.
    """
    return str(key_exchange).strip().lower() in {"ecdhe", "dhe", "rsa", "x25519",
                                                 "secp256r1", "classical"}


def harvestable_bytes(payload_bytes: int, n_messages: int,
                      cipher_suite: str = DEFAULT_CIPHER_SUITE) -> int:
    """Ciphertext an HNDL adversary records for later decryption.

    The whole protected stream is harvestable, overhead included -- the adversary
    stores what crosses the wire, not just the plaintext it will eventually recover.
    """
    per_msg = payload_bytes + wrap_overhead_bytes(payload_bytes, cipher_suite)
    return max(0, int(per_msg) * int(n_messages))
