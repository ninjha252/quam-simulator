"""DNP3-SA style application-layer authentication over REAL IEC-104 frames (G3).

WHAT THIS MODELS -- CORRECTED 2026-09-21 AGAINST THE ACTUAL STANDARD
--------------------------------------------------------------------
This module implements a STATIC PRE-SHARED SYMMETRIC KEY + truncated HMAC. That is
the IEEE 1815-2012 DNP3-SA shape. It is NOT the shape of IEC 62351-5:2023, which the
supplied preview shows to be a three-tier hierarchy WITH ROTATION:

    public key certificates (8.3.2)
      -> Station Association (8.3) + Update Keys derivation (8.3.10)
        -> Session Key Change (8.4)
          -> Secure Data Exchange (8.5)

The module was originally presented as "IEC 62351-5 style". That was too generous to
itself and is corrected here. 62351-5:2023 supersedes this mechanism for the
IEC 60870-5 family; DNP3-SA remains deployed in the field, so modelling it is still
worthwhile -- but it must be labelled as what it is.

The full correction is given in this docstring.

WHAT THIS CLOSES
----------------
Why this module matters: an Industroyer-style
``C_SC_NA_1`` breaker-open command raises **ZERO** alerts from Suricata 8.0.7 with
the ET Open ruleset, because it is byte-indistinguishable from a legitimate
operator command. An IDS answers "well-formed / known-bad?", never "authorised?".

G3 supplies the control that DOES answer it, operating on the REAL bytes the A1
codec produces rather than on an abstract message object: an application-layer
authentication value over the command ASDU, in the style of IEC 62351-5 and its
close relative IEEE 1815-2012 DNP3 Secure Authentication.

DESIGN CHOICE: A SEPARATE AUTHENTICATION ASDU
---------------------------------------------
The auth value travels in its OWN ASDU rather than being appended to the command.
Two reasons, one practical and one methodological:

  * the command ASDU stays BYTE-IDENTICAL, so every A1/A3 artefact (the hand-verified
    frames, the tshark-clean captures, the Industroyer PCAP) remains valid evidence;
  * it mirrors how DNP3-SA actually works -- authentication is its own message
    exchange, not a field smuggled into the request.

The type ID used is in the IEC 60870-5-101 PRIVATE range. That specific value is a
PROJECT-OWN choice, not a standard assignment -- the real 62351-5 ASDU definitions
live in the paywalled standard. Flagged, not hidden.

THE POINT OF THE EXERCISE -- READ THIS BEFORE QUOTING ANY RESULT
-----------------------------------------------------------------
This control STOPS the forged command, and that is a real result. Its limitation is
that key compromise yields valid commands: an adversary who obtains the key (a stolen
engineering workstation, an extracted RTU credential -- exactly the Industroyer
tradecraft) produces perfectly valid authentication values.
``forge_with_compromised_key`` exists so that failure is DEMONSTRATED, not asserted.

SCOPE OF THAT CLAIM -- be precise, this was overstated once already:

  * In the STATIC-PSK mechanism implemented here, and in a naive deployment, the
    exposure is UNBOUNDED: one stolen key forges indefinitely.
  * Under IEC 62351-5:2023 it is BOUNDED BY ROTATION -- Session Key Change (8.4)
    limits the window to one session-key lifetime. Do NOT cite this module as
    showing 62351-5 fails "forever". It does not show that.
  * What survives in BOTH cases: the security is COMPUTATIONAL. 62351-5:2023's
    hierarchy rests on public key certificates (8.3.2) and cryptographic curves
    (9.2.5), so a CRQC breaks key ESTABLISHMENT and HNDL applies to recorded
    traffic; and a compromised station issues valid commands for as long as its
    credential is honoured.

That last point is the contrast QMA is measured against: a Wegman-Carter MAC keyed by
FRESH QKD bits is information-theoretically secure per message, so no amount of
computation breaks it and compromise forges nothing beyond the bits actually leaked.

CITATION STATUS
---------------
  * HMAC-SHA-256 -- RFC 2104 / FIPS 198-1, freely available, cited exactly.
  * Truncation lengths -- **VERIFIED** against the full IEEE Std 1815-2012
    (clause 7.6.1.1; MAC algorithm enumeration). 16 octets networked, 8 serial.
    Reading it corrected this module's default, which had been 8.
  * VERIFIED from the supplied IEC 62351-5:2023 preview: it is application-layer
    only (5.4.2); it covers IEC 60870-5-101/-102/-103/-104 and DNP3 (clause 1,
    Table 1); it uses sequence numbers against replay (5.3.4).
  * STILL UNVERIFIED: the authentication ASDU type identifier and field layouts
    (8.3.5 / 8.4.2 / 8.5.2) and the algorithm list (9.2.2) are in the technical
    clauses, which the free preview omits. ``AUTH_TYPE_ID`` stays project-own.

"""

from __future__ import annotations

import hmac
import struct
from hashlib import sha256
from typing import Optional, Tuple

from quam.comms.wire.iec104 import COT, _asdu_header, _ioa

__all__ = [
    "AUTH_TYPE_ID", "MAC_TRUNC_BYTES_SERIAL", "MAC_TRUNC_BYTES_NETWORKED",
    "MAC_TRUNC_BYTES_DEFAULT", "MAC_TRUNC_BYTES_SHORT", "MAC_TRUNC_BYTES_LONG",
    "auth_value", "encode_auth_asdu", "decode_auth_asdu", "verify",
    "SequenceTracker", "forge_with_compromised_key",
]

#: Type ID carrying the authentication value. PROJECT-OWN choice inside the
#: IEC 60870-5-101 private range -- NOT a standard assignment. The real 62351-5
#: ASDU identifiers are in the paywalled standard.
AUTH_TYPE_ID = 0xB0  # 176

# HMAC truncation lengths -- VERIFIED 2026-09-21 against the full IEEE Std
# 1815-2012 (clause 7.6.1.1, printed p242; MAC algorithm enumeration, PDF p761):
#
#     <1> HMAC SHA-1   truncated to  4 octets (serial)   -- no longer recommended
#     <2> HMAC SHA-1   truncated to 10 octets (networked)
#     <3> HMAC SHA-256 truncated to  8 octets (serial)
#     <4> HMAC SHA-256 truncated to 16 octets (networked)
#
# and, verbatim from 7.6.1.1: "the truncated value shall be 16 octets. On serial
# implementations, it can be 8 octets. However, the longest practical MAC should
# be used whenever possible. This shall be the default MAC algorithm."
#
# CORRECTION (2026-09-21): this module previously DEFAULTED to 8 octets and
# described it as "the low-bandwidth choice appropriate to SCADA telegrams".
# That was wrong on both counts -- 8 octets is specifically the SERIAL option,
# and IEC 60870-5-104 is a NETWORKED (TCP/IP) protocol, so the conformant
# default here is 16. The old default understated the MAC by 8 bytes and
# misattributed the reason.
MAC_TRUNC_BYTES_SERIAL = 8
MAC_TRUNC_BYTES_NETWORKED = 16

#: Default for this simulator: IEC-104 is networked, so 16 octets (algorithm <4>).
MAC_TRUNC_BYTES_DEFAULT = MAC_TRUNC_BYTES_NETWORKED

# Backwards-compatible aliases for the pre-correction names.
MAC_TRUNC_BYTES_SHORT = MAC_TRUNC_BYTES_SERIAL
MAC_TRUNC_BYTES_LONG = MAC_TRUNC_BYTES_NETWORKED


def auth_value(command_asdu: bytes, key: bytes, seq: int, user: int = 1,
               trunc: int = MAC_TRUNC_BYTES_DEFAULT) -> bytes:
    """Truncated HMAC-SHA-256 over (sequence || user || command ASDU).

    The sequence number and user are INSIDE the MAC, so neither can be altered
    without detection -- that is what makes replay and user-substitution fail
    rather than merely being noticed.
    """
    if trunc not in (MAC_TRUNC_BYTES_SERIAL, MAC_TRUNC_BYTES_NETWORKED):
        raise ValueError(
            f"truncation must be {MAC_TRUNC_BYTES_SERIAL} (serial, IEEE 1815 "
            f"algorithm <3>) or {MAC_TRUNC_BYTES_NETWORKED} (networked, <4>) octets")
    msg = struct.pack("<IB", seq & 0xFFFFFFFF, user & 0xFF) + command_asdu
    return hmac.new(key, msg, sha256).digest()[:trunc]


def encode_auth_asdu(command_asdu: bytes, key: bytes, seq: int, user: int = 1,
                     *, ca: int = 1, originator: int = 0,
                     trunc: int = MAC_TRUNC_BYTES_DEFAULT) -> bytes:
    """The authentication ASDU accompanying ``command_asdu``.

    Layout: standard 6-octet IEC-104 ASDU header, one information object at
    IOA 0, then CSQ(4, LE) || USER(1) || truncated MAC.
    """
    body = _ioa(0) + struct.pack("<IB", seq & 0xFFFFFFFF, user & 0xFF)
    body += auth_value(command_asdu, key, seq, user, trunc)
    return _asdu_header(AUTH_TYPE_ID, 1, COT.ACTIVATION, ca, originator) + body


def decode_auth_asdu(asdu: bytes) -> Tuple[int, int, bytes]:
    """Parse an authentication ASDU -> ``(seq, user, mac)``."""
    if len(asdu) < 6 + 3 + 5:
        raise ValueError("authentication ASDU too short")
    if asdu[0] != AUTH_TYPE_ID:
        raise ValueError(f"not an authentication ASDU (type {asdu[0]})")
    body = asdu[6 + 3:]
    seq, user = struct.unpack("<IB", body[:5])
    return seq, user, body[5:]


class SequenceTracker:
    """Monotonic sequence state -- the anti-replay half of the control.

    A captured, perfectly valid (command, auth) pair must not be reusable. Real
    62351-5 / DNP3-SA achieve this with challenge freshness or a monotonic
    counter; this models the counter.
    """

    def __init__(self) -> None:
        self._last: dict = {}

    def check_and_update(self, user: int, seq: int) -> bool:
        last = self._last.get(user)
        if last is not None and seq <= last:
            return False
        self._last[user] = seq
        return True


def verify(command_asdu: bytes, auth_asdu: bytes, key: bytes,
           tracker: Optional[SequenceTracker] = None,
           trunc: int = MAC_TRUNC_BYTES_DEFAULT) -> Tuple[bool, str]:
    """Authenticate a command against its auth ASDU.

    Returns ``(ok, reason)``. ``reason`` is why it failed, so a defense provider
    can record a specific cause rather than a bare boolean.
    """
    try:
        seq, user, mac = decode_auth_asdu(auth_asdu)
    except ValueError as exc:
        return False, f"malformed_auth_asdu: {exc}"
    if len(mac) != trunc:
        return False, f"mac_length_{len(mac)}_expected_{trunc}"
    expected = auth_value(command_asdu, key, seq, user, trunc)
    if not hmac.compare_digest(mac, expected):
        return False, "mac_mismatch"
    if tracker is not None and not tracker.check_and_update(user, seq):
        return False, "replay_or_stale_sequence"
    return True, "ok"


def forge_with_compromised_key(command_asdu: bytes, stolen_key: bytes, seq: int,
                               user: int = 1,
                               trunc: int = MAC_TRUNC_BYTES_DEFAULT) -> bytes:
    """Produce a VALID auth ASDU from a stolen key -- the honest failure mode.

    Not an attack on the cryptography; it is the point. DNP3-SA authenticates with
    a long-lived shared secret, so key compromise yields valid commands for as long
    as that secret stands. Industroyer-class adversaries obtain exactly such
    credentials.

    CAVEAT (corrected 2026-09-21): "unlimited" applies to the static-PSK mechanism
    modelled here. IEC 62351-5:2023 bounds the same exposure to one session-key
    lifetime via Session Key Change (8.4). Cite accordingly.
    """
    return encode_auth_asdu(command_asdu, stolen_key, seq, user, trunc=trunc)
