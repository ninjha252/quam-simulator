"""A1 — byte-accurate IEC 60870-5-104 (APCI + ASDU) codec.

IEC 60870-5-104 is the TCP/IP profile of the IEC 60870-5 telecontrol companion
standard, the protocol Industroyer/CrashOverride abused in the 2016 Kyiv blackout
(``quam/threats/industroyer.py`` runs the select-before-operate FSM at the
*semantic* level; this module gives that behaviour a *byte-accurate* wire form).

Frame model (IEC 60870-5-104 §5, IEC 60870-5-101 §7 for the ASDU)
-----------------------------------------------------------------
An **APDU** = an **APCI** (6 octets) optionally followed by an **ASDU**:

    +------+--------+------+------+------+------+  = APCI (6 octets)
    | 0x68 | length | CF1  | CF2  | CF3  | CF4  |
    +------+--------+------+------+------+------+
    | ASDU (only in I-format frames) ...       |
    +------------------------------------------+

* **Start** = 0x68 (fixed).
* **Length** = octets following the length field = 4 control octets + len(ASDU).
  Range 4..253 (max APDU 255 octets total).
* The **control field** (CF1..CF4) selects one of three formats by CF1's low bits:
  - **I-format** (information transfer): CF1 bit0 = 0. Carries a 15-bit send
    sequence number N(S) and a 15-bit receive sequence number N(R):
    ``CF1 = (N(S) << 1) & 0xFE``, ``CF2 = (N(S) >> 7) & 0xFF``,
    ``CF3 = (N(R) << 1) & 0xFE``, ``CF4 = (N(R) >> 7) & 0xFF``. Followed by an ASDU.
  - **S-format** (numbered supervisory): CF1 = 0x01, CF2 = 0x00; CF3/CF4 = N(R).
  - **U-format** (unnumbered control): CF1 bits1..0 = ``11``. TESTFR/STOPDT/STARTDT
    act/con bits live in CF1 bits 2..7; CF2/CF3/CF4 = 0.

The **ASDU** (I-format only) is, for the IEC-104 profile with its fixed field
widths (IEC 60870-5-104 §7.1):

    TypeID(1) | VSQ(1) | COT(1) | OA(1) | CA(2, LE) | { IOA(3, LE) | IEs } ...

* **VSQ** (variable structure qualifier): bit7 = SQ, bits0..6 = number of objects.
* **COT** (cause of transmission): 2 octets in IEC-104 = a cause octet (bit7 T=test,
  bit6 P/N=neg-confirm, bits0..5 cause) + an **originator address** octet (OA).
* **CA** (common address of ASDU): 2 octets, little-endian.
* Each information object: **IOA** = 3 octets little-endian, then the information
  elements for the type.

All multi-octet fields in IEC 60870-5 are **little-endian** (least significant
octet first), including addresses, the IOA, and IEEE-754 measured values.

Cited vs project-own
--------------------
Every constant, offset and field width here is **cited** to IEC 60870-5-104 /
IEC 60870-5-101 and cross-checked against Wireshark's ``iec60870_104`` /
``iec60870_asdu`` dissectors. The choice of
*which* types to implement (C_SC_NA_1, C_DC_NA_1, M_ME_NC_1) is scoped to what
QuAM's Industroyer/telemetry scenarios need; it is not a claim that the profile is
exhaustively implemented.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from enum import IntEnum
from typing import List, Optional

START_68: int = 0x68

# --- Type identifications (IEC 60870-5-101 §7.2.1.1; the subset QuAM needs) ---
class TypeID(IntEnum):
    M_SP_NA_1 = 1     # single-point information (monitoring)
    M_ME_NA_1 = 9     # measured value, normalised
    M_ME_NC_1 = 13    # measured value, short floating point (telemetry)
    C_SC_NA_1 = 45    # single command
    C_DC_NA_1 = 46    # double command


# --- Cause of transmission (IEC 60870-5-101 §7.2.3) ---
class COT(IntEnum):
    SPONTANEOUS = 3
    ACTIVATION = 6
    ACTIVATION_CON = 7
    ACTIVATION_TERM = 10
    INTROGEN = 20     # interrogated by station interrogation


# --- U-format control-field function bytes (CF1) (IEC 60870-5-104 §5.3, Fig.8) --
U_STARTDT_ACT: int = 0x07
U_STARTDT_CON: int = 0x0B
U_STOPDT_ACT: int = 0x13
U_STOPDT_CON: int = 0x23
U_TESTFR_ACT: int = 0x43
U_TESTFR_CON: int = 0x83


# ===========================================================================
# APCI control-field encoders (the three frame formats)
# ===========================================================================

def encode_apci_i(n_send: int, n_recv: int, asdu: bytes) -> bytes:
    """Encode a complete I-format APDU carrying ``asdu``.

    N(S)/N(R) are 15-bit counters; the low bit of CF1 (0) marks the I-format.
    """
    if not 0 <= n_send <= 0x7FFF or not 0 <= n_recv <= 0x7FFF:
        raise ValueError("N(S)/N(R) must be 15-bit")
    cf1 = (n_send << 1) & 0xFE
    cf2 = (n_send >> 7) & 0xFF
    cf3 = (n_recv << 1) & 0xFE
    cf4 = (n_recv >> 7) & 0xFF
    control = bytes((cf1, cf2, cf3, cf4))
    length = len(control) + len(asdu)
    if not 4 <= length <= 253:
        raise ValueError(f"APDU length {length} out of range 4..253")
    return bytes((START_68, length)) + control + asdu


def encode_apci_s(n_recv: int) -> bytes:
    """Encode an S-format (supervisory) APDU acknowledging up to N(R)."""
    cf1, cf2 = 0x01, 0x00
    cf3 = (n_recv << 1) & 0xFE
    cf4 = (n_recv >> 7) & 0xFF
    return bytes((START_68, 0x04, cf1, cf2, cf3, cf4))


def encode_apci_u(function: int) -> bytes:
    """Encode a U-format (unnumbered) APDU (STARTDT/STOPDT/TESTFR act|con)."""
    return bytes((START_68, 0x04, function & 0xFF, 0x00, 0x00, 0x00))


# ===========================================================================
# ASDU encoders
# ===========================================================================

def _asdu_header(type_id: int, n_objs: int, cot: int, ca: int,
                 originator: int = 0, sq: bool = False,
                 test: bool = False, negative: bool = False) -> bytes:
    """The 6-octet IEC-104 ASDU header (TypeID, VSQ, COT, OA, CA)."""
    vsq = ((0x80 if sq else 0x00) | (n_objs & 0x7F))
    cot_octet = (cot & 0x3F) | (0x80 if test else 0) | (0x40 if negative else 0)
    return struct.pack("<BBBBH", type_id & 0xFF, vsq, cot_octet, originator & 0xFF, ca & 0xFFFF)


def _ioa(addr: int) -> bytes:
    """3-octet little-endian Information Object Address."""
    if not 0 <= addr <= 0xFFFFFF:
        raise ValueError("IOA must fit in 3 octets")
    return bytes((addr & 0xFF, (addr >> 8) & 0xFF, (addr >> 16) & 0xFF))


def encode_single_command(ioa: int, on: bool, select: bool, *,
                          ca: int = 1, cot: int = COT.ACTIVATION,
                          qu: int = 0, originator: int = 0) -> bytes:
    """C_SC_NA_1 (45): single command.

    The information element is the **SCO** octet (IEC 60870-5-101 §7.2.6.15):
    bit7 = S/E (1 = select, 0 = execute), bits2..6 = QU (qualifier of command),
    bit0 = SCS (0 = OFF, 1 = ON), bit1 reserved(0). This is the exact byte
    Industroyer's select-before-operate breaker command carries.
    """
    sco = (0x80 if select else 0x00) | ((qu & 0x1F) << 2) | (0x01 if on else 0x00)
    header = _asdu_header(TypeID.C_SC_NA_1, 1, cot, ca, originator)
    return header + _ioa(ioa) + bytes((sco,))


def encode_double_command(ioa: int, dcs: int, select: bool, *,
                          ca: int = 1, cot: int = COT.ACTIVATION,
                          qu: int = 0, originator: int = 0) -> bytes:
    """C_DC_NA_1 (46): double command.

    The **DCO** octet (IEC 60870-5-101 §7.2.6.16): bit7 = S/E, bits2..6 = QU,
    bits0..1 = DCS (1 = OFF, 2 = ON; 0 and 3 are 'not permitted').
    """
    if dcs not in (0, 1, 2, 3):
        raise ValueError("DCS must be 0..3 (1=off, 2=on)")
    dco = (0x80 if select else 0x00) | ((qu & 0x1F) << 2) | (dcs & 0x03)
    header = _asdu_header(TypeID.C_DC_NA_1, 1, cot, ca, originator)
    return header + _ioa(ioa) + bytes((dco,))


def encode_measured_short_float(ioa: int, value: float, *,
                                ca: int = 1, cot: int = COT.SPONTANEOUS,
                                qds: int = 0, originator: int = 0) -> bytes:
    """M_ME_NC_1 (13): measured value, short floating point.

    Information element = IEEE-754 single (4 octets, **little-endian**) followed by
    a 1-octet **QDS** quality descriptor (IEC 60870-5-101 §7.2.6.3): bit7 IV
    (invalid), bit6 NT, bit5 SB, bit4 BL, bit0 OV (overflow).
    """
    header = _asdu_header(TypeID.M_ME_NC_1, 1, cot, ca, originator)
    return header + _ioa(ioa) + struct.pack("<f", float(value)) + bytes((qds & 0xFF,))


# ===========================================================================
# Independent decoder — parses APDU bytes per the standard (NOT by inverting
# the encoders above). Used by the self-test as a second reading of the bytes.
# ===========================================================================

@dataclass
class InfoObject:
    ioa: int
    elements: dict = field(default_factory=dict)


@dataclass
class Apdu:
    fmt: str                      # "I" | "S" | "U"
    length: int
    n_send: Optional[int] = None
    n_recv: Optional[int] = None
    u_function: Optional[int] = None
    type_id: Optional[int] = None
    n_objects: Optional[int] = None
    sq: Optional[bool] = None
    cot: Optional[int] = None
    test: Optional[bool] = None
    negative: Optional[bool] = None
    originator: Optional[int] = None
    common_address: Optional[int] = None
    objects: List[InfoObject] = field(default_factory=list)


def decode_apdu(buf: bytes) -> Apdu:
    """Decode a single IEC-104 APDU from ``buf`` (must start at the 0x68 start byte).

    Independent parser: reads the start/length, classifies the frame format from
    CF1's low bits, extracts N(S)/N(R) or the U-function, and for I-format walks the
    ASDU header and each information object's IOA + information elements. Raises on a
    malformed frame (bad start, length mismatch, unknown type).
    """
    if len(buf) < 6:
        raise ValueError("APDU shorter than APCI")
    if buf[0] != START_68:
        raise ValueError(f"bad start octet {buf[0]:#04x} (expected 0x68)")
    length = buf[1]
    total = length + 2
    if len(buf) < total:
        raise ValueError(f"buffer {len(buf)} shorter than declared APDU {total}")
    cf1, cf2, cf3, cf4 = buf[2], buf[3], buf[4], buf[5]

    if (cf1 & 0x01) == 0:                                   # I-format
        n_send = (cf1 >> 1) | (cf2 << 7)
        n_recv = (cf3 >> 1) | (cf4 << 7)
        asdu = buf[6:total]
        apdu = Apdu(fmt="I", length=length, n_send=n_send, n_recv=n_recv)
        _decode_asdu(asdu, apdu)
        return apdu
    if (cf1 & 0x03) == 0x01:                                # S-format
        n_recv = (cf3 >> 1) | (cf4 << 7)
        return Apdu(fmt="S", length=length, n_recv=n_recv)
    # U-format (cf1 & 0x03) == 0x03
    return Apdu(fmt="U", length=length, u_function=cf1)


def _decode_asdu(asdu: bytes, apdu: Apdu) -> None:
    if len(asdu) < 6:
        raise ValueError("ASDU shorter than its 6-octet header")
    type_id = asdu[0]
    vsq = asdu[1]
    cot_octet = asdu[2]
    originator = asdu[3]
    common_address = asdu[4] | (asdu[5] << 8)
    n_objs = vsq & 0x7F
    sq = bool(vsq & 0x80)
    apdu.type_id = type_id
    apdu.n_objects = n_objs
    apdu.sq = sq
    apdu.cot = cot_octet & 0x3F
    apdu.test = bool(cot_octet & 0x80)
    apdu.negative = bool(cot_octet & 0x40)
    apdu.originator = originator
    apdu.common_address = common_address

    pos = 6
    for _ in range(n_objs):
        if pos + 3 > len(asdu):
            raise ValueError("truncated IOA")
        ioa = asdu[pos] | (asdu[pos + 1] << 8) | (asdu[pos + 2] << 16)
        pos += 3
        obj = InfoObject(ioa=ioa)
        if type_id == TypeID.C_SC_NA_1:
            sco = asdu[pos]; pos += 1
            obj.elements = {"select": bool(sco & 0x80), "qu": (sco >> 2) & 0x1F,
                            "scs_on": bool(sco & 0x01)}
        elif type_id == TypeID.C_DC_NA_1:
            dco = asdu[pos]; pos += 1
            obj.elements = {"select": bool(dco & 0x80), "qu": (dco >> 2) & 0x1F,
                            "dcs": dco & 0x03}
        elif type_id == TypeID.M_ME_NC_1:
            value = struct.unpack("<f", asdu[pos:pos + 4])[0]; pos += 4
            qds = asdu[pos]; pos += 1
            obj.elements = {"value": value, "qds": qds}
        elif type_id == TypeID.M_ME_NA_1:
            nva = struct.unpack("<h", asdu[pos:pos + 2])[0]; pos += 2
            qds = asdu[pos]; pos += 1
            obj.elements = {"nva": nva, "qds": qds}
        elif type_id == TypeID.M_SP_NA_1:
            siq = asdu[pos]; pos += 1
            obj.elements = {"spi": bool(siq & 0x01), "quality": siq & 0xF0}
        else:
            raise ValueError(f"decoder does not implement TypeID {type_id}")
        apdu.objects.append(obj)


__all__ = [
    "TypeID", "COT", "START_68",
    "U_STARTDT_ACT", "U_STARTDT_CON", "U_STOPDT_ACT", "U_STOPDT_CON",
    "U_TESTFR_ACT", "U_TESTFR_CON",
    "encode_apci_i", "encode_apci_s", "encode_apci_u",
    "encode_single_command", "encode_double_command", "encode_measured_short_float",
    "Apdu", "InfoObject", "decode_apdu",
]
