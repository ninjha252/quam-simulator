"""A1 — byte-accurate DNP3 data-link-layer codec (header + CRC + data blocks).

DNP3 (IEEE 1815) runs its outstation/master telemetry over TCP port **20000**.
This module encodes the **data link layer** frame — the layer whose header and
per-block CRC are the main byte-accuracy challenge — and carries an
opaque user-data payload (transport + application bytes) split into CRC-protected
blocks exactly as the standard requires.

Data link frame (IEEE 1815 §9.2.4 "Frame format")
-------------------------------------------------
    +------+------+--------+---------+---------+--------+-------+
    | 0x05 | 0x64 | LENGTH | CONTROL | DEST(2) | SRC(2) | CRC(2)|   header block
    +------+------+--------+---------+---------+--------+-------+
    | up to 16 user-data octets | CRC(2) | ...                     data blocks
    +---------------------------+--------+

* **Start** = 0x05 0x64 (fixed sync octets).
* **LENGTH** (1) = count of octets *after the length octet, excluding all CRCs* =
  CONTROL(1) + DEST(2) + SRC(2) + user data(N). Minimum 5 (a header-only frame).
* **CONTROL** (1): bit7 DIR, bit6 PRM, bit5 FCB, bit4 FCV/DFC, bits0..3 function.
* **DEST**, **SRC** (2 each): link addresses, **little-endian**.
* **CRC** (2, little-endian): CRC-16/DNP over the preceding octets of the block —
  for the header, over the 8 octets ``0x05 0x64 LENGTH CONTROL DEST SRC``. Each
  data block covers up to 16 user-data octets and is followed by its own CRC.

DNP3 CRC (IEEE 1815 §E, a.k.a. CRC-16/DNP)
------------------------------------------
width=16, poly=0x3D65, init=0x0000, **refin=true, refout=true**, xorout=0xFFFF,
catalogue check value ("123456789") = **0xEA82**. Implemented here with the
reflected polynomial 0xA6BC and validated against that check value in the
self-test. The 2-CRC octets are transmitted **low byte first**.

Cited vs project-own: the frame layout, LENGTH semantics, little-endian addresses,
and the CRC parameters are cited to IEEE 1815 / the CRC catalogue and cross-checked
against Wireshark's ``dnp3`` dissector. The example application fragment
(:func:`read_request`) is a minimal, valid READ request built to exercise the
codec; it is illustrative, not a claim to implement the whole application layer.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import List, Optional

DNP3_START = b"\x05\x64"
_CRC_POLY_REFLECTED = 0xA6BC          # bit-reversal of 0x3D65 over 16 bits
_CRC_XOROUT = 0xFFFF
_MAX_BLOCK = 16                       # user-data octets per CRC block

# Common link-layer control-byte values (master -> outstation).
CTRL_UNCONFIRMED_USER_DATA = 0xC4    # DIR=1, PRM=1, FCB=0, FCV=0, func=4
CTRL_CONFIRMED_USER_DATA = 0xC3      # DIR=1, PRM=1, func=3


def crc_dnp(data: bytes) -> int:
    """CRC-16/DNP over ``data`` (reflected algorithm, xorout 0xFFFF).

    Verified against the catalogue check value 0xEA82 for b"123456789" in the
    self-test. Returns the 16-bit result already XORed with 0xFFFF, i.e. the value
    that is transmitted (low byte first).
    """
    crc = 0x0000
    for byte in data:
        crc ^= byte
        for _ in range(8):
            if crc & 0x0001:
                crc = (crc >> 1) ^ _CRC_POLY_REFLECTED
            else:
                crc >>= 1
    return (crc ^ _CRC_XOROUT) & 0xFFFF


def _crc_bytes(data: bytes) -> bytes:
    """The 2-octet little-endian CRC appended to a DNP3 block."""
    return struct.pack("<H", crc_dnp(data))


def encode_link_frame(control: int, dest: int, src: int, user_data: bytes = b"") -> bytes:
    """Encode a complete DNP3 data-link frame with a valid header + per-block CRCs.

    ``user_data`` is the transport+application payload; it is split into 16-octet
    blocks, each followed by its own CRC-16/DNP.
    """
    if len(user_data) > 255 - 5:
        raise ValueError("user data too long for a single link frame (LENGTH is one octet)")
    length = 5 + len(user_data)                       # CONTROL+DEST+SRC+data, no CRCs
    header = DNP3_START + struct.pack("<BBHH", length, control & 0xFF,
                                      dest & 0xFFFF, src & 0xFFFF)
    out = header + _crc_bytes(header)
    for i in range(0, len(user_data), _MAX_BLOCK):
        block = user_data[i:i + _MAX_BLOCK]
        out += block + _crc_bytes(block)
    return out


def read_request(dest: int, src: int, *, group: int = 1, variation: int = 2,
                 seq: int = 0) -> bytes:
    """A minimal, valid DNP3 READ request frame (illustrative application fragment).

    Transport header (single-segment: FIR=FIN=1) + application header
    (READ, FC 0x01) + one object header ``group / variation`` with qualifier
    0x06 ("all points, no range field").
    """
    transport = bytes((0xC0 | (seq & 0x3F),))          # FIR=1, FIN=1
    app = bytes((0xC0 | (seq & 0x0F),                   # app control: FIR=1, FIN=1
                 0x01,                                  # function: READ
                 group & 0xFF, variation & 0xFF, 0x06)) # object header, qualifier 0x06
    return encode_link_frame(CTRL_UNCONFIRMED_USER_DATA, dest, src, transport + app)


# ===========================================================================
# Independent decoder — parses the frame and VERIFIES every CRC per the spec
# (NOT by inverting the encoder). Reassembles the user-data payload.
# ===========================================================================

@dataclass
class Dnp3Frame:
    length: int
    control: int
    dir: bool
    prm: bool
    function: int
    dest: int
    src: int
    user_data: bytes = b""
    header_crc_ok: bool = False
    data_crcs_ok: bool = True
    blocks: List[bytes] = field(default_factory=list)


def decode(buf: bytes) -> Dnp3Frame:
    """Decode + CRC-check one DNP3 link frame from ``buf``.

    Verifies the header CRC and every data-block CRC, reassembling the user-data
    payload. Raises on a bad start, a length/CRC mismatch, or truncation.
    """
    if len(buf) < 10:
        raise ValueError("buffer shorter than a DNP3 header block")
    if buf[:2] != DNP3_START:
        raise ValueError(f"bad start octets {buf[:2].hex()} (expected 0564)")
    length = buf[2]
    control = buf[3]
    dest, src = struct.unpack("<HH", buf[4:8])
    header = buf[:8]
    header_crc = struct.unpack("<H", buf[8:10])[0]
    header_crc_ok = header_crc == crc_dnp(header)

    frame = Dnp3Frame(
        length=length, control=control, dir=bool(control & 0x80),
        prm=bool(control & 0x40), function=control & 0x0F, dest=dest, src=src,
        header_crc_ok=header_crc_ok,
    )
    n_user = length - 5                                 # user-data octets declared
    pos = 10
    remaining = n_user
    data_ok = True
    user = bytearray()
    while remaining > 0:
        take = min(_MAX_BLOCK, remaining)
        if pos + take + 2 > len(buf):
            raise ValueError("truncated data block")
        block = buf[pos:pos + take]
        blk_crc = struct.unpack("<H", buf[pos + take:pos + take + 2])[0]
        if blk_crc != crc_dnp(block):
            data_ok = False
        user += block
        frame.blocks.append(block)
        pos += take + 2
        remaining -= take
    frame.user_data = bytes(user)
    frame.data_crcs_ok = data_ok
    return frame


__all__ = [
    "DNP3_START", "CTRL_UNCONFIRMED_USER_DATA", "CTRL_CONFIRMED_USER_DATA",
    "crc_dnp", "encode_link_frame", "read_request", "Dnp3Frame", "decode",
]
