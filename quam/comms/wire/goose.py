"""A1 — byte-accurate IEC 61850-8-1 GOOSE codec (EtherType 0x88B8, ASN.1 BER).

GOOSE (Generic Object Oriented Substation Event) is the layer-2 publish/subscribe
mechanism IEC 61850 uses for fast protection signalling (trips, interlocks). Unlike
the other three protocols it is **not** over TCP/UDP: it is a raw Ethernet frame
with EtherType **0x88B8**, so in a capture it stands alone at layer 2.

Frame model (IEC 61850-8-1 §A.3 / Annex A)
------------------------------------------
    Ethernet II : dst(6) src(6) [VLAN 0x8100 TCI(2)] ethertype=0x88B8(2)
    Link header : APPID(2) Length(2) Reserved1(2) Reserved2(2)          = 8 octets
    GOOSE APDU  : ASN.1 BER, outer tag 0x61 (goosePdu)

* **APPID** (2, big-endian): application identifier (GOOSE range 0x0000..0x3FFF).
* **Length** (2, big-endian): octets from APPID to the end = **len(APDU) + 8**
  (it counts the APPID/Length/Reserved header itself, per libIEC61850 and the
  standard).
* **Reserved1/Reserved2** (2 each): 0x0000 in a normal (non-simulated,
  non-secured) frame.

GOOSE APDU (ASN.1 BER, context tags — verified against libIEC61850)
-------------------------------------------------------------------
Outer ``goosePdu`` = tag **0x61**, then in order:

  0x80 gocbRef (VisibleString)     0x85 stNum (Unsigned)
  0x81 timeAllowedToLive (Unsigned) 0x86 sqNum (Unsigned)
  0x82 datSet (VisibleString)      0x87 test/simulation (Boolean)
  0x83 goID (VisibleString)        0x88 confRev (Unsigned)
  0x84 t (UtcTime, 8 octets)       0x89 ndsCom (Boolean)
                                   0x8a numDatSetEntries (Unsigned)
                                   0xab allData (constructed sequence of Data)

Each **Data** element inside allData is an MMS ``Data`` CHOICE with its own context
tag: boolean 0x83, bit-string 0x84, integer 0x85, unsigned 0x86, floating-point
0x87 (encoded 0x08 exponent-width octet + 4-octet IEEE-754 single, big-endian).

**UtcTime (t)** = 4 octets seconds-since-epoch (big-endian) + 3 octets fraction of
second + 1 octet TimeQuality (IEC 61850-8-1; SNTP-style timestamp).

BER length: short form for < 128; long form 0x81 LL for 128..255, 0x82 LLLL for
256..65535 (verified against libIEC61850's ``ber_encoder.c``).

Cited vs project-own: the EtherType, the 8-octet link header + its length
semantics, every BER tag value and the UtcTime/float encodings are cited to
IEC 61850-8-1 and to the libIEC61850 reference implementation, and cross-checked
against Wireshark's ``goose`` dissector.
The dataset *contents* (which Data elements a scenario publishes) are project-own.

FLAGGED as not authoritatively verified: the TimeQuality octet's exact bit
semantics were taken from IEC 61850-7-2's TimeQuality definition (bit7
LeapSecondsKnown, bit6 ClockFailure, bit5 ClockNotSynchronized, bits4..0 accuracy).
The self-test writes 0x0A and only asserts the byte round-trips; it does not assert
a particular accuracy reading.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

ETHERTYPE_GOOSE: int = 0x88B8
VLAN_TPID: int = 0x8100

# GOOSE APDU context tags (IEC 61850-8-1 / libIEC61850).
TAG_GOOSE_PDU = 0x61
TAG_GOCBREF = 0x80
TAG_TIME_ALLOWED = 0x81
TAG_DATSET = 0x82
TAG_GOID = 0x83
TAG_T = 0x84
TAG_STNUM = 0x85
TAG_SQNUM = 0x86
TAG_TEST = 0x87            # "simulation" in newer editions, "test" historically
TAG_CONFREV = 0x88
TAG_NDSCOM = 0x89
TAG_NUM_ENTRIES = 0x8A
TAG_ALLDATA = 0xAB

# MMS Data CHOICE context tags (inside allData).
DATA_ARRAY = 0xA1
DATA_STRUCTURE = 0xA2
DATA_BOOLEAN = 0x83
DATA_BITSTRING = 0x84
DATA_INTEGER = 0x85
DATA_UNSIGNED = 0x86
DATA_FLOAT = 0x87
DATA_OCTETSTRING = 0x89
DATA_VISIBLESTRING = 0x8A


# ===========================================================================
# Minimal ASN.1 BER encode helpers
# ===========================================================================

def ber_length(n: int) -> bytes:
    """BER length octets: short form < 128, else 0x81 LL / 0x82 LLLL / 0x83 LLLLLL."""
    if n < 0x80:
        return bytes((n,))
    if n <= 0xFF:
        return bytes((0x81, n))
    if n <= 0xFFFF:
        return bytes((0x82, (n >> 8) & 0xFF, n & 0xFF))
    return bytes((0x83, (n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF))


def tlv(tag: int, content: bytes) -> bytes:
    """A tag/length/value triplet."""
    return bytes((tag,)) + ber_length(len(content)) + content


def _unsigned_content(v: int) -> bytes:
    """Minimal big-endian unsigned content, prefixed with 0x00 if the MSB is set.

    Matches libIEC61850's ``encodeUInt32``: the value is a non-negative integer
    encoded in the fewest octets, with a leading zero octet inserted when the top
    bit would otherwise read as a sign bit.
    """
    if v == 0:
        return b"\x00"
    out = bytearray()
    x = v
    while x > 0:
        out.insert(0, x & 0xFF)
        x >>= 8
    if out[0] & 0x80:
        out.insert(0, 0x00)
    return bytes(out)


def _integer_content(v: int) -> bytes:
    """Minimal two's-complement big-endian signed integer content."""
    if v == 0:
        return b"\x00"
    length = (v.bit_length() + 8) // 8 if v > 0 else ((v + 1).bit_length() + 8) // 8
    while True:
        try:
            b = v.to_bytes(length, "big", signed=True)
            return b
        except OverflowError:
            length += 1


# -- Data element builders --------------------------------------------------

def data_boolean(value: bool) -> bytes:
    """MMS boolean Data element (canonical BER: TRUE = 0xFF, FALSE = 0x00)."""
    return tlv(DATA_BOOLEAN, b"\xff" if value else b"\x00")


def data_integer(value: int) -> bytes:
    return tlv(DATA_INTEGER, _integer_content(value))


def data_unsigned(value: int) -> bytes:
    return tlv(DATA_UNSIGNED, _unsigned_content(value))


def data_float(value: float) -> bytes:
    """MMS floating-point Data element: 0x08 exponent-width + IEEE-754 single (BE)."""
    return tlv(DATA_FLOAT, b"\x08" + struct.pack(">f", float(value)))


def data_bitstring(bits: bytes, unused_bits: int = 0) -> bytes:
    """MMS bit-string Data element: leading unused-bit count + the bit octets.

    Used for the IEC 61850 ``Quality`` attribute (a 13-bit bit-string -> 2 octets
    with 3 unused bits).
    """
    return tlv(DATA_BITSTRING, bytes((unused_bits & 0x07,)) + bits)


# ===========================================================================
# UtcTime
# ===========================================================================

def encode_utctime(t_s: float, quality: int = 0x0A) -> bytes:
    """8-octet IEC 61850 UtcTime: seconds(4, BE) + fraction(3) + TimeQuality(1)."""
    sec = int(t_s)
    frac = t_s - sec
    frac24 = int(round(frac * (1 << 24))) & 0xFFFFFF
    return struct.pack(">I", sec & 0xFFFFFFFF) + bytes(
        ((frac24 >> 16) & 0xFF, (frac24 >> 8) & 0xFF, frac24 & 0xFF, quality & 0xFF))


# ===========================================================================
# GOOSE encoder
# ===========================================================================

@dataclass
class GooseConfig:
    """Header fields of a GOOSE publication (the control-block identity + counters)."""

    gocb_ref: str = "IED1CFG/LLN0$GO$gcb0"
    time_allowed_to_live_ms: int = 2000
    dataset: str = "IED1CFG/LLN0$GOOSE1"
    go_id: str = "IED1"
    st_num: int = 1
    sq_num: int = 0
    test: bool = False
    conf_rev: int = 1
    nds_com: bool = False


def encode_apdu(cfg: GooseConfig, data_elements: List[bytes], t_s: float) -> bytes:
    """Encode the GOOSE APDU (the 0x61 goosePdu) from ``cfg`` + Data elements."""
    all_data = b"".join(data_elements)
    body = (
        tlv(TAG_GOCBREF, cfg.gocb_ref.encode("ascii"))
        + tlv(TAG_TIME_ALLOWED, _unsigned_content(cfg.time_allowed_to_live_ms))
        + tlv(TAG_DATSET, cfg.dataset.encode("ascii"))
        + tlv(TAG_GOID, cfg.go_id.encode("ascii"))
        + tlv(TAG_T, encode_utctime(t_s))
        + tlv(TAG_STNUM, _unsigned_content(cfg.st_num))
        + tlv(TAG_SQNUM, _unsigned_content(cfg.sq_num))
        + tlv(TAG_TEST, b"\xff" if cfg.test else b"\x00")
        + tlv(TAG_CONFREV, _unsigned_content(cfg.conf_rev))
        + tlv(TAG_NDSCOM, b"\xff" if cfg.nds_com else b"\x00")
        + tlv(TAG_NUM_ENTRIES, _unsigned_content(len(data_elements)))
        + tlv(TAG_ALLDATA, all_data)
    )
    return tlv(TAG_GOOSE_PDU, body)


def encode_link_pdu(apdu: bytes, appid: int = 0x0001) -> bytes:
    """Wrap the APDU in the 8-octet GOOSE link header (APPID/Length/Reserved)."""
    length = len(apdu) + 8                       # counts APPID+Length+Reserved1+2
    return struct.pack(">HHHH", appid & 0xFFFF, length & 0xFFFF, 0, 0) + apdu


def encode_frame(cfg: GooseConfig, data_elements: List[bytes], t_s: float, *,
                 dst_mac: str = "01:0c:cd:01:00:01", src_mac: str = "00:11:22:33:44:55",
                 appid: int = 0x0001, vlan: Optional[Tuple[int, int]] = None) -> bytes:
    """Encode a complete GOOSE Ethernet frame (dst/src MAC + EtherType + link + APDU).

    ``vlan`` optionally inserts an 802.1Q tag as ``(priority, vlan_id)``.
    """
    apdu = encode_apdu(cfg, data_elements, t_s)
    link = encode_link_pdu(apdu, appid)
    dst = _mac(dst_mac)
    src = _mac(src_mac)
    eth = dst + src
    if vlan is not None:
        priority, vid = vlan
        tci = ((priority & 0x7) << 13) | (vid & 0x0FFF)
        eth += struct.pack(">HH", VLAN_TPID, tci)
    eth += struct.pack(">H", ETHERTYPE_GOOSE) + link
    return eth


def _mac(s: str) -> bytes:
    hexs = s.replace(":", "").replace("-", "")
    if len(hexs) != 12:
        raise ValueError(f"bad MAC {s!r}")
    return bytes(int(hexs[i:i + 2], 16) for i in range(0, 12, 2))


# ===========================================================================
# Independent decoder — a genuine BER/TLV walker over the frame bytes (NOT by
# inverting the encoder). Returns the header fields + a decoded field map.
# ===========================================================================

@dataclass
class GooseFrame:
    dst_mac: str
    src_mac: str
    ethertype: int
    appid: int
    length: int
    fields: Dict[str, Any] = field(default_factory=dict)
    all_data: List[Any] = field(default_factory=list)


def _read_tlv(buf: bytes, pos: int) -> Tuple[int, int, bytes, int]:
    """Read one TLV at ``pos``; return (tag, length, content, next_pos)."""
    tag = buf[pos]
    ln = buf[pos + 1]
    pos += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    content = buf[pos:pos + ln]
    return tag, ln, content, pos + ln


def _decode_data(content: bytes) -> List[Any]:
    """Decode the Data elements inside allData into Python values."""
    out: List[Any] = []
    pos = 0
    while pos < len(content):
        tag, ln, val, pos = _read_tlv(content, pos)
        if tag == DATA_BOOLEAN:
            out.append(bool(val[0]))
        elif tag == DATA_INTEGER:
            out.append(int.from_bytes(val, "big", signed=True))
        elif tag == DATA_UNSIGNED:
            out.append(int.from_bytes(val, "big", signed=False))
        elif tag == DATA_FLOAT:
            out.append(struct.unpack(">f", val[1:5])[0])   # skip exponent-width octet
        elif tag == DATA_BITSTRING:
            out.append(("bitstring", val[0], val[1:].hex()))
        elif tag in (DATA_VISIBLESTRING, DATA_OCTETSTRING):
            out.append(val)
        else:
            out.append(("tag", hex(tag), val.hex()))
    return out


def decode_frame(buf: bytes) -> GooseFrame:
    """Decode a complete GOOSE Ethernet frame from ``buf``."""
    dst = ":".join(f"{b:02x}" for b in buf[0:6])
    src = ":".join(f"{b:02x}" for b in buf[6:12])
    pos = 12
    if struct.unpack(">H", buf[pos:pos + 2])[0] == VLAN_TPID:
        pos += 4                                        # skip 802.1Q tag
    ethertype = struct.unpack(">H", buf[pos:pos + 2])[0]
    pos += 2
    if ethertype != ETHERTYPE_GOOSE:
        raise ValueError(f"ethertype {ethertype:#06x} != 0x88B8 (not GOOSE)")
    appid, length, _r1, _r2 = struct.unpack(">HHHH", buf[pos:pos + 8])
    pos += 8
    tag, ln, body, _ = _read_tlv(buf, pos)
    if tag != TAG_GOOSE_PDU:
        raise ValueError(f"outer tag {tag:#04x} != 0x61 (not a goosePdu)")

    frame = GooseFrame(dst_mac=dst, src_mac=src, ethertype=ethertype,
                       appid=appid, length=length)
    p = 0
    while p < len(body):
        t, l, v, p = _read_tlv(body, p)
        if t == TAG_GOCBREF:
            frame.fields["gocbRef"] = v.decode("ascii", "replace")
        elif t == TAG_TIME_ALLOWED:
            frame.fields["timeAllowedToLive"] = int.from_bytes(v, "big")
        elif t == TAG_DATSET:
            frame.fields["datSet"] = v.decode("ascii", "replace")
        elif t == TAG_GOID:
            frame.fields["goID"] = v.decode("ascii", "replace")
        elif t == TAG_T:
            sec = int.from_bytes(v[0:4], "big")
            frac = int.from_bytes(v[4:7], "big")
            frame.fields["t"] = {"seconds": sec, "fraction": frac, "quality": v[7]}
        elif t == TAG_STNUM:
            frame.fields["stNum"] = int.from_bytes(v, "big")
        elif t == TAG_SQNUM:
            frame.fields["sqNum"] = int.from_bytes(v, "big")
        elif t == TAG_TEST:
            frame.fields["test"] = bool(v[0])
        elif t == TAG_CONFREV:
            frame.fields["confRev"] = int.from_bytes(v, "big")
        elif t == TAG_NDSCOM:
            frame.fields["ndsCom"] = bool(v[0])
        elif t == TAG_NUM_ENTRIES:
            frame.fields["numDatSetEntries"] = int.from_bytes(v, "big")
        elif t == TAG_ALLDATA:
            frame.all_data = _decode_data(v)
    return frame


__all__ = [
    "ETHERTYPE_GOOSE", "GooseConfig",
    "ber_length", "tlv", "encode_utctime",
    "data_boolean", "data_integer", "data_unsigned", "data_float", "data_bitstring",
    "encode_apdu", "encode_link_pdu", "encode_frame",
    "GooseFrame", "decode_frame",
]
