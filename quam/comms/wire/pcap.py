"""A2 — PCAP capture writer + synthetic Ethernet/IPv4/TCP(/UDP) encapsulation.

QuAM is a **research/educational co-simulation testbed**. This module turns the
byte-accurate application frames produced by :mod:`quam.comms.wire` (IEC-104,
Modbus/TCP, DNP3, GOOSE) into a capture file that opens in a
standard dissector (Wireshark / tshark / Zeek / Suricata) so the synthetic traffic
of a scenario can be inspected and taught exactly as a real packet trace would be.
There are no real devices and no real network: every byte here is synthesised in
process and written to a file.

pcap vs pcapng — the decision
-----------------------------
We emit **classic pcap** (libpcap ``.pcap``), not pcapng. Rationale:

* *Stdlib only.* The classic format is a fixed 24-byte global header + a fixed
  16-byte per-record header + raw packet bytes — encodable with :mod:`struct`
  alone. pcapng is a block/option TLV container (SHB, IDB, EPB, options,
  padding-to-4) that is materially more code for zero benefit here.
* *Universality.* Every dissector reads classic pcap; it is the lowest common
  denominator and is what teaching material assumes.
* *One interface, one link type.* pcapng's headline features (multiple
  interfaces, per-interface metadata, name-resolution and comment blocks) buy us
  nothing: a QuAM capture is a single synthetic Ethernet segment (``LINKTYPE_
  ETHERNET`` / EN10MB). Nanosecond resolution — pcapng's other draw — is
  available in classic pcap too, via the ``0xa1b23c4d`` magic (see
  :class:`PcapWriter`), so we do not need pcapng for timestamp precision either.

Timestamps carry the **simulation's own clock**, so the capture timeline matches
the scenario (a frame emitted at sim-time ``t_s`` lands at ``t_s`` in the trace).

Cited constants
---------------
* pcap global/record header layout and the microsecond/nanosecond magic numbers:
  libpcap ``pcap/pcap.h`` and the *PCAP Capture File Format* draft
  (draft-gharris-opsawg-pcap). ``LINKTYPE_ETHERNET = 1`` (tcpdump link-layer
  header types registry).
* Ethernet II, IPv4 (RFC 791) and TCP (RFC 793) / UDP (RFC 768) header layouts and
  the Internet checksum (RFC 1071).

Everything else (the synthetic MAC/IP addresses, port assignment) is project-own
scaffolding whose only job is to make the application payload dissectable.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# --- Cited constants ---------------------------------------------------------
PCAP_MAGIC_USEC: int = 0xA1B2C3D4   # libpcap: timestamps are seconds + microseconds
PCAP_MAGIC_NSEC: int = 0xA1B23C4D   # libpcap: timestamps are seconds + nanoseconds
PCAP_VERSION_MAJOR: int = 2
PCAP_VERSION_MINOR: int = 4
LINKTYPE_ETHERNET: int = 1          # tcpdump link-layer header type EN10MB

ETHERTYPE_IPV4: int = 0x0800
ETHERTYPE_GOOSE: int = 0x88B8       # IEC 61850-8-1 GOOSE (IEEE EtherType registry)

IPPROTO_TCP: int = 6
IPPROTO_UDP: int = 17

# Default well-known server ports (used to pick the right dissector in tshark).
PORT_IEC104: int = 2404
PORT_MODBUS: int = 502
PORT_DNP3: int = 20000


def inet_checksum(data: bytes) -> int:
    """RFC 1071 one's-complement Internet checksum over ``data``.

    Sums the buffer as 16-bit big-endian words (a trailing odd byte is padded with
    a zero low byte), folds the carries, and returns the one's complement. Used for
    both the IPv4 header checksum and the TCP/UDP checksum (over the pseudo-header).
    """
    if len(data) % 2:
        data = data + b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _mac(s: str) -> bytes:
    """Parse ``"01:0c:cd:01:00:01"`` (or 12 hex chars) into 6 bytes."""
    hexs = s.replace(":", "").replace("-", "")
    if len(hexs) != 12:
        raise ValueError(f"bad MAC {s!r}")
    return bytes(int(hexs[i:i + 2], 16) for i in range(0, 12, 2))


def _ip(s: str) -> bytes:
    """Parse dotted-quad IPv4 into 4 bytes."""
    parts = s.split(".")
    if len(parts) != 4:
        raise ValueError(f"bad IPv4 {s!r}")
    return bytes(int(p) & 0xFF for p in parts)


def ethernet_frame(dst_mac: str, src_mac: str, ethertype: int, payload: bytes) -> bytes:
    """Ethernet II frame: dst(6) + src(6) + ethertype(2, big-endian) + payload.

    No FCS: capture files do not include the 4-byte Ethernet CRC (the NIC strips it
    before the packet reaches the capture stack), so a dissector never expects one.
    """
    return _mac(dst_mac) + _mac(src_mac) + struct.pack(">H", ethertype) + payload


def ipv4_header(src_ip: str, dst_ip: str, proto: int, payload_len: int,
                ident: int = 0) -> bytes:
    """20-byte IPv4 header (RFC 791) with a correct header checksum, DF set.

    ``payload_len`` is the length of everything after the IPv4 header (the L4
    header + its data), used to fill Total Length.
    """
    version_ihl = 0x45                      # IPv4, IHL=5 (20 bytes, no options)
    dscp_ecn = 0x00
    total_length = 20 + payload_len
    flags_frag = 0x4000                     # Don't Fragment
    ttl = 64
    header = struct.pack(
        ">BBHHHBBH4s4s",
        version_ihl, dscp_ecn, total_length, ident & 0xFFFF, flags_frag,
        ttl, proto, 0, _ip(src_ip), _ip(dst_ip),
    )
    checksum = inet_checksum(header)
    return header[:10] + struct.pack(">H", checksum) + header[12:]


def _l4_checksum(src_ip: str, dst_ip: str, proto: int, l4: bytes) -> int:
    """TCP/UDP checksum over the IPv4 pseudo-header + the L4 segment (RFC 793/768)."""
    pseudo = _ip(src_ip) + _ip(dst_ip) + struct.pack(">BBH", 0, proto, len(l4))
    return inet_checksum(pseudo + l4)


def tcp_segment(src_port: int, dst_port: int, seq: int, ack: int,
                payload: bytes, src_ip: str, dst_ip: str,
                flags: int = 0x18, window: int = 8192) -> bytes:
    """20-byte TCP header (RFC 793) + payload, with a correct checksum.

    ``flags`` defaults to PSH|ACK (0x18) — a mid-stream data segment. ``seq``/``ack``
    are supplied by the caller (:class:`PcapWriter` tracks them per flow so a
    dissector sees a coherent byte stream).
    """
    data_offset = (5 << 4)                  # 5 * 32-bit words = 20 bytes, no options
    header0 = struct.pack(
        ">HHIIBBHHH",
        src_port, dst_port, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
        data_offset, flags & 0xFF, window, 0, 0,
    )
    seg = header0 + payload
    checksum = _l4_checksum(src_ip, dst_ip, IPPROTO_TCP, seg)
    return seg[:16] + struct.pack(">H", checksum) + seg[18:]


def udp_datagram(src_port: int, dst_port: int, payload: bytes,
                 src_ip: str, dst_ip: str) -> bytes:
    """8-byte UDP header (RFC 768) + payload, with a correct checksum."""
    length = 8 + len(payload)
    header = struct.pack(">HHHH", src_port, dst_port, length, 0)
    dgram = header + payload
    checksum = _l4_checksum(src_ip, dst_ip, IPPROTO_UDP, dgram)
    if checksum == 0:
        checksum = 0xFFFF                    # RFC 768: 0 means "no checksum"; send ~0
    return dgram[:6] + struct.pack(">H", checksum) + dgram[8:]


@dataclass
class Endpoint:
    """Synthetic L2/L3/L4 identity of one side of a flow (project-own scaffolding)."""

    mac: str
    ip: str
    port: int


@dataclass
class PcapWriter:
    """Accumulates packet records and serialises a classic-pcap byte stream.

    Two layers of API:

    * :meth:`add_raw` — append an already-built link-layer (Ethernet) frame at a
      given simulation time. Used directly for GOOSE (a layer-2 protocol).
    * :meth:`add_tcp` / :meth:`add_udp` — wrap an application payload in synthetic
      Ethernet+IPv4+TCP/UDP so a TCP/UDP application protocol (IEC-104, Modbus,
      DNP3) becomes dissectable. Per-flow TCP sequence/ack numbers are tracked so
      the capture reads as a coherent byte stream (no dissector reassembly errors).

    ``nanosecond=True`` switches the file magic to ``0xa1b23c4d`` and stores the
    sub-second timestamp field as nanoseconds; otherwise microseconds.
    """

    nanosecond: bool = False
    snaplen: int = 65535
    _records: List[Tuple[int, int, bytes]] = field(default_factory=list)
    # Per-flow TCP state: (src_ip,src_port,dst_ip,dst_port) -> next seq number.
    _tcp_seq: Dict[Tuple[str, int, str, int], int] = field(default_factory=dict)

    # -- timing -------------------------------------------------------------
    def _split_time(self, t_s: float) -> Tuple[int, int]:
        sec = int(t_s)
        frac = t_s - sec
        if self.nanosecond:
            sub = int(round(frac * 1_000_000_000))
            if sub >= 1_000_000_000:
                sec += 1
                sub -= 1_000_000_000
        else:
            sub = int(round(frac * 1_000_000))
            if sub >= 1_000_000:
                sec += 1
                sub -= 1_000_000
        return sec, sub

    # -- packet append ------------------------------------------------------
    def add_raw(self, t_s: float, frame: bytes) -> None:
        """Append a complete link-layer frame captured at simulation time ``t_s``."""
        sec, sub = self._split_time(float(t_s))
        self._records.append((sec, sub, bytes(frame)))

    def add_tcp(self, t_s: float, src: Endpoint, dst: Endpoint, payload: bytes,
                flags: int = 0x18) -> None:
        """Wrap ``payload`` as Ethernet/IPv4/TCP from ``src`` to ``dst`` at ``t_s``.

        The TCP sequence number advances by the payload length per flow, and the
        ack is the peer flow's current sequence, so a dissector reconstructs an
        ordered stream. Payload-free control segments (SYN etc.) are not modelled;
        every application frame is a PSH|ACK data segment by default.
        """
        fwd = (src.ip, src.port, dst.ip, dst.port)
        rev = (dst.ip, dst.port, src.ip, src.port)
        seq = self._tcp_seq.get(fwd, 1)
        ack = self._tcp_seq.get(rev, 1)
        seg = tcp_segment(src.port, dst.port, seq, ack, payload, src.ip, dst.ip,
                          flags=flags)
        ip = ipv4_header(src.ip, dst.ip, IPPROTO_TCP, len(seg), ident=len(self._records) + 1)
        frame = ethernet_frame(dst.mac, src.mac, ETHERTYPE_IPV4, ip + seg)
        self._tcp_seq[fwd] = seq + len(payload)
        self.add_raw(t_s, frame)

    def add_udp(self, t_s: float, src: Endpoint, dst: Endpoint, payload: bytes) -> None:
        """Wrap ``payload`` as Ethernet/IPv4/UDP from ``src`` to ``dst`` at ``t_s``."""
        dgram = udp_datagram(src.port, dst.port, payload, src.ip, dst.ip)
        ip = ipv4_header(src.ip, dst.ip, IPPROTO_UDP, len(dgram), ident=len(self._records) + 1)
        frame = ethernet_frame(dst.mac, src.mac, ETHERTYPE_IPV4, ip + dgram)
        self.add_raw(t_s, frame)

    # -- serialisation ------------------------------------------------------
    def global_header(self) -> bytes:
        """The 24-byte classic-pcap global header."""
        magic = PCAP_MAGIC_NSEC if self.nanosecond else PCAP_MAGIC_USEC
        return struct.pack(
            "<IHHiIII",
            magic, PCAP_VERSION_MAJOR, PCAP_VERSION_MINOR,
            0,                 # thiszone (GMT to local correction)
            0,                 # sigfigs (timestamp accuracy)
            self.snaplen,      # snaplen
            LINKTYPE_ETHERNET, # network / link-layer type
        )

    def to_bytes(self) -> bytes:
        """The full capture: global header followed by every packet record."""
        out = [self.global_header()]
        for sec, sub, frame in self._records:
            incl = min(len(frame), self.snaplen)
            out.append(struct.pack("<IIII", sec, sub, incl, len(frame)))
            out.append(frame[:incl])
        return b"".join(out)

    def write(self, path: str) -> int:
        """Write the capture to ``path``; return the number of bytes written."""
        data = self.to_bytes()
        with open(path, "wb") as fh:
            fh.write(data)
        return len(data)

    def __len__(self) -> int:
        return len(self._records)


# ---------------------------------------------------------------------------
# Independent reader (parses the pcap byte stream per the format, NOT by
# inverting PcapWriter) — used by the self-test to prove the file round-trips.
# ---------------------------------------------------------------------------

@dataclass
class PcapRecord:
    ts_sec: int
    ts_sub: int
    orig_len: int
    data: bytes


def read_pcap(blob: bytes) -> Tuple[Dict[str, int], List[PcapRecord]]:
    """Parse a classic-pcap byte stream into (global-header-fields, records).

    Written from the libpcap format description directly: read the 24-byte global
    header, dispatch on the magic for endianness + timestamp units, then walk
    16-byte record headers. Raises on a truncated or non-pcap buffer.
    """
    if len(blob) < 24:
        raise ValueError("truncated pcap: no global header")
    magic = struct.unpack("<I", blob[:4])[0]
    if magic in (PCAP_MAGIC_USEC, PCAP_MAGIC_NSEC):
        endian = "<"
        nanosecond = magic == PCAP_MAGIC_NSEC
    elif magic in (0xD4C3B2A1, 0x4D3CB2A1):
        endian = ">"
        nanosecond = magic == 0x4D3CB2A1
    else:
        raise ValueError(f"not a pcap file (magic {magic:#010x})")
    (magic, vmaj, vmin, tz, sig, snap, net) = struct.unpack(endian + "IHHiIII", blob[:24])
    gh = {"magic": magic, "version_major": vmaj, "version_minor": vmin,
          "snaplen": snap, "network": net, "nanosecond": int(nanosecond)}
    records: List[PcapRecord] = []
    pos = 24
    while pos + 16 <= len(blob):
        ts_sec, ts_sub, incl, orig = struct.unpack(endian + "IIII", blob[pos:pos + 16])
        pos += 16
        if pos + incl > len(blob):
            raise ValueError("truncated pcap: record data past end of file")
        records.append(PcapRecord(ts_sec, ts_sub, orig, blob[pos:pos + incl]))
        pos += incl
    return gh, records


__all__ = [
    "PcapWriter", "Endpoint", "PcapRecord", "read_pcap", "inet_checksum",
    "ethernet_frame", "ipv4_header", "tcp_segment", "udp_datagram",
    "PCAP_MAGIC_USEC", "PCAP_MAGIC_NSEC", "LINKTYPE_ETHERNET",
    "ETHERTYPE_IPV4", "ETHERTYPE_GOOSE",
    "PORT_IEC104", "PORT_MODBUS", "PORT_DNP3",
]
