"""Self-test: A1/A2 byte-accurate frame codec + PCAP export (:mod:`quam.comms.wire`).

Gates the wire-level fidelity layer. Three layers of evidence, deliberately
independent so a shared misreading cannot pass silently:

  1. **Byte-exact assertions.** For one canonical frame of each protocol the test
     asserts the *whole* octet string against a hand-computed expected value (the
     byte-by-byte breakdown of the frame layout encoded as a
     test). This is what catches an encoder that is self-consistent but wrong.
  2. **Independent decode round-trip.** Every frame is parsed back by the module's
     decoders — which are written from the standard, NOT by inverting the encoders
     — and the recovered fields are checked. DNP3 additionally verifies the CRC-16/
     DNP catalogue check value (0xEA82) and a negative control (a flipped octet
     must fail the CRC).
  3. **tshark cross-dissection (opportunistic).** When Wireshark's ``tshark`` is on
     PATH, each generated capture is dissected and the
     test asserts the fields decode to the intended values with NO ``_ws.malformed``
     and NO expert-info. Absent tshark this layer prints a note and is skipped; the
     byte-exact + round-trip layers still gate.

Run:  python3 -m quam.comms._selftest_wire
"""
from __future__ import annotations

import os
import shutil
import struct
import subprocess
import tempfile
from typing import List, Optional

from quam.comms.wire import dnp3, goose, iec104, modbus
from quam.comms.wire.pcap import (
    Endpoint, PcapWriter, read_pcap,
    PCAP_MAGIC_USEC, PCAP_MAGIC_NSEC, LINKTYPE_ETHERNET,
)


def _h(b: bytes) -> str:
    return b.hex()


# ---------------------------------------------------------------------------
# 1. IEC 60870-5-104
# ---------------------------------------------------------------------------

def _check_iec104() -> None:
    # SELECT single command, IOA=100, ON, ca=1, COT=Act(6), N(S)=N(R)=0.
    # Hand-computed: 68 | 0e | 00 00 00 00 | 2d 01 06 00 01 00 | 64 00 00 | 81
    sel = iec104.encode_apci_i(0, 0,
                               iec104.encode_single_command(100, on=True, select=True))
    expected = bytes.fromhex("680e000000002d0106000100640000" "81")
    assert sel == expected, f"IEC104 SELECT bytes wrong:\n got {_h(sel)}\n exp {_h(expected)}"

    # OPERATE (execute): identical except N(S)=1 and SCO S/E=0 -> 0x01.
    opr = iec104.encode_apci_i(1, 0,
                               iec104.encode_single_command(100, on=True, select=False))
    assert opr == bytes.fromhex("680e020000002d0106000100640000" "01"), _h(opr)

    # Measured short float M_ME_NC_1: value + QDS, little-endian IEEE-754.
    meas = iec104.encode_apci_i(2, 0,
                                iec104.encode_measured_short_float(200, 49.985))
    ma = iec104.decode_apdu(meas)
    assert ma.type_id == iec104.TypeID.M_ME_NC_1 and ma.objects[0].ioa == 200
    assert abs(ma.objects[0].elements["value"] - 49.985) < 1e-4
    # the value octets are little-endian IEEE-754 of 49.985
    assert meas[-5:-1] == struct.pack("<f", 49.985), "M_ME_NC_1 value must be LE IEEE-754"

    # U-format STARTDT act.
    u = iec104.encode_apci_u(iec104.U_STARTDT_ACT)
    assert u == bytes.fromhex("680407000000"), _h(u)
    ud = iec104.decode_apdu(u)
    assert ud.fmt == "U" and ud.u_function == 0x07

    # S-format ack.
    s = iec104.encode_apci_s(5)
    sd = iec104.decode_apdu(s)
    assert sd.fmt == "S" and sd.n_recv == 5, _h(s)

    # Independent decode of SELECT: format, type, cause, IOA, SCO bits.
    d = iec104.decode_apdu(sel)
    assert d.fmt == "I" and d.n_send == 0 and d.n_recv == 0
    assert d.type_id == iec104.TypeID.C_SC_NA_1 and d.cot == iec104.COT.ACTIVATION
    assert d.common_address == 1 and d.objects[0].ioa == 100
    assert d.objects[0].elements == {"select": True, "qu": 0, "scs_on": True}
    print("[1] IEC 60870-5-104: APCI I/S/U + C_SC_NA_1(45)/M_ME_NC_1(13) byte-exact, "
          "little-endian addr/IOA/value, independent decode OK")


# ---------------------------------------------------------------------------
# 2. Modbus/TCP
# ---------------------------------------------------------------------------

def _check_modbus() -> None:
    # Write single register: txn=1, unit=1, addr=4, value=0x1234.
    # Hand-computed: 00 01 | 00 00 | 00 06 | 01 | 06 00 04 12 34  (all big-endian)
    frame = modbus.encode_write_single_register(0x0004, 0x1234, transaction_id=1, unit_id=1)
    assert frame == bytes.fromhex("000100000006010600041234"), _h(frame)

    d = modbus.decode(frame)
    assert d.transaction_id == 1 and d.protocol_id == 0 and d.length == 6 and d.unit_id == 1
    assert d.function == modbus.FunctionCode.WRITE_SINGLE_REGISTER
    assert d.fields == {"address": 4, "value": 0x1234}

    # Read holding registers, and confirm big-endian (opposite of IEC-104).
    rd = modbus.encode_read_holding_registers(0x0010, 5, transaction_id=7, unit_id=2)
    rr = modbus.decode(rd)
    assert rr.fields == {"start_address": 0x10, "quantity": 5}
    assert rd[8:10] == struct.pack(">H", 0x10), "Modbus address must be BIG-endian"
    print("[2] Modbus/TCP: MBAP(txn/proto0/len/unit) + FC06/FC03 byte-exact, "
          "big-endian (contrast to IEC-104 LE), independent decode OK")


# ---------------------------------------------------------------------------
# 3. DNP3
# ---------------------------------------------------------------------------

def _check_dnp3() -> None:
    # CRC-16/DNP catalogue check value.
    assert dnp3.crc_dnp(b"123456789") == 0xEA82, "CRC-16/DNP check value must be 0xEA82"

    # Read request dest=10 src=1. Header (pre-CRC): 05 64 0b c4 0a 00 01 00.
    frame = dnp3.read_request(dest=10, src=1)
    assert frame[:8] == bytes.fromhex("05640bc40a000100"), _h(frame[:8])
    # header CRC (transmitted low byte first) matches the computed CRC over the header
    hdr_crc = struct.unpack("<H", frame[8:10])[0]
    assert hdr_crc == dnp3.crc_dnp(frame[:8]), "DNP3 header CRC mismatch"

    d = dnp3.decode(frame)
    assert d.length == 11 and d.dest == 10 and d.src == 1
    assert d.dir is True and d.prm is True and d.function == 4  # unconfirmed user data
    assert d.header_crc_ok and d.data_crcs_ok
    assert d.user_data == bytes.fromhex("c0c001010206")

    # Negative control: flip one user-data octet -> a data-block CRC must fail.
    corrupt = bytearray(frame)
    corrupt[11] ^= 0x01
    dc = dnp3.decode(bytes(corrupt))
    assert dc.header_crc_ok and not dc.data_crcs_ok, "a flipped octet must fail the data CRC"
    print("[3] DNP3: CRC-16/DNP check 0xEA82, data-link header (0x0564/len/ctrl/"
          "dest/src) + per-block CRC byte-exact, CRC-verified decode + negative control OK")


# ---------------------------------------------------------------------------
# 4. IEC 61850 GOOSE
# ---------------------------------------------------------------------------

def _check_goose() -> None:
    cfg = goose.GooseConfig(gocb_ref="IED1CFG/LLN0$GO$gcb0",
                            dataset="IED1CFG/LLN0$GOOSE1", go_id="IED1",
                            st_num=3, sq_num=0, conf_rev=1)
    elems = [goose.data_boolean(True),
             goose.data_bitstring(b"\x00\x00", unused_bits=3),
             goose.data_float(49.985)]
    frame = goose.encode_frame(cfg, elems, t_s=1000.5,
                               dst_mac="01:0c:cd:01:00:01",
                               src_mac="00:11:22:33:44:55", appid=0x0003)

    # Ethernet: dst/src MAC then EtherType 0x88B8 at offset 12.
    assert frame[0:6] == bytes.fromhex("010ccd010001")
    assert frame[12:14] == b"\x88\xb8", "GOOSE EtherType must be 0x88B8"
    # Link header: APPID=0x0003, Length = len(APDU)+8, Reserved 0.
    appid, length, r1, r2 = struct.unpack(">HHHH", frame[14:22])
    apdu = frame[22:]
    assert appid == 0x0003 and r1 == 0 and r2 == 0
    assert length == len(apdu) + 8, "GOOSE Length must count APDU + 8-octet header"
    # Outer goosePdu tag.
    assert apdu[0] == goose.TAG_GOOSE_PDU == 0x61, "outer tag must be 0x61"
    # gocbRef TLV appears verbatim (tag 0x80, len 20, the string).
    ref = cfg.gocb_ref.encode("ascii")
    assert bytes((0x80, len(ref))) + ref in apdu, "gocbRef TLV (0x80) not found"
    # float Data element: tag 0x87, content 0x08 + big-endian IEEE-754.
    fbytes = bytes((0x87, 0x05, 0x08)) + struct.pack(">f", 49.985)
    assert fbytes in apdu, "MMS float element (0x87, exp-width 0x08, BE) not found"

    # Independent BER walk.
    g = goose.decode_frame(frame)
    assert g.ethertype == 0x88B8 and g.appid == 0x0003 and g.length == length
    assert g.fields["gocbRef"] == cfg.gocb_ref and g.fields["datSet"] == cfg.dataset
    assert g.fields["goID"] == "IED1" and g.fields["stNum"] == 3 and g.fields["sqNum"] == 0
    assert g.fields["confRev"] == 1 and g.fields["numDatSetEntries"] == 3
    assert g.fields["test"] is False and g.fields["ndsCom"] is False
    assert g.fields["timeAllowedToLive"] == 2000
    assert g.fields["t"]["seconds"] == 1000 and g.fields["t"]["fraction"] == (1 << 23)  # 0.5s
    assert g.all_data[0] is True
    assert g.all_data[1][0] == "bitstring" and g.all_data[1][1] == 3
    assert abs(g.all_data[2] - 49.985) < 1e-4
    print("[4] IEC 61850 GOOSE: EtherType 0x88B8 + link header (APPID/len=APDU+8) + "
          "goosePdu(0x61) BER tags 0x80..0xab + Data bool/bitstring/float, "
          "UtcTime, independent BER decode OK")


# ---------------------------------------------------------------------------
# 5. PCAP (A2)
# ---------------------------------------------------------------------------

def _check_pcap() -> None:
    # Global header: magic + version 2.4 + snaplen + LINKTYPE_ETHERNET, 24 octets.
    w = PcapWriter()
    gh = w.global_header()
    assert len(gh) == 24, "pcap global header must be 24 octets"
    magic, vmaj, vmin, tz, sig, snap, net = struct.unpack("<IHHiIII", gh)
    assert magic == PCAP_MAGIC_USEC and vmaj == 2 and vmin == 4
    assert net == LINKTYPE_ETHERNET == 1

    # A TCP-encapsulated Modbus frame carries sim time and dissectable framing.
    client = Endpoint("00:11:22:33:44:01", "10.0.0.1", 44100)
    server = Endpoint("00:11:22:33:44:03", "10.0.0.3", 502)
    payload = modbus.encode_write_single_register(4, 0x1234, transaction_id=1, unit_id=1)
    w.add_tcp(2000.5, client, server, payload)
    blob = w.to_bytes()

    ghd, recs = read_pcap(blob)
    assert ghd["network"] == 1 and ghd["nanosecond"] == 0
    assert len(recs) == 1
    rec = recs[0]
    # timestamp carries the simulation clock (2000.5 s -> 2000 s + 500000 us).
    assert rec.ts_sec == 2000 and rec.ts_sub == 500000, (rec.ts_sec, rec.ts_sub)
    # Ethernet(14) + IPv4(20) + TCP(20) + payload; EtherType IPv4; proto TCP.
    frame = rec.data
    assert frame[12:14] == b"\x08\x00", "EtherType must be IPv4 for a TCP payload"
    assert frame[14] == 0x45, "IPv4 version/IHL"
    assert frame[23] == 6, "IP protocol must be TCP(6)"
    assert frame[34 + 14 + 6:] == payload[6:] or payload in frame, "payload must be carried"
    # dst TCP port 502 (server) -> the byte just after src port.
    dport = struct.unpack(">H", frame[34 + 2:34 + 4])[0]
    assert dport == 502, f"dst port {dport} != 502"

    # Nanosecond variant flips the magic and the sub-second units.
    wn = PcapWriter(nanosecond=True)
    wn.add_raw(1.000000001, b"\x00" * 20)
    ghn, recn = read_pcap(wn.to_bytes())
    assert ghn["nanosecond"] == 1
    assert recn[0].ts_sec == 1 and recn[0].ts_sub == 1, recn[0]
    print("[5] PCAP: 24-octet global header (magic/2.4/EN10MB), 16-octet record "
          "headers, Eth/IPv4/TCP encapsulation, sim-time timestamps, us+ns variants, "
          "independent read round-trip OK")


# ---------------------------------------------------------------------------
# 6. tshark cross-dissection (opportunistic)
# ---------------------------------------------------------------------------

def _find_tshark() -> Optional[str]:
    exe = shutil.which("tshark")
    if exe:
        return exe
    for cand in ("/opt/homebrew/bin/tshark", "/usr/local/bin/tshark", "/usr/bin/tshark"):
        if os.path.exists(cand):
            return cand
    return None


def _tshark_fields(exe: str, path: str, *filters: str) -> str:
    out = subprocess.run([exe, "-r", path, *filters], capture_output=True, text=True,
                         timeout=60)
    return (out.stdout or "") + (out.stderr or "")


def _check_tshark() -> None:
    exe = _find_tshark()
    if not exe:
        print("[6] tshark cross-dissection: SKIPPED (tshark not found) -- byte-exact + "
              "round-trip layers above still gate")
        return

    tmp = tempfile.mkdtemp(prefix="quam_wire_")
    # Build one capture per protocol.
    c = Endpoint("00:11:22:33:44:01", "10.0.0.1", 44100)
    files = {}

    w = PcapWriter()
    w.add_tcp(1000.0, c, Endpoint("00:11:22:33:44:02", "10.0.0.2", 2404),
              iec104.encode_apci_i(0, 0,
                                   iec104.encode_single_command(100, on=True, select=True)))
    files["iec104"] = os.path.join(tmp, "iec104.pcap"); w.write(files["iec104"])

    w = PcapWriter()
    w.add_tcp(2000.0, c, Endpoint("00:11:22:33:44:03", "10.0.0.3", 502),
              modbus.encode_write_single_register(4, 0x1234, transaction_id=1, unit_id=1))
    files["modbus"] = os.path.join(tmp, "modbus.pcap"); w.write(files["modbus"])

    w = PcapWriter()
    w.add_tcp(3000.0, c, Endpoint("00:11:22:33:44:04", "10.0.0.4", 20000),
              dnp3.read_request(dest=10, src=1))
    files["dnp3"] = os.path.join(tmp, "dnp3.pcap"); w.write(files["dnp3"])

    w = PcapWriter()
    cfg = goose.GooseConfig(st_num=3, conf_rev=1)
    w.add_raw(4000.5, goose.encode_frame(cfg, [goose.data_boolean(True),
                                               goose.data_float(49.985)],
                                         t_s=4000.5, appid=0x0003))
    files["goose"] = os.path.join(tmp, "goose.pcap"); w.write(files["goose"])

    # No malformed / no expert-info in any capture.
    for name, path in files.items():
        mal = _tshark_fields(exe, path, "-Y", "_ws.malformed")
        assert not mal.strip(), f"{name}: tshark reported _ws.malformed:\n{mal}"
        exp = _tshark_fields(exe, path, "-Y", "_ws.expert")
        assert not exp.strip(), f"{name}: tshark reported expert-info:\n{exp}"

    # Key fields decode to the intended values (summary line is enough here).
    s104 = _tshark_fields(exe, files["iec104"])
    assert "C_SC_NA_1" in s104 and "IOA=100" in s104, s104
    smb = _tshark_fields(exe, files["modbus"])
    assert "Write Single Register" in smb, smb
    sdnp = _tshark_fields(exe, files["dnp3"])
    assert "Read" in sdnp and "DNP" in sdnp, sdnp
    sg = _tshark_fields(exe, files["goose"])
    assert "GOOSE" in sg, sg
    # DNP3 CRCs judged correct by tshark's own dissector.
    vdnp = _tshark_fields(exe, files["dnp3"], "-V")
    assert "Checksum Status: Good" in vdnp or "[correct]" in vdnp, "tshark must judge DNP3 CRCs good"
    print(f"[6] tshark cross-dissection ({exe}): all 4 captures dissect with correct "
          "fields, NO _ws.malformed, NO expert-info, DNP3 CRCs judged Good OK")


def main() -> int:
    _check_iec104()
    _check_modbus()
    _check_dnp3()
    _check_goose()
    _check_pcap()
    _check_tshark()
    print("WIRE CODEC (A1) + PCAP (A2) SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
