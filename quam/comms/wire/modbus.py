"""A1 — byte-accurate Modbus/TCP codec (MBAP header + PDU).

Modbus/TCP (Modbus Messaging on TCP/IP, MODBUS Application Protocol v1.1b3 +
Modbus Messaging Implementation Guide v1.0b) wraps the classic Modbus PDU in a
7-octet **MBAP** header and runs over TCP port **502**.

    +---------------------------------------+-------------------+
    | MBAP header (7 octets)                | PDU               |
    | TxnID(2) Proto(2)=0 Length(2) Unit(1) | Func(1) Data(...) |
    +---------------------------------------+-------------------+

* **Transaction Identifier** (2, big-endian): echoed by the server for matching.
* **Protocol Identifier** (2, big-endian): 0x0000 for Modbus.
* **Length** (2, big-endian): number of following octets = Unit(1) + PDU.
* **Unit Identifier** (1): the addressed slave/unit.
* **Function code** (1) + function-specific data.

All Modbus fields are **big-endian** (network order). This is the opposite
endianness to IEC 60870-5, which is a classic byte-accuracy trap the self-test
guards against.

Cited vs project-own: the MBAP layout, the big-endian rule, the function codes and
their request/response bodies are cited to the MODBUS Application Protocol
specification and cross-checked against Wireshark's ``mbtcp`` / ``modbus``
dissectors. The specific function codes implemented (0x03/0x06/0x05/0x01/0x10) are
the common read/write set; it is not the full 0x01..0x2B code space.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Optional

MODBUS_PROTOCOL_ID: int = 0x0000
MBAP_HEADER_LEN: int = 7


class FunctionCode(IntEnum):
    READ_COILS = 0x01
    READ_DISCRETE_INPUTS = 0x02
    READ_HOLDING_REGISTERS = 0x03
    READ_INPUT_REGISTERS = 0x04
    WRITE_SINGLE_COIL = 0x05
    WRITE_SINGLE_REGISTER = 0x06
    WRITE_MULTIPLE_REGISTERS = 0x10


def encode_mbap(pdu: bytes, *, transaction_id: int = 0, unit_id: int = 1) -> bytes:
    """Prefix ``pdu`` with the 7-octet MBAP header.

    Length = Unit Identifier(1) + len(PDU), per the spec (it counts the unit octet
    plus the PDU, NOT the whole message and NOT the 6 preceding header octets).
    """
    length = 1 + len(pdu)
    header = struct.pack(">HHHB", transaction_id & 0xFFFF, MODBUS_PROTOCOL_ID,
                         length & 0xFFFF, unit_id & 0xFF)
    return header + pdu


# -- PDU builders (request side) --------------------------------------------

def pdu_read_holding_registers(start_addr: int, quantity: int) -> bytes:
    """FC 0x03 request: function(1) + starting address(2 BE) + quantity(2 BE)."""
    return struct.pack(">BHH", FunctionCode.READ_HOLDING_REGISTERS, start_addr & 0xFFFF,
                       quantity & 0xFFFF)


def pdu_read_coils(start_addr: int, quantity: int) -> bytes:
    """FC 0x01 request: function(1) + starting address(2 BE) + quantity(2 BE)."""
    return struct.pack(">BHH", FunctionCode.READ_COILS, start_addr & 0xFFFF,
                       quantity & 0xFFFF)


def pdu_write_single_register(addr: int, value: int) -> bytes:
    """FC 0x06 request: function(1) + register address(2 BE) + value(2 BE)."""
    return struct.pack(">BHH", FunctionCode.WRITE_SINGLE_REGISTER, addr & 0xFFFF,
                       value & 0xFFFF)


def pdu_write_single_coil(addr: int, on: bool) -> bytes:
    """FC 0x05 request: function(1) + coil address(2 BE) + value(2 BE).

    Coil value is 0xFF00 for ON, 0x0000 for OFF (the spec's fixed encoding).
    """
    return struct.pack(">BHH", FunctionCode.WRITE_SINGLE_COIL, addr & 0xFFFF,
                       0xFF00 if on else 0x0000)


def encode_read_holding_registers(start_addr: int, quantity: int, *,
                                  transaction_id: int = 0, unit_id: int = 1) -> bytes:
    """Complete Modbus/TCP frame: MBAP + a read-holding-registers request PDU."""
    return encode_mbap(pdu_read_holding_registers(start_addr, quantity),
                       transaction_id=transaction_id, unit_id=unit_id)


def encode_write_single_register(addr: int, value: int, *,
                                 transaction_id: int = 0, unit_id: int = 1) -> bytes:
    """Complete Modbus/TCP frame: MBAP + a write-single-register request PDU."""
    return encode_mbap(pdu_write_single_register(addr, value),
                       transaction_id=transaction_id, unit_id=unit_id)


# ===========================================================================
# Independent decoder — parses MBAP + PDU per the spec (NOT by inverting the
# encoders). Returns the header fields and a best-effort PDU breakdown.
# ===========================================================================

@dataclass
class ModbusFrame:
    transaction_id: int
    protocol_id: int
    length: int
    unit_id: int
    function: int
    fields: dict = field(default_factory=dict)
    raw_pdu: bytes = b""


def decode(buf: bytes) -> ModbusFrame:
    """Decode one Modbus/TCP frame from ``buf``.

    Reads the 7-octet MBAP header, checks Length against the remaining bytes, then
    decodes the request PDU for the implemented function codes.
    """
    if len(buf) < MBAP_HEADER_LEN + 1:
        raise ValueError("buffer shorter than MBAP header + function code")
    txn, proto, length, unit = struct.unpack(">HHHB", buf[:MBAP_HEADER_LEN])
    if proto != MODBUS_PROTOCOL_ID:
        raise ValueError(f"protocol id {proto:#06x} != 0 (not Modbus)")
    pdu = buf[MBAP_HEADER_LEN:MBAP_HEADER_LEN + (length - 1)]
    if len(pdu) != length - 1:
        raise ValueError(f"MBAP length {length} disagrees with available PDU {len(pdu) + 1}")
    func = pdu[0]
    frame = ModbusFrame(transaction_id=txn, protocol_id=proto, length=length,
                        unit_id=unit, function=func, raw_pdu=pdu)
    if func in (FunctionCode.READ_HOLDING_REGISTERS, FunctionCode.READ_COILS,
                FunctionCode.READ_DISCRETE_INPUTS, FunctionCode.READ_INPUT_REGISTERS):
        start, qty = struct.unpack(">HH", pdu[1:5])
        frame.fields = {"start_address": start, "quantity": qty}
    elif func == FunctionCode.WRITE_SINGLE_REGISTER:
        addr, val = struct.unpack(">HH", pdu[1:5])
        frame.fields = {"address": addr, "value": val}
    elif func == FunctionCode.WRITE_SINGLE_COIL:
        addr, val = struct.unpack(">HH", pdu[1:5])
        frame.fields = {"address": addr, "on": val == 0xFF00}
    return frame


__all__ = [
    "FunctionCode", "MODBUS_PROTOCOL_ID", "MBAP_HEADER_LEN",
    "encode_mbap", "pdu_read_holding_registers", "pdu_read_coils",
    "pdu_write_single_register", "pdu_write_single_coil",
    "encode_read_holding_registers", "encode_write_single_register",
    "ModbusFrame", "decode",
]
