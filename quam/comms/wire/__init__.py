"""A1/A2 — byte-accurate protocol frame codecs + PCAP capture export.

An **additive, opt-in** subpackage: importing it, or building frames with it, does
nothing to the delivery lifecycle. QuAM's abstract :class:`~quam.comms.messages.
Message` taxonomy is unchanged; this package sits beside it and turns concrete
protocol semantics into real wire bytes for capture/analysis/teaching.

Modules
-------
* :mod:`quam.comms.wire.iec104` — IEC 60870-5-104 (APCI + ASDU), TCP/2404.
* :mod:`quam.comms.wire.modbus` — Modbus/TCP (MBAP + PDU), TCP/502.
* :mod:`quam.comms.wire.dnp3`   — DNP3 data link layer + CRC-16/DNP, TCP/20000.
* :mod:`quam.comms.wire.goose`  — IEC 61850-8-1 GOOSE (EtherType 0x88B8, BER).
* :mod:`quam.comms.wire.pcap`   — classic-pcap writer + synthetic Eth/IPv4/TCP/UDP.

Everything is pure-stdlib (``struct`` only). Nothing here reads or writes
``WorldState``; wiring the attacks to emit these frames is done in ``quam.threats``.
"""
from __future__ import annotations

from . import dnp3, goose, iec104, modbus, pcap

__all__ = ["iec104", "modbus", "dnp3", "goose", "pcap"]
