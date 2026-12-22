"""A3 — the attacks on the wire: turn each threat's mechanism into real frames.

**Attacks on the wire** (classical wire fidelity). The codec layer
(``quam.comms.wire``) delivered a byte-accurate frame codec + a classic-pcap
writer but touched no attack: QuAM's threats were protocol-aware only at the
*semantic* level (a payload dict ``{"iec104": "operate", ...}``) with no wire
representation. This module gives the attacks a **byte-accurate on-the-wire
form**, so an Industroyer run (etc.) can be exported to a ``.pcap`` and opened in
Wireshark / dissected by tshark exactly as a real capture of the incident would
be — the headline being Industroyer's IEC-104 *select-before-operate*.

Design (additive, opt-in, byte-identical when absent)
-----------------------------------------------------
* Each attack provider, **only when** ``params["wire_capture"]`` is set, calls one
  of the ``record_*`` helpers below to declare the frame(s) its mechanism emits.
  The helper appends a small, self-describing *record* (semantic fields only,
  never pre-encoded bytes) to ``world.extra[WIRE_FRAMES]`` — a list that PERSISTS
  across the run (comms clears ``messages``/``defense_decisions`` each tick, never
  this key). Recording reads only the provider's OWN already-computed state plus
  ``world.clock``; it writes nothing on the delivery / physics path and touches no
  ``Message`` on the bus, so the existing grid effect of every attack is
  byte-identical whether or not a capture is requested (verified in
  ``_selftest_wire_attacks``).
* :func:`build_pcap` walks the records IN ORDER and does all the encoding via the
  A1/A2 codec: it assigns synthetic, deterministic Ethernet/IPv4/TCP(/UDP)
  endpoints per node, tracks per-flow IEC-104 send/receive sequence numbers so a
  SELECT/OPERATE exchange reads as a coherent stream, and returns a
  :class:`~quam.comms.wire.pcap.PcapWriter`. Keeping the encoding here (not in the
  providers) means the providers only ever say *what* they sent, in their own
  terms, and one place owns the byte layout.
* :func:`write_scenario_pcap` is the scenario-level capture: it runs a scenario
  with ``wire_capture`` enabled, collects the records, and writes the ``.pcap``.

Opt-in param
------------
``params["wire_capture"] = True`` (or ``{"enabled": True}``). Distinct from the
pre-existing, unrelated ``params["wire_protocols"]`` (that toggles the default
C37.118 telemetry *protocol runner* inside ``quam.comms.delivery`` — nothing to do
with frame capture). Absent ``wire_capture``, no record is ever written and
behaviour is byte-for-byte unchanged.

Cited vs project-own
--------------------
The *frame formats* are cited (see ``quam.comms.wire``).
The *mapping* of each attack to a protocol frame is the
faithful correspondence of its documented mechanism, and is honestly scoped: an
attack whose command does not map cleanly onto an A1-implemented frame is NOT
given a fabricated one. The deliberate exclusions:
(MadIoT emits no grid
protocol frame; the shed-fraction setpoint spoof needs a setpoint-command type
A1 did not implement). The synthetic MAC/IP/port scaffolding is project-own; its
only job is to make the application payload dissectable.

This module reads NO ground-truth label: the ``record_*`` helpers take only the
values the caller passes (never ``Message.is_attack``/``attack_label``); the
provider supplies its own semantics, exactly as it authors its own ``is_attack``.
"""
from __future__ import annotations

import hashlib
from typing import Any, Dict, List, Optional, Tuple

from quam.comms.wire import goose, iec104, pcap
from quam.comms.wire.pcap import Endpoint, PcapWriter

# ``world.extra`` key holding the ordered list of wire-frame records for a run.
# Local to the threats package (A3): a persistent, additive key nothing on the
# delivery path reads or clears.
WIRE_FRAMES = "wire_frames"

# Well-known / cited destination ports for the UDP-carried mechanisms.
PORT_SIPROTEC_DOS: int = 50000      # CVE-2015-5374: SIPROTEC EN100, crafted UDP/50000 DoS
PORT_TRISTATION: int = 1502         # TRITON/TRISIS: Schneider TriStation over UDP/1502
PORT_COORD_FLOOD: int = 40000       # project-own: generic inter-MGCC saturation flood (no app protocol)

# Canonical GOOSE destination multicast MAC (IEC 61850-8-1 GOOSE group range
# 01:0c:cd:01:00:00..01:0c:cd:01:01:ff) — a broadcast on the shared segment.
_GOOSE_DST_MAC: str = "01:0c:cd:01:00:01"


# ---------------------------------------------------------------------------
# Opt-in gate
# ---------------------------------------------------------------------------

def capture_enabled(params: Optional[Dict[str, Any]]) -> bool:
    """True iff a scenario requested wire capture (``params["wire_capture"]``)."""
    if not params:
        return False
    raw = params.get("wire_capture", None)
    if isinstance(raw, dict):
        return bool(raw.get("enabled", True))
    return bool(raw)


# ---------------------------------------------------------------------------
# Record helpers — a provider calls these to declare what it put on the wire.
# Each appends a semantic record (NOT encoded bytes) to world.extra[WIRE_FRAMES].
# ---------------------------------------------------------------------------

def _append(world, rec: Dict[str, Any]) -> None:
    world.extra.setdefault(WIRE_FRAMES, []).append(rec)


def record_iec104_startdt(world, t_s: float, master: str, rtu: str, *,
                          label: str = "iec104_startdt") -> None:
    """A U-format STARTDT act (master->rtu) then its con (rtu->master).

    A real IEC-104 session opens with STARTDT before any data transfer; emitting
    it makes the capture read as a genuine session, not a bare command.
    """
    _append(world, {"t_s": float(t_s), "proto": "iec104_u", "master": str(master),
                    "rtu": str(rtu), "u_func": int(iec104.U_STARTDT_ACT),
                    "dir": "cmd", "label": label})
    _append(world, {"t_s": float(t_s), "proto": "iec104_u", "master": str(master),
                    "rtu": str(rtu), "u_func": int(iec104.U_STARTDT_CON),
                    "dir": "con", "label": label})


def record_iec104_command(world, t_s: float, master: str, rtu: str, ioa: int, *,
                          on: bool, select: bool, double: bool = False,
                          confirm: bool = True, label: str = "iec104_command") -> None:
    """One IEC-104 command APDU (master->rtu, COT=activation), + optional RTU con.

    ``select`` picks the select (S/E=1) vs execute (S/E=0) step of
    select-before-operate. ``on`` is the command state (SCS/DCS): for a circuit
    breaker the convention here is ON=close, OFF(=``on=False``)=open. When
    ``confirm`` the RTU's activation-confirmation (COT=7) echo is recorded too, so
    the capture carries both causes of transmission (6 activation, 7
    activation-confirmation) of a protocol-aware exchange; pass ``confirm=False``
    to model a command the RTU rejects / does not positively confirm.
    """
    _append(world, {"t_s": float(t_s), "proto": "iec104_i", "master": str(master),
                    "rtu": str(rtu), "role": "master",
                    "type": "double" if double else "single", "ioa": int(ioa),
                    "on": bool(on), "select": bool(select),
                    "cot": int(iec104.COT.ACTIVATION), "label": label})
    if confirm:
        _append(world, {"t_s": float(t_s), "proto": "iec104_i", "master": str(master),
                        "rtu": str(rtu), "role": "rtu",
                        "type": "double" if double else "single", "ioa": int(ioa),
                        "on": bool(on), "select": bool(select),
                        "cot": int(iec104.COT.ACTIVATION_CON), "label": label})


def record_udp(world, t_s: float, src: str, dst: str, dport: int, payload: bytes,
               *, label: str = "udp") -> None:
    """A UDP datagram src->dst:dport carrying ``payload`` (a raw packet on the wire)."""
    _append(world, {"t_s": float(t_s), "proto": "udp", "src": str(src), "dst": str(dst),
                    "dport": int(dport), "payload": bytes(payload), "label": label})


def record_goose(world, t_s: float, src: str, *, trip: bool, st_num: int, sq_num: int,
                 appid: int = 0x0001, go_id: str = "QUAM_INJ",
                 label: str = "goose") -> None:
    """A forged GOOSE publication (layer-2 multicast) carrying a boolean trip.

    GOOSE is IEC 61850's shared-medium publish/subscribe: one frame to a multicast
    MAC is received by every subscriber on the segment — the faithful wire form of
    a broadcast injection on a shared radio/bus (one transmission -> all nodes).
    """
    _append(world, {"t_s": float(t_s), "proto": "goose", "src": str(src),
                    "trip": bool(trip), "st_num": int(st_num), "sq_num": int(sq_num),
                    "appid": int(appid), "go_id": str(go_id), "label": label})


# ---------------------------------------------------------------------------
# Deterministic synthetic endpoints (project-own scaffolding)
# ---------------------------------------------------------------------------

def _h32(name: str) -> int:
    """Stable 32-bit hash of ``name`` (hashlib, so it is not salted like ``hash``)."""
    return int.from_bytes(hashlib.sha1(name.encode("utf-8")).digest()[:4], "big")


def _ip_for(node: str) -> str:
    h = _h32(node)
    return f"10.{(h >> 16) & 0xFF}.{(h >> 8) & 0xFF}.{(h & 0xFF) or 1}"


def _mac_for(node: str) -> str:
    h = _h32(node)
    h2 = _h32(node + "#mac")
    return "02:%02x:%02x:%02x:%02x:%02x" % (
        (h >> 24) & 0xFF, (h >> 16) & 0xFF, (h >> 8) & 0xFF, h & 0xFF, h2 & 0xFF)


def _client_port(a: str, b: str) -> int:
    """A stable ephemeral client port for the flow ``a->b`` (same port per flow)."""
    return 44000 + (_h32(a + "|" + b) % 20000)


def _ep(node: str, port: int) -> Endpoint:
    return Endpoint(_mac_for(node), _ip_for(node), int(port))


# ---------------------------------------------------------------------------
# Encode: records -> a classic-pcap writer (all byte layout lives here)
# ---------------------------------------------------------------------------

def build_pcap(records: List[Dict[str, Any]], *, nanosecond: bool = False) -> PcapWriter:
    """Encode ordered wire-frame ``records`` into a :class:`PcapWriter`.

    Records are consumed in insertion order (already time-sorted: sim-time is
    monotonic across ticks). Per IEC-104 (master, rtu) flow, send/receive sequence
    numbers advance so a SELECT/OPERATE exchange + its confirmations read as a
    coherent numbered stream.
    """
    w = PcapWriter(nanosecond=nanosecond)
    # Per (master, rtu) pair: count of I-format frames each side has SENT so far,
    # so N(S)=own-sent, N(R)=peer-sent (acking everything received).
    iec_seq: Dict[Tuple[str, str], Dict[str, int]] = {}

    for rec in records:
        proto = rec["proto"]
        t = float(rec["t_s"])

        if proto == "iec104_u":
            master, rtu = rec["master"], rec["rtu"]
            m_ep = _ep(master, _client_port(master, rtu))
            r_ep = _ep(rtu, pcap.PORT_IEC104)
            apdu = iec104.encode_apci_u(int(rec["u_func"]))
            if rec["dir"] == "cmd":
                w.add_tcp(t, m_ep, r_ep, apdu)
            else:
                w.add_tcp(t, r_ep, m_ep, apdu)

        elif proto == "iec104_i":
            master, rtu = rec["master"], rec["rtu"]
            st = iec_seq.setdefault((master, rtu), {"m_ns": 0, "r_ns": 0})
            m_ep = _ep(master, _client_port(master, rtu))
            r_ep = _ep(rtu, pcap.PORT_IEC104)
            if rec["type"] == "double":
                dcs = 2 if rec["on"] else 1            # DCS: 1=off/open, 2=on/close
                asdu = iec104.encode_double_command(int(rec["ioa"]), dcs,
                                                    bool(rec["select"]), cot=int(rec["cot"]))
            else:
                asdu = iec104.encode_single_command(int(rec["ioa"]), on=bool(rec["on"]),
                                                    select=bool(rec["select"]), cot=int(rec["cot"]))
            if rec["role"] == "master":
                apdu = iec104.encode_apci_i(st["m_ns"], st["r_ns"], asdu)
                w.add_tcp(t, m_ep, r_ep, apdu)
                st["m_ns"] += 1
            else:                                       # RTU confirmation (reverse flow)
                apdu = iec104.encode_apci_i(st["r_ns"], st["m_ns"], asdu)
                w.add_tcp(t, r_ep, m_ep, apdu)
                st["r_ns"] += 1

        elif proto == "udp":
            s_ep = _ep(rec["src"], _client_port(rec["src"], rec["dst"]))
            d_ep = _ep(rec["dst"], int(rec["dport"]))
            w.add_udp(t, s_ep, d_ep, bytes(rec["payload"]))

        elif proto == "goose":
            cfg = goose.GooseConfig(go_id=str(rec["go_id"]), st_num=int(rec["st_num"]),
                                    sq_num=int(rec["sq_num"]))
            elems = [goose.data_boolean(bool(rec["trip"])),
                     goose.data_bitstring(b"\x00\x00", unused_bits=3)]
            frame = goose.encode_frame(cfg, elems, t_s=t, src_mac=_mac_for(rec["src"]),
                                       dst_mac=_GOOSE_DST_MAC, appid=int(rec["appid"]))
            w.add_raw(t, frame)

        else:  # pragma: no cover - defensive
            raise ValueError(f"unknown wire record proto {proto!r}")

    return w


# ---------------------------------------------------------------------------
# Scenario-level capture
# ---------------------------------------------------------------------------

def capture_scenario(overrides: Dict[str, Any]):
    """Run a scenario with wire capture ON; return ``(records, world)``.

    Builds the SAME provider chain as :func:`quam.scenarios.runner.run_scenario`
    (via ``build_providers`` + the ``Orchestrator``) but keeps the final
    ``WorldState`` so the accumulated ``world.extra[WIRE_FRAMES]`` can be read out.
    ``params["wire_capture"]`` is forced on for this run only (the caller's dict is
    not mutated).
    """
    import copy

    from quam.core import Orchestrator, ScenarioConfig
    from quam.scenarios.runner import _merge_params, build_providers

    ov = copy.deepcopy(dict(overrides or {}))
    params = dict(ov.get("params", {}) or {})
    params["wire_capture"] = True
    ov["params"] = params

    cfg = ScenarioConfig.from_dict(_merge_params(ov))
    p = cfg.params or {}
    providers = build_providers(
        power_backend=str(p.get("power_backend", "analytic")),
        quantum_backend=str(p.get("quantum_backend", "analytic")),
        comms_backend=str(p.get("comms_backend", "layered")),
    )
    world = Orchestrator(cfg, providers).run()
    records = list(world.extra.get(WIRE_FRAMES, []) or [])
    return records, world


def write_scenario_pcap(overrides: Dict[str, Any], path: str, *,
                        nanosecond: bool = False) -> Dict[str, Any]:
    """Capture a scenario's emitted attack frames to a ``.pcap`` at ``path``.

    Returns a small manifest: the file path, byte size, frame/record counts and
    the set of protocols captured. This is the scenario-level opt-in capture a
    reviewer uses to produce an artifact for Wireshark.
    """
    records, _world = capture_scenario(overrides)
    writer = build_pcap(records, nanosecond=nanosecond)
    n_bytes = writer.write(path)
    return {
        "path": path,
        "bytes": n_bytes,
        "n_frames": len(writer),
        "n_records": len(records),
        "protocols": sorted({str(r["proto"]) for r in records}),
        "labels": sorted({str(r.get("label", "")) for r in records}),
    }


__all__ = [
    "WIRE_FRAMES",
    "PORT_SIPROTEC_DOS", "PORT_TRISTATION", "PORT_COORD_FLOOD",
    "capture_enabled",
    "record_iec104_startdt", "record_iec104_command", "record_udp", "record_goose",
    "build_pcap", "capture_scenario", "write_scenario_pcap",
]
