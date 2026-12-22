"""Shared plumbing for the real-incident attack campaigns.

The four incident modules (``industroyer2``, ``frostygoop``, ``stuxnet_replay``,
``ukraine2015``) are NEW providers. ``build_providers`` lives in the frozen
``quam/scenarios/runner.py`` and has no slot for them, so each module hands the
caller a ``(provider, anchor, position)`` triple through its ``extension()`` function and
the caller passes it to ``run_scenario(overrides, extensions=[...])`` (or
``Scenario.with_provider``). Arming a catalog params block WITHOUT the extension
leaves the attack inert; :func:`run` and :func:`capture` here do both steps.

This module holds only helpers the four share:

* :class:`Behavior` -- one row of a module's behavior-to-source table.
* :func:`run` / :func:`capture` -- run a scenario with extension providers, and run it
  with wire capture ON returning the world (``wire.capture_scenario`` takes no
  extensions, so it cannot be used for these attacks).
* :func:`modbus_pcap` -- Modbus/TCP frames to a classic pcap (``wire.build_pcap`` only
  knows IEC-104/GOOSE/UDP records and raises on anything else, so Modbus records live
  under their own ``world.extra`` key and never enter ``WIRE_FRAMES``).
* :func:`cfg_of`, :func:`window` -- the params-block convention every threat shares.

No ground-truth peeking: nothing here reads ``Message.is_attack`` / ``attack_label``.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from quam.comms.wire import modbus, pcap
from quam.comms.wire.pcap import PcapWriter

#: ``world.extra`` key for Modbus wire records (NOT ``wire.WIRE_FRAMES``; see module doc).
INCIDENT_MODBUS_FRAMES = "incident_modbus_frames"

# Documentation status of a modeled behavior, used in every behavior-to-source table.
DOCUMENTED = "DOCUMENTED"   # stated in the cited public report (recalled; to be spot-checked)
ASSUMED = "ASSUMED"         # not documented (or not certain it is): a modeling choice
UNVERIFIED = "UNVERIFIED"   # a number recalled from memory; could not be read in the source


@dataclass(frozen=True)
class Behavior:
    """One modeled behavior with its public source and documentation status."""

    key: str
    behavior: str          # what the incident did (or what the model assumes)
    modeled_as: str        # how QuAM represents it
    source: str            # public report / paper (no URL fetched; recalled)
    status: str            # DOCUMENTED | ASSUMED | UNVERIFIED

    def as_dict(self) -> Dict[str, str]:
        return {"key": self.key, "behavior": self.behavior, "modeled_as": self.modeled_as,
                "source": self.source, "status": self.status}


# ---------------------------------------------------------------------------
# params-block convention (identical to every other threat provider)
# ---------------------------------------------------------------------------

def cfg_of(params: Dict[str, Any], key: str) -> Tuple[bool, Dict[str, Any]]:
    """``(armed, cfg)`` for ``params[key]`` under the truthy convention."""
    raw = params.get(key, None)
    armed = bool(raw) and (not isinstance(raw, dict) or raw.get("enabled", True))
    return armed, (dict(raw) if isinstance(raw, dict) else {})


def window(cfg: Dict[str, Any], params: Dict[str, Any]) -> Tuple[float, float]:
    """Attack window ``(start_s, end_s)``: block value, else ``attack_start/end_s``, else always."""
    return (float(cfg.get("start_s", params.get("attack_start_s", 0.0))),
            float(cfg.get("end_s", params.get("attack_end_s", 1e18))))


# ---------------------------------------------------------------------------
# Running with extension providers
# ---------------------------------------------------------------------------

def run(overrides: Dict[str, Any], extensions: Sequence[Tuple[Any, str, str]]) -> Dict[str, Any]:
    """``run_scenario`` with the incident extension providers spliced in."""
    from quam.scenarios.runner import run_scenario
    return run_scenario(copy.deepcopy(overrides), extensions=list(extensions) or None)


def capture(overrides: Dict[str, Any], extensions: Sequence[Tuple[Any, str, str]]):
    """Run with ``wire_capture`` ON and the extensions spliced; return the final world.

    Mirrors ``quam.threats.wire.capture_scenario`` (same chain, same orchestrator) but
    accepts extensions. The caller's dict is not mutated. Capture only DECLARES frames;
    it does not change the grid outcome (checked in each module's self-test).
    """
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
        extensions=list(extensions) or None,
    )
    return Orchestrator(cfg, providers).run()


# ---------------------------------------------------------------------------
# Modbus/TCP records -> pcap
# ---------------------------------------------------------------------------

def record_modbus(world, t_s: float, client: str, server: str, *, kind: str, addr: int,
                  value: int = 0, quantity: int = 1, unit_id: int = 1, ack: bool = True,
                  label: str = "modbus") -> None:
    """Declare one Modbus/TCP request (``kind`` = ``"read_holding"`` or ``"write_single"``).

    For a write, ``ack`` also records the server's normal response, which for FC 0x06 is
    an exact echo of the request (Modbus Application Protocol v1.1b3, section 6.6).
    Reads record the request only (``quam.comms.wire.modbus`` has no response encoder).
    """
    if kind not in ("read_holding", "write_single"):
        raise ValueError(f"unknown modbus record kind {kind!r}")
    world.extra.setdefault(INCIDENT_MODBUS_FRAMES, []).append({
        "t_s": float(t_s), "client": str(client), "server": str(server), "kind": kind,
        "addr": int(addr), "value": int(value), "quantity": int(quantity),
        "unit_id": int(unit_id), "ack": bool(ack), "label": label})


def modbus_pcap(records: Iterable[Dict[str, Any]]) -> PcapWriter:
    """Encode Modbus records (in order) with the A1 codec; one TCP flow per (client, server)."""
    from quam.threats import wire as _wire

    w = PcapWriter()
    txn: Dict[Tuple[str, str], int] = {}
    for rec in records:
        c, s = str(rec["client"]), str(rec["server"])
        n = txn.get((c, s), 0) + 1
        txn[(c, s)] = n
        c_ep = _wire._ep(c, _wire._client_port(c, s))
        s_ep = _wire._ep(s, pcap.PORT_MODBUS)
        if rec["kind"] == "read_holding":
            req = modbus.encode_read_holding_registers(
                rec["addr"], rec["quantity"], transaction_id=n, unit_id=rec["unit_id"])
            w.add_tcp(float(rec["t_s"]), c_ep, s_ep, req)
        else:
            req = modbus.encode_write_single_register(
                rec["addr"], rec["value"], transaction_id=n, unit_id=rec["unit_id"])
            w.add_tcp(float(rec["t_s"]), c_ep, s_ep, req)
            if rec["ack"]:
                w.add_tcp(float(rec["t_s"]), s_ep, c_ep, req)       # FC 0x06 response == echo
    return w


def find_tshark() -> Optional[str]:
    """tshark path (PATH, then the usual Homebrew/Linux locations), or ``None``."""
    import os
    import shutil
    exe = shutil.which("tshark")
    if exe:
        return exe
    for cand in ("/opt/homebrew/bin/tshark", "/usr/local/bin/tshark", "/usr/bin/tshark"):
        if os.path.exists(cand):
            return cand
    return None


def tshark(path: str, *args: str) -> str:
    """Run tshark on ``path`` and return stdout + stderr (raises if tshark is absent)."""
    import subprocess
    exe = find_tshark()
    if exe is None:
        raise FileNotFoundError("tshark not found")
    out = subprocess.run([exe, "-r", path, *args], capture_output=True, text=True, timeout=60)
    return (out.stdout or "") + (out.stderr or "")


__all__ = ["Behavior", "DOCUMENTED", "ASSUMED", "UNVERIFIED", "INCIDENT_MODBUS_FRAMES",
           "cfg_of", "window", "run", "capture", "record_modbus", "modbus_pcap",
           "find_tshark", "tshark"]
