"""FrostyGoop -- Modbus/TCP holding-register writes to a controller.

FrostyGoop (also tracked as BUSTLEBERM) is an ICS-specific malware reported by Dragos in
2024. NOT VERIFIED BY US: that it speaks Modbus TCP, the Lviv heating incident, about 600
buildings and about 48 h are all "reported by Dragos 2024, not verified by us". The mechanism
modeled here (Modbus/TCP register writes on port 502 to a controller) is a generic protocol
fact; the headline incident numbers are not ours to state as fact and are used only as
labeled references.

MAPPING TO A MICROGRID (the part the incident does not give us)
---------------------------------------------------------------
The real victim was a district-heating utility's controllers, not an electric grid. QuAM has
no heating plant, so the mapping below is a MODELING CHOICE and is stated plainly:

    district-heating controller (ENCO-type, Modbus/TCP, holding registers)
        ->  a Modbus/TCP FLEXIBLE-LOAD / DER CONTROLLER at ``der_ctrl.mgX`` (a device that
            holds an enable / setpoint register for a controllable block of the
            microgrid's load)
    loss of heating to buildings
        ->  the controllable fraction ``load_loss_frac`` of that microgrid's served load
            becomes unserved (shed) while the register holds the attacker's value

So the electric consequence is "controllable load stops being served", the closest
analogue of "heating stops being delivered". It is NOT a claim that heating networks and
microgrids behave alike.

Wire form: real Modbus/TCP frames (MBAP header + FC 0x06 Write Single Register, and an
optional FC 0x03 Read Holding Registers beforehand, as the real tool reads before it
writes: ASSUMED order) through ``quam.comms.wire.modbus``. They are kept under their own
``world.extra`` key (``INCIDENT_MODBUS_FRAMES``) because ``wire.build_pcap`` does not
know Modbus; ``incident_common.modbus_pcap`` encodes them.

DEFENSE VIEW (honest)
---------------------
Plain Modbus/TCP has no authentication, so a host that can reach TCP/502 can write. None of
the four study arms (undefended, PQC, QDS, augmented) adds a control on this path, and the
model does not pretend otherwise: every arm leaves this attack unstopped. The only
countermeasure here is the project-own opt-in ``secure_modbus`` flag (stands for
Modbus/TCP Security, i.e. TLS with mutual authentication, per the Modbus Organization
specification), which rejects the attacker's writes. Delivery over the comms network is
NOT gated (stated limitation: the write acts at emission, like the legacy Industroyer).

Opt-in (``params["frostygoop"]`` AND the ``extension()`` provider); inert and
byte-identical otherwise. Authors its own labels; no ground-truth peeking.
"""
from __future__ import annotations

import random
from typing import Any, Dict, Tuple

from quam.core import Provider, WorldState
from quam.core.loop_keys import microgrid_of
from quam.threats.incident_common import (
    ASSUMED, DOCUMENTED, UNVERIFIED, Behavior, cfg_of, record_modbus, window)

NAME = "frostygoop"
_DRAGOS = "reported by Dragos 2024, not verified by us"

BEHAVIORS: Tuple[Behavior, ...] = (
    Behavior("protocol", "talks Modbus/TCP (port 502) to controllers, reading and writing holding registers",
             "MBAP + FC 0x03 read, FC 0x06 write single register, real frames to pcap", _DRAGOS, UNVERIFIED),
    Behavior("physical_effect", "heating lost to apartment buildings in Lviv (about 600 buildings), January 2024",
             "controllable load fraction of one microgrid becomes unserved", _DRAGOS, UNVERIFIED),
    Behavior("duration", "outage lasted about 48 h",
             "restore_s parameter; the study uses 48 h only as a labeled reference", _DRAGOS, UNVERIFIED),
    Behavior("scale", "about 600 buildings affected",
             "not used (QuAM has no building count); load_loss_frac is a project parameter", _DRAGOS, UNVERIFIED),
    Behavior("mapping", "victim was a district-heating controller, not an electrical device",
             "mapped to a Modbus/TCP flexible-load / DER controller at der_ctrl.mgX", "project modeling choice", ASSUMED),
    Behavior("register_value", "the registers and values written in the real incident",
             "SYNTHETIC register 0x0010, value 0 (= load block disabled)", "none (not recalled)", ASSUMED),
    Behavior("read_before_write", "the tool can read registers before writing",
             "an optional FC 0x03 read precedes the first write", "none (not recalled with confidence)", ASSUMED),
    Behavior("no_authentication", "Modbus/TCP carries no authentication or integrity",
             "no study arm stops it; only the project-own secure_modbus flag rejects writes",
             "Modbus Application Protocol Spec V1.1b3 (no security); Modbus/TCP Security spec", DOCUMENTED),
    Behavior("restoration", "operators restored service manually after the outage",
             "load returns restore_s after the LAST write", _DRAGOS, ASSUMED),
    Behavior("delivery", "writes travel over the control network",
             "NOT gated on delivery in this model (limitation)", "project limitation", ASSUMED),
)

_REG = 0x0010


class FrostyGoopThreatProvider(Provider):
    """Modbus/TCP register writes that disable a controllable load block (opt-in)."""

    name = "frostygoop_threat"

    def __init__(self) -> None:
        self.active = False
        self.stats: Dict[str, Any] = {}

    def setup(self, scenario, rng: random.Random) -> None:
        p: Dict[str, Any] = dict(getattr(scenario, "params", {}) or {})
        self.active, cfg = cfg_of(p, NAME)
        self.stats = {"writes_sent": 0, "writes_rejected": 0, "load_cut_kw_peak": 0.0,
                      "cut_ticks": 0}
        if not self.active:
            return
        self.controller = str(cfg.get("controller", "der_ctrl.mg0"))
        self.attacker = str(cfg.get("attacker", "hmi.ops"))
        mg = microgrid_of(self.controller)
        if mg is None:
            raise ValueError(f"frostygoop controller {self.controller!r} has no microgrid")
        self.mg = mg
        self.register = int(cfg.get("register", _REG))
        self.value = int(cfg.get("value", 0))
        self.unit_id = int(cfg.get("unit_id", 1))
        self.load_loss_frac = min(1.0, max(0.0, float(cfg.get("load_loss_frac", 0.5))))
        self.restore_s = max(0.0, float(cfg.get("restore_s", 600.0)))
        self.rewrite_period_s = max(1.0, float(cfg.get("rewrite_period_s", 60.0)))
        self.read_first = bool(cfg.get("read_first", True))
        self.secure_modbus = bool(cfg.get("secure_modbus", False))
        self.start_s, self.end_s = window(cfg, p)
        from quam.threats import wire
        self._wire = wire.capture_enabled(p)
        self._last_write_s = None
        self._next_write_s = self.start_s
        self._read_done = False
        self.stats.update({"controller": self.controller, "mg": self.mg,
                           "load_loss_frac": self.load_loss_frac, "restore_s": self.restore_s,
                           "secure_modbus": self.secure_modbus})

    def step(self, world: WorldState) -> None:
        if not self.active:
            return
        t_s = float(world.clock.t_s)
        if self.start_s <= t_s <= self.end_s and t_s >= self._next_write_s:
            self._write(world, t_s)
            self._next_write_s = t_s + self.rewrite_period_s
        cut = (self._last_write_s is not None
               and t_s < self._last_write_s + self.restore_s)
        if cut and self.mg in world.grid.served_kw:
            lost = self.load_loss_frac * float(world.grid.served_kw[self.mg])
            world.grid.served_kw[self.mg] -= lost
            world.grid.shed_kw[self.mg] = world.grid.shed_kw.get(self.mg, 0.0) + lost
            self.stats["cut_ticks"] += 1
            self.stats["load_cut_kw_peak"] = round(max(self.stats["load_cut_kw_peak"], lost), 3)
        world.extra.setdefault("threat_stats", {})[NAME] = dict(self.stats)

    def _write(self, world: WorldState, t_s: float) -> None:
        if self._wire:
            if self.read_first and not self._read_done:
                record_modbus(world, t_s, self.attacker, self.controller, kind="read_holding",
                              addr=self.register, quantity=1, unit_id=self.unit_id,
                              label="frostygoop_read")
                self._read_done = True
            record_modbus(world, t_s, self.attacker, self.controller, kind="write_single",
                          addr=self.register, value=self.value, unit_id=self.unit_id,
                          ack=not self.secure_modbus, label="frostygoop_write")
        self.stats["writes_sent"] += 1
        if self.secure_modbus:
            self.stats["writes_rejected"] += 1
        else:
            self._last_write_s = t_s


def extension() -> Tuple[Any, str, str]:
    """A fresh provider and its chain placement (after ``power`` so it edits the served load)."""
    return (FrostyGoopThreatProvider(), "power", "after")


__all__ = ["FrostyGoopThreatProvider", "BEHAVIORS", "NAME", "extension"]
