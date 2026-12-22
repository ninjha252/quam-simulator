"""Industroyer2 -- IEC-104-only breaker commands from a hardcoded target list.

Industroyer2 is the 2022 successor of Industroyer/CrashOverride found targeting a
Ukrainian high-voltage substation. DOCUMENTED source: ESET WeLiveSecurity, 12 April 2022,
https://www.welivesecurity.com/2022/04/12/industroyer2-industroyer-reloaded/ . From it:

* it implements ONE protocol, IEC 60870-5-104 (IEC-104 only);
* a detailed hardcoded configuration (eight device IPs and the IOA values);
* it was deployed with CaddyWiper on the same host (Industroyer2 ran 16:10 UTC, CaddyWiper
  14:58 and 16:20 UTC on 2022-04-08).

Everything else about the binary (the command ASDU type, direct execute versus select,
the command rate, the outcome) is ASSUMED here; the CERT-UA alert is not read by us.

The 2016 framework's other payload, the SIPROTEC relay-flood DoS, is NOT part of
Industroyer2 and is not modeled here (spec: "no relay flood").

How it reuses the existing Industroyer path (``quam.threats.industroyer``)
--------------------------------------------------------------------------
This provider SUBCLASSES :class:`IndustroyerThreatProvider` and keeps its whole
command-authentication coupling: whether the armed defenses (SL profile, PQC, QDS with
the I4 recipient rule, ``key_compromise``) stop a forged IEC-104 command is decided by
the parent's own ``setup()``, evaluated once PER TARGET RTU (a helper instance per
target, so the QDS reach rule is applied to each relay, not just the first). Nothing of
that logic is re-implemented. The grid effect also reuses the parent's seam
(``INDUSTROYER_GEN_LOSS_KW``, a fixed generation block per held-open breaker, scaled by
the fraction of the configured IOAs that actually opened), so on the dynamics
path the power provider reacts exactly as it does for Industroyer. The two attacks
therefore CONFLICT (they share that key); arming both raises.

What differs from the parent
----------------------------
* it commands a configured LIST of (RTU, IOA) pairs, one per tick (``commands_per_tick``),
  instead of one SELECT/OPERATE on one fixed IOA;
* it sends a DIRECT-EXECUTE single command (S/E = 0, COT = 6) with no SELECT step
  (ASSUMED; not taken from the ESET report, see ``BEHAVIORS``);
* it writes its own ``threat_stats["industroyer2"]`` and NEVER ``INDUSTROYER_STATS``, so a
  run's ``industroyer_stats`` is never attributed to the wrong attack.

Wire form: the frames are the existing ``wire.record_iec104_*`` records (real C_SC_NA_1
APDUs, a STARTDT handshake per RTU). LIMITATION: those records carry no ASDU common
address, so every frame uses the codec default CA = 1; RTUs are told apart by IP and IOA.

Project-own numbers (flagged): the target list, IOA values, the generation block, and the
command rate. Opt-in (``params["industroyer2"]`` AND the ``extension()`` provider);
inert and byte-identical otherwise. No ground-truth peeking (authors its own labels).
"""
from __future__ import annotations

import random
from types import SimpleNamespace
from typing import Any, Dict, List, Tuple

from quam.core import WorldState
from quam.core.loop_keys import INDUSTROYER_GEN_LOSS_KW
from quam.threats import wire
from quam.threats.incident_common import ASSUMED, DOCUMENTED, Behavior, cfg_of, window
from quam.threats.industroyer import IndustroyerThreatProvider

NAME = "industroyer2"
_ESET = "ESET WeLiveSecurity 12 Apr 2022 (https://www.welivesecurity.com/2022/04/12/industroyer2-industroyer-reloaded/)"
_CERTUA = "CERT-UA, April 2022 (not read by us)"

BEHAVIORS: Tuple[Behavior, ...] = (
    Behavior("protocol", "Industroyer2 speaks IEC 60870-5-104 only (the 2016 original had four protocol payloads)",
             "IEC-104 C_SC_NA_1 single commands over TCP/2404; no 101/61850/OPC", _ESET, DOCUMENTED),
    Behavior("hardcoded_config", "target configuration is compiled into the binary rather than read from a config file",
             "targets come from the scenario block at setup() and cannot change at run time (eight device IPs in the real binary)", _ESET, DOCUMENTED),
    Behavior("target_fields", "each target is an RTU address plus a set of information object addresses to command",
             "targets = [{rtu, ioas}]; STARTDT once per RTU, then one command per IOA", _ESET, DOCUMENTED),
    Behavior("ioa_values", "the specific IOA numbers in the real binary",
             "SYNTHETIC values 0x1001.. (the IOA values are hardcoded in the real binary; ours are not reconstructed)", _ESET, ASSUMED),
    Behavior("command_type", "which IEC-104 command ASDU type carries the breaker operation",
             "C_SC_NA_1 single command, state OFF = breaker open", "none (not recalled with confidence)", ASSUMED),
    Behavior("direct_execute", "whether a select step precedes the operate",
             "direct execute only (S/E=0); no SELECT", "none (not recalled with confidence)", ASSUMED),
    Behavior("no_relay_flood", "no SIPROTEC DoS component (that belongs to the 2016 framework)",
             "the flood sub-attack is absent by construction", "project scope (spec W2 item 3); not taken from ESET", ASSUMED),
    Behavior("caddywiper", "deployed with CaddyWiper on the same host (Industroyer2 16:10 UTC, CaddyWiper 14:58 and 16:20 UTC, 2022-04-08)",
             "NOT modeled (no wiper stage in this provider)", _ESET, DOCUMENTED),
    Behavior("outcome", "the April 2022 attack was detected and stopped before an outage",
             "NOT modeled: the study runs the attack as if unmitigated, to measure the defenses",
             _CERTUA, ASSUMED),
    Behavior("command_rate", "how fast the commands are sent",
             "commands_per_tick (default 1) per 1 s simulation tick", "none", ASSUMED),
    Behavior("grid_effect", "breakers open and the served load is interrupted",
             "fixed generation block via the existing INDUSTROYER_GEN_LOSS_KW seam, scaled by "
             "opened/configured IOAs (same convention as Industroyer and Aurora; dynamics path only)",
             "quam.threats.industroyer (project convention)", ASSUMED),
    Behavior("authentication", "IEC-104 has no authentication; a key-less forgery is accepted by the RTU",
             "parent's coupling decides per RTU: SL profile signature, PQC, QDS (I4 reach rule), key_compromise",
             "IEC 60870-5-104 (no auth); IEC 62351-5 for the defended case", DOCUMENTED),
)

_DEFAULT_TARGETS: Tuple[Dict[str, Any], ...] = (
    {"rtu": "ied.mg0.0", "ioas": (0x1001, 0x1002, 0x1003)},
    {"rtu": "ied.mg0.1", "ioas": (0x1001, 0x1002)},
)


def _normalise_targets(cfg: Dict[str, Any]) -> List[Dict[str, Any]]:
    raw = cfg.get("targets") or _DEFAULT_TARGETS
    out: List[Dict[str, Any]] = []
    for t in raw:
        rtu = str(t["rtu"])
        ioas = [int(x) for x in t["ioas"]]
        if not ioas:
            raise ValueError(f"industroyer2 target {rtu!r} has no IOAs")
        out.append({"rtu": rtu, "ioas": ioas})
    if not out:
        raise ValueError("industroyer2 needs at least one target")
    return out


class Industroyer2ThreatProvider(IndustroyerThreatProvider):
    """Industroyer2: a hardcoded list of IEC-104 breaker-open commands (opt-in)."""

    name = "industroyer2_threat"

    def __init__(self) -> None:
        super().__init__()
        self.targets: List[Dict[str, Any]] = []
        self.commands_per_tick = 1
        self._auth: Dict[str, bool] = {}
        self._ctrl: Dict[str, str] = {}             # per-RTU impersonated MGCC gateway
        self._plan: List[Tuple[str, int]] = []      # flattened (rtu, ioa), in send order
        self._cursor = 0
        self._opened: set = set()
        self._started: set = set()
        self._msg_id = 720_000                      # own id space (700k Industroyer, 800k flood ...)

    # ------------------------------------------------------------------ #
    def setup(self, scenario, rng: random.Random) -> None:
        self.active = False
        self.stats = {"i2_ticks": 0, "commands_sent": 0, "commands_rejected": 0,
                      "ioas_configured": 0, "breakers_open_peak": 0, "startdt": 0}
        p: Dict[str, Any] = dict(getattr(scenario, "params", {}) or {})
        armed, cfg = cfg_of(p, "industroyer2")
        if not armed:
            return
        if cfg_of(p, "industroyer")[0]:
            raise ValueError("industroyer2 and industroyer share INDUSTROYER_GEN_LOSS_KW; arm one")
        self.targets = _normalise_targets(cfg)
        self.commands_per_tick = max(1, int(cfg.get("commands_per_tick", 1)))
        self._plan = [(t["rtu"], ioa) for t in self.targets for ioa in t["ioas"]]
        self._cursor, self._opened, self._started = 0, set(), set()
        self._msg_id = 720_000

        shared = {k: cfg[k] for k in ("key_compromise", "command_auth", "gen_loss_kw",
                                      "gen_loss_frac", "controller") if k in cfg}
        start_s, end_s = window(cfg, p)

        def _proxy(relay: str) -> SimpleNamespace:
            block = dict(shared, enabled=True, mode="iec104", relay=relay,
                         start_s=start_s, end_s=end_s)
            return SimpleNamespace(params=dict(p, industroyer=block),
                                   n_microgrids=getattr(scenario, "n_microgrids", 3),
                                   seed=getattr(scenario, "seed", 0))

        # Per-RTU authentication, decided by the parent's unchanged coupling code.
        self._auth, self._ctrl = {}, {}
        for t in self.targets:
            helper = IndustroyerThreatProvider()
            helper.setup(_proxy(t["rtu"]), rng)
            self._auth[t["rtu"]] = bool(helper.command_auth)
            self._ctrl[t["rtu"]] = helper._controller
        # This instance's own parent state (relay = first target, controller, wire flag,
        # gen_loss_kw, window), from the same code path.
        IndustroyerThreatProvider.setup(self, _proxy(self.targets[0]["rtu"]), rng)
        self.stats = {"i2_ticks": 0, "commands_sent": 0, "commands_rejected": 0,
                      "ioas_configured": len(self._plan), "breakers_open_peak": 0,
                      "startdt": 0, "targets": [t["rtu"] for t in self.targets],
                      "auth_by_rtu": dict(self._auth),
                      "gen_loss_kw_total": round(self.gen_loss_kw, 3)}

    # ------------------------------------------------------------------ #
    def step(self, world: WorldState) -> None:
        if not self.active:
            return
        self.stats["i2_ticks"] += 1
        t_s = float(world.clock.t_s)
        if not (self.start_s <= t_s <= self.end_s):
            world.extra.pop(INDUSTROYER_GEN_LOSS_KW, None)   # breakers not open outside the window
            self._opened.clear()
            self._cursor = 0
            self._started.clear()
            world.extra.setdefault("threat_stats", {})[NAME] = dict(self.stats)
            return

        for _ in range(self.commands_per_tick):
            if self._cursor >= len(self._plan):
                break
            rtu, ioa = self._plan[self._cursor]
            self._cursor += 1
            self._send(world, t_s, rtu, ioa)

        n_open = len(self._opened)
        if n_open and self.gen_loss_kw > 0.0:
            world.extra[INDUSTROYER_GEN_LOSS_KW] = self.gen_loss_kw * n_open / len(self._plan)
        else:
            world.extra.pop(INDUSTROYER_GEN_LOSS_KW, None)
        self.stats["breakers_open_peak"] = max(int(self.stats["breakers_open_peak"]), n_open)
        self.stats["breakers_open_now"] = n_open
        world.extra.setdefault("threat_stats", {})[NAME] = dict(self.stats)

    def _send(self, world: WorldState, t_s: float, rtu: str, ioa: int) -> None:
        from quam.comms.messages import MsgType
        ctrl = self._ctrl.get(rtu, self._controller)
        self.relay, self._controller = rtu, ctrl      # _emit() addresses self.relay / self._controller
        self._emit(world, MsgType.PRIORITY_ACTION, "industroyer2_iec104_operate",
                   size_bytes=64, priority=100, deadline_ms=100,
                   payload={"iec104": "operate", "cmd": "breaker_open", "relay": rtu, "ioa": ioa})
        rejected = bool(self._auth.get(rtu, False))
        if self._wire:
            if rtu not in self._started:
                wire.record_iec104_startdt(world, t_s, ctrl, rtu,
                                           label="industroyer2_iec104_startdt")
                self.stats["startdt"] += 1
            wire.record_iec104_command(world, t_s, ctrl, rtu, ioa, on=False,
                                       select=False, confirm=not rejected,
                                       label="industroyer2_iec104_operate")
        self._started.add(rtu)
        self.stats["commands_sent"] += 1
        if rejected:
            self.stats["commands_rejected"] += 1
        else:
            self._opened.add((rtu, ioa))


def extension() -> Tuple[Any, str, str]:
    """A fresh provider and its chain placement (right after ``industroyer``)."""
    return (Industroyer2ThreatProvider(), "industroyer", "after")


__all__ = ["Industroyer2ThreatProvider", "BEHAVIORS", "NAME", "extension"]
