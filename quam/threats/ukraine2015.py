"""Ukraine 2015 -- a staged power-grid intrusion with recovery blocking.

On 23 December 2015 attackers operated breakers remotely at Ukrainian distribution utilities
and left about 225,000 customers without power (CISA IR-ALERT-H-16-056-01,
https://www.cisa.gov/news-events/ics-alerts/ir-alert-h-16-056-01). That alert is the
DOCUMENTED source here. The outage duration (1 to 6 hours), the substation count, the
73 MW / MWh figure, the call-center telephony DoS and the manual restoration by operators are
NOT in it; they are reported in SANS / E-ISAC 2016 and are labeled ASSUMED below, not
verified by us. The campaign is the textbook multi-stage ICS
attack, and this module models its stages as a SCHEDULE with PRECONDITIONS, so a study can
switch stages on and off and measure what each one adds.

Stages (the names are the keys of ``params["ukraine2015"]["stages"]``)
----------------------------------------------------------------------
  S1  foothold        spear-phishing with a BlackEnergy3 macro document, then stolen VPN
                      credentials into the ICS network (months of reconnaissance).
                      Precondition for everything else. In QuAM it is a gate on the later stages
                      (they raise without it) and an event on the timeline; it carries no
                      routed traffic (see :func:`scenario` for why).
  S2  hmi_hijack      breakers were operated remotely by multiple external humans over VPN,
                      using remote admin tools or ICS client software, apparently with
                      legitimate credentials (CISA). QuAM opens breakers at several
                      substations, one after another. Needs S1.
                      Emitted as credentialed PRIORITY_ACTION commands (valid classical
                      signature, ML-DSA-65 signature and, if QDS is deployed, a VALID QDS tag), so they
                      go through the real admission gate. A held-open breaker is re-asserted
                      every ``hold_period_s`` until restoration (the hijacked session keeps
                      the breaker open).
  S3  comms_denial    a telephony denial of service against customer call centers (ASSUMED,
                      reported in SANS / E-ISAC 2016, not verified by us), modeled as a
                      flood on the control network. QuAM arms the existing ``protocol_flood``
                      for this stage (REUSED, not re-implemented); ``scenario()`` sets its
                      window. Its consequence is measured: the operator's remote restore
                      command rides the same backbone, so a flood delays it.
  S4  recovery_block  three independent blockers, each switchable:
        converter_brick  serial-to-Ethernet converter firmware overwritten, so the affected
                         substations lose remote control: only manual restoration remains.
        wiper            KillDisk (MBR corruption, at the end of the attack) wipes operator
                         workstations: remote restore must wait.
        ups              UPS disconnect (scheduled disconnects of the server UPS through its
                         remote management interface): remote restore must wait.

PHYSICAL CONSEQUENCE OF RECOVERY BLOCKING
-----------------------------------------
Restoration of a hijacked substation is a small state machine. After ``detect_s`` the
operator notices and tries a REMOTE restore: a legitimate close command that must actually
be DELIVERED (a flood can delay it) and cannot start before the wiper / UPS blockers clear.
If the converters are bricked, remote control is gone and the substation waits
``manual_restore_s`` for a crew (1 to 6 hours is reported in SANS / E-ISAC 2016, not in the
CISA alert, so ASSUMED; default 3 h is a midpoint, not a reported mean). While a substation is not restored the hijack keeps
re-asserting the open command, so the load stays unserved and the loss is measured by the
real power provider, not computed here.

DEFENSE VIEW
------------
A hijacked LEGITIMATE session carries every credential the operator holds, so signature,
PQC and QDS tags all verify; the model reports that rather than crediting quantum with it
(same finding as the credentialed insider, H2). What the study can show is which stages an
arm actually blocks, measured from the gate's output: S2 is stopped only where an
authorization control (not an authentication one) refuses the command.

Opt-in: ``params["ukraine2015"]`` AND the providers from :func:`extensions`. Inert and
byte-identical otherwise. No ground-truth peeking (it reads the gate's OUTPUT, the accepted
intents and message delivery status, never ``is_attack``).
"""
from __future__ import annotations

import random
from typing import Any, Dict, List, Optional, Sequence, Tuple

from quam.comms.messages import DeliveryStatus, Message, MsgType
from quam.core import Provider, WorldState
from quam.core.loop_keys import ACCEPTED_CONTROL_INTENT, MESSAGES
from quam.threats import quantum_signer as _qsig
from quam.threats.attacks import InjectionContext, InsiderConfig, InsiderThreatAttack
from quam.threats.incident_common import (
    ASSUMED, DOCUMENTED, Behavior, cfg_of)

NAME = "ukraine2015"
STAGES = ("foothold", "hmi_hijack", "comms_denial", "converter_brick", "wiper", "ups")
_SANS = "reported in SANS / E-ISAC 2016 (not in the CISA alert), not verified by us"
_ICS = "CISA IR-ALERT-H-16-056-01 (https://www.cisa.gov/news-events/ics-alerts/ir-alert-h-16-056-01)"

BEHAVIORS: Tuple[Behavior, ...] = (
    Behavior("foothold", "spear-phishing with a BlackEnergy3 macro document, then stolen VPN credentials into the ICS network",
             "S1 stage: a precondition and a timeline event (no routed traffic)", _SANS, ASSUMED),
    Behavior("recon_dwell", "months of reconnaissance before the attack",
             "dwell_s (default 120 s of simulated time); the real value is not scaled", _SANS, ASSUMED),
    Behavior("hmi_hijack", "breakers were operated remotely by multiple external humans over VPN, using remote admin tools or ICS client software, apparently with legitimate credentials",
             "credentialed PRIORITY_ACTION commands through the real admission gate; forced shed shed_frac (1.0 = the whole substation) on the victim",
             _ICS, DOCUMENTED),
    Behavior("scale", "number of substations affected",
             "every other microgrid by default (3 of 4); a parameter", _SANS, ASSUMED),
    Behavior("customers", "about 225,000 customers affected",
             "NOT used: no customers-per-kW scale is derived (the 73 MW figure is not in the CISA alert); results are kWh only",
             _ICS, DOCUMENTED),
    Behavior("outage_duration", "outages lasted between one and six hours",
             "manual_restore_s default 10800 (3 h, mid-range); a parameter", _SANS, ASSUMED),
    Behavior("restore_mean", "the typical restoration time inside that range",
             "not reported as a mean; 3 h is a midpoint choice", "none", ASSUMED),
    Behavior("manual_restore", "operators restored service manually",
             "bricked substations wait manual_restore_s for a crew", _SANS, ASSUMED),
    Behavior("open_spacing", "breakers were opened in quick succession",
             "open_spacing_s = 30 s between substations", "none (not recalled)", ASSUMED),
    Behavior("detect_delay", "operators saw the HMI cursor move and breakers open",
             "detect_s = 60 s before the first restore attempt", _SANS, ASSUMED),
    Behavior("converter_brick", "serial-to-Ethernet devices at substations were made inoperable by corrupted firmware, removing remote control",
             "bricked substations can only be restored manually; brick_frac default 0.5 (half of the victims, rounded)", _ICS, DOCUMENTED),
    Behavior("brick_fraction", "how many of the hijacked substations lost remote control",
             "brick_frac parameter", "none (not recalled)", ASSUMED),
    Behavior("wiper", "KillDisk corrupted the MBR of workstations and servers at the end of the attack",
             "remote restore waits wiper_delay_s (default 1800 s) after the wiper runs", _ICS, DOCUMENTED),
    Behavior("wiper_delay", "time to bring workstations back",
             "wiper_delay_s = 1800 s", "none", ASSUMED),
    Behavior("ups", "scheduled disconnects of the server UPS through the UPS remote management interface (UPS disconnect)",
             "remote restore waits ups_delay_s (default 900 s) after the UPS stage", _ICS, DOCUMENTED),
    Behavior("ups_delay", "how long the control center was dark",
             "ups_delay_s = 900 s", "none", ASSUMED),
    Behavior("comms_denial", "telephony denial of service against customer call centers",
             "the existing protocol_flood on the control backbone (mapping: availability denial of the recovery channel); "
             "adds little load loss, and matches the real incident only if the TDoS hit the call center, i.e. it delays reporting, not control",
             _SANS, ASSUMED),
    Behavior("remote_restore", "when remote control remained, operators could close breakers from the HMI",
             "a legitimate restore message that must be delivered; restoration occurs on delivery", "project mechanism", ASSUMED),
    Behavior("hold_open", "the hijacked session kept the breaker open until recovery",
             "the open command is re-asserted every hold_period_s until the substation is restored", "project mechanism", ASSUMED),
)


def default_cfg() -> Dict[str, Any]:
    """The study's baseline timing and parameters (all overridable per block)."""
    return {"stages": list(STAGES), "foothold_s": 30.0, "dwell_s": 120.0,
            "open_spacing_s": 30.0, "hold_period_s": 60.0, "detect_s": 60.0,
            "manual_restore_s": 10800.0, "wiper_delay_s": 1800.0, "ups_delay_s": 900.0,
            "brick_frac": 0.5, "shed_frac": 1.0, "margin_s": 30.0, "restore_msgs_per_tick": 1}


class Ukraine2015Provider(Provider):
    """The campaign engine: S2 commands and the restoration state machine (opt-in)."""

    name = "ukraine2015_threat"

    def __init__(self) -> None:
        self.active = False
        self.stats: Dict[str, Any] = {}

    # ------------------------------------------------------------------ #
    def setup(self, scenario, rng: random.Random) -> None:
        p: Dict[str, Any] = dict(getattr(scenario, "params", {}) or {})
        self.active, user = cfg_of(p, NAME)
        self.stats = {"events": []}
        if not self.active:
            return
        cfg = {**default_cfg(), **user}
        stages = [str(s) for s in cfg["stages"]]
        bad = [s for s in stages if s not in STAGES]
        if bad:
            raise ValueError(f"ukraine2015 unknown stages {bad}; known: {STAGES}")
        if any(s != "foothold" for s in stages) and "foothold" not in stages:
            raise ValueError("ukraine2015: every stage needs the foothold stage first (precondition)")
        if ({"converter_brick", "wiper", "ups"} & set(stages)) and "hmi_hijack" not in stages:
            raise ValueError("ukraine2015: recovery blocking has no consequence without hmi_hijack")
        self.stages = set(stages)
        self.rng = rng
        n = max(1, int(getattr(scenario, "n_microgrids", 3)))
        self.nodes = [f"mg{i}" for i in range(n)]
        # The hijacked session is the operator's own authority node (the coordinator, which is
        # also the node the control ACL authorizes). QDS signs only over keyed links, so a study
        # that arms QDS for every victim should key a star (qkd_topology="star") around it.
        self.coordinator = str(cfg.get("controller", self.nodes[0]))
        default_victims = [m for m in self.nodes if m != self.coordinator]
        self.victims = [str(v) for v in (cfg.get("victims") or default_victims)]
        self._p = p
        for k in ("foothold_s", "dwell_s", "open_spacing_s", "hold_period_s", "detect_s",
                  "manual_restore_s", "wiper_delay_s", "ups_delay_s", "brick_frac", "shed_frac", "margin_s"):
            setattr(self, k, float(cfg[k]))
        self.restore_msgs = max(1, int(cfg["restore_msgs_per_tick"]))
        self.hijack_s = self.foothold_s + self.dwell_s
        # recovery blockers fire when the wiper / UPS stages run (right after the last breaker opens)
        self.wiper_s = float(cfg.get("wiper_s", self.hijack_s + self.open_spacing_s * len(self.victims)))
        self.flood_start_s = float(cfg.get("flood_start_s", self.wiper_s))
        self.flood_end_s = float(cfg.get("flood_end_s", self.flood_start_s + self.manual_restore_s))
        self.ups_s = float(cfg.get("ups_s", self.wiper_s))
        n_brick = int(round(self.brick_frac * len(self.victims)))
        self.bricked = set(self.victims[:n_brick]) if "converter_brick" in self.stages else set()

        # An open breaker STAYS open until someone closes it, but the admission gate only holds
        # an accepted command for ``harm_duration_s``. The attacker knows its own recovery
        # blockers, so each command is issued for the outage it planned (restore estimate plus a
        # margin) and is re-asserted only if the outage outlasts that. Not an oracle: it reads
        # its own plan, never the grid.
        self._attacks = {}
        self._dur_s: Dict[str, float] = {}
        for i, v in enumerate(self.victims):
            t_open = self.hijack_s + i * self.open_spacing_s
            ready = self._remote_ready_s(v, t_open + 3.0)
            plan = (ready - t_open) if ready is not None else (3.0 + self.detect_s + self.manual_restore_s)
            self._dur_s[v] = plan + self.margin_s
            icfg = InsiderConfig(subtle_shed_min=self.shed_frac, subtle_shed_max=self.shed_frac,
                                 harm_duration_s=int(round(self._dur_s[v])),
                                 label="ukraine2015_hmi_hijack", mode="campaign",
                                 campaign_period_s=self.hold_period_s)
            self._attacks[v] = InsiderThreatAttack(icfg, rng, self.coordinator, v)
        self._signer = None
        if _qsig.qds_armed(p):
            from quam.net.qtopology import resolve_qkd_links
            self._signer = _qsig.NodeQDSSigner(n, int(getattr(scenario, "seed", 0)),
                                               int(p.get("qds_n_bits", 128)),
                                               links=resolve_qkd_links(p, n))
            for a in self._attacks.values():
                a.signer = self._signer

        self._msg_id = 740_000          # own id space (700k Industroyer, 720k Industroyer2, 800k flood)
        self._last_hold: Dict[str, float] = {}
        self._restored: Dict[str, float] = {}
        self._restore_msgs: Dict[str, List[Message]] = {v: [] for v in self.victims}
        self._attempt_from: Dict[str, float] = {}
        self._first_open: Dict[str, float] = {}
        self._accepted: Dict[str, float] = {}
        self._events_logged: set = set()
        self._trace_t: List[float] = []
        self._trace_shed: Dict[str, List[float]] = {m: [] for m in self.nodes}
        self._trace_served: Dict[str, List[float]] = {m: [] for m in self.nodes}
        self._sample_s = float(cfg.get("sample_s", 10.0))
        self._next_sample = 0.0
        self.stats = {"events": [], "stages": sorted(self.stages), "victims": list(self.victims),
                      "bricked": sorted(self.bricked), "hijack_s": self.hijack_s,
                      "commands_sent": 0, "restore_msgs_sent": 0, "restore_delivered": {},
                      "accepted_first_s": {}, "restored_s": {}}

    # ------------------------------------------------------------------ #
    def _event(self, t_s: float, stage: str, what: str) -> None:
        key = (stage, what)
        if key in self._events_logged:
            return
        self._events_logged.add(key)
        self.stats["events"].append({"t_s": float(t_s), "stage": stage, "what": what})

    def _ctx(self, world: WorldState, t_s: float, dt_s: float) -> InjectionContext:
        def _next() -> int:
            self._msg_id += 1
            return self._msg_id

        def _emit(msg: Message) -> None:
            world.extra.setdefault(MESSAGES, []).append(msg)

        def _intent(node: str, intent: Dict[str, Any]) -> None:
            world.extra.setdefault("control_intent", {})[node] = dict(intent)

        return InjectionContext(t_s=t_s, dt_s=dt_s, next_msg_id=_next, emit=_emit,
                                record_control_intent=_intent, perturb_link_qber=lambda *_: False,
                                existing_links=[], nodes=list(self.nodes))

    def _remote_ready_s(self, victim: str, t_open: float) -> Optional[float]:
        """Earliest time the operator can ATTEMPT a remote restore, or ``None`` (bricked)."""
        if victim in self.bricked:
            return None
        ready = t_open + self.detect_s
        if "wiper" in self.stages:
            ready = max(ready, self.wiper_s + self.wiper_delay_s)
        if "ups" in self.stages:
            ready = max(ready, self.ups_s + self.ups_delay_s)
        return ready

    def step(self, world: WorldState) -> None:
        if not self.active:
            return
        t_s = float(world.clock.t_s)
        dt_s = float(world.clock.step_s)
        if self._signer is not None:
            self._signer.refill(world)
        self._event(0.0, "foothold", "attacker holds ICS-network credentials (precondition for later stages)")
        if "hmi_hijack" in self.stages and t_s >= self.hijack_s:
            ctx = self._ctx(world, t_s, dt_s)
            for i, v in enumerate(self.victims):
                t_open = self.hijack_s + i * self.open_spacing_s
                if t_s < t_open or v in self._restored:
                    continue
                if v in self.bricked and v in self._accepted:
                    # the accepted window already spans the manual restoration; a refresh sent
                    # just before the crew arrives would outlast it (measured), so none is sent
                    continue
                last = self._last_hold.get(v)
                late = v in self._attempt_from and t_s >= self._attempt_from[v]
                period = self.hold_period_s if late else max(self.hold_period_s, self._dur_s[v] - self.margin_s)
                if last is not None and t_s - last < period:
                    continue
                # a refresh holds only until the operator's planned restoration (plus the margin),
                # never past it: an accepted window cannot be cancelled once the breaker is closed
                dur = self._dur_s[v]
                if v in self._attempt_from:
                    # past the planned restoration, keep holding in short windows until the
                    # operator's restore actually lands (a flood that delays it extends the outage,
                    # a flood that eats the refresh ends it): overshoot is at most one window
                    dur = min(dur, max(self._attempt_from[v] - t_s, self.hold_period_s) + self.margin_s)
                self._attacks[v].cfg.harm_duration_s = int(round(dur))
                self._attacks[v]._emit_one(ctx)
                self._last_hold[v] = t_s
                self.stats["commands_sent"] += 1
                if v not in self._first_open:
                    self._first_open[v] = t_s
                    self._event(t_s, "hmi_hijack", f"breaker-open command to {v}")
        if "wiper" in self.stages and t_s >= self.wiper_s:
            self._event(t_s, "wiper", "operator workstations wiped")
        if "ups" in self.stages and t_s >= self.ups_s:
            self._event(t_s, "ups", "control-center UPS disrupted")
        if "comms_denial" in self.stages and t_s >= self.flood_start_s:
            self._event(t_s, "comms_denial", "control-network flood active")
        self._restoration(world, t_s)
        self._observe(world, t_s)

    # ------------------------------------------------------------------ #
    def _restoration(self, world: WorldState, t_s: float) -> None:
        for v in self.victims:
            if v in self._restored or v not in self._accepted:
                continue
            start = self._attempt_from.get(v)
            if start is None or t_s < start:
                continue
            if v in self.bricked:
                self._restored[v] = t_s                     # a crew arrives and closes it by hand
                self.stats["restored_s"][v] = t_s
                self._event(t_s, "recovery", f"{v}: breaker closed manually")
                continue
            ok = (DeliveryStatus.DELIVERED_ON_TIME, DeliveryStatus.DELIVERED_LATE)
            if any(m.status in ok for m in self._restore_msgs[v]):
                self._restored[v] = t_s
                self.stats["restored_s"][v] = t_s
                self.stats["restore_delivered"][v] = t_s
                self._event(t_s, "recovery", f"{v}: remote restore delivered")
                continue
            for _ in range(self.restore_msgs):
                self._msg_id += 1
                msg = Message(msg_id=self._msg_id, created_ms=int(round(t_s * 1000.0)),
                              src=self.coordinator, dst=f"mgcc.{v}", msg_type=MsgType.CONTROL_SETPOINT,
                              priority=50, deadline_ms=2000, size_bytes=96, is_attack=False,
                              attack_label="", payload={"action": "restore_breaker", "node": v})
                world.extra.setdefault(MESSAGES, []).append(msg)
                self._restore_msgs[v].append(msg)
                self.stats["restore_msgs_sent"] += 1
            self._restore_msgs[v] = self._restore_msgs[v][-64:]

    def _observe(self, world: WorldState, t_s: float) -> None:
        acc = world.extra.get(ACCEPTED_CONTROL_INTENT) or {}
        for v in self.victims:
            if v in acc and v not in self._accepted and v in self._first_open:
                self._accepted[v] = t_s
                self.stats["accepted_first_s"][v] = t_s
                self._event(t_s, "hmi_hijack", f"{v}: open command accepted by the gate, load shed")
                ready = self._remote_ready_s(v, t_s)
                manual = ready is None
                self._attempt_from[v] = (t_s + self.detect_s + self.manual_restore_s) if manual else ready
                self._event(t_s, "converter_brick" if manual else "recovery",
                            f"{v}: manual restoration scheduled" if manual else f"{v}: remote restore possible")
        if t_s >= self._next_sample:
            self._next_sample = t_s + self._sample_s
            self._trace_t.append(t_s)
            for m in self.nodes:
                self._trace_shed[m].append(round(float(world.grid.shed_kw.get(m, 0.0)), 3))
                self._trace_served[m].append(round(float(world.grid.served_kw.get(m, 0.0)), 3))
        if self._signer is not None:
            self.stats["qds_signed"] = int(self._signer.stats.get("signed", 0))
            self.stats["qds_sign_denied"] = int(self._signer.stats.get("sign_denied", 0))
        self.stats["trace"] = {"t_s": list(self._trace_t), "shed_kw": self._trace_shed,
                               "served_kw": self._trace_served}
        world.extra.setdefault("threat_stats", {})[NAME] = dict(self.stats)


def scenario(base, *, stages: Optional[Sequence[str]] = None, **overrides):
    """Arm the campaign (and its protocol_flood for S3) on a ``Scenario``.

    Returns the scenario with ``params["ukraine2015"]`` set, the operator workstation node
    present, and the existing ``protocol_flood`` armed for the S3 window.

    The flood window defaults to the time the last breaker opens: a flood started earlier delays
    the attacker's own commands on the shared backbone (measured: acceptance moved from 43 s
    to 623 s), which would make the denial stage cancel the hijack.

    The hijack commands are NOT routed through ``foothold.place``: the extra hmi.ops hop adds
    about 2.3 s of latency, which the stock 2 s staleness gate would discard, crediting
    every defense with a stop that is only a timing artifact (measured, see the build report).
    The operator's restore messages are sent from the same authority node for the same reason:
    sent from hmi.ops they were dropped by the control ACL in the SL4 arms (DROPPED_BLOCKED),
    which would model a defense that locks the operator out of recovery, not a stage of the
    incident. This choice is documented in the report and in the W2 proposal on operator routing.
    """
    cfg = default_cfg()
    cfg.update(overrides)
    if stages is not None:
        cfg["stages"] = list(stages)
    s = base.with_params(ukraine2015=cfg, operator_workstation=True, delivery_gated_effects=True)
    if "comms_denial" in cfg["stages"]:
        n_v = len(cfg.get("victims") or []) or max(1, int(getattr(base, "n_microgrids", 4)) - 1)
        start = float(cfg.get("flood_start_s", cfg["foothold_s"] + cfg["dwell_s"] + cfg["open_spacing_s"] * n_v))
        end = float(cfg.get("flood_end_s", start + cfg["manual_restore_s"]))
        s = s.with_attack("protocol_flood", start_s=start, end_s=end)
    return s


def extensions() -> List[Tuple[Any, str, str]]:
    """The campaign provider, placed after ``threat`` (same latency to the gate as a stock threat)."""
    return [(Ukraine2015Provider(), "threat", "after")]


__all__ = ["Ukraine2015Provider", "BEHAVIORS", "STAGES", "NAME", "default_cfg", "scenario", "extensions"]
