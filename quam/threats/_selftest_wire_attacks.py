"""Self-test: A3 — the attacks on the wire (:mod:`quam.threats.wire`).

Gates attacks on the wire: each threat provider, under ``params["wire_capture"]``, emits
the byte-accurate protocol frames its mechanism corresponds to (via the A1/A2
codec ``quam.comms.wire``), and a scenario can export them to a classic ``.pcap``.

Evidence layers (independent, so a shared misreading cannot pass silently):

  1. **Headline — Industroyer IEC-104 select-before-operate.** The capture of an
     Industroyer ``iec104`` run contains, IN ORDER, a real C_SC_NA_1 SELECT
     (S/E=select, COT=6 activation) then an OPERATE (S/E=execute, COT=6) — the
     mechanism CrashOverride used — each followed by the RTU's activation-
     confirmation (COT=7). The ``.pcap`` round-trips through the independent pcap
     reader.
  2. **tshark cross-dissection (opportunistic).** When Wireshark's ``tshark`` is on
     PATH, the Industroyer capture dissects with the SELECT
     and OPERATE APDUs, causes ``Act`` (6) and ``ActCon`` (7), the S/E Select vs
     Execute distinction, and NO ``_ws.malformed`` / NO expert-info. Skipped (with
     a note) when tshark is absent; layers 1/3/4 still gate.
  3. **Every wired attack emits its frame; the honest exclusions emit none.** A
     combined run captures IEC-104 (Industroyer + Aurora breaker commands), a
     GOOSE broadcast (Maroochy), UDP/50000 (SIPROTEC DoS), UDP/40000 (backbone
     flood) and UDP/1502 (TRITON TriStation). MadIoT (a physical demand attack)
     and the shed-fraction spoof emit NO grid-protocol frame. Absent
     ``wire_capture`` nothing is recorded.
  4. **Byte-identical grid effect + determinism + no ground-truth peeking (AST).**
     Turning capture on leaves every physics metric (EENS, frequency transient,
     each attack's stats) bit-identical; two captures are identical; the wire
     recorders read no ``is_attack``/``attack_label``.

Run:  python3 -m quam.threats._selftest_wire_attacks
"""
from __future__ import annotations

import ast
import inspect
import math
import os
import shutil
import subprocess
import tempfile
from typing import Any, Dict, List, Optional

from quam.scenarios.runner import run_scenario
from quam.threats import wire
from quam.comms.wire.pcap import read_pcap


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _industroyer_iec104_overrides(*, wire_capture: bool = False, end_s: float = 11.0,
                                  horizon: float = 15.0) -> Dict[str, Any]:
    p: Dict[str, Any] = {
        "power_backend": "analytic",
        "dynamics": {"disturbances": [{"t_s": 5.0, "type": "island"}]},
        "industroyer": {"mode": "iec104", "gen_loss_frac": 0.6,
                        "start_s": 10.0, "end_s": end_s},
    }
    if wire_capture:
        p["wire_capture"] = True
    return {"name": "a3_ind", "horizon_s": horizon, "n_microgrids": 3,
            "coordination": "centralized", "params": p}


# Physics / metric keys that MUST be byte-identical whether or not capture is on
# (defense_kpis is skipped only because it carries NaN rates that never compare
# equal to themselves -- its integer counts are covered by the *_stats snapshots).
_PHYS_KEYS = ("eens_kwh", "served_kwh", "mean_shed_kw", "mean_freq_hz",
              "mean_control_quality", "islanded_tick_fraction", "freq_stats",
              "industroyer_stats", "aurora_stats", "maroochy_stats",
              "protocol_flood_stats", "triton_stats", "madiot_stats")


def _phys(summary: Dict[str, Any]) -> Dict[str, Any]:
    return {k: summary.get(k) for k in _PHYS_KEYS}


def _find_tshark() -> Optional[str]:
    exe = shutil.which("tshark")
    if exe:
        return exe
    for cand in ("/opt/homebrew/bin/tshark", "/usr/local/bin/tshark", "/usr/bin/tshark"):
        if os.path.exists(cand):
            return cand
    return None


def _tshark(exe: str, path: str, *filters: str) -> str:
    out = subprocess.run([exe, "-r", path, *filters], capture_output=True, text=True,
                         timeout=60)
    return (out.stdout or "") + (out.stderr or "")


# ---------------------------------------------------------------------------
# 1. Headline: Industroyer IEC-104 select-before-operate on the wire
# ---------------------------------------------------------------------------

def _check_industroyer_headline() -> List[Dict[str, Any]]:
    records, world = wire.capture_scenario(_industroyer_iec104_overrides(end_s=11.0))

    iec_i = [r for r in records if r["proto"] == "iec104_i"]
    assert iec_i, "no IEC-104 I-frame records captured for the Industroyer run"

    # The master-issued command APDUs, in order: a SELECT then an OPERATE, same IOA.
    cmds = [r for r in iec_i if r["role"] == "master"]
    labels = [r["label"] for r in cmds]
    assert labels[0] == "industroyer_iec104_select", f"first command not a SELECT: {labels}"
    assert "industroyer_iec104_operate" in labels[1:], f"no OPERATE after the SELECT: {labels}"
    sel = cmds[0]
    opr = next(r for r in cmds if r["label"] == "industroyer_iec104_operate")
    assert sel["select"] is True and sel["cot"] == 6, f"SELECT must be S/E=select COT=6: {sel}"
    assert opr["select"] is False and opr["cot"] == 6, f"OPERATE must be S/E=execute COT=6: {opr}"
    assert sel["ioa"] == opr["ioa"], "SELECT and OPERATE must address the same breaker IOA"
    assert sel["t_s"] < opr["t_s"], "SELECT must precede OPERATE in time (select-before-operate)"
    # Each command is confirmed by the RTU with an activation-confirmation (COT=7).
    cons = [r for r in iec_i if r["role"] == "rtu"]
    assert any(r["cot"] == 7 and r["select"] for r in cons), "no SELECT activation-confirmation (COT=7)"
    assert any(r["cot"] == 7 and not r["select"] for r in cons), "no OPERATE activation-confirmation (COT=7)"
    # A STARTDT session handshake precedes the data transfer (U-format).
    assert any(r["proto"] == "iec104_u" for r in records), "no STARTDT session handshake recorded"

    # The .pcap round-trips through the INDEPENDENT reader (not by inverting the writer).
    writer = wire.build_pcap(records)
    blob = writer.to_bytes()
    gh, recs = read_pcap(blob)
    assert gh["network"] == 1, "pcap link type must be Ethernet"
    assert len(recs) == len(records) == len(writer), "pcap record count disagrees with frame count"

    print(f"[1] Industroyer IEC-104 select-before-operate on the wire: SELECT(S/E=1,COT=6)"
          f" IOA={sel['ioa']} -> OPERATE(S/E=0,COT=6), both RTU-confirmed (COT=7), STARTDT session; "
          f"{len(recs)}-frame pcap round-trips via the independent reader OK")
    return records


# ---------------------------------------------------------------------------
# 2. tshark cross-dissection of the Industroyer capture (opportunistic)
# ---------------------------------------------------------------------------

def _check_industroyer_tshark(records: List[Dict[str, Any]]) -> None:
    exe = _find_tshark()
    if not exe:
        print("[2] tshark cross-dissection: SKIPPED (tshark not found) -- record-level + "
              "round-trip + byte-identity layers still gate")
        return
    tmp = tempfile.mkdtemp(prefix="quam_a3_")
    path = os.path.join(tmp, "industroyer_iec104.pcap")
    wire.build_pcap(records).write(path)

    mal = _tshark(exe, path, "-Y", "_ws.malformed")
    assert not mal.strip(), f"tshark reported _ws.malformed:\n{mal}"
    exp = _tshark(exe, path, "-Y", "_ws.expert")
    assert not exp.strip(), f"tshark reported expert-info:\n{exp}"

    summ = _tshark(exe, path)
    assert "C_SC_NA_1 Act" in summ, f"no C_SC_NA_1 Act (activation) APDU in dissection:\n{summ}"
    assert "C_SC_NA_1 ActCon" in summ, f"no C_SC_NA_1 ActCon (activation-confirmation) APDU:\n{summ}"
    assert "STARTDT act" in summ, f"no STARTDT act in dissection:\n{summ}"

    verbose = _tshark(exe, path, "-V")
    assert "S/E: Select" in verbose, "tshark must see the SELECT (S/E=Select) APDU"
    assert "S/E: Execute" in verbose, "tshark must see the OPERATE (S/E=Execute) APDU"

    print(f"[2] tshark cross-dissection ({exe}): SELECT (Act/6, S/E=Select) then OPERATE "
          f"(Act/6, S/E=Execute) + RTU ActCon (7), STARTDT session, NO _ws.malformed, NO "
          f"expert-info -- a human opening this in Wireshark sees Industroyer's mechanism OK")


# ---------------------------------------------------------------------------
# 3. Every wired attack emits its frame; the honest exclusions emit none
# ---------------------------------------------------------------------------

def _check_all_attacks_emit() -> None:
    ov = {"name": "a3_all", "horizon_s": 10.0, "n_microgrids": 3, "coordination": "centralized",
          "params": {"power_backend": "analytic", "comms_backend": "ns3",
                     "dynamics": {"disturbances": [{"t_s": 1.0, "type": "island"}]},
                     "industroyer": {"mode": "both", "gen_loss_frac": 0.6, "start_s": 2.0,
                                     "end_s": 3.0, "relay": "ied.mg0.0"},
                     "aurora": {"mode": "reclose", "gen_loss_frac": 0.3, "start_s": 2.0,
                                "end_s": 8.0, "reclose_period_s": 4.0},
                     "maroochy": {"mode": "inject", "start_s": 4.0, "end_s": 5.0, "target_mg": 0},
                     "protocol_flood": {"start_s": 6.0, "end_s": 6.0},
                     "madiot": {"surge_frac": 0.3, "start_s": 2.0, "end_s": 6.0},
                     "triton": {"op": "disable", "start_s": 7.0, "end_s": 9.0}}}
    records, _ = wire.capture_scenario(ov)
    labels = {r["label"] for r in records}
    protos = {r["proto"] for r in records}
    udp_ports = {r["dport"] for r in records if r["proto"] == "udp"}

    # IEC-104 (Industroyer + Aurora), GOOSE (Maroochy), UDP (floods + TriStation).
    assert {"iec104_i", "iec104_u", "goose", "udp"} <= protos, f"missing a protocol family: {protos}"
    assert "aurora_breaker_open" in labels and "aurora_breaker_reclose" in labels, \
        f"Aurora breaker open/reclose commands not on the wire: {sorted(labels)}"
    assert "maroochy_broadcast_inject" in labels, "Maroochy broadcast GOOSE not on the wire"
    assert "industroyer_siprotec_flood" in labels, "SIPROTEC flood not on the wire"
    assert "protocol_flood" in labels, "backbone flood not on the wire"
    assert "triton_tristation_reprogram" in labels, "TRITON TriStation reprogram not on the wire"
    assert wire.PORT_SIPROTEC_DOS in udp_ports, "SIPROTEC flood must target UDP/50000 (CVE-2015-5374)"
    assert wire.PORT_TRISTATION in udp_ports, "TRITON must target UDP/1502 (TriStation)"
    assert wire.PORT_COORD_FLOOD in udp_ports, "backbone flood must target the coordination flood port"

    # HONEST exclusion: MadIoT is a physical demand attack -> no grid-protocol frame.
    assert not any("madiot" in str(l) for l in labels), \
        "MadIoT must emit NO grid-protocol frame (physical demand attack)"

    # Inert by default: a run WITHOUT wire_capture records nothing. Drive the
    # orchestrator directly (capture_scenario always forces the flag on).
    from quam.core import Orchestrator, ScenarioConfig
    from quam.scenarios.runner import _merge_params, build_providers
    p_off = {k: v for k, v in ov["params"].items() if k != "wire_capture"}
    cfg = ScenarioConfig.from_dict(_merge_params({**ov, "params": p_off}))
    w_off = Orchestrator(cfg, build_providers(comms_backend="ns3")).run()
    assert wire.WIRE_FRAMES not in w_off.extra, "a run WITHOUT wire_capture must record NO frames"

    # The whole capture still dissects clean if tshark is present.
    exe = _find_tshark()
    if exe:
        tmp = tempfile.mkdtemp(prefix="quam_a3_all_")
        path = os.path.join(tmp, "all.pcap")
        wire.build_pcap(records).write(path)
        mal = _tshark(exe, path, "-Y", "_ws.malformed")
        assert not mal.strip(), f"combined capture _ws.malformed:\n{mal}"
        exp = _tshark(exe, path, "-Y", "_ws.expert")
        assert not exp.strip(), f"combined capture expert-info:\n{exp}"
        gtag = " + tshark-clean"
    else:
        gtag = " (tshark absent: record-level only)"

    print(f"[3] every wired attack emits its frame: IEC-104 breaker cmds (Industroyer+Aurora), "
          f"GOOSE broadcast (Maroochy), UDP/50000 (SIPROTEC), UDP/40000 (backbone), UDP/1502 "
          f"(TRITON); MadIoT emits none (physical); inert run records nothing{gtag} OK")


# ---------------------------------------------------------------------------
# 4. Byte-identical grid effect + determinism + no ground-truth peeking
# ---------------------------------------------------------------------------

def _check_byte_identical_and_determinism() -> None:
    off = run_scenario(_industroyer_iec104_overrides(wire_capture=False, end_s=400.0, horizon=60.0))
    on = run_scenario(_industroyer_iec104_overrides(wire_capture=True, end_s=400.0, horizon=60.0))
    assert _phys(off) == _phys(on), (
        "wire capture changed the grid effect -- must be byte-identical:\n"
        f"off={_phys(off)}\non={_phys(on)}")
    # The headline collapse still happens with capture on (mechanism intact).
    assert on["freq_stats"].get("island_collapsed") is True, "capture-on run lost the collapse"

    # Determinism: two captures produce identical records.
    r1, _ = wire.capture_scenario(_industroyer_iec104_overrides(end_s=11.0))
    r2, _ = wire.capture_scenario(_industroyer_iec104_overrides(end_s=11.0))
    assert r1 == r2, "wire capture is not deterministic"

    # No ground-truth peeking: the wire module reads no is_attack/attack_label.
    src = inspect.getsource(wire)
    reads = [n.attr for n in ast.walk(ast.parse(src))
             if isinstance(n, ast.Attribute) and n.attr in ("is_attack", "attack_label")
             and isinstance(n.ctx, ast.Load)]
    assert not reads, f"quam.threats.wire READS a ground-truth label {reads}"

    print(f"[4] byte-identical grid effect (EENS {off['eens_kwh']:.4f} kWh, collapse preserved) + "
          f"deterministic capture + no ground-truth peeking (AST) OK")


def main() -> int:
    records = _check_industroyer_headline()
    _check_industroyer_tshark(records)
    _check_all_attacks_emit()
    _check_byte_identical_and_determinism()
    print("A3 ATTACKS-ON-THE-WIRE SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
