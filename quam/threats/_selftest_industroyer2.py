"""Self-test: Industroyer2 -- IEC-104-only hardcoded-target breaker commands.

Checks:
  1. Undefended, the configured (RTU, IOA) list is commanded one per tick, every breaker
     opens, and the islanded microgrid collapses on the dynamics path.
  2. Defenses couple through the UNCHANGED Industroyer authentication code, per RTU:
     SL4+PQC stops a key-less forgery, QDS alone does not reach the relay (I4 rule), and
     a stolen classical key defeats SL4 but not PQC. A rejected command opens nothing.
  3. No relay flood; arming ``industroyer`` together with ``industroyer2`` raises.
  4. Wire: real IEC-104 frames (one STARTDT per RTU, a C_SC_NA_1 Act per configured IOA),
     round-tripped by the independent pcap reader, tshark-clean when tshark exists;
     capture ON leaves the grid outcome identical.
  5. Inert without the block / without the extension, deterministic, no ground-truth peek.

Run:  python3 -m quam.threats._selftest_industroyer2
"""
from __future__ import annotations

import ast
import inspect
import os
import tempfile

from quam.comms.wire.pcap import read_pcap
from quam.paper import four_arm as fa
from quam.paper import sl_matrix as slm
from quam.threats import incident_common as ic
from quam.threats import industroyer2 as i2
from quam.threats import wire

TARGETS = [{"rtu": "ied.mg0.0", "ioas": [0x1001, 0x1002, 0x1003]},
           {"rtu": "ied.mg0.1", "ioas": [0x1001, 0x1002]}]
N_IOA = sum(len(t["ioas"]) for t in TARGETS)


def _scn(arm="none", **block):
    base = slm._base(horizon=60.0).with_dynamics(**fa._ISL).with_comms("ns3")
    s = fa.ARMS[arm](base)
    cfg = dict(targets=TARGETS, gen_loss_frac=0.6, start_s=10.0, end_s=50.0)
    cfg.update(block)
    return s.with_params(industroyer2=cfg)


def _run(scn):
    return ic.run(scn.to_dict(), [i2.extension()])


def _collapsed(r):
    return bool(r["freq_stats"].get("collapsed"))


def _clean():
    base = slm._base(horizon=60.0).with_dynamics(**fa._ISL).with_comms("ns3")
    return ic.run(base.to_dict(), [])


def main() -> int:
    clean = _clean()
    assert not _collapsed(clean), "the clean island must hold"

    # 1. undefended
    r = _run(_scn())
    ts = r["threat_stats"]["industroyer2"]
    assert ts["commands_sent"] == N_IOA and ts["commands_rejected"] == 0, ts
    assert ts["breakers_open_peak"] == N_IOA and ts["ioas_configured"] == N_IOA, ts
    assert _collapsed(r), "an undefended IEC-104 breaker campaign must collapse the island"
    assert "industroyer_stats" not in r or not r.get("industroyer_stats"), \
        "industroyer2 must not write INDUSTROYER_STATS"
    print(f"[1] undefended: {ts['commands_sent']} commands over {len(TARGETS)} RTUs, "
          f"{ts['breakers_open_peak']} breakers open, island collapsed")

    # 2. defense coupling (parent's code, per RTU)
    for arm, stops in (("pqc", True), ("augmented", True), ("quantum", False)):
        rr = _run(_scn(arm))
        t2 = rr["threat_stats"]["industroyer2"]
        assert (t2["commands_rejected"] == t2["commands_sent"]) == stops, (arm, t2)
        assert _collapsed(rr) != stops, (arm, "collapse flag must match auth outcome")
    kc = _run(_scn("classical", key_compromise="classical"))
    assert _collapsed(kc), "SL4 must fail against a recovered classical key"
    kp = _run(_scn("pqc", key_compromise="classical"))
    assert not _collapsed(kp), "PQC must hold against a recovered classical key"
    print("[2] pqc/augmented stop it, qds-only does not (I4), classical key theft beats SL4 not PQC")

    # 3. no flood, conflict
    assert not any("flood" in k for k in ts), ts
    try:
        _run(_scn().with_params(industroyer={"mode": "iec104"}))
        raise AssertionError("industroyer + industroyer2 must raise")
    except ValueError:
        pass
    print("[3] no relay flood; industroyer + industroyer2 raises")

    # 4. wire
    scn = _scn()
    w = ic.capture(scn.to_dict(), [i2.extension()])
    recs = w.extra[wire.WIRE_FRAMES]
    assert sum(1 for x in recs if x["proto"] == "iec104_u" and x["dir"] == "cmd") == len(TARGETS)
    cmds = [(x["rtu"], x["ioa"]) for x in recs
            if x["proto"] == "iec104_i" and x["role"] == "master"]
    assert cmds == [(t["rtu"], i) for t in TARGETS for i in t["ioas"]], cmds
    assert all(x["select"] is False and x["on"] is False for x in recs
               if x["proto"] == "iec104_i"), "direct-execute breaker-OPEN only"
    blob = wire.build_pcap(recs).to_bytes()
    _gh, frames = read_pcap(blob)
    assert len(frames) == len(recs), (len(frames), len(recs))
    r_cap = ic.run({**scn.to_dict(), "params": {**scn.to_dict()["params"], "wire_capture": True}},
                   [i2.extension()])
    assert r_cap["eens_kwh"] == r["eens_kwh"], "wire capture must not change the grid outcome"
    exe = ic.find_tshark()
    if exe:
        path = os.path.join(tempfile.mkdtemp(), "i2.pcap")
        wire.build_pcap(recs).write(path)
        bad = ic.tshark(path, "-Y", "_ws.malformed || _ws.expert")
        assert not bad.strip(), bad
        summ = ic.tshark(path)
        assert summ.count("C_SC_NA_1 Act ") == N_IOA, summ
        print(f"[4] {len(recs)} frames, independent reader ok, tshark clean ({exe})")
    else:
        print(f"[4] {len(recs)} frames, independent reader ok, tshark absent (not run)")

    # 5. inert, deterministic, no ground-truth peek
    plain = ic.run(slm._base(horizon=60.0).with_dynamics(**fa._ISL).with_comms("ns3").to_dict(),
                   [i2.extension()])
    assert plain["eens_kwh"] == clean["eens_kwh"], "extension without a params block must be inert"
    assert _run(_scn())["eens_kwh"] == r["eens_kwh"] and _run(_scn())["threat_stats"] == r["threat_stats"]
    tree = ast.parse(inspect.getsource(i2))
    peeks = [n for n in ast.walk(tree) if isinstance(n, ast.Attribute)
             and isinstance(n.ctx, ast.Load) and n.attr in ("is_attack", "attack_label")]
    assert not peeks, "industroyer2 must not read ground-truth labels"
    print("[5] inert without block, deterministic, no ground-truth reads")
    print("industroyer2 self-test: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
