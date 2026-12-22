"""Self-test: FrostyGoop -- Modbus/TCP register writes to a flexible-load controller.

Checks:
  1. A write disables the controllable load fraction of ONE microgrid (more EENS than the
     clean run), only inside [first write, last write + restore_s]; load returns after.
  2. No study arm (PQC, QDS, augmented) stops it (Modbus/TCP has no authentication in the
     model); the project-own ``secure_modbus`` flag rejects the writes and restores the
     clean outcome exactly.
  3. Wire: real Modbus/TCP frames (FC 0x03 read, FC 0x06 write + echo response) round-trip
     through the independent pcap reader and are tshark-clean when tshark exists; wire
     capture leaves the grid outcome identical.
  4. Inert without the block / without the extension, deterministic, no ground-truth peek.

Run:  python3 -m quam.threats._selftest_frostygoop
"""
from __future__ import annotations

import ast
import inspect
import os
import tempfile

from quam.comms.wire.pcap import read_pcap
from quam.paper import four_arm as fa
from quam.paper import sl_matrix as slm
from quam.threats import frostygoop as fg
from quam.threats import incident_common as ic


def _scn(arm="none", **block):
    s = fa.ARMS[arm](slm._base(horizon=120.0))
    cfg = dict(start_s=20.0, end_s=60.0, restore_s=30.0, load_loss_frac=0.5)
    cfg.update(block)
    return s.with_params(frostygoop=cfg)


def _run(scn):
    return ic.run(scn.to_dict(), [fg.extension()])


def main() -> int:
    clean = ic.run(slm._base(horizon=120.0).to_dict(), [])

    # 1. effect and window
    r = _run(_scn())
    ts = r["threat_stats"]["frostygoop"]
    assert r["eens_kwh"] > clean["eens_kwh"] + 0.1, (r["eens_kwh"], clean["eens_kwh"])
    # writes at t=20 and every 60 s inside [20, 60]: t=20 only, then 80 > end_s
    assert ts["writes_sent"] == 1 and ts["cut_ticks"] == 30, ts
    longer = _run(_scn(restore_s=60.0))
    assert longer["eens_kwh"] > r["eens_kwh"], "a longer restoration delay must cost more energy"
    print(f"[1] eens {clean['eens_kwh']:.3f} -> {r['eens_kwh']:.3f} kWh; "
          f"{ts['cut_ticks']} cut ticks, peak cut {ts['load_cut_kw_peak']} kW on {ts['mg']}")

    # 2. arms and secure_modbus
    for arm in ("pqc", "quantum", "augmented"):
        ra = _run(_scn(arm))
        assert ra["threat_stats"]["frostygoop"]["writes_rejected"] == 0, arm
        ca = ic.run(fa.ARMS[arm](slm._base(horizon=120.0)).to_dict(), [])
        assert ra["eens_kwh"] > ca["eens_kwh"] + 0.1, (arm, "no arm may stop plain Modbus writes")
    sec = _run(_scn(secure_modbus=True))
    assert sec["threat_stats"]["frostygoop"]["writes_rejected"] == 1
    assert sec["eens_kwh"] == clean["eens_kwh"], "rejected writes must change nothing"
    print("[2] pqc / qds / augmented do not stop it; secure_modbus rejects and restores the clean run")

    # 3. wire
    scn = _scn()
    w = ic.capture(scn.to_dict(), [fg.extension()])
    recs = w.extra[ic.INCIDENT_MODBUS_FRAMES]
    assert [x["kind"] for x in recs] == ["read_holding", "write_single"], recs
    wr = ic.modbus_pcap(recs)
    _gh, frames = read_pcap(wr.to_bytes())
    assert len(frames) == 3, len(frames)                     # read, write, write response
    capped = ic.run({**scn.to_dict(), "params": {**scn.to_dict()["params"], "wire_capture": True}},
                    [fg.extension()])
    assert capped["eens_kwh"] == r["eens_kwh"], "wire capture must not change the grid outcome"
    exe = ic.find_tshark()
    if exe:
        path = os.path.join(tempfile.mkdtemp(), "fg.pcap")
        wr.write(path)
        assert not ic.tshark(path, "-Y", "_ws.malformed || _ws.expert").strip()
        summ = ic.tshark(path)
        assert "Func:   3: Read Holding Registers" in summ and "Func:   6: Write Single Register" in summ, summ
        print(f"[3] 3 Modbus/TCP frames, independent reader ok, tshark clean ({exe})")
    else:
        print("[3] 3 Modbus/TCP frames, independent reader ok, tshark absent (not run)")

    # 4. inert, determinism, no ground-truth peek
    assert ic.run(slm._base(horizon=120.0).to_dict(), [fg.extension()])["eens_kwh"] == clean["eens_kwh"]
    assert _run(_scn())["threat_stats"] == r["threat_stats"] and _run(_scn())["eens_kwh"] == r["eens_kwh"]
    tree = ast.parse(inspect.getsource(fg))
    assert not [n for n in ast.walk(tree) if isinstance(n, ast.Attribute)
                and isinstance(n.ctx, ast.Load) and n.attr in ("is_attack", "attack_label")]
    print("[4] inert without block, deterministic, no ground-truth reads")
    print("frostygoop self-test: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
