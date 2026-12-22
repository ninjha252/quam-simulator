"""I3 layer 3 -- Q-day on the grid: the classical baseline collapses, PQC and QDS hold.

THE SCENARIO
------------
One forged inter-microgrid command (a plausible 30% emergency shed, so SL4's process
checks pass it on content) sent by an attacker who has RECORDED the classical key
establishment and is waiting for a cryptographically relevant quantum computer. Before that
machine exists the attacker holds no key, so the forgery carries no valid signature. After
it exists the attacker has factored the RSA/ECC key establishment (``quam.crypto.crqc``
does this for real at a toy size; ``quam.crypto.shor_demo`` runs the quantum algorithm at
N = 15) and holds the classical command key.

Three arms, each measured with the forgery sent BEFORE and AFTER the quantum computer
arrives, under both command-authority modes (I5):

  classical  SL4 (IEC 62351-5 command signature over a classical key)
  pqc        SL4 + the PQC defense + ML-DSA-65 command signatures
  quantum    SL4 + QDS on the command graph (a star from mg0, or the DERMS star)

LEGITIMATE SERVICE IS MEASURED, NOT ASSUMED (P1.1, 2026-09-28)
--------------------------------------------------------------
Every run carries real legitimate commands from the command authority: five before the
quantum computer arrives and five after. The first version of this study sent none, so its
"no legitimate command blocked" line proved nothing, and its PQC arm in fact blocked every
legitimate command. What is measured for legitimate traffic is
COMMAND ADMISSION at the gate: in this model an admitted legitimate command carries no
accepted shed intent, so it does not change EENS (a healthy run with the traffic has the same
EENS as one without it). The legitimate commands go to ``mg2``, a separate destination from
the forgery's victim ``mg1``, so the two streams are counted apart; QDS is required at both.
Harm is measured against a traffic-matched, arm-specific healthy run (same legitimate traffic,
no attack). With admission-only traffic that equals the no-traffic run; the matched comparator
keeps the measurement valid if legitimate commands ever gain a physical effect. Assertions use
the raw EENS difference; only printed values are rounded.

THE RESULT
----------
Classical authentication holds until Q-day and then collapses: the same forged command is
blocked before (no key) and admitted after (recovered key), so the grid takes the hit. PQC
and QDS hold on both sides, because factoring the classical key establishment yields neither
the ML-DSA signing key nor any QKD key, and every arm keeps admitting its legitimate traffic.
This is the live-forgery consequence of a CRQC, distinct from the confidentiality loss
``quam.threats.hndl`` measures.

Run:  python3 -m quam.paper.qday
"""

from __future__ import annotations

import sys
from typing import Any, Dict, List

from quam.api import Scenario
from quam.net import qtopology as qt

_N = 4
_VICTIM = "mg1"
_LEGIT_DST = "mg2"
_EPOCH = 60.0
_ARMS = ("classical", "pqc", "quantum")
_WINDOWS = ("before", "after")
_FIRE_S = {"before": 40.0, "after": 80.0}
# Five legitimate commands before the epoch (15..55 s) and five after it (65..105 s).
# Ten distinct shed levels (0.10..0.19): SL4's content-only replay detector blocks a command
# identical to one seen within 60 s, and five levels at a 10 s period repeat after 50 s.
# ``diagnostics`` records the PQC signature count and every emission time (opt-in, P1.1).
_LEGIT = dict(start_s=15.0, period_s=10.0, end_s=110.0, dst=_LEGIT_DST, shed_levels=10,
              diagnostics=True)
_PER_WINDOW = 5
_HARM_TOL_KWH = 1e-9
_SPOOF = dict(victim=_VICTIM, key_compromise="crqc", forced_shed_frac=0.30, crqc_epoch_s=_EPOCH)


def _base(authority: str = "cluster") -> Scenario:
    s = (Scenario(name="qday", horizon_s=120.0, n_microgrids=_N, coordination="consensus")
         .with_params(quantum_base_qber=0.01))
    # I5: "cluster" (default) leaves the scenario exactly as it was.
    return s if authority == "cluster" else s.with_params(command_authority=authority)


def _arm(name: str, authority: str = "cluster") -> Scenario:
    """The arm's defenses plus legitimate traffic from the authority (no attack)."""
    signer = qt.authorities(authority)[0]
    s = _base(authority).with_params(legit_traffic=dict(_LEGIT, signer=signer))
    if name == "classical":
        return s.with_defense("sl4")
    if name == "pqc":
        # The full PQC arm also requires a valid command signature.
        return s.with_defense("sl4").with_defense("pqc").with_params(pqc_command_signing=True)
    if name == "quantum":
        # QKD on the command graph: a star from mg0 (cluster) or the DERMS star (utility).
        arch = "star" if authority == "cluster" else "utility"
        links = qt.architecture(_N, arch)["comms_links"]
        return (s.with_defense("sl4").with_defense("qds")
                .with_params(qkd_links=links, qds_protected_mgs=[_VICTIM, _LEGIT_DST]))
    raise ValueError(name)


def _measure(s: Scenario) -> Dict[str, Any]:
    r = s.run(validate=False)
    k = r.get("defense_kpis") or {}
    lt = (r.get("threat_stats") or {}).get("legit_traffic", {}) or {}
    emit_s = [float(t) for t in (lt.get("legit_emit_s") or [])]
    return {
        "eens": float(r.get("eens_kwh", 0.0)),
        "legit_emitted": int(lt.get("legit_emitted", 0) or 0),
        "legit_before": sum(1 for t in emit_s if t < _EPOCH),
        "legit_after": sum(1 for t in emit_s if t >= _EPOCH),
        "legit_admitted": int(k.get("legit_allowed_count", 0) or 0),
        "legit_blocked": int(k.get("legit_blocked_count", 0) or 0),
        "qds_signed": int(lt.get("legit_signed", 0) or 0),
        "pqc_marked": int(lt.get("legit_pqc_marked", 0) or 0),
        "forged": int(k.get("n_attack_action_msgs", 0) or 0),
        "forged_blocked": int(k.get("attack_blocked_count", 0) or 0),
    }


def build(authority: str = "cluster") -> Dict[str, Any]:
    """Healthy + before + after for every arm; harm against the arm's own healthy run."""
    signer = qt.authorities(authority)[0]
    rows: List[Dict[str, Any]] = []
    healthy: Dict[str, Dict[str, Any]] = {}
    for arm in _ARMS:
        h = _measure(_arm(arm, authority))
        healthy[arm] = h
        for when in _WINDOWS:
            fire = _FIRE_S[when]
            m = _measure(_arm(arm, authority).with_attack(
                "spoof", controller=signer, start_s=fire, end_s=fire + 10.0, **_SPOOF))
            rows.append(dict(m, arm=arm, when=when,
                             harm_kwh=m["eens"] - h["eens"],       # raw: assertions use it
                             forgery_blocked=m["forged"] > 0 and m["forged_blocked"] >= m["forged"]))
    return {"authority": authority, "signer": signer, "crqc_epoch_s": _EPOCH,
            "healthy": healthy, "rows": rows}


def _row(res, arm, when):
    return next(r for r in res["rows"] if r["arm"] == arm and r["when"] == when)


def check(res: Dict[str, Any]) -> List[str]:
    """Every acceptance condition; returns the failures (empty = pass)."""
    fails: List[str] = []
    auth = res["authority"]
    for arm in _ARMS:
        for m, label in [(res["healthy"][arm], "healthy")] + [
                (_row(res, arm, w), w) for w in _WINDOWS]:
            tag = f"{auth}/{arm}/{label}"
            if m["legit_before"] != _PER_WINDOW or m["legit_after"] != _PER_WINDOW:
                fails.append(f"{tag}: legit per window {m['legit_before']}/{m['legit_after']}")
            if m["legit_admitted"] != m["legit_emitted"] or m["legit_blocked"] != 0:
                fails.append(f"{tag}: legit admitted {m['legit_admitted']}/{m['legit_emitted']}, "
                             f"blocked {m['legit_blocked']}")
            need = 2 * _PER_WINDOW
            if arm == "pqc" and m["pqc_marked"] != need:
                fails.append(f"{tag}: PQC signatures {m['pqc_marked']} != {need}")
            if arm == "quantum" and m["qds_signed"] != need:
                fails.append(f"{tag}: QDS signatures {m['qds_signed']} != {need}")
    for arm in _ARMS:
        for when in _WINDOWS:
            r = _row(res, arm, when)
            tag = f"{auth}/{arm}/{when}"
            if r["forged"] <= 0:
                fails.append(f"{tag}: no forged command emitted")
            admitted = not r["forgery_blocked"]
            expect_admit = (arm == "classical" and when == "after")
            if admitted != expect_admit:
                fails.append(f"{tag}: forgery {'admitted' if admitted else 'blocked'}")
            if expect_admit and r["harm_kwh"] <= _HARM_TOL_KWH:
                fails.append(f"{tag}: admitted forgery did no harm ({r['harm_kwh']})")
            if not expect_admit and abs(r["harm_kwh"]) > _HARM_TOL_KWH:
                fails.append(f"{tag}: attack-attributable harm {r['harm_kwh']} != 0")
    return fails


def main() -> int:
    ok = True
    for authority in ("cluster", "utility"):
        res = build(authority)
        print(f"  [{authority}] signer {res['signer']}; quantum computer arrives at "
              f"{res['crqc_epoch_s']:.0f} s")
        for arm in _ARMS:
            h = res["healthy"][arm]
            print(f"    {arm:9s} healthy: legit {h['legit_admitted']}/{h['legit_emitted']} admitted "
                  f"({h['legit_before']} before, {h['legit_after']} after), QDS-signed "
                  f"{h['qds_signed']}, PQC-signed {h['pqc_marked']}")
            for when in _WINDOWS:
                r = _row(res, arm, when)
                print(f"      forge {when:6s}: forged {r['forged_blocked']}/{r['forged']} blocked, "
                      f"legit {r['legit_admitted']}/{r['legit_emitted']} admitted, "
                      f"harm {r['harm_kwh']:+.4f} kWh")
        fails = check(res)
        c_after = _row(res, "classical", "after")["harm_kwh"]
        print(f"  [{'PASS' if not fails else 'FAIL'}] [{authority}] Q-DAY WITH LEGITIMATE SERVICE: "
              f"every arm admits all 10 legitimate commands (5 before, 5 after) with 0 blocked; "
              f"classical blocks the forgery before Q-day and admits it after (+{c_after:.3f} kWh "
              f"vs its own healthy run); PQC and QDS block it on both sides with no attributable harm"
              + (f" -- FAILURES: {fails}" if fails else ""))
        ok &= not fails
    print("Q-DAY ON THE GRID (I3) SELFTEST " + ("OK" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
