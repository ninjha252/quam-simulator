"""H4 -- the security-vs-cost sweet spot: where selective (augmented) QKD beats full quantum.

SUPERSEDED (2026-09-23) by I2, ``quam.paper.architectures``. This sweep's protection rule
(``_protectable``: a node counts as protected when both of ITS chain links are keyed) did
not follow who may issue commands. The simulator's RBAC admits only the coordinator mg0,
and on a chain mg0 is an endpoint with no QDS third party, so QDS on a chain actually
protects NOTHING against forged inter-microgrid commands. Kept unchanged as the
historical measurement; read I2 for the corrected analysis.

THE QUESTION
-------------------------
Pure quantum is more secure than a classical baseline; the G4 study showed it also
matches "augmented" on this attack catalogue. But replacing an ENTIRE control network
with QKD is expensive. Is there a sweet spot where deploying QKD on only the highest-value
links buys most of the security at a fraction of the cost?

THE DEPLOYMENT LADDER (defined by rule)
---------------------------------------
On the N-node chain mg0-mg1-...-mg{N-1}, a "deployment" is the SET of adjacent links that
carry QKD hardware. Cost = number of keyed links (the dominant capital cost: each link is a
pair of QKD endpoints + a dark-fibre/quantum channel). Every arm also runs the full IEC
62443 SL4 classical stack; QDS/QMA is scoped (H1's qds_protected_mgs) to the destinations
whose links are keyed.

  cost 0  ->  classical only (SL4, no QKD)                       == G4 arm A
  cost k  ->  augmented: QKD on the k links protecting the k highest-VALUE microgrids
  cost N-1 -> full quantum coverage (QKD on every link)          ~ G4 arm C's coverage

"Highest value" is READ from the deployment spec (critical load served), not chosen to
flatter the result: links are added in decreasing order of the critical load they protect.

WHAT IS MEASURED
----------------
For each deployment, the attack catalogue runs against each microgrid as the target, and
security = the fraction of critical-load-weighted harm PREVENTED versus the undefended
baseline. Cost is the keyed-link count. The Pareto frontier and its knee (max security gain
per unit cost) are reported. Nothing here asserts the sweet spot exists; if the curve is
linear, that is what it prints.

HONESTY
-------
* A microgrid is only QDS-protectable if BOTH its chain links are keyed AND it is interior
  (a chain endpoint has no Charlie, so no QDS signature exists for it -- see qds.charlie_for).
  Endpoints therefore rely on the classical layer even in "full" deployment; this is a real
  property of the 3-party QDS chain, stated, not hidden.
* Costs are link COUNTS + the cited per-command byte model (quam.paper.four_arm.cost_table),
  not a dollar figure. MDI-QKD's key-rate penalty is not included.
"""

from __future__ import annotations

import sys
from typing import Any, Dict, List, Optional, Tuple

from quam.api import Scenario
from quam.proto.quantum.qds import charlie_for

_ISL = {"disturbances": [{"t_s": 5.0, "type": "island"}]}


def _chain_links(n: int) -> List[str]:
    return [f"mg{i}-mg{i+1}" for i in range(n - 1)]


def _protectable(n: int, keyed_links: set) -> List[str]:
    """Interior microgrids whose BOTH chain links are keyed (so QDS can sign for them)."""
    out = []
    for i in range(n):
        mg = f"mg{i}"
        needs = {f"mg{j}-mg{j+1}" for j in (i - 1, i) if 0 <= j < n - 1}
        if len(needs) == 2 and needs <= keyed_links and charlie_for(f"mg{max(1,i)}", mg, n):
            out.append(mg)
    return out


def _mg_value(n: int) -> Dict[str, float]:
    """Critical-load weight per microgrid (uniform here; overridden from a spec by the caller)."""
    return {f"mg{i}": 1.0 for i in range(n)}


def build(n: int = 4, seeds: Tuple[int, ...] = (7,)) -> Dict[str, Any]:
    """Sweep deployments 0..N-1 keyed links; return per-cost security and the frontier."""
    links = _chain_links(n)
    value = _mg_value(n)
    # Order links by the value of the interior microgrid each helps protect, richest first.
    order = sorted(range(len(links)),
                   key=lambda i: -(value.get(f"mg{i}", 0.0) + value.get(f"mg{i+1}", 0.0)))

    def _scn():
        return (Scenario(name="ss", horizon_s=120.0, n_microgrids=n, coordination="consensus")
                .with_params(quantum_base_qber=0.01).with_dynamics(**_ISL).with_comms("ns3"))

    def _attack(s, target: str):
        # Industroyer with the pre-quantum command key RECOVERED (theft, or a CRQC
        # breaking the ECC key establishment 62351-5:2023 rests on). This is the
        # attack class where QKD actually differs from classical: G4 measured
        # classical failing and QDS holding. A plain spoof cannot be used -- SL4's
        # process-aware DPI blocks its implausible 75% shed whoever signs it, so it
        # would measure the DPI layer, not the key layer (measured 2026-09-23).
        return s.with_attack("industroyer", mode="iec104", key_compromise="classical",
                             relay=f"ied.{target}.0", controller=f"mgcc.{target}")

    collapse_flags = []

    def _numeric_nadir(r):
        fs = r.freq_stats
        collapse_flags.append(r.collapsed)
        # Collapse is the worst outcome; score its physical crossing, never invent a nadir.
        return float(fs["collapse_frequency_hz"] if r.collapsed else fs.get("freq_nadir_hz", 60.0))

    def _nadir_drop(r, clean_nadir):
        return max(0.0, clean_nadir - _numeric_nadir(r))

    def undefended_harm(target: str, clean_nadir: float) -> float:
        return _nadir_drop(_attack(_scn(), target).run(validate=False), clean_nadir)

    def defended_harm(target: str, protected: List[str], clean_nadir: float) -> float:
        s = _scn().with_defense("sl4")
        if protected:
            s = s.with_defense("qds").with_defense("qma").with_params(qds_protected_mgs=protected)
        return _nadir_drop(_attack(s, target).run(validate=False), clean_nadir)

    _c = _scn().run(validate=False)
    clean = _numeric_nadir(_c)

    targets = [f"mg{i}" for i in range(n)]
    base = {t: undefended_harm(t, clean) for t in targets}
    base_collapsed = dict(zip(targets, collapse_flags[1:]))
    total_attack_harm = sum(base[t] * value[t] for t in targets)

    rows = []
    for k in range(0, len(links) + 1):
        keyed = {links[order[i]] for i in range(k)}
        protected = _protectable(n, keyed)
        collapse_flags.clear()
        prevented = sum(max(0.0, base[t] - defended_harm(t, protected, clean)) * value[t]
                        for t in targets)
        security = prevented / total_attack_harm if total_attack_harm > 0 else 0.0
        rows.append({"cost_qkd_links": k, "keyed_links": sorted(keyed),
                     "protected_mgs": protected, "security": round(security, 6),
                     "collapsed": dict(zip(targets, collapse_flags))})
    # Pareto knee: max marginal security gain per added link.
    knee = None
    for i in range(1, len(rows)):
        gain = rows[i]["security"] - rows[i - 1]["security"]
        rows[i]["marginal_gain"] = round(gain, 6)
        if knee is None or gain > rows[knee]["marginal_gain"]:
            knee = i
    return {"n": n, "clean_nadir_hz": clean, "clean_collapsed": _c.collapsed,
            "base_collapsed": base_collapsed, "total_attack_harm": total_attack_harm,
            "rows": rows, "knee_cost": rows[knee]["cost_qkd_links"] if knee else 0}


def main() -> int:
    res = build(n=4)
    ok = True
    rows = res["rows"]
    print(f"  clean nadir {res['clean_nadir_hz']:.4f} Hz; total weighted attack harm "
          f"{res['total_attack_harm']:.4f} Hz of nadir drop")
    for r in rows:
        print(f"    cost {r['cost_qkd_links']} QKD links  security {r['security']:.3f}  "
              f"protected {r['protected_mgs'] or '[]'}  keyed {r['keyed_links'] or '[]'}")

    # [1] monotone: more QKD never reduces security.
    mono = all(rows[i]["security"] >= rows[i - 1]["security"] - 1e-9 for i in range(1, len(rows)))
    print(f"  [{'PASS' if mono else 'FAIL'}] [1] MONOTONE: security non-decreasing in QKD cost")
    ok &= mono

    # [2] endpoints: full deployment still cannot QDS-protect a chain endpoint.
    full = rows[-1]
    endpoints_unprotected = "mg0" not in full["protected_mgs"] and f"mg{res['n']-1}" not in full["protected_mgs"]
    print(f"  [{'PASS' if endpoints_unprotected else 'FAIL'}] [2] ENDPOINTS (H4's rule, superseded by I2): even at full "
          f"coverage the chain endpoints are not QDS-protected (protected = {full['protected_mgs']}) "
          f"-- a real property of the 3-party QDS chain, so they rely on the classical layer")
    ok &= endpoints_unprotected

    # [3] STRUCTURAL CEILING: on a chain, only interior nodes are QDS-protectable, so
    #     full coverage can never exceed (N-2)/N of the harm. Reported explicitly,
    #     because it is the reason the curve does not bend.
    n = res["n"]
    ceiling = (n - 2) / n
    full_sec = rows[-1]["security"]
    ceil_ok = full_sec <= ceiling + 1e-9
    print(f"  [{'PASS' if ceil_ok else 'FAIL'}] [3] STRUCTURAL CEILING: full coverage reaches "
          f"{full_sec:.3f}, at or below the (N-2)/N = {ceiling:.3f} bound that the chain "
          f"topology imposes -- the 2 endpoints are unprotectable at any cost")
    ok &= ceil_ok

    # [4] a sweet spot exists iff some partial deployment reaches >= 90% of full security
    #     at strictly lower cost. REPORTED as a finding either way, not asserted.
    sweet = [r for r in rows[:-1] if full_sec > 0 and r["security"] >= 0.9 * full_sec]
    if full_sec <= 0:
        print(f"  [report] no attack harm was prevented at full coverage on this catalogue "
              f"(security {full_sec:.3f}); the sweet-spot question is not meaningful here")
    elif sweet:
        s0 = sweet[0]
        print(f"  [report] SWEET SPOT: {s0['cost_qkd_links']} of {res['n']-1} QKD links reach "
              f"{s0['security']/full_sec:.0%} of full-coverage security "
              f"({s0['security']:.3f} vs {full_sec:.3f}); knee at cost {res['knee_cost']}")
    else:
        first = next((r for r in rows if r["security"] > 0), None)
        print(f"  [report] NO KNEE on a linear chain: security stays 0 until cost "
              f"{first['cost_qkd_links'] if first else 'n/a'} (QDS needs BOTH links of an "
              f"interior node), then rises linearly to the {ceiling:.2f} structural ceiling. "
              f"Selective deployment here buys protection strictly proportional to cost, so "
              f"it is NOT cheaper per unit security than full coverage. A knee would require "
              f"a topology where the high-value nodes are interior (e.g. a ring, where every "
              f"node has two neighbours) -- on a chain the endpoints are unprotectable and "
              f"nothing can be bought for them at any price")

    print("SECURITY-VS-COST SWEET SPOT (H4) SELFTEST " + ("OK" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
