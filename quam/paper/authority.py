"""I5 -- two command-authority modes: a single-owner cluster, and utility coordination.

THE QUESTION
-------------------------
Is "one controller per microgrid, talking to the other microgrids' controllers" a
realistic network? Its SHAPE is (DERMS -> microgrid controller -> field devices, one
controller per microgrid as in IEEE 2030.7). What was not: WHO ISSUES COMMANDS. Every SL
profile admitted only mg0, a microgrid controller, as a command source, and nothing ever
sent a command from the DERMS. That is right for a single-owner cluster (a campus whose
central plant coordinates its building microgrids) and wrong for the usual case, where
the utility's DERMS coordinates independently owned microgrids.

THE TWO MODES (``params["command_authority"]``)
-----------------------------------------------
  cluster  (default)  mg0 commands the others. Today's model, byte-identical.
  utility             the DERMS commands every microgrid controller. RBAC admits only the
                      DERMS, so a command between peer controllers is refused: those links
                      carry coordination data only. The DERMS link carries time-critical
                      commands, so it gets the model's WAN latency (50 ms) instead of the
                      1000 ms tertiary-dispatch budget, which made every emergency command
                      from the DERMS arrive stale.

WHAT IS MEASURED (live, not asserted)
-------------------------------------
[1] the default is byte-identical; [2] each mode admits its authority and refuses the
other's and the peers'; [3] QDS on the DERMS star protects EVERY microgrid, the rule
checked against the live simulator; [4] Q-day under utility authority; [5] the utility
flow contract (P1.4): which command flows each deployment must carry, and the links that
takes; plus reported cost tables and the G4 four-arm study rerun under utility authority.

P1.4 CORRECTION (2026-09-28): PURE QUANTUM UNDER UTILITY AUTHORITY
------------------------------------------------------------------
The first version charged pure quantum C the 6-link peer mesh at N = 4. C has no source
ACL, so every controller may command every other, AND the DERMS commands them all: 16
directed flows, which need the DERMS star plus every controller pair, N(N+1)/2 = 10
links. The 6-link mesh carries no DERMS flow at all. Arm D (SL4 + QDS on the DERMS star)
needs N = 4 links because SL4's RBAC admits only the DERMS. Giving C the same DERMS-only
application authority (``authority_acl``, the ACL alone, no other SL4 control) also
brings it to 4 links: D's saving comes from restricting who may command, not from QKD.

Run:  python3 -m quam.paper.authority
"""

from __future__ import annotations

import sys
from typing import Any, Dict, List, Optional, Sequence

from quam.api import Scenario
from quam.net import qtopology as qt

_N = 4
_LEGIT = dict(period_s=20.0, start_s=20.0, end_s=110.0)
_FORGE = dict(key_compromise="classical", forced_shed_frac=0.30, start_s=60.0, end_s=70.0)


def _base(authority: Optional[str] = None) -> Scenario:
    s = (Scenario(name="i5", horizon_s=120.0, n_microgrids=_N, coordination="consensus")
         .with_params(quantum_base_qber=0.01))
    return s if authority is None else s.with_params(command_authority=authority)


def _legit(authority: Optional[str], signer: str, dst: str, *, qkd: Optional[List[str]] = None,
           forge: bool = False) -> Dict[str, Any]:
    s = _base(authority).with_params(legit_traffic=dict(_LEGIT, signer=signer, dst=dst))
    s = s.with_defense("sl4")
    if qkd is not None:
        s = s.with_defense("qds").with_params(qkd_links=list(qkd), qds_protected_mgs=[dst])
    if forge:
        s = s.with_attack("spoof", controller=signer, victim=dst, **_FORGE)
    r = s.run(validate=False)
    k = r.get("defense_kpis") or {}
    lt = (r.get("threat_stats") or {}).get("legit_traffic", {})
    n_att, blk = int(k.get("n_attack_action_msgs", 0) or 0), int(k.get("attack_blocked_count", 0) or 0)
    return {"signed": int(lt.get("legit_signed", 0) or 0),
            "allowed": int(k.get("legit_allowed_count", 0) or 0),
            "blocked": int(k.get("legit_blocked_count", 0) or 0),
            "forgery_blocked": (n_att > 0 and blk >= n_att) if forge else None,
            "eens": float(r.get("eens_kwh", 0.0))}


_FLOW_LEGIT = dict(start_s=15.0, period_s=10.0, end_s=60.0)     # five commands per flow
_PER_FLOW = 5


def flow_run(keyed: Sequence[str], a: str, t: str, *, arm: str, n: int = _N,
             acl: bool = False) -> Dict[str, int]:
    """Five healthy commands on ``a -> t`` under utility authority, QDS required.

    ``arm``: "quantum" (C: QDS + QMA + Q-BA, no classical control) or "augmented"
    (D: SL4 + QDS + QMA). ``acl`` adds the DERMS-only source ACL on its own (P1.4).
    """
    from quam.paper import four_arm as fa
    s = (Scenario(name="i5f", horizon_s=70.0, n_microgrids=n, coordination="consensus")
         .with_params(quantum_base_qber=0.01, command_authority="utility",
                      qkd_links=list(keyed), legit_traffic=dict(_FLOW_LEGIT, signer=a, dst=t)))
    s = fa.ARMS[arm](s)
    if acl:
        s = s.with_params(authority_acl=True)
    r = s.run(validate=False)
    k = r.get("defense_kpis") or {}
    lt = (r.get("threat_stats") or {}).get("legit_traffic", {}) or {}
    return {"emitted": int(lt.get("legit_emitted", 0) or 0),
            "signed": int(lt.get("legit_signed", 0) or 0),
            "admitted": int(k.get("legit_allowed_count", 0) or 0),
            "blocked": int(k.get("legit_blocked_count", 0) or 0)}


def _served(r: Dict[str, int]) -> bool:
    return (r["emitted"] == r["signed"] == r["admitted"] == _PER_FLOW) and r["blocked"] == 0


def _refused(r: Dict[str, int]) -> bool:
    return r["emitted"] == _PER_FLOW and r["admitted"] == 0 and r["blocked"] == _PER_FLOW


def utility_deployments(n: int) -> Dict[str, List[str]]:
    """The keyed links of each utility deployment at ``n`` microgrids."""
    from quam.paper import four_arm as fa
    star = qt.architecture(n, "utility")["comms_links"]
    return {"C": qt.architecture(n, "utility_mesh")["comms_links"],
            "D": star, "C_common_authority": star,
            "E": star + qt.field_links(fa._relays(n))}


def flow_contract(n: int = _N, live: bool = True) -> Dict[str, Any]:
    """P1.4: the utility flow contract, by rule and (``live``) on the simulator."""
    from quam.paper import four_arm as fa
    dep = utility_deployments(n)
    flows_c = qt.command_flows(n, "utility", source_acl=False)
    flows_d = qt.command_flows(n, "utility", source_acl=True)
    relays = fa._relays(n)
    out: Dict[str, Any] = {
        "n": n, "n_relays": len(relays),
        "links": {k: len(v) for k, v in dep.items()},
        "flows": {"C": len(flows_c), "D": len(flows_d)},
        "c_links_equal_flow_links": sorted(dep["C"]) == sorted(qt.flow_links(flows_c)),
        "rule_unsignable": {"C": qt.unsignable_flows(flows_c, dep["C"]),
                            "D": qt.unsignable_flows(flows_d, dep["D"]),
                            "E": qt.unsignable_flows(flows_d, dep["E"])},
        "relays_protected_E": all(qt.relay_protected(r, dep["E"]) for r in relays),
    }
    if not live:
        return out
    peer = ("mg2", "mg1")
    # C: every one of its flows, five commands each.
    out["live_C"] = {f"{a}->{t}": flow_run(dep["C"], a, t, arm="quantum", n=n) for a, t in flows_c}
    # D and common-authority C: every DERMS destination served; a credentialed peer (it
    # holds the classical control signature and, on the 10-link mesh, QKD keys to sign)
    # refused. On the mesh the peer's commands ARE QDS-signed, so the refusal is authority.
    out["live_D"] = {f"{a}->{t}": flow_run(dep["D"], a, t, arm="augmented", n=n) for a, t in flows_d}
    out["live_Ccommon"] = {f"{a}->{t}": flow_run(dep["D"], a, t, arm="quantum", n=n, acl=True)
                           for a, t in flows_d}
    out["peer"] = {
        "C_mesh": flow_run(dep["C"], *peer, arm="quantum", n=n),
        "D_star": flow_run(dep["D"], *peer, arm="augmented", n=n),
        "D_mesh": flow_run(dep["C"], *peer, arm="augmented", n=n),
        "Ccommon_mesh": flow_run(dep["C"], *peer, arm="quantum", n=n, acl=True),
    }
    # Negative controls: remove a direct link; leave the DERMS with a single link.
    cut = [lk for lk in dep["C"] if lk != qt.link_key("mg1", "mg2")]
    lone = [qt.link_key(qt.DERMS_ID, "mg1")] + [lk for lk in dep["C"]
                                                 if qt.DERMS_ID not in qt.link_ends(lk)]
    out["negative"] = {
        "no_direct_link": flow_run(cut, "mg1", "mg2", arm="quantum", n=n),
        "no_charlie": flow_run(lone, qt.DERMS_ID, "mg1", arm="quantum", n=n),
        "rule_no_direct_link": qt.flow_signable("mg1", "mg2", cut),
        "rule_no_charlie": qt.flow_signable(qt.DERMS_ID, "mg1", lone),
    }
    return out


def flow_contract_failures(fc: Dict[str, Any]) -> List[str]:
    """Every acceptance condition of the flow contract; returns failures (empty = pass)."""
    n = fc["n"]
    fails: List[str] = []
    want = {"C": n * (n + 1) // 2, "D": n, "C_common_authority": n, "E": n + fc["n_relays"]}
    if fc["links"] != want:
        fails.append(f"links {fc['links']} != {want}")
    if fc["flows"] != {"C": n * n, "D": n}:
        fails.append(f"flows {fc['flows']}")
    if not fc["c_links_equal_flow_links"]:
        fails.append("C's links are not exactly its flows' links")
    if any(fc["rule_unsignable"].values()):
        fails.append(f"rule-unsignable flows {fc['rule_unsignable']}")
    if not fc["relays_protected_E"]:
        fails.append("E does not reach every relay")
    if "live_C" not in fc:
        return fails
    for arm in ("live_C", "live_D", "live_Ccommon"):
        bad = [f for f, r in fc[arm].items() if not _served(r)]
        if bad:
            fails.append(f"{arm} not served: {bad}")
    p = fc["peer"]
    if not _served(p["C_mesh"]):
        fails.append(f"pure C refused a peer it should admit: {p['C_mesh']}")
    for k in ("D_star", "D_mesh", "Ccommon_mesh"):
        if not _refused(p[k]):
            fails.append(f"peer not refused under {k}: {p[k]}")
    for k in ("D_mesh", "Ccommon_mesh"):
        if p[k]["signed"] != _PER_FLOW:
            fails.append(f"peer under {k} was not QDS-signed, so refusal is not shown to be authority")
    neg = fc["negative"]
    if neg["rule_no_direct_link"] or neg["rule_no_charlie"]:
        fails.append("rule signs a flow it cannot")
    for k in ("no_direct_link", "no_charlie"):
        if neg[k]["admitted"] != 0 or neg[k]["blocked"] != _PER_FLOW:
            fails.append(f"negative control {k} admitted: {neg[k]}")
    return fails


def _numeric(r: Dict[str, Any]) -> Dict[str, float]:
    return {k: v for k, v in r.items() if isinstance(v, (int, float)) and not isinstance(v, bool)}


def g4_under(authority: str) -> List[Dict[str, Any]]:
    """The G4 four-arm study with every case's scenario set to ``authority``."""
    from quam.paper import four_arm as fa
    cases = []
    for key, label, plane, clean_b, attack, metric, mlabel, better in fa.CASES:
        wrapped = (lambda cb=clean_b: cb().with_params(command_authority=authority))
        cases.append((key, label, plane, wrapped, attack, metric, mlabel, better))
    return fa.build(cases=tuple(cases))


def main() -> int:
    ok = True

    # [1] BYTE-IDENTICAL DEFAULT: command_authority="cluster" == the key being absent,
    #     on a scenario that exercises the RBAC default, a forger and QDS signing.
    def scn(auth):
        s = (_base(auth).with_defense("sl4").with_defense("qds")
             .with_params(legit_traffic=dict(_LEGIT, signer="mg0", dst="mg1"))
             .with_attack("spoof", victim="mg1", **_FORGE))
        return _numeric(s.run(validate=False))
    absent, explicit = scn(None), scn("cluster")
    ok1 = absent == explicit
    print(f"  [{'PASS' if ok1 else 'FAIL'}] [1] DEFAULT UNCHANGED: command_authority='cluster' is "
          f"byte-identical to the key being absent on all {len(absent)} numeric metrics "
          f"(SL4 + QDS + a forger + legitimate traffic)")
    ok &= ok1

    # [2] WHO MAY COMMAND. Each mode admits its own authority and refuses the other; under
    #     utility authority a peer controller's command is refused (coordination only).
    rows2 = {
        ("utility", "derms"): _legit("utility", "derms", "mg1"),
        ("utility", "mg2"): _legit("utility", "mg2", "mg1"),
        ("cluster", "mg0"): _legit("cluster", "mg0", "mg1"),
        ("cluster", "derms"): _legit("cluster", "derms", "mg1"),
    }
    admit = {k: v["allowed"] > 0 and v["blocked"] == 0 for k, v in rows2.items()}
    refuse = {k: v["allowed"] == 0 and v["blocked"] > 0 for k, v in rows2.items()}
    ok2 = (admit[("utility", "derms")] and refuse[("utility", "mg2")]
           and admit[("cluster", "mg0")] and refuse[("cluster", "derms")])
    print(f"  [{'PASS' if ok2 else 'FAIL'}] [2] WHO MAY COMMAND: utility admits the DERMS and "
          f"refuses a peer controller (mg2 -> mg1), so inter-controller links carry coordination "
          f"only; cluster admits mg0 and refuses the DERMS (today's model)")
    ok &= ok2

    # [3] QDS ON THE DERMS STAR, live, every microgrid. Rule == live, and the forged
    #     command (classical key recovered) bites under SL4 alone but not with QDS.
    star = qt.architecture(_N, "utility")["comms_links"]
    mism, harm_sl4 = [], []
    for i in range(_N):
        t = f"mg{i}"
        pred = qt.flow_signable(qt.DERMS_ID, t, star)
        got = _legit("utility", qt.DERMS_ID, t, qkd=star, forge=True)
        live = got["signed"] > 0 and got["allowed"] > 0 and got["blocked"] == 0 and got["forgery_blocked"]
        if live != pred:
            mism.append(t)
        harm_sl4.append(_legit("utility", qt.DERMS_ID, t, forge=True)["forgery_blocked"])
    ok3 = not mism and not any(harm_sl4) and \
        qt.protected_mgs(_N, star, qt.authorities("utility")) == [f"mg{i}" for i in range(_N)]
    print(f"  [{'PASS' if ok3 else 'FAIL'}] [3] QDS ON THE DERMS STAR: with {len(star)} QKD links "
          f"(the control centre to each microgrid) every one of the {_N} microgrids is protected, "
          f"live: legitimate DERMS commands signed and admitted, the forged one blocked; under "
          f"SL4 alone the same forgery gets through at every microgrid"
          + (f"; rule/live mismatch at {mism}" if mism else ""))
    ok &= ok3

    # [4] Q-DAY under utility authority, WITH legitimate DERMS traffic in every arm (P1.1:
    #     the first version sent none, so its PQC arm's blocking of every legitimate
    #     command went unseen). Uses Q-day's own full acceptance check.
    from quam.paper import qday
    qres = qday.build("utility")
    qfails = qday.check(qres)
    c_after = next(r for r in qres["rows"] if r["arm"] == "classical" and r["when"] == "after")
    ok4 = not qfails
    print(f"  [{'PASS' if ok4 else 'FAIL'}] [4] Q-DAY UNDER UTILITY AUTHORITY: all three arms admit "
          f"every legitimate DERMS command (5 before and 5 after the quantum computer arrives, 0 "
          f"blocked); classical admits the forged DERMS command only after Q-day (+"
          f"{c_after['harm_kwh']:.3f} kWh vs its own healthy run); PQC and QDS on the DERMS star "
          f"block it on both sides" + (f" -- FAILURES: {qfails}" if qfails else ""))
    ok &= ok4

    # [5] THE UTILITY FLOW CONTRACT (P1.4), live at N=4, by rule at N=3.
    fc4, fc3 = flow_contract(_N), flow_contract(3, live=False)
    f5 = flow_contract_failures(fc4) + [f"N=3: {x}" for x in flow_contract_failures(fc3)]
    ok5 = not f5
    L4, L3 = fc4["links"], fc3["links"]
    print(f"  [{'PASS' if ok5 else 'FAIL'}] [5] UTILITY FLOW CONTRACT (P1.4): pure quantum C has "
          f"no source ACL, so it must carry {fc4['flows']['C']} directed flows (DERMS -> each "
          f"microgrid plus every controller pair) over {L4['C']} links at N=4, each flow live "
          f"with {_PER_FLOW} commands signed and admitted, 0 blocked; D (SL4 + QDS) and C with a "
          f"common DERMS-only authority need {L4['D']} links and serve every DERMS destination, "
          f"while a credentialed peer is refused BY AUTHORITY (its commands are QDS-signed on "
          f"the mesh and still refused); E = {L4['E']} links reaches every relay. N=3: C/D/E = "
          f"{L3['C']}/{L3['D']}/{L3['E']} on the {fc3['n_relays']}-relay topology. Cutting a "
          f"direct link or the DERMS's second link fails live, as the rule says"
          + (f" -- FAILURES: {f5}" if f5 else ""))
    ok &= ok5

    # REPORT: QKD links for full forged-command protection, by authority mode.
    print("  [report] QKD links to protect every target against forged commands:")
    print("           N   cluster: D (mg0 star) / C (mesh)   utility: D (DERMS star) / C (DERMS star + mesh)")
    for n in (3, 4, 5, 8, 10):
        print(f"          {n:2d}   {n - 1:10d} / {n * (n - 1) // 2:3d}"
              f"               {n:10d} / {n * (n + 1) // 2:3d}")
    print("           D: RBAC admits only the authority. C: no source ACL, so every ordered "
          "controller pair is a flow (plus the DERMS flows under utility). C with the same "
          "DERMS-only authority needs the D count: the saving is the authority restriction")

    # REPORT: G4 rerun under utility authority.
    rows_u = g4_under("utility")
    arms = ("classical", "pqc", "quantum", "augmented", "field")
    counts = {a: sum(1 for r in rows_u if r["residual"][a] <= 0.5) for a in arms}
    print("  [report] G4 under utility authority, attacks mitigated of "
          f"{len(rows_u)}: " + ", ".join(f"{a} {counts[a]}" for a in arms))
    inert = [r["key"] for r in rows_u if not r["harmed"]]
    if inert:
        print(f"           (inert under utility authority: {inert})")

    print("COMMAND AUTHORITY MODES (I5) SELFTEST " + ("OK" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
