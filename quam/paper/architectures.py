"""I2 -- which network architecture lets QDS protect which microgrids, and at what cost.

THE QUESTION
-------------------------
H4 found no sweet spot on a line of microgrids and blamed the line's endpoints. Is the fix
a different architecture? And can "augmented" (classical controls + QKD only where it
matters) match "pure quantum" (QKD everywhere) at lower cost?

WHAT IS MEASURED
----------------
The attack is a forged inter-microgrid command (``spoof``, shed 0.30, so SL4's process
checks pass it) by an attacker holding the recovered CLASSICAL command key: the class
where QKD genuinely differs (G4). QDS on the QKD links between microgrid controllers is
exactly the mechanism that authenticates this flow, so the architecture question maps
onto it with no abstraction. (Industroyer, used by H4, forges MGCC-to-relay commands
INSIDE a microgrid, which inter-MGCC QKD does not reach.)

Which microgrids can be protected is decided by ``quam.net.qtopology`` (the rule and its
justification are in that module's docstring): who may issue commands (the RBAC allowed
sources) times whether each of those sources can QDS-sign to the target over the keyed
links. Two command-authority models:

  central      only the coordinator mg0 may command (every SL profile's RBAC default)
  distributed  every microgrid may command every other (no RBAC restriction)

The GATE PROPERTY is check [1]: the rule is not trusted, it is compared against the live
simulator for every ordered pair on every architecture.

Run:  python3 -m quam.paper.architectures
"""

from __future__ import annotations

import dataclasses
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

from quam.api import Scenario
from quam.net import qtopology as qt

_N = 4
_LIVE_ARCHS = ("chain", "star", "ring", "mesh", "chain+witness")
_SPOOF = dict(key_compromise="classical", forced_shed_frac=0.30, start_s=30.0, end_s=40.0)
_LEGIT = dict(period_s=20.0, start_s=20.0, end_s=110.0)


def _base(n: int = _N) -> Scenario:
    return (Scenario(name="i2", horizon_s=120.0, n_microgrids=n, coordination="consensus")
            .with_params(quantum_base_qber=0.01))


def _campus() -> Scenario:
    from quam.deploy.spec import DeploymentSpec
    spec = DeploymentSpec.from_yaml("quam/deploy/examples/campus.yaml")
    spec.power_backend = "analytic"
    return Scenario.from_dict(dataclasses.asdict(spec.to_scenario_config())).with_params(
        quantum_base_qber=0.01)


def _full_links(arch: str, n: int = _N) -> List[str]:
    """The full deployment of an architecture for the LIVE check (witness keyed to mg0)."""
    A = qt.architecture(n, arch)
    return A["comms_links"] + ([qt.link_key(qt.WITNESS_ID, "mg0")] if A["witness_links"] else [])


def _kpis(r: Dict[str, Any]) -> Dict[str, Any]:
    return r.get("defense_kpis") or {}


def live_flow(keyed: Sequence[str], a: str, t: str, *, sl4: bool = False,
              authorities: Optional[Sequence[str]] = None, forge: bool = True,
              base: Optional[Scenario] = None) -> Dict[str, Any]:
    """One live run: QDS required at ``t``, legit ``a -> t`` traffic, forged ``a -> t``."""
    s = (base or _base()).with_params(qkd_links=list(keyed), qds_protected_mgs=[t],
                                      legit_traffic=dict(_LEGIT, signer=a, dst=t))
    if sl4:
        s = s.with_defense("sl4")
    if authorities is not None:
        s = s.with_params(defense_allowed_control_sources=list(authorities))
    s = s.with_defense("qds")
    if forge:
        s = s.with_attack("spoof", controller=a, victim=t, **_SPOOF)
    r = s.run(validate=False)
    k = _kpis(r)
    n_att, blk = int(k.get("n_attack_action_msgs", 0) or 0), int(k.get("attack_blocked_count", 0) or 0)
    return {"legit_allowed": int(k.get("legit_allowed_count", 0) or 0),
            "legit_blocked": int(k.get("legit_blocked_count", 0) or 0),
            "forgery_blocked": (n_att > 0 and blk >= n_att) if forge else None,
            "eens": float(r.get("eens_kwh", 0.0))}


def measure_harm(base: Scenario, n: int, authorities: Sequence[str]) -> Dict[str, float]:
    """EENS a forged command adds at each target under SL4 (classical key recovered)."""
    clean = float(base.with_defense("sl4").run(validate=False)["eens_kwh"])
    harm: Dict[str, float] = {}
    for t in qt.targets(n, authorities):
        a = next(x for x in authorities if x != t)
        s = (base.with_defense("sl4")
             .with_params(defense_allowed_control_sources=list(authorities))
             .with_attack("spoof", controller=a, victim=t, **_SPOOF))
        harm[t] = max(0.0, float(s.run(validate=False)["eens_kwh"]) - clean)
    return harm


def main() -> int:
    ok = True
    central = ["mg0"]
    distributed = [f"mg{i}" for i in range(_N)]

    # [1] RULE == LIVE for every ordered pair on every architecture's full deployment.
    #     QDS only (no SL profile, so no RBAC): a legit a->t command is admitted iff the
    #     rule says a can sign to t; every forgery is blocked either way (the forger
    #     holds no QKD key).
    mism: List[str] = []
    n_pairs = 0
    for arch in _LIVE_ARCHS:
        keyed = _full_links(arch)
        for a in distributed:
            for t in distributed:
                if a == t:
                    continue
                n_pairs += 1
                pred = qt.flow_signable(a, t, keyed)
                got = live_flow(keyed, a, t)
                admitted = got["legit_blocked"] == 0 and got["legit_allowed"] > 0
                if admitted != pred or not got["forgery_blocked"]:
                    mism.append(f"{arch}:{a}->{t} rule={pred} live_admit={admitted} "
                                f"forgery_blocked={got['forgery_blocked']}")
    ok1 = not mism
    print(f"  [{'PASS' if ok1 else 'FAIL'}] [1] RULE == LIVE: on {n_pairs} ordered pairs across "
          f"{', '.join(_LIVE_ARCHS)}, the live simulator admits a legitimate command exactly "
          f"when the rule says its source can QDS-sign, and blocks every forgery"
          + ("" if ok1 else f"; mismatches {mism[:4]}"))
    ok &= ok1

    # [2] THE CHAIN, corrected. Under the real command authority (mg0), the chain
    #     protects NOTHING: mg0 is an endpoint with one neighbour, so it has no Charlie.
    #     H4's rule reported {mg1, mg2}.
    chain = qt.architecture(_N, "chain")
    prot_true = qt.protected_mgs(_N, chain["all_links"], central)
    prot_h4 = qt.protected_mgs_signer_rule(_N, chain["all_links"])
    mg0_signs = any(qt.flow_signable("mg0", t, chain["all_links"]) for t in distributed[1:])
    ok2 = prot_true == [] and not mg0_signs and prot_h4 == ["mg1", "mg2"]
    print(f"  [{'PASS' if ok2 else 'FAIL'}] [2] H4 CORRECTED: on the full chain the coordinator mg0 "
          f"can QDS-sign to no one (an endpoint has no Charlie, and mg0 has no direct QKD link "
          f"to mg2/mg3), so the protected set is {prot_true or '[]'} -- not H4's {prot_h4}. "
          f"H4's 50% came from an abstract scope model that did not follow who issues commands")
    ok &= ok2

    # [3] AUGMENTED vs PURE QUANTUM, live, N=4, every target.
    #   augmented : SL4 (whose RBAC admits only mg0) + QDS on the star's 3 links
    #   pure      : QDS on the full mesh's 6 links, no classical controls, any source
    #   star alone: QDS on the star's 3 links WITHOUT RBAC -- the control case
    star = qt.architecture(_N, "star")["comms_links"]
    mesh = qt.architecture(_N, "mesh")["comms_links"]
    aug = [live_flow(star, "mg0", t, sl4=True) for t in distributed[1:]]
    pure = [live_flow(mesh, a, t) for a in distributed for t in distributed if a != t]
    star_norbac = [live_flow(star, a, t) for a in distributed for t in distributed if a != t]
    aug_ok = all(x["forgery_blocked"] and x["legit_blocked"] == 0 for x in aug)
    pure_ok = all(x["forgery_blocked"] and x["legit_blocked"] == 0 for x in pure)
    starv_blocked = sum(1 for x in star_norbac if x["legit_blocked"] > 0)
    ok3 = aug_ok and pure_ok and starv_blocked > 0
    print(f"  [{'PASS' if ok3 else 'FAIL'}] [3] AUGMENTED MATCHES PURE QUANTUM AT HALF THE LINKS (N=4, "
          f"live): augmented (SL4 RBAC + QDS on {len(star)} star links) blocks every forgery with "
          f"0 legit commands blocked; pure quantum (QDS on {len(mesh)} mesh links, any source) "
          f"does the same; the SAME {len(star)} star links WITHOUT RBAC block legitimate traffic "
          f"on {starv_blocked}/{len(star_norbac)} flows -- the classical RBAC is what makes the "
          f"cheaper QKD deployment sufficient")
    ok &= ok3

    # [4] COST TABLE (report): links for full forged-command protection.
    print("  [report] QKD links needed to protect every target against forged commands:")
    print("           N   augmented (RBAC + star)   pure quantum (mesh)   ratio   relay chain*")
    for n in range(3, 11):
        a_cost, p_cost = n - 1, n * (n - 1) // 2
        print(f"          {n:2d}   {a_cost:23d}   {p_cost:19d}   {a_cost / p_cost:5.2f}   {n - 1:12d}")
    print("           * a chain with TRUSTED RELAYS also needs N-1 links, but every relay "
          "microgrid then holds the keys it forwards")
    print("           (central = cluster authority. Under utility authority the DERMS adds N "
          "flows: D needs the N-link DERMS star, pure quantum C N(N+1)/2 links; see "
          "quam.paper.authority check [5], P1.4)")

    # [5] FRONTIERS with MEASURED harm (report): generic N=4 and the campus archetype.
    for label, base, n in (("generic N=4", _base(), _N), ("campus N=3", _campus(), 3)):
        for auth_name, auth in (("central", ["mg0"]),
                                ("distributed", [f"mg{i}" for i in range(n)])):
            harm = measure_harm(base, n, auth)
            print(f"  [report] {label}, {auth_name} authority, measured harm (kWh) "
                  f"{ {k: round(v, 3) for k, v in harm.items()} }")
            for arch in ("chain", "chain+witness", "ring", "star", "mesh"):
                A = qt.architecture(n, arch)
                fr = qt.frontier(A, harm, auth)
                full = max(r["security"] for r in fr)
                first_full = next(r for r in fr if r["security"] >= full - 1e-9)
                curve = " ".join(f"{r['cost_links']}:{r['security']:.2f}" for r in fr)
                print(f"             {arch:14s} max {full:.2f} at {first_full['cost_links']} links "
                      f"(keyed {first_full['keyed'] or '[]'})   [{curve}]")
            fr = qt.frontier(qt.architecture(n, "chain"), harm, auth, relay=True)
            full = max(r["security"] for r in fr)
            first_full = next(r for r in fr if r["security"] >= full - 1e-9)
            print(f"             {'chain+RELAY':14s} max {full:.2f} at {first_full['cost_links']} links "
                  f"(every relay learns the keys it forwards)")

    print("ARCHITECTURE COMPARISON (I2) SELFTEST " + ("OK" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
