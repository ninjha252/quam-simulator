"""G4 -- the four-arm validation study: classical vs PQC vs pure quantum vs augmented.

This is the answer to "how will you validate it?" with
baselines that exist in practice, compared on identical scenarios. The name is
historical: there are five cryptographic arms (A to E) plus the undefended comparator. Arm
B is a PQC policy: its live gate verifies real ML-DSA-65 command signatures
(``pqc_signature_mode`` defaults to ``ml_dsa``; the backend is recorded as ``pqc_sig_backend``).

THE ARMS -- DEFINED BY RULE, NOT TUNED TO AN OUTCOME
----------------------------------------------------
  A  classical     ``sl4`` -- the top of the IEC 62443 ladder built on Sandia's
                   reference architecture (G1/G7/G8). The best a classical deployment
                   offers.
  B  pqc           ``sl4`` + ``pqc`` -- a POST-QUANTUM MIGRATION of that system. Real
                   migrations keep their 62443 controls and swap the algorithms
                   (ML-KEM / ML-DSA); nobody deploys "PQC instead of security".
  C  quantum       ``qds`` + ``qma`` + ``qba`` (+ QMA-authenticated SIS programming
                   where a SIS exists) and NO classical controls.
  D  augmented     ``sl4`` plus a quantum primitive for a threat class IF AND ONLY IF
                   the classical ladder leaves that class at residual 1.0 (G6
                   evidence) AND a quantum primitive targets it:
                       FDI (measurement integrity)        -> qma
                       TRITON (safety-system programming) -> qma_auth on the SIS
                       key-compromised command injection  -> qds
                   QBA is NOT added. (The original reason, "SL3+ already closes
                   the insider", is withdrawn: A and B leave the legacy insider at
                   residual 1.0. Errata 2026-09-28.)
  E  aug. + field  D, plus QKD on every relay's command path (one keyed
                   controller->relay link per IED). The only way QDS can reach a
                   relay (I4, below); priced as extra QKD links.

I4 CORRECTION (2026-09-23): QDS IS CREDITED ONLY WHERE QKD REACHES
------------------------------------------------------------------
Until I4, arming QDS protected an Industroyer relay for free. But Industroyer forges
commands from a microgrid's controller to a relay INSIDE that microgrid, and the QKD
links run BETWEEN controllers; none reaches the relay. Under the I2 recipient rule
(``quam.net.qtopology``), QDS authenticates a command only at a verifier that shares
QKD keys with the signer, so arms C and D do NOT stop Industroyer through QDS. Arm D
still stops the key-less forgery through its classical SL4 authentication. Arm E pays
for QKD to each relay and gets the protection back. The old table credited pure
quantum with four Industroyer wins and augmented with two that neither had paid for.

D is written from G6's evidence, not chosen to make D look good. If the data does
not show D as a middle ground, the study reports that.

ARM HYGIENE
-----------
QMA-authenticated SIS programming is added ONLY where the case already has a SIS
(TRITON's clean arm). Adding it elsewhere would bolt a CLASSICAL safety system onto
Aurora or MadIoT and credit "quantum" with arresting a physical collapse.

THE CASES
---------
G6's nine, plus three that exist because the arms genuinely differ there:
  * industroyer, key_compromise="classical"     (theft or CRQC recovery of the
    pre-quantum key -- classical auth verifies the forgery; PQC and QDS do not)
  * industroyer, key_compromise="all_long_term" (every stored signing key stolen --
    only QDS, which has no long-term signing key, can hold, and only where QKD
    reaches the relay: arm E)
  * industroyer from an IT foothold (attacker on the operator workstation, the
    Ukraine 2015 vector) with delivery-gated effects, so segmentation is live

WHAT THE SELF-TEST ASSERTS (and deliberately does not)
------------------------------------------------------
Invariants only: every attack bites; no cryptographic arm "fixes" a physical or
RF attack; the key-compromise cases honour the threat model's definition; QDS is
credited only where QKD reaches (I4). It does NOT assert that augmented wins -- a
test that checks the expected conclusion invites tuning until it passes.
"""

from __future__ import annotations

import sys
from typing import Any, Callable, Dict, List, Tuple

from quam.api import Scenario
from quam.paper import sl_matrix as slm

_ISL = {"disturbances": [{"t_s": 5.0, "type": "island"}]}


def _has_sis(s: Scenario) -> bool:
    return "sis" in (s.params or {})


def _sis_qma(s: Scenario) -> Scenario:
    """QMA-authenticated SIS programming, ONLY where a SIS already exists."""
    return s.with_defense("sis", qma_auth=True) if _has_sis(s) else s


Arm = Callable[[Scenario], Scenario]

def _relays(n: int) -> List[str]:
    from quam.net.builder import build_networked_microgrid
    net = build_networked_microgrid(n)
    nodes = net.nodes.values() if hasattr(net.nodes, "values") else net.nodes
    return sorted(str(x.id) for x in nodes if str(x.id).startswith("ied."))


def _field_links(n: int) -> List[str]:
    """Arm E's QKD: the inter-controller chain plus one keyed link to every relay."""
    from quam.net import qtopology as qt
    return qt.chain_links(n) + qt.field_links(_relays(n))


def _field(s: Scenario) -> Scenario:
    n = int(s.to_dict().get("n_microgrids", 3) or 3)
    return s.with_params(qkd_links=_field_links(n))


ARMS: Dict[str, Arm] = {
    "none": lambda s: s,
    "classical": lambda s: s.with_defense("sl4"),
    "pqc": lambda s: s.with_defense("sl4").with_defense("pqc"),
    "quantum": lambda s: _sis_qma(s.with_defense("qds").with_defense("qma").with_defense("qba")),
    "augmented": lambda s: _sis_qma(s.with_defense("sl4").with_defense("qds").with_defense("qma")),
    "field": lambda s: _field(_sis_qma(s.with_defense("sl4").with_defense("qds").with_defense("qma"))),
}

#: The cryptographic arms, in table order (``none`` is the undefended comparator).
CRYPTO_ARMS = ("classical", "pqc", "quantum", "augmented", "field")

ARM_LABEL = {
    "none": "undefended",
    "classical": "A  classical (SL4)",
    "pqc": "B  PQC-migrated (SL4 + ML-KEM/ML-DSA)",
    "quantum": "C  pure quantum (QDS + QMA + QBA)",
    "augmented": "D  augmented (SL4 + QDS + QMA)",
    "field": "E  augmented + QKD to each relay",
}


def _ind_base():
    return slm._base().with_dynamics(**_ISL).with_comms("ns3")


EXTRA_CASES: Tuple[slm.Case, ...] = (
    ("ind_kc_classical", "Industroyer, classical key recovered", "command integrity",
     _ind_base, lambda s: s.with_attack("industroyer", mode="iec104", key_compromise="classical"),
     slm._nadir, "frequency nadir (Hz)", "higher"),
    ("ind_kc_all", "Industroyer, all long-term keys stolen", "command integrity",
     _ind_base, lambda s: s.with_attack("industroyer", mode="iec104", key_compromise="all_long_term"),
     slm._nadir, "frequency nadir (Hz)", "higher"),
    ("ind_it_pivot", "Industroyer from an IT foothold", "command integrity",
     lambda: _ind_base().with_params(delivery_gated_effects=True, operator_workstation=True),
     lambda s: s.with_params(attack_entry_node="hmi.ops").with_attack("industroyer", mode="iec104"),
     slm._nadir, "frequency nadir (Hz)", "higher"),
)

CASES: Tuple[slm.Case, ...] = tuple(slm.CASES) + EXTRA_CASES

#: Attacks no cryptographic control should ever be credited with closing.
PHYSICAL = ("aurora", "madiot", "maroochy")


def build(arms: Dict[str, Arm] = ARMS, cases=CASES, verbose: bool = False) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for key, label, plane, clean_b, attack, metric, mlabel, better in cases:
        clean_result = clean_b().run(validate=False)
        m_clean = metric(clean_result)
        collapsed = {}
        raw: Dict[str, float] = {}
        for arm, f in arms.items():
            result = f(attack(clean_b())).run(validate=False)
            raw[arm] = metric(result)
            collapsed[arm] = result.collapsed
        m_undef = raw["none"]
        harmed = ((m_undef < m_clean - 1e-9) if better == "higher" else (m_undef > m_clean + 1e-9))
        denom = m_undef - m_clean
        residual = {a: (abs((raw[a] - m_clean) / denom) if abs(denom) > 1e-12 else float("nan"))
                    for a in arms}
        rows.append({"key": key, "label": label, "plane": plane, "metric": mlabel,
                     "clean": m_clean, "raw": raw, "residual": residual, "harmed": harmed,
                     "clean_collapsed": clean_result.collapsed, "collapsed": collapsed})
        if verbose:
            print(f"  {key:<17} {'BITES' if harmed else '*** INERT ***':<14}" +
                  "  ".join(f"{a}={residual[a]:.2f}" for a in arms), flush=True)
    return rows


# --- cost ----------------------------------------------------------------------
# P1.3 (2026-09-28): the QKD link count is read from each arm's RESOLVED scenario, not
# from the device topology. Until P1.3 every quantum arm was charged the 10 quantum
# channels the N=4 device topology carries (E: 18), while the QKD configuration actually
# evaluated keys the 3-link chain (E: 3 + 8 relay links = 11). And the per-command QDS
# cost was 16 B / 128 bits, while the implemented signature carries 48 B of material and
# draws 384 bits from EACH of two pools (768 in all).
COST_SCOPE = (
    "Per authenticated control command. TLS, DNP3-SA and ML-DSA-65 wire bytes are "
    "projections from cited constants (RFC 8446, IEEE 1815-2012, FIPS 204); the PQC arm's "
    "live gate verifies real ML-DSA-65 signatures. QDS bytes are the implemented "
    "signature material (Sig + masked polynomial); the implemented JSON bundle is measured "
    "separately; key-index metadata is not yet included. QKD links are the "
    "configured keyed links of the evaluated scenario, counted during outages too. Not "
    "included: QMA telemetry tags (QMA's single abstract sensor link draws on the keyed "
    "links' key), Q-BA agreement rounds, relay-hop overhead, fibre and hardware price.")


def arm_qkd_links(s: Scenario) -> List[str]:
    """The configured keyed QKD links an arm's quantum defenses rely on ([] if none)."""
    from quam.net import qtopology as qt
    d = s.to_dict()
    params = d.get("params") or {}
    if not qt.uses_quantum_keys(params):
        return []
    return qt.configured_keyed_links(params, int(d.get("n_microgrids", 3) or 3))


def cost_inventory(arms: Dict[str, Arm] = ARMS, cases=CASES) -> Dict[str, Dict[str, int]]:
    """Configured keyed QKD links per case and arm, from each case's own attacked scenario
    (TRITON's base has three microgrids, so its row is not the N=4 table)."""
    out: Dict[str, Dict[str, int]] = {}
    for key, _label, _plane, clean_b, attack, *_ in cases:
        base = attack(clean_b())
        row = {"n_microgrids": int(base.to_dict().get("n_microgrids", 3) or 3)}
        for a in CRYPTO_ARMS:
            row[a] = len(arm_qkd_links(arms[a](base)))
        out[key] = row
    return out


def _qds_sizes(n_bits: int = 128) -> Tuple[int, int]:
    """(signature material, serialized bundle) bytes of a REAL signature on a command."""
    import random as _random
    from quam.proto.quantum import qds as _qds
    v = _qds.QDSVerifier(n_microgrids=3, n_bits=n_bits)
    v.setup_keys(_random.Random(0))
    need = _qds.qds_key_bits_required(n_bits)
    for link in ("mg0-mg1", "mg1-mg2"):
        v.pools.refill_from_rate(link, float(need), 1.0)
    doc = b'{"action":"shed_load_emergency","dst":"mg2","shed_frac_target":0.3,"src":"mg1"}'
    bundle = v.sign("mg1", "mg2", doc)
    return _qds.bundle_material_bytes(bundle), _qds.bundle_serialized_bytes(bundle)


def cost_table(n_microgrids: int = 4) -> Dict[str, Dict[str, Any]]:
    """Per-arm cost of command authentication; see ``COST_SCOPE`` for what it covers.

    ``auth_B_per_cmd`` is authentication bytes per command: projected TLS / DNP3-SA /
    ML-DSA-65 sizes from cited constants, plus the QDS signature MATERIAL. It is not the
    implemented QDS serialization, which is ``qds_bundle_json_B`` (it replaced the old
    ``wire_B_per_cmd``, 2026-09-28).

    * TLS 1.3 record overhead 22 B          RFC 8446 s5.2         (quam.crypto.tls_math)
    * DNP3-SA auth ASDU 30 B (16-octet MAC)  IEEE 1815-2012 7.6.1.1 (quam.comms.wire.auth62351)
    * ML-DSA-65 signature                    NIST FIPS 204          (quam.crypto.pqc_math)
    * QDS signature material 48 B; 384 key bits from EACH of 2 pools = 768 bits
                                             (quam.quantum.primitives.qds_math, n = 128)
    * QKD links: configured keyed links of the arm's scenario at ``n_microgrids``
    """
    from quam.comms.wire import auth62351 as auth
    from quam.comms.wire.iec104 import encode_single_command
    from quam.crypto import pqc_math, tls_math
    from quam.quantum.primitives import qds_math as qm

    cmd = encode_single_command(0x1001, on=False, select=False)
    dnp3sa = len(auth.encode_auth_asdu(cmd, bytes(32), 1))            # 30 B at 16-octet MAC
    tls = tls_math.record_overhead_bytes()                             # 22 B
    mldsa = pqc_math.sig_message_overhead_bytes("ML-DSA-65")           # FIPS 204
    qds_mat, qds_json = _qds_sizes()
    pool_bits, pools = qm.qds_key_bits_required(), qm.QDS_POOLS_PER_SIGNATURE
    base = Scenario(name="cost", horizon_s=60.0, n_microgrids=int(n_microgrids),
                    coordination="consensus")
    n_relay = len(_relays(n_microgrids))

    def row(arm: str, wire: int, qds: bool, breakdown: str) -> Dict[str, Any]:
        links = len(arm_qkd_links(ARMS[arm](base)))
        return {"auth_B_per_cmd": wire,
                "qds_sig_material_B": qds_mat if qds else 0,
                "qds_bundle_json_B": qds_json if qds else 0,
                "qkd_bits_per_pool_per_cmd": pool_bits if qds else 0,
                "qkd_pools_per_cmd": pools if qds else 0,
                "qkd_bits_per_cmd": pool_bits * pools if qds else 0,
                "qkd_links": links, "breakdown": breakdown, "scope": COST_SCOPE}

    return {
        "classical": row("classical", tls + dnp3sa, False, f"TLS {tls} + DNP3-SA {dnp3sa}"),
        "pqc": row("pqc", tls + mldsa, False, f"TLS {tls} + ML-DSA-65 {mldsa} (projected)"),
        "quantum": row("quantum", qds_mat, True, f"QDS material {qds_mat}"),
        "augmented": row("augmented", tls + dnp3sa + qds_mat, True,
                         f"TLS {tls} + DNP3-SA {dnp3sa} + QDS material {qds_mat}"),
        "field": row("field", tls + dnp3sa + qds_mat, True,
                     f"TLS {tls} + DNP3-SA {dnp3sa} + QDS material {qds_mat}; "
                     f"chain + {n_relay} QKD links to relays"),
    }


def _cache_rows(name, rows):
    """Write the residual table for quam.ci.continuous to diff (F4), so the
    continuous runner reads what the gate just computed instead of recomputing it."""
    import json, os, pathlib
    if os.environ.get("QUAM_READONLY"):          # test seam: compute, write nothing
        return
    d = pathlib.Path(__file__).resolve().parents[2] / "reports" / "ci" / "cache"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{name}.json").write_text(json.dumps(
        {r["key"]: {a: (round(v, 9) if v == v else None) for a, v in r["residual"].items()}
         for r in rows}, indent=1, sort_keys=True))

def main() -> int:
    rows = build(verbose=True)
    _cache_rows("g4", rows)
    ok = True

    inert = [r["key"] for r in rows if not r["harmed"]]
    ok1 = not inert
    print(f"  [{'PASS' if ok1 else 'FAIL'}] [1] EVERY ATTACK BITES: {len(rows)} cases"
          + (f" -- INERT: {inert}" if inert else ""))
    ok &= ok1

    by = {r["key"]: r for r in rows}
    fixed = [(k, a) for k in PHYSICAL if k in by
             for a in CRYPTO_ARMS
             if by[k]["residual"][a] < 0.999]
    ok2 = not fixed
    print(f"  [{'PASS' if ok2 else 'FAIL'}] [2] NO CRYPTO FIXES PHYSICS: Aurora, MadIoT and RF "
          f"jamming stay at residual 1.00 under every cryptographic arm"
          + (f" -- VIOLATED: {fixed}" if fixed else "") + " (guards against a coupling bug "
          f"crediting cryptography with arresting a physical collapse)")
    ok &= ok2

    def closed(k, a):
        return by[k]["residual"][a] <= 0.5
    # The threat model, with QDS credited ONLY where QKD reaches the relay (I4). Arms C
    # and D carry QKD between controllers only, so QDS never reaches an Industroyer
    # relay there; arm E keys every relay's command path.
    kc = (all(closed("industroyer", a) for a in ("classical", "pqc", "augmented", "field"))
          and (not closed("ind_kc_classical", "classical")) and closed("ind_kc_classical", "pqc")
          and closed("ind_kc_classical", "field")
          and (not closed("ind_kc_all", "classical")) and (not closed("ind_kc_all", "pqc"))
          and closed("ind_kc_all", "field"))
    print(f"  [{'PASS' if kc else 'FAIL'}] [3] KEY-COMPROMISE THREAT MODEL HONOURED: key-less -> "
          f"every arm with command authentication holds; classical key recovered -> "
          f"classical fails, PQC holds, QDS holds where QKD reaches the relay; all long-term "
          f"keys stolen -> classical + PQC fail, only QDS-with-QKD-at-the-relay holds")
    ok &= kc

    # [3b] I4: QDS is not credited where QKD does not reach. Pure quantum has no
    # classical command authentication and its QKD never touches a relay, so it must
    # NOT stop any Industroyer case; augmented must fail both key-compromise cases.
    ind = ("industroyer", "ind_kc_classical", "ind_kc_all", "ind_it_pivot")
    reach = (not any(closed(k, "quantum") for k in ind)
             and not closed("ind_kc_classical", "augmented")
             and not closed("ind_kc_all", "augmented"))
    print(f"  [{'PASS' if reach else 'FAIL'}] [3b] QDS ONLY WHERE QKD REACHES (I4): pure quantum "
          f"stops none of the {len(ind)} Industroyer cases and augmented fails both "
          f"key-compromise cases, because inter-controller QKD never reaches a relay; arm E "
          f"({len(_relays(4))} extra QKD links, one per relay) restores them. Before I4 G4 "
          f"credited these for free")
    ok &= reach

    costs = cost_table()
    inv = cost_inventory()
    links = {a: costs[a]["qkd_links"] for a in CRYPTO_ARMS}
    ok4 = (costs["classical"]["auth_B_per_cmd"] == 22 + 30
           and costs["pqc"]["auth_B_per_cmd"] == 22 + 3309
           and costs["quantum"]["qds_sig_material_B"] == 48
           and costs["quantum"]["qkd_bits_per_pool_per_cmd"] == 384
           and costs["quantum"]["qkd_bits_per_cmd"] == 768
           and links == {"classical": 0, "pqc": 0, "quantum": 3, "augmented": 3, "field": 11}
           and inv["triton"]["n_microgrids"] == 3 and inv["triton"]["field"] == 8)
    print(f"  [{'PASS' if ok4 else 'FAIL'}] [4] COSTS OF THE EVALUATED DEPLOYMENT (P1.3): "
          + "; ".join(f"{a} {c['auth_B_per_cmd']} B/cmd ({c['breakdown']}), "
                      f"{c['qkd_bits_per_pool_per_cmd']} x {c['qkd_pools_per_cmd']} = "
                      f"{c['qkd_bits_per_cmd']} QKD bits/cmd, {c['qkd_links']} QKD links"
                      for a, c in costs.items())
          + f". QDS bundle as implemented: {costs['quantum']['qds_bundle_json_B']} B JSON. "
          f"Per scenario, TRITON (N=3): C/D/E = {inv['triton']['quantum']}/"
          f"{inv['triton']['augmented']}/{inv['triton']['field']} links")
    ok &= ok4

    # REPORTED, not asserted
    print("  [report] attacks mitigated (residual <= 0.5), of", len(rows), ":")
    for a in CRYPTO_ARMS:
        n = sum(1 for r in rows if r["residual"][a] <= 0.5)
        print(f"             {ARM_LABEL[a]:<40} {n}")
    print("FOUR-ARM VALIDATION STUDY (G4) " + ("OK" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
