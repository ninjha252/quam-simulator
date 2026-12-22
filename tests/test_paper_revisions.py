"""Focused acceptance tests for the 2026-09-28 revisions.

Each test names the plan chunk it accepts (project review). They call the same
study code the regression gate runs, with no artifact writes.
"""
from __future__ import annotations

import pytest

from quam.paper import qday


@pytest.mark.parametrize("authority", ["cluster", "utility"])
def test_qday_service(authority: str) -> None:
    """P1.1: every arm admits real legitimate traffic; the attack outcomes hold."""
    res = qday.build(authority)
    assert qday.check(res) == []
    # The legitimate stream is real and split evenly around the quantum computer's arrival.
    for arm in ("classical", "pqc", "quantum"):
        h = res["healthy"][arm]
        assert (h["legit_before"], h["legit_after"]) == (5, 5)
        assert h["legit_admitted"] == h["legit_emitted"] == 10 and h["legit_blocked"] == 0
    assert res["healthy"]["pqc"]["pqc_marked"] == 10
    assert res["healthy"]["quantum"]["qds_signed"] == 10
    # Missing-marker traffic is rejected in the PQC arm while legitimate traffic flows.
    before = next(r for r in res["rows"] if r["arm"] == "pqc" and r["when"] == "before")
    assert before["forgery_blocked"] and before["legit_admitted"] == 10


def test_pqc_command_signing_standalone_contract() -> None:
    """P1.1: arming only pqc_command_signing no longer blocks legitimate commands."""
    from quam.api import Scenario
    s = (Scenario(name="t", horizon_s=60.0, n_microgrids=4, coordination="consensus")
         .with_params(quantum_base_qber=0.01, pqc_command_signing=True,
                      legit_traffic=dict(signer="mg0", dst="mg2", start_s=5.0, period_s=10.0,
                                         end_s=50.0, shed_levels=10, diagnostics=True))
         .with_defense("sl4"))
    r = s.run(validate=False)
    k = r["defense_kpis"]
    assert k["legit_blocked_count"] == 0 and k["legit_allowed_count"] == 5
    assert r["threat_stats"]["legit_traffic"]["legit_pqc_marked"] == 5


def test_legit_traffic_defaults_unchanged() -> None:
    """P1.1: without the new options the producer reports exactly its old counters, and
    spelling out the defaults (shed_levels=5, diagnostics off) changes nothing."""
    from quam.api import Scenario

    def run(**extra):
        lt = dict(signer="mg0", dst="mg1", start_s=5.0, period_s=10.0, end_s=100.0, **extra)
        s = (Scenario(name="t", horizon_s=110.0, n_microgrids=4, coordination="consensus")
             .with_params(quantum_base_qber=0.01, legit_traffic=lt, pqc={"enabled": True})
             .with_defense("sl4"))
        return s.run(validate=False)

    implicit, explicit = run(), run(shed_levels=5, diagnostics=False)
    assert set(implicit["threat_stats"]["legit_traffic"]) == {
        "legit_emitted", "legit_signed", "legit_unsigned_starved"}
    assert implicit.to_json() == explicit.to_json()     # the full serialized result


def test_qday_harm_tolerance_uses_raw_values() -> None:
    """P1.1: a 1e-7 kWh leak in a protected cell fails the check (no rounding first)."""
    import copy
    res = copy.deepcopy(qday.build("cluster"))
    row = next(r for r in res["rows"] if r["arm"] == "quantum" and r["when"] == "after")
    row["harm_kwh"] += 1e-7
    assert any("quantum/after" in f and "harm" in f for f in qday.check(res))


# --------------------------------------------------------------------------- P1.2
def test_crqc_public_transcript():
    """P1.2: the toy key transport is broken from its public transcript. Factoring is the
    demonstrated practical recovery route after the identified shortcuts are removed."""
    pytest.importorskip("cryptography")
    pytest.importorskip("sympy")
    import inspect
    import random

    from cryptography.hazmat.primitives.keywrap import InvalidUnwrap, aes_key_unwrap

    from quam.crypto import crqc

    rng = crqc.fixture_rng(11)
    rsa = crqc.generate_rsa(rng=rng)
    assert rsa.bits == 96 and rsa.e == 65537
    ctx = crqc.exchange_context(ksq=3)
    transcript, truth = crqc.legitimate_key_change(rsa, context=ctx, rng=rng)
    wire = transcript.to_wire()

    # The attacker's only input is the wire; no private material is on it.
    assert list(inspect.signature(crqc.crqc_forge).parameters) == ["wire", "malicious_command"]
    for secret in (truth.update_key, truth.session_key, crqc.i2osp(truth.rsa.d, rsa.k),
                   crqc.i2osp(truth.z, rsa.k)):
        assert secret not in wire
    assert crqc.PublicTranscript.from_wire(wire) == transcript

    # Strict framing: a declared length that disagrees with the bytes present, a missing
    # or extra field, or trailing bytes are all rejected.
    import struct
    last = transcript.wrapped_session_key
    head = wire[:len(wire) - len(last) - 2]
    for bad in (head + struct.pack(">H", len(last) + 1) + last,       # length too long
                head + struct.pack(">H", len(last) - 1) + last,       # trailing byte
                head,                                                 # field missing
                wire + struct.pack(">H", 0),                          # extra field
                wire + b"\x00"):                                      # truncated prefix
        with pytest.raises(ValueError):
            crqc.PublicTranscript.from_wire(bad)
        with pytest.raises(ValueError):
            crqc.crqc_forge(bad)

    # Factor -> recover -> unwrap -> MAC, from the wire alone; truth only checks the result.
    forged = crqc.crqc_forge(wire, b"OPEN breaker 7")
    assert forged.recovered_d == truth.rsa.d
    assert forged.recovered_update_key == truth.update_key
    assert forged.recovered_session_key == truth.session_key
    assert crqc.outstation_accepts(truth.session_key, forged.command, forged.mac)

    # Negative control: the 256-entry lookup breaks the legacy bytewise transport and
    # forges, without factoring; against RSA-KEM it recovers nothing and cannot forge.
    nc = crqc.run_negative_control(rng=crqc.fixture_rng(23))
    assert nc == {"legacy_key_recovered": True, "legacy_forgery_accepted": True,
                  "kem_key_recovered": False, "kem_forgery_accepted": False}
    assert crqc.lookup_attack_kem(wire) is None

    # Repeated encapsulations under one key: fresh block, fresh key, fixed width.
    encs = [crqc.encapsulate(rsa.public, ctx, rng) for _ in range(20)]
    assert len({e for e, _, _ in encs}) == 20 and len({k for _, k, _ in encs}) == 20
    assert all(len(e) == rsa.k for e, _, _ in encs)
    for e, k, _ in encs:
        assert crqc.decapsulate(rsa.n, rsa.d, e, ctx) == k

    # Leading-zero ciphertext keeps its fixed width and still decapsulates.
    lz = next(x for x in (crqc.encapsulate(rsa.public, ctx, rng) for _ in range(5000))
              if x[0][0] == 0)
    assert len(lz[0]) == rsa.k and crqc.decapsulate(rsa.n, rsa.d, lz[0], ctx) == lz[1]
    with pytest.raises(ValueError):
        crqc.decapsulate(rsa.n, rsa.d, lz[0][1:], ctx)          # stripped width refused

    # Context binding: a different key-change number or version gives a different
    # Update Key, and the recorded wrapped Session Key no longer unwraps.
    for other in (crqc.exchange_context(ksq=4), crqc.exchange_context(ksq=3, version=2),
                  crqc.exchange_context(outstation="outstation-2", ksq=3)):
        uk = crqc.decapsulate(rsa.n, rsa.d, transcript.encapsulation, other)
        assert uk != truth.update_key
        with pytest.raises(InvalidUnwrap):
            aes_key_unwrap(uk, transcript.wrapped_session_key)

    # Tampering is rejected: encapsulation bit flip, wrapped-key bit flip, command edit.
    bad_enc = bytes([transcript.encapsulation[0] ^ 0x01]) + transcript.encapsulation[1:]
    if crqc.os2ip(bad_enc) < rsa.n:
        uk = crqc.decapsulate(rsa.n, rsa.d, bad_enc, ctx)
        with pytest.raises(InvalidUnwrap):
            aes_key_unwrap(uk, transcript.wrapped_session_key)
    bad_wrap = transcript.wrapped_session_key[:-1] + bytes([transcript.wrapped_session_key[-1] ^ 1])
    with pytest.raises(InvalidUnwrap):
        aes_key_unwrap(truth.update_key, bad_wrap)
    assert not crqc.outstation_accepts(truth.session_key, b"OPEN breaker 8", forged.mac)

    # Fixtures reproduce exactly; the demonstration ignores the simulation seed.
    assert crqc.run_break(rng=crqc.fixture_rng(7))["wire"] == crqc.run_break(rng=crqc.fixture_rng(7))["wire"]
    state = random.getstate()
    try:
        random.seed(7)
        a = crqc.run_break()
        random.seed(7)
        b = crqc.run_break()
    finally:
        random.setstate(state)
    assert a["n"] != b["n"] and a["wire"] != b["wire"]
    assert all(a[k] for k in ("d_recovered_correct", "update_key_recovered",
                              "session_key_recovered", "forged_command_accepted"))


# --------------------------------------------------------------------------- P1.3
def test_cost_inventory_and_units():
    """P1.3: costs are the evaluated deployment's configured links and the implemented
    QDS units (48 B material; 384 bits from each of two pools)."""
    import random

    from quam.api import Scenario
    from quam.net import qtopology as qt
    from quam.paper import four_arm as fa
    from quam.proto.quantum import qds
    from quam.quantum.primitives import qds_math as qm

    costs = fa.cost_table()
    assert {a: costs[a]["qkd_links"] for a in fa.CRYPTO_ARMS} == {
        "classical": 0, "pqc": 0, "quantum": 3, "augmented": 3, "field": 11}
    for a in ("classical", "pqc"):                   # A/B draw no command QKD key
        assert costs[a]["qkd_bits_per_cmd"] == costs[a]["qds_sig_material_B"] == 0
    q = costs["quantum"]
    assert (q["qds_sig_material_B"], q["qkd_bits_per_pool_per_cmd"], q["qkd_pools_per_cmd"],
            q["qkd_bits_per_cmd"]) == (48, 384, 2, 768)
    assert q["qds_bundle_json_B"] > q["qds_sig_material_B"]      # serialization measured apart

    # Explicit utility configurations: C carries every flow (10 links), D the DERMS star
    # (4), E the star plus one link per relay (12).
    base = (Scenario(name="t", horizon_s=60.0, n_microgrids=4, coordination="consensus")
            .with_params(command_authority="utility"))
    star = qt.architecture(4, "utility")["comms_links"]
    mesh = star + [qt.link_key(f"mg{i}", f"mg{j}") for i in range(4) for j in range(i + 1, 4)]
    relays = qt.field_links(fa._relays(4))
    got = (fa.arm_qkd_links(fa.ARMS["quantum"](base.with_params(qkd_links=mesh))),
           fa.arm_qkd_links(fa.ARMS["augmented"](base.with_params(qkd_links=star))),
           fa.arm_qkd_links(fa.ARMS["augmented"](base.with_params(qkd_links=star + relays))))
    assert [len(x) for x in got] == [10, 4, 12]

    # Only ARMED quantum defenses are charged, by each provider's own activation predicate.
    for off in ({"qma": {}}, {"qma": {"enabled": False}}, {"byzantine_agreement": {}},
                {"byzantine_agreement": {"enabled": False}},
                {"sis": {"enabled_provider": False, "qma_auth": True}},
                {"sis": {"qma_auth": False}}, {"command_signing": "none"}):
        assert not qt.uses_quantum_keys(off), off
        assert fa.arm_qkd_links(base.with_params(**off)) == [], off
    for on in ({"qma": {"enabled": True}}, {"byzantine_agreement": {"enabled": True, "f": 1}},
               {"sis": {"qma_auth": True}}, {"command_signing": "qds"}):
        assert qt.uses_quantum_keys(on), on

    # An outage (key rate driven to zero) leaves the configured count unchanged.
    down = fa.ARMS["quantum"](base.with_params(qkd_links=mesh)).with_attack(
        "quantum_channel_attack", attack="pns", pns_key_fraction=0.0, start_s=0.0, end_s=60.0)
    assert len(fa.arm_qkd_links(down)) == 10
    assert float(down.run(validate=False)["mean_key_rate_bps"]) == 0.0

    # Per scenario: TRITON's base has three microgrids.
    inv = fa.cost_inventory()
    assert inv["triton"] == {"n_microgrids": 3, "classical": 0, "pqc": 0,
                             "quantum": 2, "augmented": 2, "field": 8}
    assert inv["spoof"]["field"] == 11

    # Pool accounting on a REAL signature: 384 bits from each selected pool, nothing from
    # unrelated pools, nothing at all when one pool cannot cover the reservation.
    v = qds.QDSVerifier(n_microgrids=4)
    v.setup_keys(random.Random(1))
    for lk in ("mg0-mg1", "mg1-mg2", "mg2-mg3"):
        v.pools.refill_from_rate(lk, 1000.0, 1.0)
    b = v.sign("mg1", "mg2", b"cmd-1")
    assert b is not None and b["charlie"] == "mg0"
    lvl = {lk: v.pools.level_bits(lk) for lk in ("mg0-mg1", "mg1-mg2", "mg2-mg3")}
    assert lvl == {"mg0-mg1": 616.0, "mg1-mg2": 616.0, "mg2-mg3": 1000.0}
    assert qds.bundle_material_bytes(b) == qm.qds_signature_material_bytes() == 48
    assert qm.qds_aggregate_key_bits() == 768
    v.pools.consume("mg0-mg1", 616 - 383)            # Charlie's pool now short by one bit
    assert v.sign("mg1", "mg2", b"cmd-2") is None
    assert v.pools.level_bits("mg1-mg2") == 616.0 and v.pools.level_bits("mg0-mg1") == 383.0


# --------------------------------------------------------------------------- P1.4
def test_utility_flow_coverage():
    """P1.4: pure quantum C under utility authority carries 16 flows over 10 links; D and
    common-authority C need 4; E needs 12; N=3 gives 6/3/9 on the six-relay topology."""
    from quam.api import Scenario
    from quam.net import qtopology as qt
    from quam.paper import authority as au

    fc = au.flow_contract(4)
    assert au.flow_contract_failures(fc) == []
    assert fc["links"] == {"C": 10, "D": 4, "C_common_authority": 4, "E": 12}
    assert fc["flows"] == {"C": 16, "D": 4} and len(fc["live_C"]) == 16
    assert all(r == {"emitted": 5, "signed": 5, "admitted": 5, "blocked": 0}
               for r in list(fc["live_C"].values()) + list(fc["live_D"].values())
               + list(fc["live_Ccommon"].values()))
    # A credentialed peer: signs on the mesh, admitted by pure C, refused by authority.
    assert fc["peer"]["C_mesh"]["admitted"] == 5
    assert fc["peer"]["Ccommon_mesh"] == {"emitted": 5, "signed": 5, "admitted": 0, "blocked": 5}
    assert fc["peer"]["D_mesh"] == {"emitted": 5, "signed": 5, "admitted": 0, "blocked": 5}
    # Negative controls fail live exactly where the rule says.
    assert fc["negative"]["no_direct_link"]["blocked"] == 5
    assert fc["negative"]["no_charlie"]["blocked"] == 5

    fc3 = au.flow_contract(3, live=False)
    assert fc3["n_relays"] == 6 and au.flow_contract_failures(fc3) == []
    assert (fc3["links"]["C"], fc3["links"]["D"], fc3["links"]["E"]) == (6, 3, 9)
    assert qt.command_flows(3, "cluster") == [("mg0", "mg1"), ("mg0", "mg2")]

    # Omitted and explicit cluster settings agree on the full serialized result.
    def run(**p):
        s = (Scenario(name="t", horizon_s=60.0, n_microgrids=4, coordination="consensus")
             .with_params(quantum_base_qber=0.01, **p).with_defense("sl4").with_defense("qds")
             .with_params(legit_traffic=dict(signer="mg0", dst="mg1", start_s=10.0,
                                             period_s=10.0, end_s=50.0))
             .with_attack("spoof", victim="mg1", key_compromise="classical",
                          forced_shed_frac=0.3, start_s=30.0, end_s=40.0))
        return s.run(validate=False).to_json()
    assert run() == run(command_authority="cluster")
