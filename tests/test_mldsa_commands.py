"""Live command-signature behavior and the explicitly named legacy modes."""
from __future__ import annotations

import copy
import builtins
import sys
from types import SimpleNamespace

import pytest

from quam.comms.messages import ActionType, ControlAction, Message, MsgType
from quam.crypto import mldsa
from quam.defenses.gates import GateConfig, PolicyGate


ACTION = ControlAction(ActionType.SHED_LOAD_EMERGENCY, target_shed_frac=0.2)


def command(src: str = "mg1", dst: str = "mg2") -> Message:
    return Message(msg_id=1, created_ms=5_000, src=src, dst=dst,
                   msg_type=MsgType.PRIORITY_ACTION, priority=2,
                   deadline_ms=200, size_bytes=64, requires_auth=True,
                   delivered_ms=5_000,
                   payload={"action": "shed_load_emergency", "forced_shed_frac": 0.2,
                            "harm_duration_s": 30})


def pair(seed: int = 2027):
    selected = mldsa.backend()
    pk, sk = mldsa.issuer_keys(seed, "mg1", selected)
    return mldsa.CommandSigner("mg1", sk, selected), mldsa.CommandVerifier({"mg1": pk}, selected)


def verdict(gate: PolicyGate, msg: Message, now_s: int = 5) -> str:
    return gate.decide(now_s=now_s, msg=msg, action=ACTION,
                       staleness_ms=120_000)[0].reason


def test_valid_signed_command_and_tampering() -> None:
    pytest.importorskip("dilithium_py")
    signer, verifier = pair()
    gate = PolicyGate(GateConfig(require_pqc_signature=True), pqc_verifier=verifier)
    msg = command()
    assert signer.sign(msg) == 3309
    assert verdict(gate, msg) == "policy_allow"
    for edit in ({"forced_shed_frac": 0.3}, {"dst": "mg3"}, {"pqc_issuer": "mg0"}):
        modified = copy.deepcopy(msg)
        if "dst" in edit:
            modified.dst = edit["dst"]
        else:
            modified.payload.update(edit)
        assert verdict(gate, modified) in ("pqc_signature_invalid", "pqc_issuer_unknown")
    assert verifier.verified_ok == 1


def test_unkeyed_forgery_stolen_key_replay_and_unknown_issuer() -> None:
    signer, verifier = pair()
    gate = PolicyGate(GateConfig(require_pqc_signature=True), pqc_verifier=verifier)
    forger = command()
    forger.is_attack = True
    assert verdict(gate, forger) == "pqc_signature_invalid"
    forged_bytes = command()
    forged_bytes.payload.update(pqc_issuer="mg1", pqc_nonce=1,
                                pqc_signature="00" * 3309)
    assert verdict(gate, forged_bytes) == "pqc_signature_invalid"
    stolen = command()
    stolen.is_attack = True
    signer.sign(stolen)
    assert verdict(gate, stolen) == "policy_allow"
    assert verdict(gate, copy.deepcopy(stolen)) == "pqc_replay"
    unknown = command(src="mg7")
    unknown.payload["pqc_issuer"] = "mg7"
    unknown.payload["pqc_nonce"] = 1
    unknown.payload["pqc_signature"] = "00" * 3309
    assert verdict(gate, unknown) == "pqc_issuer_unknown"
    assert verifier.replay_blocked == 1


def test_distinct_messages_with_the_same_nonce_and_send_time() -> None:
    first_signer, verifier = pair()
    second_signer, _ = pair()
    gate = PolicyGate(GateConfig(require_pqc_signature=True), pqc_verifier=verifier)
    first = command()
    second = command(dst="mg0")
    first_signer.sign(first)
    second_signer.sign(second)
    assert first.payload["pqc_nonce"] == second.payload["pqc_nonce"] == 1
    assert verdict(gate, first) == "policy_allow"
    assert verdict(gate, second) == "policy_allow"
    assert verdict(gate, copy.deepcopy(first), now_s=66) == "pqc_replay"


def test_qds_outage_fallback_uses_signature_verification() -> None:
    signer, verifier = pair()
    cfg = GateConfig(require_qds_signature=True, qkd_failure_policy="fallback_pqc")
    qds = type("BadQDS", (), {"verify": lambda self, msg, doc: False})()
    gate = PolicyGate(cfg, qds_verifier=qds, pqc_verifier=verifier)
    gate.set_qkd_outage({"mg2"})
    msg = command()
    assert verdict(gate, msg) == "pqc_signature_invalid"
    signer.sign(msg)
    assert verdict(gate, msg) == "policy_allow"


def test_marker_mode_and_missing_library_fallback(monkeypatch) -> None:
    marker = PolicyGate(GateConfig(require_pqc_signature=True, pqc_signature_mode="marker"))
    msg = command()
    assert verdict(marker, msg) == "pqc_signature_invalid"
    msg.payload["pqc_signature"] = "quam_pqc_v1"
    assert verdict(marker, msg) == "policy_allow"

    actual_import = builtins.__import__

    def no_dilithium(name, *args, **kwargs):
        if name.startswith("dilithium_py"):
            raise ImportError("simulated missing optional library")
        return actual_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_dilithium)
    assert mldsa.backend() == "keyed_standin"
    pk, sk = mldsa.issuer_keys(2027, "mg1")
    signed = command()
    assert mldsa.CommandSigner("mg1", sk, "keyed_standin").sign(signed) == 32
    standin = mldsa.CommandVerifier({"mg1": pk}, "keyed_standin")
    assert standin.backend == "keyed_standin"
    assert standin.check(signed, 5_000) is None
    from quam.api import Scenario
    scenario = (Scenario(name="standin", horizon_s=6.0, n_microgrids=3, seed=2027)
                .with_params(pqc_command_signing=True,
                             legit_traffic={"signer": "mg1", "dst": "mg2",
                                            "start_s": 2.0, "end_s": 3.0}))
    result = scenario.run(validate=False)
    assert result["defense_kpis"]["pqc_sig_backend"] == "keyed_standin"
    assert result["defense_kpis"]["pqc_sig_signed"] == 1


def test_stolen_key_attack_passes_public_scenario_gate() -> None:
    pytest.importorskip("dilithium_py")
    from quam.api import Scenario

    def run(compromise: str):
        scenario = (Scenario(name="stolen_key", horizon_s=12.0, n_microgrids=3,
                             coordination="consensus", seed=2027)
                    .with_params(pqc_command_signing=True)
                    .with_attack("spoof", controller="mg1", victim="mg2", start_s=2,
                                 end_s=10, key_compromise=compromise)
                    .with_defense("none"))
        return scenario.run(validate=False)["defense_kpis"]

    forger = run("none")
    stolen = run("all_long_term")
    assert forger["attack_blocked_count"] == 1
    assert forger["pqc_sig_verify_fail"] == 1
    assert stolen["attack_allowed_count"] == 1
    assert stolen["pqc_sig_signed"] == stolen["pqc_sig_verified_ok"] == 1
    assert stolen["pqc_sig_bytes_total"] == 3309

    campaign = (Scenario(name="campaign_key", horizon_s=12.0, n_microgrids=3,
                         coordination="consensus", seed=2027)
                .with_params(pqc_command_signing=True)
                .with_attack("insider", controller="mg1", victim="mg2", mode="campaign",
                             rate_per_s=0.5, start_s=2, end_s=10)
                .with_defense("none"))
    campaign_kpis = campaign.run(validate=False)["defense_kpis"]
    assert campaign_kpis["attack_allowed_count"] == 4
    assert campaign_kpis["pqc_sig_signed"] == campaign_kpis["pqc_sig_verified_ok"] == 4


def test_seeded_keys_and_signatures_are_reproducible() -> None:
    assert mldsa.issuer_keys(2027, "mg1") == mldsa.issuer_keys(2027, "mg1")
    assert mldsa.issuer_keys(2027, "mg1") != mldsa.issuer_keys(2028, "mg1")
    first, _ = pair(2027)
    second, _ = pair(2027)
    left, right = command(), command()
    first.sign(left)
    second.sign(right)
    assert left.payload == right.payload


def test_same_seed_produces_identical_result_json() -> None:
    pytest.importorskip("dilithium_py")
    from quam.api import Scenario

    scenario = (Scenario(name="mldsa_seed", horizon_s=12.0, n_microgrids=3,
                         coordination="consensus", seed=2027)
                .with_params(pqc_command_signing=True,
                             legit_traffic={"signer": "mg1", "dst": "mg2",
                                            "start_s": 2.0, "period_s": 4.0,
                                            "end_s": 10.0}))
    first = scenario.run(validate=False)
    second = scenario.run(validate=False)
    assert first.to_json() == second.to_json()
    assert first["defense_kpis"]["pqc_sig_backend"] == "ml_dsa_65"
    assert first["defense_kpis"]["pqc_sig_signed"] == 3
