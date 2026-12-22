"""Behavioral checks for crypto."""
import random
import pytest
from quam.crypto import pqc_math as pm
from quam.crypto.pqc import PQCAuthorizer, chain_links


def test_kem_shared_secret():
    assert pm.shared_secret_bits() == 256


def test_kem_wire_cost():
    assert pm.kem_handshake_wire_bytes() == 2272


def test_kem_ciphertext_size():
    assert pm.kem_harvestable_ciphertext_bytes() == 1088


def test_kem_latency_positive():
    assert pm.kem_handshake_latency_s() > 0


def test_invalid_scheme_rejected():
    with pytest.raises(ValueError):
        pm.kex_family('typo')


def test_hndl_classical_break():
    assert pm.crqc_recoverable_bits('X25519', 512) == 512


def test_hndl_pqc_resists_crqc():
    assert pm.crqc_recoverable_bits('ML-KEM-768', 512) == 0


def test_hndl_qkd_resists_crqc():
    assert pm.crqc_recoverable_bits('qkd', 512) == 0


def test_otp_recovery():
    payload, key = b'command', b'key material'
    assert pm.otp_decrypt(pm.otp_encrypt(payload, key), key) == payload


def test_ledger_counts_handshakes():
    p = PQCAuthorizer()
    p.establish('a-b')
    p.establish('a-b')
    assert p.ledger_snapshot()['total_established_secret_bits'] == 512


def test_handshake_period():
    p = PQCAuthorizer(handshake_period_s=10)
    assert p.maybe_establish('a-b', 0)
    assert not p.maybe_establish('a-b', 9)
    assert p.maybe_establish('a-b', 10)


def test_unsigned_rejected():
    assert not PQCAuthorizer().verify_command({}, b'command')


def test_modeled_signature_tamper():
    p = PQCAuthorizer()
    p.setup_keys(random.Random(4))
    sig = p.sign_command(b'open')
    assert p.verify_command(sig, b'open')
    assert not p.verify_command(sig, b'close')


def test_chain_links():
    assert chain_links(3) == ['mg0-mg1', 'mg1-mg2']


