"""Behavioral checks for proto."""
import random
import pytest
from quam.proto.quantum.qss import QSSAuthorizer
from quam.proto.quantum.qcka import QCKAConferenceKey
from quam.proto.quantum.qba import QBAAuthorizer
from quam.proto.quantum.qds import QDSVerifier
from quam.proto.quantum.qma import QMAAuthorizer
from quam.proto.quantum.qsdc_kak import QSDCKakProtocol
from quam.proto.quantum.qrng_challenge import LinkKeyPoolQRNG
from quam.quantum.analytic import QKDKeyPool
from quam.core.interfaces import SimClock, WorldState
from quam.comms.messages import Message, MsgType


def test_qss_two_of_three():
    a = QSSAuthorizer(['mg0','mg1','mg2'], 2, 3)
    a.setup_keys(random.Random(1))
    s = a.genuine_shares_for('request')
    assert a.verify_cosigned('request', dict(list(s.items())[:2]))
    assert not a.verify_cosigned('request', dict(list(s.items())[:1]))


def test_qss_request_binding():
    a = QSSAuthorizer(['mg0','mg1','mg2'], 2, 3)
    a.setup_keys(random.Random(1))
    assert not a.verify_cosigned('second', a.genuine_shares_for('first'))


def test_qcka_no_free_keys():
    p = QCKAConferenceKey('conference')
    p.refill_from_ghz_stats(None)
    assert p.level_bits == 0 and not p.consume(1)


def test_qcka_completions_not_double_counted():
    p = QCKAConferenceKey('conference')
    s = {'ghz_completions_total': 100, 'ghz_qz': 0, 'ghz_qx': 0}
    p.refill_from_ghz_stats(s)
    level = p.level_bits
    p.refill_from_ghz_stats(s)
    assert level > 99 and p.level_bits == level


def test_qba_fault_bound():
    assert QBAAuthorizer(3, f=1).fault_tolerance_ok
    assert not QBAAuthorizer(2, f=1).fault_tolerance_ok


def test_qds_starved_signing():
    a = QDSVerifier(n_microgrids=3)
    a.setup_keys(random.Random(1))
    assert a.sign('mg1', 'mg2', b'command') is None


def test_qma_unprovisioned():
    pytest.importorskip('numpy')
    assert QMAAuthorizer().tag([1., 2.]) is None


def test_qrng_pool_debit():
    p = QKDKeyPool(128, 0, init_fill_ratio=1)
    q = LinkKeyPoolQRNG(p)
    assert q.consume(32) and p.level_bits == 96
    assert not q.consume(97)


def test_qsdc_wrong_message_type():
    p = QSDCKakProtocol(rng=random.Random(1))
    w = WorldState(SimClock())
    m = Message(1, 0, 'mg0', 'mg1', MsgType.TELEMETRY, 1, 100, 10)
    ok, used, metrics = p.transmit_priority_action(m, 'mg0-mg1', 0, w)
    assert not ok and used == 'error'


def small_estimator():
    pytest.importorskip('numpy')
    from quam.power.estimator import WLSStateEstimator
    return WLSStateEstimator(['a', 'b', 'c'], [('a', 'b'), ('b', 'c')])


def test_qstt_detects_signed_offsets():
    from quam.proto.quantum.qstt import QSTTDetector
    d = QSTTDetector(small_estimator(), 1)
    assert not d.detect(0)['spoof_detected']
    assert d.detect(1e-6)['spoof_detected']
    assert d.detect(-1e-6)['spoof_detected']


def test_qcsn_covered_bias_removed():
    np = pytest.importorskip('numpy')
    from quam.proto.quantum.qcsn import QCSNCoverageBank
    from quam.quantum.primitives.qcsn_math import aggregate_bias, dphi_from_dt
    est = small_estimator()
    bias = aggregate_bias(est, {1: dphi_from_dt(1e-6)})
    result = QCSNCoverageBank(est, [1]).correct(bias, {'bus1': 1e-6})
    assert result['n_corrected'] == 1
    assert np.allclose(result['corrected'], 0, atol=1e-12)


def test_conference_multicast_starvation():
    from quam.proto.quantum.qcka_multicast import ConferenceMulticastAuthorizer
    a = ConferenceMulticastAuthorizer()
    a.setup_keys(random.Random(1))
    assert a.tag_command({'action': 'open'}) is None


def test_qma_valid_and_tampered_measurement():
    np = pytest.importorskip('numpy')
    a = QMAAuthorizer(reservoir_msgs=4)
    a.setup_keys(random.Random(1))
    a.refill({'mg0-mg1': 2048}, 1)
    payload = a.tag([1., 2.])
    assert np.array_equal(a.authenticate(payload), [1., 2.])
    altered = dict(payload, a=[1., 3.])
    assert a.authenticate(altered) is None


def test_qma_malformed_otp_id_rejected():
    pytest.importorskip('numpy')
    a = QMAAuthorizer(reservoir_msgs=4)
    a.setup_keys(random.Random(1))
    a.refill({'mg0-mg1': 2048}, 1)
    payload = a.tag([1., 2.])
    assert payload is not None
    before = a.stats['auth_failed_malformed']
    assert a.authenticate(dict(payload, otp_id='invalid')) is None
    assert a.stats['auth_failed_malformed'] == before + 1


def test_multicast_encrypt_authenticate_decrypt():
    from quam.proto.quantum.qcka_multicast import ConferenceMulticastAuthorizer
    a = ConferenceMulticastAuthorizer(reservoir_commands=4)
    a.setup_keys(random.Random(1))
    a.refill(None, analytic_rate_bits=10000)
    command = {'action': 'open', 'target': 'mg1'}
    bundle = a.tag_command(command)
    assert bundle is not None
    assert a.verify_command(command, bundle['qcka_tag'], bundle['otp_id'])
    assert not a.verify_command(dict(command, action='close'), bundle['qcka_tag'], bundle['otp_id'])
    assert a.decrypt_command(bundle['ciphertext'], bundle['otp_id']) == command
