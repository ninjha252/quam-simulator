"""Behavioral checks for defenses."""
from quam.defenses.gates import IntrusionDetector, SignatureTracker
from quam.comms.messages import Message, MsgType, ControlAction, ActionType
EDGE = ('mg0', 'mg1')

def replay_pair():
    return (Message(1, 0, 'mg0', 'mg1', MsgType.PRIORITY_ACTION, 1, 100, 10),
            ControlAction(ActionType.ISLAND_NOW))


def test_ids_minimum_samples():
    d = IntrusionDetector()
    assert d.record_qber(0, EDGE, .5) is None
    assert d.record_qber(1, EDGE, .5) is None


def test_ids_high_qber():
    d = IntrusionDetector(min_samples=1)
    assert d.record_qber(0, EDGE, .5)['avg_qber'] == .5


def test_ids_low_qber():
    assert IntrusionDetector(min_samples=1).record_qber(0, EDGE, .001) is None


def test_ids_window_expires():
    d = IntrusionDetector()
    d.record_qber(0, EDGE, .5)
    d.record_qber(1, EDGE, .5)
    assert d.record_qber(100, EDGE, .5) is None


def test_ids_edges_independent():
    d = IntrusionDetector(min_samples=2)
    d.record_qber(0, EDGE, .5)
    assert d.record_qber(0, ('mg1', 'mg2'), .5) is None


def test_replay_rejected():
    d = SignatureTracker(max_repetitions=1)
    m, a = replay_pair()
    assert not d.is_repeated(0, m, a)
    assert d.is_repeated(1, m, a)


def test_replay_cooldown():
    d = SignatureTracker(max_repetitions=1, cooldown_s=10)
    m, a = replay_pair()
    d.is_repeated(0, m, a)
    assert not d.is_repeated(11, m, a)


def test_alert_expiry():
    d = IntrusionDetector(min_samples=1)
    d.record_qber(0, EDGE, .5)
    assert d.has_recent_alert(59) and not d.has_recent_alert(60)


