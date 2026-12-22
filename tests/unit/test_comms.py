"""Behavioral checks for comms."""
import pytest
from quam.comms.messages import Message, MsgType, DeliveryStatus, should_ignore_as_stale
from quam.comms.qos import QosParams, link_capacity_bytes, serialization_hop_ms, queue_delay_ms, congestion_drop_p, path_link_keys
from quam.comms.wire import modbus

def message():
    return Message(1, 100, 'mg0', 'mg1', MsgType.TELEMETRY, 1, 20, 100)


def test_delivery_deadline_inclusive():
    m = message()
    m.mark_delivered(120)
    assert m.status == DeliveryStatus.DELIVERED_ON_TIME


def test_late_delivery():
    m = message()
    m.mark_delivered(121)
    assert m.status == DeliveryStatus.DELIVERED_LATE


def test_delivery_latency():
    m = message()
    m.mark_delivered(110)
    assert m.total_latency_ms == 10


def test_drop_clears_timing():
    m = message()
    m.mark_delivered(110)
    m.mark_dropped(DeliveryStatus.DROPPED_LOSS, 'loss')
    assert m.delivered_ms is None and m.total_latency_ms is None and m.drop_reason == 'loss'


def test_capacity_units():
    assert link_capacity_bytes(8000, 2) == 2000


def test_serialization_units():
    assert serialization_hop_ms(1000, 8000) == 1000


def test_queue_disabled():
    assert queue_delay_ms(10, .9, QosParams()) == 0


def test_queue_formula():
    assert queue_delay_ms(2, .5, QosParams(congestion_enabled=True)) == 2


def test_queue_monotonic():
    p = QosParams(congestion_enabled=True)
    assert queue_delay_ms(1, .8, p) > queue_delay_ms(1, .2, p)


def test_drop_disabled():
    assert congestion_drop_p(10, QosParams()) == 0


def test_drop_probability_bounds():
    p = QosParams(congestion_enabled=True)
    for rho in (0, .1, 1, 2, 100):
        assert 0 <= congestion_drop_p(rho, p) <= 1


def test_modbus_roundtrip():
    f = modbus.decode(modbus.encode_write_single_register(12, 123))
    assert f.function == 6


def test_modbus_truncation():
    with pytest.raises(ValueError):
        modbus.decode(b'abc')


