"""Behavioral checks for threats."""
from types import SimpleNamespace
from quam.threats.foothold import entry_node, place
from quam.api import Scenario


def test_absent_foothold():
    assert entry_node({}) is None


def test_empty_foothold():
    assert entry_node({'attack_entry_node': ''}) is None


def test_physical_ingress():
    m = SimpleNamespace(src='mg0', injection_node=None)
    place(m, {'attack_entry_node': 'hmi.ops'})
    assert m.injection_node == 'hmi.ops' and m.src == 'mg0'


def test_no_ingress_noop():
    m = SimpleNamespace(injection_node='existing')
    assert place(m, {}) is m and m.injection_node == 'existing'


def test_attack_builder_arms():
    s = Scenario().with_attack('insider')
    assert 'insider' in s.armed()


def test_attack_builder_preserves_source():
    s = Scenario()
    s.with_attack('insider')
    assert s.armed() == {}


