"""Behavioral checks for registry."""
from types import SimpleNamespace
import importlib.metadata
import pytest
from quam import registry as r
from quam.catalog import ComponentSpec

@pytest.fixture(autouse=True)
def isolated_registry(monkeypatch):
    for attr in ('_ATTACKS', '_DEFENSES', '_PROVIDERS'):
        monkeypatch.setattr(r, attr, {})
    monkeypatch.setattr(r, '_PLUGINS_LOADED', False)

def spec(name='sample', kind='attack'):
    return ComponentSpec(name, kind, 'test component', params_key='sample')


def test_register_attack_lookup():
    s = spec()
    r.register_attack(s)
    assert r.get_attack('sample') is s


def test_register_defense_lookup():
    s = spec(kind='defense')
    r.register_defense(s)
    assert r.get_defense('sample') is s


def test_duplicate_rejected():
    r.register_attack(spec())
    with pytest.raises(ValueError, match='already registered'):
        r.register_attack(spec())


def test_override_explicit():
    r.register_attack(spec())
    s = spec()
    r.register_attack(s, override=True)
    assert r.get_attack('sample') is s


def test_builtin_override_guard():
    name = next(iter(r.attacks()))
    with pytest.raises(ValueError, match='built-in'):
        r.register_attack(spec(name))


def test_kind_mismatch():
    with pytest.raises(ValueError, match='expected'):
        r.register_attack(spec(kind='defense'))


def test_provider_default_position():
    assert r.register_provider('sample', object).before == 'power'


def test_provider_invalid_factory():
    with pytest.raises(TypeError, match='Provider'):
        r.register_provider('sample', object).build()


def test_provider_anchor_exclusive():
    with pytest.raises(ValueError):
        r.register_provider('sample', object, after='comms', before='power')


def test_registry_snapshot_copy():
    r.register_attack(spec())
    a = r.attacks()
    a.pop('sample')
    assert r.get_attack('sample').name == 'sample'


def test_plugin_load_once(monkeypatch):
    calls = []
    ep = SimpleNamespace(name='example', load=lambda: lambda: calls.append(1))
    monkeypatch.setattr(importlib.metadata, 'entry_points', lambda **kw: [ep])
    assert r.load_plugins() == ('example',)
    assert r.load_plugins() == ()
    assert calls == [1]


def test_plugin_failure_does_not_block_next(monkeypatch):
    def broken():
        raise ValueError('broken plugin')
    calls = []
    entries = [SimpleNamespace(name='broken', load=lambda: broken),
               SimpleNamespace(name='good', load=lambda: lambda: calls.append(1))]
    monkeypatch.setattr(importlib.metadata, 'entry_points', lambda **kw: entries)
    with pytest.warns(RuntimeWarning, match='broken plugin'):
        assert r.load_plugins() == ('good',)
    assert calls == [1]
