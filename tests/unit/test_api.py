"""Focused behavioral checks for api."""
import json
import pytest
from quam.api import Scenario, Result, ValidationError


def test_builder_immutable():
    s = Scenario(seed=1)
    assert s.with_(seed=2).fields['seed'] == 2
    assert s.fields['seed'] == 1


def test_unknown_constructor_field():
    with pytest.raises(TypeError, match='unexpected'):
        Scenario(misspelled=1)


def test_unknown_builder_field():
    with pytest.raises(TypeError, match='unknown'):
        Scenario().with_(misspelled=1)


def test_none_ignored():
    assert Scenario(seed=1).with_(seed=None).fields['seed'] == 1


def test_power_builder():
    s = Scenario().with_power('analytic', n_microgrids=2, base_load_kw=90)
    assert s.params == {'power_backend': 'analytic', 'base_load_kw': 90}
    assert s.fields['n_microgrids'] == 2


def test_comms_builder():
    assert Scenario().with_comms('ns3').params['comms_backend'] == 'ns3'


def test_quantum_builder():
    s = Scenario().with_quantum('analytic', protocol='b92', distance_km=25)
    assert s.params == {'quantum_backend': 'analytic', 'qkd_protocol': 'b92', 'quantum_link_distance_km': 25}


def test_dynamics_builder():
    assert Scenario().with_dynamics().params == {'dynamics': {'enabled': True}}


def test_params_precedence():
    assert Scenario().with_params({'x': 1}, x=2).params['x'] == 2


def test_params_preserved():
    assert Scenario().with_params(x=1).with_(seed=2).params == {'x': 1}


def test_unknown_attack():
    with pytest.raises(KeyError):
        Scenario().with_attack('nonexistent')


def test_unknown_defense():
    with pytest.raises(KeyError):
        Scenario().with_defense('nonexistent')


def test_provider_anchors_exclusive():
    with pytest.raises(TypeError):
        Scenario().with_provider(object(), after='power', before='comms')


def test_provider_default_anchor():
    s = Scenario().with_provider(object())
    assert s.extensions[0][1:] == ('power', 'before')


def test_round_trip():
    d = {'seed': 1, 'params': {'x': 2}}
    assert Scenario.from_dict(d).to_dict() == d


def test_unknown_folded():
    assert Scenario.from_dict({'x': 2}).params == {'x': 2}


def test_baseline_validation():
    assert Scenario().validate() == []


def test_check_returns_self():
    s = Scenario()
    assert s.check() is s


def test_describe_selected_backend():
    assert 'power=analytic' in Scenario().with_power('analytic').describe()


def test_result_json():
    assert json.loads(Result({'eens_kwh': 2}).to_json()) == {'eens_kwh': 2}


def test_result_scalars_exclude_bool():
    assert Result({'a': 2, 'b': True, 'c': '3'}).scalars() == {'a': 2.0}


def test_result_stats():
    r = Result({'qma_stats': {'ok': 2}})
    assert r.stats('qma') == r.stats('qma_stats') == {'ok': 2}


def test_result_stats_copy():
    r = Result({'qma_stats': {'ok': 2}})
    r.stats('qma')['ok'] = 3
    assert r.stats('qma')['ok'] == 2


def test_result_missing_stats():
    assert Result({}).stats('missing') == {}


def test_result_nan_optional():
    assert Result({'defense_kpis': {'false_allow_rate': float('nan')}}).false_allow_rate is None




def test_rocof_reads_the_max_rocof_key():
    r = Result({'freq_stats': {'freq_max_rocof_hz_s': 0.12, 'freq_rocof_05s_hz_s': 0.0}})
    assert r.rocof_hz_s == 0.12
    assert Result({}).rocof_hz_s is None


def test_rocof_from_a_dynamics_run():
    assert Scenario(seed=7, horizon_s=10).with_dynamics().run().rocof_hz_s is not None


def test_to_dict_maps_nan_to_none_at_any_depth():
    nan = float('nan')
    d = Result({'a': nan, 'k': {'x': nan, 'y': [1.0, nan]}, 'z': 1.5}).to_dict()
    assert d == {'a': None, 'k': {'x': None, 'y': [1.0, None]}, 'z': 1.5}
    json.dumps(d, allow_nan=False)


def test_seeded_runs_have_equal_to_dict():
    run = lambda: Scenario(seed=7, horizon_s=5).run().to_dict()
    assert run() == run()


def test_stats_falls_back_to_threat_stats():
    r = Result({'threat_stats': {'industroyer2': {'n': 3}}, 'qma_stats': {'ok': 1}})
    assert r.stats('industroyer2') == {'n': 3}
    assert r.stats('industroyer2_stats') == {'n': 3}
    assert r.stats('qma') == {'ok': 1}
    assert r.stats('absent') == {}


def test_with_provider_accepts_provider_name_as_anchor():
    from quam.scenarios.runner import build_providers, _splice_extensions
    chain = build_providers()
    probe = type('P', (), {'name': 'probe'})()
    by_name = _splice_extensions(chain, [(probe, 'defense', 'after')])
    by_slot = _splice_extensions(chain, [(probe, 'policy_defense', 'after')])
    assert by_name == by_slot
    assert by_name.index(probe) == [p.name for p in chain].index('defense') + 1
    with pytest.raises(KeyError):
        _splice_extensions(chain, [(probe, 'nope', 'after')])
