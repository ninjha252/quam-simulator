"""Short end-to-end scenarios, serialization, and seeded comparisons."""
import json
import pytest
import quam
from quam.api import Scenario

BASE = dict(name='small', horizon_s=4, n_microgrids=3, seed=7,
            params={'power_backend': 'analytic', 'quantum_backend': 'analytic'})


def test_run_serves_energy():
    result = quam.run(BASE)
    assert result['n_ticks'] == 4 and result.served_kwh > 0


def test_same_seed_identical_json():
    for seed in range(3):
        d = dict(BASE, seed=seed)
        assert quam.run(d).to_json() == quam.run(d).to_json()


def test_different_seed_changes_physics():
    a, b = quam.run(dict(BASE, seed=1)), quam.run(dict(BASE, seed=2))
    assert a.to_json() != b.to_json()
    assert a['mean_key_rate_bps'] != b['mean_key_rate_bps']


def test_config_dict_roundtrip():
    s = Scenario.from_dict(BASE)
    assert s.to_dict() == BASE
    assert s.run().to_json() == quam.run(BASE).to_json()


def test_yaml_roundtrip(tmp_path):
    pytest.importorskip('yaml')
    path = tmp_path / 'scenario.yaml'
    s = Scenario.from_dict(BASE)
    s.to_yaml(str(path))
    restored = Scenario.from_yaml(str(path))
    assert restored.to_dict() == BASE
    assert restored.run().to_json() == s.run().to_json()


def test_result_export(tmp_path):
    path = tmp_path / 'result.json'
    r = quam.run(BASE)
    r.to_json(str(path))
    assert json.loads(path.read_text()) == json.loads(r.to_json())


def test_insider_against_threshold_defense():
    params = dict(BASE['params'], attacks=['insider'], attack_start_s=0,
                  attack_end_s=15, defense='none',
                  insider=dict(controller='mg0', victim='mg1',
                               subtle_shed_min=.75, subtle_shed_max=.75, rate_per_s=0))
    exposed = quam.run(dict(BASE, horizon_s=15, params=params))
    defended = quam.run(dict(BASE, horizon_s=15,
        params=dict(params, catastrophic_command_threshold={
            'forced_shed_frac_min': .5, 'k': 2, 'n': 3})))
    assert exposed.eens_kwh > defended.eens_kwh


def test_distance_reduces_end_to_end_key_rate():
    rates = [quam.run(dict(BASE, params=dict(BASE['params'],
             quantum_link_distance_km=d)))['mean_key_rate_bps'] for d in (1, 50)]
    assert rates[0] > rates[1] > 0
