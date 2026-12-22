"""Behavioral checks for deploy."""
from quam.deploy.spec import DeploymentSpec, FeederSpec, DERUnitSpec, LoadSpec, MicrogridSpec


def test_roundtrip():
    s = DeploymentSpec.from_dict({'name': 'site', 'seed': 3, 'microgrids': [{'name': 'mg0'}]})
    assert DeploymentSpec.from_dict(s.to_dict()) == s


def test_compile_seed():
    assert DeploymentSpec(seed=9).to_scenario_config().seed == 9


def test_compile_horizon():
    assert DeploymentSpec(horizon_s=5).to_scenario_config().horizon_s == 5


def test_compile_microgrid_count():
    s = DeploymentSpec(microgrids=[MicrogridSpec('mg0'), MicrogridSpec('mg1')])
    assert s.to_scenario_config().n_microgrids == 2


def test_compile_backend():
    assert DeploymentSpec(power_backend='analytic').to_scenario_config().params['power_backend'] == 'analytic'


def test_compile_threat():
    assert DeploymentSpec(threat={'attacks': ['insider']}).to_scenario_config().params['attacks'] == ['insider']


def test_catalog_mode():
    assert FeederSpec(catalog='cigre_mv').mode == 'catalog'


def test_empty_feeder_mode():
    assert FeederSpec().mode == 'none'


def test_load_window_coercion():
    assert LoadSpec.from_dict({'flexible_window_s': [1, 3]}).flexible_window_s == (1, 3)


def test_der_capacity_coercion():
    assert DERUnitSpec.from_dict({'kind': 'solar', 'capacity_kw': '12'}).capacity_kw == 12


