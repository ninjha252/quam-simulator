"""Focused behavioral checks for core."""
from quam.core.config import ScenarioConfig
from quam.core.interfaces import SimClock, WorldState, Provider
from quam.core.orchestrator import Orchestrator
from quam.core.rng import derive_rng

class Recorder(Provider):
    def __init__(self, name, events):
        self.name, self.events = name, events
    def setup(self, scenario, rng):
        self.events.append(('setup', self.name))
    def step(self, world):
        self.events.append((world.clock.t_s, self.name))
    def teardown(self):
        self.events.append(('end', self.name))

def trace(horizon=2, step=1):
    events = []
    runner = Orchestrator(ScenarioConfig(horizon_s=horizon, step_s=step),
                          [Recorder('a', events), Recorder('b', events)],
                          on_step=lambda w: events.append((w.clock.t_s, 'callback')))
    return runner.run(), events


def test_clock_defaults():
    assert (SimClock().t_s, SimClock().step_s) == (0, 1)


def test_clock_custom_step():
    w, events = trace(1, .25)
    assert w.clock.t_s == .75 and w.clock.step_s == .25


def test_provider_order():
    _, e = trace()
    assert e[2:5] == [(0, 'a'), (0, 'b'), (0, 'callback')]


def test_setup_before_ticks():
    _, e = trace()
    assert e[:2] == [('setup', 'a'), ('setup', 'b')]


def test_all_teardown():
    _, e = trace()
    assert e[-2:] == [('end', 'a'), ('end', 'b')]


def test_zero_horizon():
    _, e = trace(0)
    assert e == [('setup', 'a'), ('setup', 'b'), ('end', 'a'), ('end', 'b')]


def test_barrier_count():
    _, e = trace(3)
    assert [t for t, name in e if name == 'callback'] == [0, 1, 2]


def test_rng_repeatability():
    for seed in range(8):
        a, b = derive_rng(seed, 'power'), derive_rng(seed, 'power')
        assert [a.random() for _ in range(10)] == [b.random() for _ in range(10)]


def test_rng_stream_separation():
    assert derive_rng(1, 'power').getstate() != derive_rng(1, 'comms').getstate()


def test_rng_seed_separation():
    assert derive_rng(1, 'power').getstate() != derive_rng(2, 'power').getstate()


def test_rng_draw_isolation():
    a, b = derive_rng(3, 'power'), derive_rng(3, 'comms')
    a.random()
    assert b.getstate() == derive_rng(3, 'comms').getstate()


def test_world_state_isolation():
    a, b = WorldState(SimClock()), WorldState(SimClock())
    a.grid.served_kw['mg0'] = 10
    assert b.grid.served_kw == {}


def test_config_unknown_params():
    assert ScenarioConfig.from_dict({'extra': 4}).params == {'extra': 4}


def test_config_steps():
    assert ScenarioConfig(horizon_s=12, step_s=.5).n_steps == 24


def test_config_round_trip():
    s = ScenarioConfig(seed=9, params={'a': 1})
    assert ScenarioConfig.from_dict(s.to_dict()) == s


def test_config_export_copy():
    s = ScenarioConfig(params={'a': [1]})
    d = s.to_dict()
    d['params']['a'].append(2)
    assert s.params == {'a': [1]}


