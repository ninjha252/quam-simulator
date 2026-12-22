"""Fast C5b invariants and tiny runs of all eight experiments."""
from __future__ import annotations

import copy
import time
from dataclasses import replace

from . import experiment as ex
from .modes import ModeSealer
from .network import CommsNetwork
from .policy import RuleTablePolicy, make_scenario, score_assignment, train_policy
from .types import Mode


def main():
    start = time.perf_counter()
    # C4 and C5b must agree at K=1 with the same packet and initial state.
    for regime in ('H', 'S'):
        for mode in Mode:
            s = make_scenario(700_100_000+int(mode.value[1])+
                              100*int(regime == 'S'), regime, max_segments=1)
            c4 = score_assignment(s, [mode])
            link = copy.deepcopy(s.link)
            c5 = ex._live_packet(s, [mode], link, ModeSealer(link))
            for field in ('J', 'violations', 'exposure', 'pool_bits',
                          'quantum_channel_s', 'wire_bytes', 'latency_s'):
                assert abs(c4[field]-c5[field]) <= 1e-8*max(1, abs(c4[field])), (
                    regime, mode, field, c4[field], c5[field])
            if regime == 'S':
                assert c5['violations'] == 0
    print('K=1 C4 scoring parity and S zero violations: PASS', flush=True)

    # The shared link and sealer carry state across packets; a new session starts clean.
    seed = 700_200_000
    s = ex._fresh_scenario(seed, 'H', pool_bits=4096, gold=3, predicted=3)
    session_link = copy.deepcopy(s.link)
    session_sealer = ModeSealer(session_link)
    ex._live_packet(s, [Mode.M4], session_link, session_sealer, 0)
    after_first = session_link.pool.level_bits
    ex._live_packet(s, [Mode.M4], session_link, session_sealer, 1)
    assert session_link.pool.level_bits < after_first < 4096
    clean_link = copy.deepcopy(s.link)
    clean_result = ex._live_packet(s, [Mode.M4], clean_link, ModeSealer(clean_link), 0)
    assert clean_link.pool.level_bits == after_first
    assert abs(clean_result['J']-score_assignment(s, [Mode.M4])['J']) < 1e-8
    first = ex._session(seed, 'H', 4, {'pool_ratio': .01}, RuleTablePolicy())
    second = ex._session(seed, 'H', 4, {'pool_ratio': .01}, RuleTablePolicy())
    assert first == second
    assert first['whole_packet'] == first['rule_table']
    assert first['all_M4']['final_pool_bits'] >= 0
    assert len(ex._session_packets(seed, 'S', 4, s.link)) == 4
    c4_draw = make_scenario(seed, 'H', max_segments=1)
    assert ex._fresh_scenario(seed, 'H').features[0].qber_estimate == (
        c4_draw.features[0].qber_estimate)
    telemetry = ex._session_packets(seed, 'H', 4, s.link)
    assert len({packet.features[0].tier for packet in telemetry}) == 1
    assert all(packet.features[0].qber_estimate == ex._qber_estimate(
        seed+i, s.link.qber) for i, packet in enumerate(telemetry))
    altered = ex._fresh_scenario(seed, 'H', qber=.12)
    assert altered.features[0].qber_estimate == ex._qber_estimate(seed, .12)
    assert altered.features[0].qber_estimate != altered.link.qber
    base = ex._fresh_scenario(seed, 'H')
    one = ex._session(seed, 'H', 1, {}, RuleTablePolicy())
    assert abs(one['all_M4']['J']-score_assignment(base, [Mode.M4])['J']) < 1e-8
    for regime in ('H', 'S'):
        for offset in range(8):
            probe = ex._fresh_scenario(seed+offset, regime)
            live = copy.deepcopy(probe.link)
            sealer = ModeSealer(live)
            chosen = ex._packet_oracle(probe, live, sealer, 0)[0]
            scored = []
            for candidate in Mode:
                trial_link, trial_sealer = copy.deepcopy((live, sealer))
                result = ex._live_packet(probe, [candidate], trial_link,
                                         trial_sealer)
                scored.append((result['J'], candidate.value))
            assert (min(scored)[1] == chosen.value), (regime, offset, scored)
    print('Live session state and session isolation: PASS', flush=True)

    assert ex.SEED_BASE > 202701600
    for axis, level, k, scarcity in ex._h5_cells():
        assert k in ex.H5_LEVELS['S1'] or k == 16
    print('C4 seed disjointness and declared axes: PASS', flush=True)

    # H7's network link must supply every policy input that describes a link.
    checked = set()
    for n in (5, 50):
        for arch in ('star', 'mesh', 'star+witness'):
            network = CommsNetwork.build(n, arch, seed=2027+n,
                                         init_fill_ratio=0.0)
            for edge in network.edges:
                if edge.a == 'witness' or edge.b == 'witness':
                    continue
                link = network.link_state(edge, seed=2027+n,
                                          options={'saturation': 'flat'})
                scenario = ex._fresh_scenario(700_300_000+len(checked), 'H',
                                              gold=3, predicted=3)
                scenario.features = (replace(scenario.features[0],
                    link_up=not link.up,
                    saturation=('loss_scaled' if link.channel is None or
                                link.channel.saturation == 'flat' else 'flat')),)
                feature = ex._h7_features(scenario, edge.tier, link)
                assert feature.tier == edge.tier
                assert feature.distance_km == link.distance_km
                assert feature.qber_estimate == ex._qber_estimate(scenario.seed,
                                                                  link.qber)
                assert feature.pool_bits == link.pool.level_bits
                assert feature.rtt_s == link.rtt_s
                assert feature.link_up == link.up
                assert feature.saturation == (link.channel.saturation
                                              if link.channel else 'flat')
                checked.add(link.channel is not None)
    assert checked, checked
    print('H7 network-link feature agreement: PASS', flush=True)

    samples = [make_scenario(202700001+i, ('H', 'S')[i % 2],
                             max_segments=1) for i in range(24)]
    learned, _ = train_policy(samples, random_state=2027)
    old_levels, old_grid, old_reps = ex.H5_LEVELS, ex.H5_GRID, ex.QUICK_REPS
    try:
        ex.H5_LEVELS = {'S1': [1], 'S2': [1000000],
                        'S3': [1.0], 'S4': [5]}
        ex.H5_GRID = [(1, 1000000)]
        ex.QUICK_REPS = 1
        for name, function in ex.EXPERIMENTS.items():
            result = function(2027, True, learned)
            assert result.get('rows'), name
            if name == 'H5':
                assert all(all(p['violations']['mean'] == 0 for p in r['policies'].values())
                           for r in result['rows'] if r['regime'] == 'S')
            print(name, 'tiny run: PASS', flush=True)
    finally:
        ex.H5_LEVELS, ex.H5_GRID, ex.QUICK_REPS = old_levels, old_grid, old_reps
    elapsed = time.perf_counter()-start
    assert elapsed < 90, f'selftest exceeded 90 seconds: {elapsed:.1f}'
    print(f'EXPERIMENT SELFTEST OK ({elapsed:.3f}s)', flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
