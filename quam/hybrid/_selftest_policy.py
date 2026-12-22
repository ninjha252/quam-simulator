"""C4 acceptance selftest, offline and read-only."""
from __future__ import annotations

import itertools
import json
import os
import subprocess
import sys
import time
from dataclasses import replace

from .c4_report import build_tables, split_scenarios
from .modes import LinkState, QSDCChannel, resolve
from .policy import (FEATURE_NAMES, OraclePolicy, RuleTablePolicy,
    UniformPolicy, WholePacketPolicy, clamp_required, make_scenario, score_assignment,
    train_policy)
from .types import Level, Mode, REQUIRED


def main():
    start = time.perf_counter()
    script = '''import sys
class Block:
 def find_spec(self, fullname, path=None, target=None):
  if fullname.startswith("sklearn"): raise ImportError("blocked")
sys.meta_path.insert(0, Block())
from quam.hybrid.policy import SegmentFeatures, RuleTablePolicy
print("SKLEARN-BLOCKED IMPORT OK")
'''
    check = subprocess.run([sys.executable, '-B', '-c', script], check=True,
        capture_output=True, text=True,
        env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'))
    assert 'SKLEARN-BLOCKED IMPORT OK' in check.stdout
    forbidden = ('gold', 'failure', 'attacker', 'sampling_ok', 'auth_ok', 'decoding_ok')
    assert all(not any(word in name for word in forbidden) for name in FEATURE_NAMES)
    print('A2/A7: blocked sklearn import; observable feature names only')

    # The full 200-packet, 1..6-segment check runs from c4_report.py.
    for i in range(24):
        scenario = make_scenario(710000+i, ('H', 'S')[i % 2], max_segments=3)
        oracle = OraclePolicy(scenario)
        oracle.assign(scenario.features)
        brute = min(score_assignment(scenario, assignment)['J']
                    for assignment in itertools.product(Mode, repeat=len(scenario.features)))
        assert abs(oracle.best_result['J']-brute) < 1e-7, (i, oracle.best_result['J'], brute)
    print('A4: 24 seeded packets, 1..3 segments, exhaustive six-mode reference; full check in report CLI')

    for seed in range(940000, 940012):
        scenario = make_scenario(seed, ('H', 'S')[seed % 2],
                                 shifted=seed % 3 == 0, max_segments=4)
        fast = OraclePolicy(scenario)
        fast_modes = fast.assign(scenario.features)
        reference = OraclePolicy(scenario)
        reference_modes = reference.assign_reference(scenario.features)
        assert fast_modes == reference_modes, seed
        assert abs(fast.best_result['J']-reference.best_result['J']) <= (
            1e-9*max(1.0, abs(reference.best_result['J']))), seed
    print('Round 3: fast oracle equals product reference on 12 mixed scenarios')

    training = [make_scenario(730100+i, ('H', 'S')[i % 2], max_segments=2)
                for i in range(40)]
    learned, _ = train_policy(training, random_state=730100, max_iter=20)
    scenario = next(s for s in training if any(
        m in (Mode.M3, Mode.M4, Mode.M5) for m in learned.assign(s.features)))
    scenario.link.up = False  # Outage between feature collection and C3 resolution.
    policies = [UniformPolicy(Mode.M4), WholePacketPolicy(), RuleTablePolicy(),
                learned, OraclePolicy(scenario)]
    for policy in policies:
        requested = policy.assign(scenario.features)
        cloned = __import__('copy').deepcopy(scenario.link)
        effective, events = resolve(scenario.segments, scenario.gold_levels,
                                    requested, cloned, scenario.regime)
        for wanted, got in zip(requested, effective):
            if wanted in (Mode.M3, Mode.M4, Mode.M5):
                assert got is Mode.M2
            assert got is not Mode.M1 or wanted is Mode.M1
        if policy is learned:
            assert any(m in (Mode.M3, Mode.M4, Mode.M5) for m in requested)
    print('A3: all policy requests exercised through C3 resolve; quantum fallbacks are M2')

    rule = RuleTablePolicy()
    assert all(rule.table[level, tier, distance, pool] in REQUIRED[level]
               for level, tier, distance, pool in rule.table)
    base = make_scenario(730004, 'H', max_segments=1).features[0]
    for tier in ('intra', 'inter'):
        for distance in (5.0, 50.0, 100.0, 101.0):
            for pool in (0, 20000):
                for link_up in (False, True):
                    f = replace(base, predicted_level=Level.L3, tier=tier,
                                distance_km=distance, pool_bits=pool,
                                link_up=link_up, deadline_s=60.0)
                    requested = rule.assign([f])[0]
                    assert requested in REQUIRED[Level.L3]
                    channel = QSDCChannel(saturation=f.saturation)
                    rate = channel.rate(distance)
                    fits = rate > 0 and (8*f.payload_bytes/rate +
                        channel.params['qsdc_classical_rtts']*f.rtt_s <=
                        rule.params['m5_deadline_fraction']*f.deadline_s)
                    if link_up and fits:
                        assert requested is Mode.M5, (tier, distance, pool)
                    else:
                        assert requested is Mode.M4
                    if distance == 50.0 and link_up:
                        assert requested is Mode.M5
    print('Rule table: all base rows meet REQUIRED; L3 50 km and low-pool/link-down cases request M4 or M5')

    feasible = make_scenario(730002, 'H', max_segments=1)
    feasible.gold_levels = (Level.L3,)
    feasible.link.up = True
    feasible.link.qber = 0.0
    feasible.link.distance_km = 5.0
    feasible.link.pool.level_bits = 20000
    feasible.link.channel = QSDCChannel(saturation='flat', seed=730002)
    feasible.features = tuple(replace(f, predicted_level=Level.L3, link_up=True,
        distance_km=5.0, qber_estimate=0.0, pool_bits=20000, deadline_s=60.0)
        for f in feasible.features)
    feasible.segments = tuple(replace(s, deadline_s=60.0) for s in feasible.segments)
    chosen = OraclePolicy(feasible).assign(feasible.features)
    assert chosen[0] in REQUIRED[Level.L3]
    zero = make_scenario(730003, 'S', max_segments=2)
    zero.p_break = 0.0
    zero.at_or_after_qday = False
    zero.features = tuple(replace(f, p_break=0.0, at_or_after_qday=False)
                          for f in zero.features)
    assert all(m not in (Mode.M3, Mode.M4, Mode.M5)
               for m in OraclePolicy(zero).assign(zero.features))
    for f in (feasible, zero):
        before = (f.link.pool.level_bits, f.link.ledger.to_dict(),
                  list(f.link.reservations))
        OraclePolicy(f).assign(f.features)
        assert before == (f.link.pool.level_bits, f.link.ledger.to_dict(),
                          f.link.reservations)
    assert clamp_required([Mode.M0]*len(feasible.features), feasible.features)[0] in REQUIRED[Level.L3]
    print('A5/A9/A10: live state intact; H L3 feasible; S zero-break no quantum; clamp meets predicted requirement')

    splits = split_scenarios(17, 8, 4, 4)
    seeds = [{s.seed for s in rows} for rows in splits.values()]
    assert not (seeds[0]&seeds[1] or seeds[0]&seeds[2] or seeds[1]&seeds[2])
    for scenario in splits['test']:
        optimal = OraclePolicy(scenario)
        optimal.assign(scenario.features)
        for policy in (UniformPolicy(Mode.M1), UniformPolicy(Mode.M2),
                       UniformPolicy(Mode.M4), UniformPolicy(Mode.M5),
                       RuleTablePolicy(), WholePacketPolicy()):
            actual = score_assignment(scenario, policy.assign(scenario.features))
            assert optimal.best_result['J'] <= actual['J']+1e-7
    a = json.dumps(build_tables(19, 8, 4, 4, bootstrap_reps=20), sort_keys=True)
    b = json.dumps(build_tables(19, 8, 4, 4, bootstrap_reps=20), sort_keys=True)
    assert a == b
    report = json.loads(a)
    assert report['oracle_worse_count'] == 0
    assert any(r['policy'] == 'majority_class' for r in report['comparisons']['test'])
    assert any(r['policy'] == 'learned_raw' and r['regime'] == 'H'
               for r in report['comparisons']['test'])
    assert any(r['policy'] == 'learned_clamped' and r['regime'] == 'H'
               for r in report['comparisons']['test'])
    print('A6/A8/A11: reference bound, disjoint seeds, identical JSON, measured interval rows')
    print(f'POLICY SELFTEST OK ({time.perf_counter()-start:.3f} s)')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
