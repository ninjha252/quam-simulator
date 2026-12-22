"""Offline C4 measured policy tables. Run as a module from quam_v2."""
from __future__ import annotations

import argparse
import itertools
import json
import random
import time
from collections import Counter
from dataclasses import replace
from pathlib import Path

from .policy import (DEFAULTS, FEATURE_NAMES, PARAMETERS, LearnedPolicy,
    OraclePolicy, RuleTablePolicy, Scenario, UniformPolicy, WholePacketPolicy,
    clamp_required, feature_vector, make_scenario, score_assignment, train_policy)
from .types import Mode

METRICS = ('violations', 'violation_fraction', 'exposure', 'cost_regret',
           'J_regret', 'agreement', 'pool_bits_regret',
           'quantum_channel_s_regret', 'wire_bytes_regret', 'latency_s_regret')
CAUSES = ('detector_miss', 'link_down_or_deadline', 'pool_exhausted',
          'policy_below_requirement', 'other_C3_failure')
REPORT_PARAMETERS = {
    'report_seed': (2027, 'Reproducible scenario, fit, permutation, and bootstrap seed'),
    'report_train_scenarios': (1000, 'Model choice: broad seeded training sample'),
    'report_test_scenarios': (300, 'Model choice: 150 held-out scenarios per regime'),
    'report_shifted_scenarios': (300, 'Model choice: 150 shifted scenarios per regime'),
    'report_max_segments': (6, 'Model choice: packets of one to six segments within exact oracle search'),
}


def verify_oracle_exactness():
    """Independent six-mode search on 200 seeded packets, including linked long packets."""
    target_counts = {1: 60, 2: 50, 3: 30, 4: 58, 5: 1, 6: 1}
    checked = {n: 0 for n in target_counts}
    linked_long = 0
    seed = 910000
    start = time.perf_counter()
    for n, wanted in target_counts.items():
        while checked[n] < wanted:
            scenario = make_scenario(seed, ('H', 'S')[seed % 2], max_segments=6)
            seed += 1
            if len(scenario.features) != n or (n >= 4 and not scenario.link.up):
                continue
            oracle = OraclePolicy(scenario)
            oracle.assign(scenario.features)
            brute = min(score_assignment(scenario, assignment)['J']
                        for assignment in itertools.product(Mode, repeat=n))
            assert abs(oracle.best_result['J']-brute) < 1e-7, (
                scenario.seed, n, oracle.best_result['J'], brute)
            checked[n] += 1
            linked_long += n >= 4
    return {'packets': sum(checked.values()), 'segment_counts': checked,
            'linked_4_to_6': linked_long, 'wall_time_s': time.perf_counter()-start}


def verify_oracle_equivalence():
    """Fast versus Round 2 product path on 300 disjoint seeded scenarios."""
    counts = {1: 19, 2: 18, 3: 15, 4: 10, 5: 7, 6: 6}
    checked = {n: 0 for n in counts}
    groups = {}
    start = time.perf_counter()
    for regime in ('H', 'S'):
        for shifted in (False, True):
            group = (regime, 'shifted' if shifted else 'ordinary')
            cursor = 920000 + len(groups)*100000
            matched = {n: 0 for n in counts}
            for n, wanted in counts.items():
                while matched[n] < wanted:
                    scenario = make_scenario(cursor, regime, shifted,
                                             max_segments=6)
                    cursor += 1
                    if len(scenario.features) != n:
                        continue
                    fast = OraclePolicy(scenario)
                    fast_modes = fast.assign(scenario.features)
                    reference = OraclePolicy(scenario)
                    reference_modes = reference.assign_reference(scenario.features)
                    assert fast_modes == reference_modes, (scenario.seed, fast_modes,
                                                           reference_modes)
                    assert abs(fast.best_result['J']-reference.best_result['J']) <= (
                        1e-9*max(1.0, abs(reference.best_result['J']))), scenario.seed
                    matched[n] += 1
                    checked[n] += 1
            groups[str(group)] = matched
    return {'scenarios': sum(checked.values()), 'segment_counts': checked,
            'groups': groups, 'wall_time_s': time.perf_counter()-start}


def split_scenarios(seed, train_n, test_n, shifted_n, *, max_segments=2):
    """Disjoint seed ranges; each set has both regimes and varied p_break."""
    counts = (('train', train_n, False), ('test', test_n, False),
              ('shifted', shifted_n, True))
    out = {}
    cursor = seed * 100000 + 1
    for name, count, shifted in counts:
        rows = []
        for i in range(count):
            regime = ('H', 'S')[i % 2]
            scenario = make_scenario(cursor, regime, shifted,
                                     max_segments=max_segments)
            rows.append(scenario)
            cursor += 1
        out[name] = rows
    return out


def _bootstrap(values, seed, reps):
    if not values:
        return {'mean': None, 'ci95': [None, None]}
    mean = sum(values)/len(values)
    rng = random.Random(seed)
    draws = sorted(sum(values[rng.randrange(len(values))]
                       for _ in values)/len(values) for _ in range(reps))
    lo = draws[int(0.025*(reps-1))]
    hi = draws[int(0.975*(reps-1))]
    return {'mean': mean, 'ci95': [lo, hi]}


def _bootstrap_agreement(rows, seed, reps):
    if not rows:
        return {'mean': None, 'ci95': [None, None]}
    rng = random.Random(seed)
    mean = sum(r['agreement_hits'] for r in rows)/sum(r['segment_count'] for r in rows)
    draws = []
    for _ in range(reps):
        sample = [rows[rng.randrange(len(rows))] for _ in rows]
        draws.append(sum(r['agreement_hits'] for r in sample)/
                     sum(r['segment_count'] for r in sample))
    draws.sort()
    return {'mean': mean, 'ci95': [draws[int(0.025*(reps-1))],
                                   draws[int(0.975*(reps-1))]]}


def _policies(learned, majority):
    return {
        'oracle': None,
        'learned_raw': learned,
        'learned_clamped': learned,
        'rule_table': RuleTablePolicy(),
        'whole_packet': WholePacketPolicy(),
        'majority_class': UniformPolicy(majority),
        'all_M1': UniformPolicy(Mode.M1),
        'all_M2': UniformPolicy(Mode.M2),
        'all_M4': UniformPolicy(Mode.M4),
        'all_M5': UniformPolicy(Mode.M5),
    }


def _violation_causes(scenario, assigned, actual, *, oracle=False):
    """Give each C3 H violation one cause, with detector error first only
    when the policy's request followed its lower predicted requirement."""
    if scenario.regime != 'H':
        return {name: 0 for name in CAUSES}
    from .types import REQUIRED
    causes = {name: 0 for name in CAUSES}
    fallbacks = {event['segment']: event['reason'] for event in actual['events']
                 if event['kind'] == 'fallback'}
    for event in actual['events']:
        if event['kind'] != 'violation':
            continue
        i = event['segment']
        requested = Mode(assigned[i])
        gold = scenario.gold_levels[i]
        predicted = scenario.features[i].predicted_level
        if requested not in REQUIRED[gold]:
            if not oracle and predicted < gold and requested in REQUIRED[predicted]:
                cause = 'detector_miss'
            else:
                cause = 'policy_below_requirement'
        elif fallbacks.get(i) in ('link_down', 'deadline', 'unavailable'):
            cause = 'link_down_or_deadline'
        elif fallbacks.get(i) == 'pool_short':
            cause = 'pool_exhausted'
        else:
            cause = 'other_C3_failure'
        causes[cause] += 1
    assert sum(causes.values()) == actual['violations']
    return causes


def compare(scenarios, learned, majority, *, seed=2027, reps=200):
    """Bootstrap scenario means, keeping packet-level dependence intact."""
    policies = _policies(learned, majority)
    records = {(regime, name): [] for regime in ('H', 'S') for name in policies}
    confusion = {a.value: {b.value: 0 for b in Mode} for a in Mode}
    oracle_worse = 0
    for scenario in scenarios:
        oracle = OraclePolicy(scenario)
        target = oracle.assign(scenario.features)
        ideal = oracle.best_result
        raw = learned.assign(scenario.features)
        for name, policy in policies.items():
            if name == 'oracle':
                assigned, actual = target, ideal
            elif name == 'learned_clamped':
                assigned = clamp_required(raw, scenario.features)
                actual = score_assignment(scenario, assigned)
            else:
                assigned = raw if name == 'learned_raw' else policy.assign(scenario.features)
                actual = score_assignment(scenario, assigned)
            hits = sum(a == b for a, b in zip(assigned, target))
            row = {'agreement_hits': hits, 'segment_count': len(target),
                   'J_regret': actual['J']-ideal['J'],
                   'violations': actual['violations'],
                   'violation_fraction': float(actual['violations'] > 0),
                   'exposure': actual['exposure']}
            row['cost_regret'] = sum(DEFAULTS[weight] *
                (actual[term]-ideal[term]) for term, weight in (
                ('pool_bits', 'w_pool'), ('quantum_channel_s', 'w_qtime'),
                ('wire_bytes', 'w_bytes'), ('latency_s', 'w_lat')))
            row['causes'] = _violation_causes(scenario, assigned, actual,
                                               oracle=name == 'oracle')
            for term in ('pool_bits', 'quantum_channel_s', 'wire_bytes', 'latency_s'):
                row[term+'_regret'] = actual[term]-ideal[term]
            if actual['J'] < ideal['J']-1e-7:
                oracle_worse += 1
            records[(scenario.regime, name)].append(row)
            if name == 'learned_raw':
                for truth, predicted in zip(target, assigned):
                    confusion[truth.value][predicted.value] += 1
    table = []
    for regime in ('H', 'S'):
        for name in policies:
            rows = records[(regime, name)]
            metrics = {metric: (_bootstrap_agreement(rows,
                seed+sum(ord(c) for c in regime+name+metric), reps)
                if metric == 'agreement' else _bootstrap([r[metric] for r in rows],
                seed+sum(ord(c) for c in regime+name+metric), reps)) for metric in METRICS}
            table.append({'regime': regime, 'policy': name, 'scenarios': len(rows),
                          'metrics': metrics})
    cause_table = []
    paired = []
    for regime in ('H', 'S'):
        for name in policies:
            rows = records[(regime, name)]
            if regime == 'H':
                cause_table.append({'regime': regime, 'policy': name,
                    'scenarios': len(rows),
                    'per_scenario': {cause: sum(r['causes'][cause] for r in rows)/len(rows)
                                     for cause in CAUSES}})
        uniform = min(('all_M1', 'all_M2', 'all_M4', 'all_M5'),
            key=lambda name: sum(r['J_regret'] for r in records[(regime, name)]))
        for baseline in ('rule_table', 'majority_class', uniform):
            learned_rows = records[(regime, 'learned_raw')]
            base_rows = records[(regime, baseline)]
            for metric in ('violations', 'exposure', 'cost_regret', 'J_regret'):
                differences = [a[metric]-b[metric] for a, b in
                               zip(learned_rows, base_rows)]
                interval = _bootstrap(differences,
                    seed+sum(ord(c) for c in regime+baseline+metric+'paired'), reps)
                lo, hi = interval['ci95']
                paired.append({'regime': regime, 'comparison': 'learned_raw_minus_'+baseline,
                    'metric': metric, **interval,
                    'excludes_zero': lo > 0 or hi < 0})
    return table, confusion, oracle_worse, cause_table, paired


def _zero_break_row(scenarios):
    """Measured S counterfactual at p_break=0, before and after Q-day."""
    out = []
    for qday in (False, True):
        for scenario in scenarios[:min(6, len(scenarios))]:
            features = tuple(replace(f, regime='S', p_break=0.0,
                                     at_or_after_qday=qday) for f in scenario.features)
            changed = Scenario(scenario.seed, features, scenario.gold_levels,
                scenario.segments, scenario.link, 'S', 0.0, qday)
            oracle = OraclePolicy(changed)
            requested = oracle.assign(features)
            all_m2 = score_assignment(changed, [Mode.M2]*len(features))
            out.append({'seed': scenario.seed, 'qday': qday,
                        'oracle_modes': [m.value for m in requested],
                        'oracle_J': oracle.best_result['J'], 'all_M2_J': all_m2['J'],
                        'oracle_quantum_requests': sum(m in (Mode.M3, Mode.M4, Mode.M5)
                                                       for m in requested)})
    return out


def _weight_sensitivity(scenarios):
    sets = {'default': {}, 'high_pool_price': {'w_pool': 0.1, 'W_exp': 1000.0}}
    out = []
    for name, weights in sets.items():
        values, quantum = [], []
        for scenario in scenarios[:min(8, len(scenarios))]:
            oracle = OraclePolicy(scenario, **weights)
            modes = oracle.assign(scenario.features)
            values.append(oracle.best_result['J'])
            quantum.extend(m in (Mode.M3, Mode.M4, Mode.M5) for m in modes)
        out.append({'weights': name, 'parameters': {k: weights.get(k, DEFAULTS[k]) for k
                     in ('W_viol', 'W_exp', 'w_pool', 'w_qtime', 'w_bytes', 'w_lat')},
                    'scenarios': len(values), 'mean_J': sum(values)/len(values),
                    'quantum_request_fraction': sum(quantum)/len(quantum)})
    return out


def _draw_summary(scenarios):
    rows = []
    for regime in ('H', 'S'):
        subset = [scenario for scenario in scenarios if scenario.regime == regime]
        segments = [(scenario, segment) for scenario in subset
                    for segment in scenario.segments]
        feasible = sum(scenario.link.up and scenario.link.channel.rate(
            scenario.link.distance_km) > 0 and
            8*len(segment.plaintext)/scenario.link.channel.rate(
                scenario.link.distance_km) +
            scenario.link.channel.params['qsdc_classical_rtts']*scenario.link.rtt_s <=
            segment.deadline_s for scenario, segment in segments)
        rows.append({'regime': regime, 'scenarios': len(subset),
            'segments': len(segments),
            'mean_distance_km': sum(s.link.distance_km for s in subset)/len(subset),
            'link_up_fraction': sum(s.link.up for s in subset)/len(subset),
            'pool_zero_fraction': sum(s.link.pool.level_bits == 0 for s in subset)/len(subset),
            'deadline_60_fraction': sum(seg.deadline_s == 60.0 for _, seg in segments)/len(segments),
            'M5_time_feasible_fraction': feasible/len(segments)})
    return rows


def build_tables(seed=2027, train_n=64, test_n=24, shifted_n=24,
                 max_segments=3, bootstrap_reps=None):
    from sklearn.inspection import permutation_importance
    from sklearn.metrics import accuracy_score
    splits = split_scenarios(seed, train_n, test_n, shifted_n,
                             max_segments=max_segments)
    learned, training = train_policy(splits['train'], random_state=seed)
    majority = Mode(max(training['class_counts'], key=lambda m: training['class_counts'][m]))
    reps = bootstrap_reps or DEFAULTS['bootstrap_reps']
    comparisons = {}
    confusion = {}
    violation_causes = {}
    paired_intervals = {}
    oracle_worse = 0
    for name in ('test', 'shifted'):
        table, matrix, worse, causes, paired = compare(splits[name], learned, majority,
                                                       seed=seed, reps=reps)
        comparisons[name] = table
        confusion[name] = matrix
        violation_causes[name] = causes
        paired_intervals[name] = paired
        oracle_worse += worse
    x, y = [], []
    for scenario in splits['test']:
        labels = OraclePolicy(scenario).assign(scenario.features)
        x.extend(feature_vector(f) for f in scenario.features)
        y.extend(m.value for m in labels)
    importance = permutation_importance(learned.model, x, y, n_repeats=3,
                                        random_state=seed, scoring='accuracy')
    feature_importance = [{'feature': name, 'accuracy_drop_mean': float(mean),
                           'accuracy_drop_std': float(std)} for name, mean, std in zip(
                               FEATURE_NAMES, importance.importances_mean,
                               importance.importances_std)]
    zero = _zero_break_row(splits['test'])
    sensitivity = _weight_sensitivity(splits['test'])
    draw_summary = {name: _draw_summary(splits[name]) for name in ('test', 'shifted')}
    rule = RuleTablePolicy()
    rule_rows = [{'level': level.name, 'tier': tier, 'distance_band': distance,
                  'pool_band': pool, 'base_mode': mode.value}
                 for (level, tier, distance, pool), mode in rule.table.items()]
    return {'seed': seed, 'split_sizes': {name: {'scenarios': len(rows),
             'segments': sum(len(s.features) for s in rows),
             'seed_min': min(s.seed for s in rows), 'seed_max': max(s.seed for s in rows)}
             for name, rows in splits.items()}, 'training': training,
            'majority_mode': majority.value, 'comparisons': comparisons,
            'confusion': confusion, 'violation_causes': violation_causes,
            'paired_intervals': paired_intervals,
            'feature_importance': feature_importance,
            'permutation_baseline_accuracy': accuracy_score(y, learned.model.predict(x)),
            'p_break_zero': zero, 'weight_sensitivity': sensitivity,
            'draw_summary': draw_summary,
            'rule_table': rule_rows,
            'oracle_worse_count': oracle_worse,
            'parameters': {name: {'default': value, 'why': why}
                           for name, (value, why) in dict(PARAMETERS, **REPORT_PARAMETERS).items()},
            'generator': {'train_test_intra_km': [0.2, 7],
                          'train_test_inter_km': [3, 65],
                          'shifted_intra_km': [7, 10],
                          'shifted_inter_km': [65, 100],
                          'qber_train_test': [0.001, 0.06],
                          'qber_shifted': [0.06, 0.12],
                          'p_break_values': [0, 1e-3, 1e-2, 0.1],
                          'detector_error_rate': DEFAULTS['detector_error_rate'],
                          'qber_samples': DEFAULTS['qber_samples']}}


def _metric(row, key):
    value = row['metrics'][key]
    if value['mean'] is None:
        return 'n/a'
    return f"{value['mean']:.4g} [{value['ci95'][0]:.4g}, {value['ci95'][1]:.4g}]"


def markdown(data):
    lines = ['# C4 measured policy tables', '',
        'Every interval is a scenario bootstrap 95% interval. Costs and J use the real C3 resolver, sealer, packet codec, and ledger.',
        'The H clamp uses predicted levels. Detector misses can still pass through.',
        'All weights and thresholds are model choices.', '']
    for name in ('test', 'shifted'):
        lines += [f'## {name.title()} set', '',
                  '| Regime | Policy | n | H violations/scenario | Fraction with H violation | S exposure | Cost regret | J regret | Agreement | Pool bits regret | Channel s regret | Wire B regret | Latency s regret |',
                  '| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |']
        for row in data['comparisons'][name]:
            lines.append('| '+' | '.join([row['regime'], row['policy'], str(row['scenarios'])] +
                [_metric(row, key) for key in METRICS])+' |')
        lines += ['', f'## {name.title()} H violation causes', '',
                  'Each violating segment has one cause. Detector miss means a request met the predicted level but not the gold level. Other C3 failure includes sampling, authentication, decoding, capacity, sample count, and mask shortage.',
                  '', '| Policy | Detector miss | Link down or deadline | Pool exhausted | Policy below requirement | Other C3 failure |',
                  '| --- | ---: | ---: | ---: | ---: | ---: |']
        for row in data['violation_causes'][name]:
            lines.append('| '+row['policy']+' | '+' | '.join(
                f"{row['per_scenario'][cause]:.4g}" for cause in CAUSES)+' |')
        lines += ['', 'A request below the gold requirement can be avoided by selecting M4 or M5 only when one can deliver. The oracle may request a lower mode when all assignments violate, so its request count is not automatically avoidable. A predicted-level clamp cannot fix detector misses; a stronger request or a correct detector can. Link, deadline, pool, and other C3 failures can be avoided only when another feasible L3 mode succeeds. The oracle scores with gold levels, which the learned, rule, majority, and uniform policies do not receive.', '']
        lines += ['', f'## {name.title()} paired learned raw differences', '',
                  'Differences use the same scenario for learned and baseline, then bootstrap scenarios. An interval excluding zero is marked yes.',
                  '', '| Regime | Learned minus | Metric | Mean | 95% interval | Excludes zero |',
                  '| --- | --- | --- | ---: | --- | --- |']
        for row in data['paired_intervals'][name]:
            lines.append(f"| {row['regime']} | {row['comparison'].removeprefix('learned_raw_minus_')} | {row['metric']} | {row['mean']:.4g} | [{row['ci95'][0]:.4g}, {row['ci95'][1]:.4g}] | {'yes' if row['excludes_zero'] else 'no'} |")
        lines += ['', f'## {name.title()} scenario draws', '',
                  '| Regime | Mean distance km | Link up fraction | Pool zero fraction | 60 s deadline fraction | M5 time feasible fraction |',
                  '| --- | ---: | ---: | ---: | ---: | ---: |']
        for row in data['draw_summary'][name]:
            lines.append(f"| {row['regime']} | {row['mean_distance_km']:.4g} | {row['link_up_fraction']:.4g} | {row['pool_zero_fraction']:.4g} | {row['deadline_60_fraction']:.4g} | {row['M5_time_feasible_fraction']:.4g} |")
        lines += ['', f'## {name.title()} learned versus oracle confusion', '',
                  '| Oracle \\ learned | '+' | '.join(m.value for m in Mode)+' |',
                  '| --- | '+' | '.join('---:' for _ in Mode)+' |']
        for truth in Mode:
            lines.append('| '+truth.value+' | '+' | '.join(str(data['confusion'][name][truth.value][m.value])
                         for m in Mode)+' |')
        lines.append('')
    lines += ['## Permutation feature importance', '',
              '| Feature | Accuracy drop mean | Std |', '| --- | ---: | ---: |']
    for row in data['feature_importance']:
        lines.append(f"| {row['feature']} | {row['accuracy_drop_mean']:.4g} | {row['accuracy_drop_std']:.4g} |")
    lines += ['', '## Regime S at p_break = 0', '',
              '| Q-day | Seed | Oracle request | Oracle J | All-M2 J | Quantum requests |',
              '| --- | ---: | --- | ---: | ---: | ---: |']
    for row in data['p_break_zero']:
        lines.append(f"| {row['qday']} | {row['seed']} | {','.join(row['oracle_modes'])} | {row['oracle_J']:.4g} | {row['all_M2_J']:.4g} | {row['oracle_quantum_requests']} |")
    lines += ['', 'All-M2 need not minimize J for an L0 leaf, which needs no protection. Before Q-day, M1 can tie M2 on exposure and avoid the M2 key share. A tiny M5 segment can also avoid the one-time M2 key share after Q-day. These are objective consequences, not claims about ML-KEM risk.',
              '', '## Weight sensitivity', '',
              '| Weights | Scenarios | Mean J | Quantum request fraction |',
              '| --- | ---: | ---: | ---: |']
    for row in data['weight_sensitivity']:
        lines.append(f"| {row['weights']} | {row['scenarios']} | {row['mean_J']:.4g} | {row['quantum_request_fraction']:.4g} |")
    lines += ['', '## Rule table base modes', '',
              'QBER, Q-day, p_break, and the calibrated M5 deadline gate apply after this lookup.',
              '', '| Level | Tier | Distance band | Pool band | Base mode |',
              '| --- | --- | --- | --- | --- |']
    for row in data['rule_table']:
        lines.append(f"| {row['level']} | {row['tier']} | {row['distance_band']} | {row['pool_band']} | {row['base_mode']} |")
    lines += ['', '## Parameters', '', '| Parameter | Default | Reason |',
              '| --- | --- | --- |']
    for name, row in sorted(data['parameters'].items()):
        lines.append(f"| {name} | {row['default']} | {row['why']} |")
    for name, value in sorted(data['generator'].items()):
        lines.append(f'| generator.{name} | {value} | Seeded synthetic draw range |')
    lines += ['', '## All M5 and learned policy reading', '',
              'The fixed objective uses w_pool=0.01 per bit, w_qtime=1 per second, w_bytes=0.001 per byte, and w_lat=1 per second. For a delivered 4 to 64 byte M5 segment, the 128-bit authentication mask makes the pool debit 160 to 640 bits, priced at 1.6 to 6.4. The one-million-bit mask inventory rarely blocks delivery. The draw table shows how often link and deadline permit M5. No parameter was changed after reading held-out results.', '']
    for group_name in ('test', 'shifted'):
        group = data['comparisons'][group_name]
        for regime in ('H', 'S'):
            subset = [r for r in group if r['regime'] == regime and r['policy'] != 'oracle']
            best = min(subset, key=lambda r: r['metrics']['J_regret']['mean'])
            m5 = next(r for r in subset if r['policy'] == 'all_M5')
            lines.append(f"{group_name.title()} {regime}: best non-oracle mean J regret is {best['policy']} ({best['metrics']['J_regret']['mean']:.4g}); all_M5 is {m5['metrics']['J_regret']['mean']:.4g}.")
            comparisons = [r for r in data['paired_intervals'][group_name]
                           if r['regime'] == regime and r['metric'] == 'J_regret']
            readings = []
            for row in comparisons:
                baseline = row['comparison'].removeprefix('learned_raw_minus_')
                lo, hi = row['ci95']
                conclusion = ('lower' if hi < 0 else 'higher' if lo > 0 else
                              'no clear difference')
                readings.append(f'{baseline}: {conclusion}')
            lines.append(f"Paired J regret, learned raw versus baselines on {group_name} {regime}: "+
                         '; '.join(readings)+'.')
    lines.append('Across both held-out sets, learned raw only reliably beats a baseline where its paired J interval is wholly below zero in the lines above. The best uniform row is selected descriptively within each set and regime; this is not a tuned policy.')
    return '\n'.join(lines)+'\n'


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--force', action='store_true')
    parser.add_argument('--seed', type=int, default=REPORT_PARAMETERS['report_seed'][0])
    parser.add_argument('--train', type=int, default=REPORT_PARAMETERS['report_train_scenarios'][0])
    parser.add_argument('--test', type=int, default=REPORT_PARAMETERS['report_test_scenarios'][0])
    parser.add_argument('--shifted', type=int, default=REPORT_PARAMETERS['report_shifted_scenarios'][0])
    parser.add_argument('--max-segments', type=int, default=REPORT_PARAMETERS['report_max_segments'][0])
    parser.add_argument('--oracle-exactness', action='store_true',
                        help='run the 200-packet independent exhaustive oracle check')
    parser.add_argument('--oracle-equivalence', action='store_true',
                        help='compare fast and Round 2 oracle paths on 300 scenarios')
    args = parser.parse_args(argv)
    if args.oracle_exactness:
        print(json.dumps(verify_oracle_exactness(), sort_keys=True))
        return 0
    if args.oracle_equivalence:
        print(json.dumps(verify_oracle_equivalence(), sort_keys=True))
        return 0
    output = Path('results/c4')
    paths = (output/'tables.json', output/'tables.md')
    if not args.force and any(path.exists() for path in paths):
        parser.error('output exists; pass --force to overwrite')
    start = time.perf_counter()
    data = build_tables(args.seed, args.train, args.test, args.shifted,
                        args.max_segments)
    output.mkdir(parents=True, exist_ok=True)
    paths[0].write_text(json.dumps(data, sort_keys=True, indent=2)+'\n')
    paths[1].write_text(markdown(data))
    print(f'C4 report: {paths[0]}, {paths[1]}; wall time {time.perf_counter()-start:.3f} s')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
