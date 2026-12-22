"""C5b experiments on the frozen C3 codec, C4 policies and C5a network.

All scalar security and resource scores come from C3's resolver and ledger.
The C4 objective weights are reused without modification. Distances, traffic,
padding and attack fractions below are declared simulation choices.
"""
from __future__ import annotations

import argparse
import copy
import csv
import hashlib
import json
import math
import os
import random
import time
from collections import Counter
from dataclasses import replace
from pathlib import Path

# HistGradientBoostingClassifier predicts one packet at a time here. OpenMP
# worker startup dominates those calls unless inference uses one worker.
os.environ['OMP_NUM_THREADS'] = '1'

from quam.quantum.analytic import secret_fraction_bb84

from .modes import ModeSealer, Segment, exposure_weight, resolve, m5_detection
from .network import CommsNetwork
from .packet import encode
from .policy import (DEFAULTS, LearnedPolicy, RuleTablePolicy, Scenario,
                     OraclePolicy, UniformPolicy, WholePacketPolicy, clamp_required,
                     make_scenario, score_assignment, train_policy)
from .types import Level, Mode


POLICY_NAMES = ('all_M1', 'all_M2', 'all_M4', 'all_M5', 'whole_packet',
                'rule_table', 'learned_raw', 'learned_clamped', 'per_packet_oracle')
UNIFORMS = ('all_M1', 'all_M2', 'all_M4', 'all_M5')
SEED_BASE = 700_000_000  # Disjoint from C4's 202700001..202701600.
H5_LEVELS = {'S1': [1, 4, 16, 64],
             'S2': [1_000_000, 100_000, 10_000, 3_000, 1_000, 300],
             'S3': [1.0, .3, .1, .03],
             'S4': [5, 10, 20, 35, 50, 75, 100]}
H5_GRID = [(k, mask) for k in H5_LEVELS['S1'] for mask in H5_LEVELS['S2']]
H5_REPS = 200
QUICK_REPS = 20
BOOTSTRAP_REPS = DEFAULTS['bootstrap_reps']
MODEL_CHOICES = {
    'traffic': 'C4 make_scenario draws; H2 uses up to three fields, H5 uses one field per packet on a shared link',
    'detector_ablation': 'H2b, H3, H4, H7 and H8 set predicted level to gold to isolate wire and link effects; H2 and H5 retain C4 detector errors, H6 uses C2b predictions',
    'qber_telemetry': 'Policies see a 512-sample QBER estimate; the per-packet oracle alone scores with true link QBER',
    'h5_refill': 'No refill within a session; S2 and S3 modify only initial inventories',
    'h5_oracle': 'One packet at a time, full C3 evaluation on state copies; no future knowledge',
    'h2b_padding': 'Observer-side fixed byte buckets, measured after the real codec; no C3 padding support claimed',
    'h7': 'C5a analytic pairwise supply, 0.25 s outer step, one direct command per selected edge per round',
    'h8': 'Intercept fraction maps to QBER = min(1, 0.01 + 0.25*f), as in C3 detection',
    'inference': 'Single OpenMP thread for one-packet learned-policy predictions; model unchanged',
}


def _mean(values):
    return sum(values) / len(values) if values else 0.0


def _qber_estimate(seed, qber):
    """Independent 512-sample sender telemetry for a fixed physical link."""
    rng = random.Random(seed ^ 0x51A7E)
    samples = DEFAULTS['qber_samples']
    return sum(rng.random() < qber for _ in range(samples)) / samples


def _ci(values, seed, reps=BOOTSTRAP_REPS):
    if not values:
        return {'mean': None, 'ci95': [None, None], 'n': 0}
    rng = random.Random(seed)
    n = len(values)
    draws = sorted(sum(values[rng.randrange(n)] for _ in range(n)) / n
                   for _ in range(reps))
    return {'mean': _mean(values), 'ci95': [draws[int(.025*(reps-1))],
                                          draws[int(.975*(reps-1))]], 'n': n}


def _pooled_ratio_ci(numerators, denominators, seed, reps=BOOTSTRAP_REPS):
    """Packet bootstrap for total protected bytes / total payload bytes."""
    n = len(numerators)
    rng = random.Random(seed)
    draws = []
    for _ in range(reps):
        selected = [rng.randrange(n) for _ in range(n)]
        draws.append(sum(numerators[i] for i in selected) /
                     sum(denominators[i] for i in selected))
    draws.sort()
    return {'mean': sum(numerators) / sum(denominators),
            'ci95': [draws[int(.025*(reps-1))], draws[int(.975*(reps-1))]],
            'n': n}


def _totals(link):
    return link.ledger.to_dict()['totals']


def _live_packet(scenario, requests, link, sealer, packet_index=0):
    """Real C3 resolution and encoding, retaining link and sealer for the session."""
    before = _totals(link) if packet_index else {}
    effective, events = resolve(scenario.segments, scenario.gold_levels,
                                requests, link, scenario.regime)
    xml = '<root>' + ''.join('<field>' + s.plaintext.decode('ascii') + '</field>'
                            for s in scenario.segments) + '</root>'
    labels = {f'/root[1]/field[{i+1}]': mode for i, mode in enumerate(effective)}
    packet = encode(xml, labels, method='POST', target='/sep', host='mgcc',
                    txn_id=f'c4:{packet_index+1}', counter=packet_index+1,
                    sealer=sealer, mac_key=b'c4-descriptor', seed=scenario.seed)
    link.assert_consumed()
    link.ledger.packet(packet)
    after = _totals(link)
    delta = {key: after.get(key, 0) - before.get(key, 0) for key in after}
    violations = delta.get('violations', 0) if scenario.regime == 'H' else 0
    exposure = sum(DEFAULTS['level_weight_' + level.name] *
                   exposure_weight(mode, dict(link.params, p_break=scenario.p_break,
                                              at_or_after_qday=scenario.at_or_after_qday))
                   for level, mode in zip(scenario.gold_levels, effective))
    terms = {'pool_bits': delta.get('qkd_pool_bits', 0) +
             delta.get('qsdc_mask_debit_bits', 0) - delta.get('qsdc_mask_credit_bits', 0),
             'quantum_channel_s': delta.get('quantum_channel_time_s', 0),
             'wire_bytes': delta.get('wire_bytes', 0),
             'latency_s': delta.get('added_latency_s', 0)}
    cost = sum(terms[key] * DEFAULTS[weight] for key, weight in
               (('pool_bits', 'w_pool'), ('quantum_channel_s', 'w_qtime'),
                ('wire_bytes', 'w_bytes'), ('latency_s', 'w_lat')))
    return {'J': DEFAULTS['W_viol']*violations + DEFAULTS['W_exp']*exposure + cost,
            'cost': cost, 'violations': violations, 'exposure': exposure,
            **terms, 'requested': [Mode(m).value for m in requests],
            'effective': [m.value for m in effective], 'events': events,
            'payload_bytes': sum(len(s.plaintext) for s in scenario.segments),
            'quantum_payload_bytes': sum(len(s.plaintext) for s, mode in
                                         zip(scenario.segments, effective)
                                         if mode in (Mode.M3, Mode.M4, Mode.M5)),
            'mask_remaining_bits': link.channel.mask_bits if link.channel else None,
            'pool_remaining_bits': link.pool.level_bits}


def _packet_oracle(scenario, link, sealer, index):
    """Myopic one-packet C4 objective, scored with the real live packet path."""
    best = None
    oracle_scenario = Scenario(scenario.seed, scenario.features,
        scenario.gold_levels, scenario.segments, link, scenario.regime,
        scenario.p_break, scenario.at_or_after_qday)
    for mode in OraclePolicy(oracle_scenario)._candidates(0):
        trial_link, trial_sealer = copy.deepcopy((link, sealer))
        trial = _live_packet(scenario, [mode]*len(scenario.features),
                             trial_link, trial_sealer, index)
        key = (trial['J'], mode.value)
        if best is None or key < best[0]:
            best = (key, [mode]*len(scenario.features))
    return best[1]


def _policies(learned):
    return {'all_M1': UniformPolicy(Mode.M1), 'all_M2': UniformPolicy(Mode.M2),
            'all_M4': UniformPolicy(Mode.M4), 'all_M5': UniformPolicy(Mode.M5),
            'whole_packet': WholePacketPolicy(), 'rule_table': RuleTablePolicy(),
            'learned_raw': learned, 'learned_clamped': learned,
            'per_packet_oracle': None}


def _assign(name, policy, scenario, link, sealer, index):
    if name == 'per_packet_oracle':
        if len(scenario.features) > 1:
            return OraclePolicy(scenario).assign(scenario.features)
        return _packet_oracle(scenario, link, sealer, index)
    raw = policy.assign(scenario.features)
    return clamp_required(raw, scenario.features) if name == 'learned_clamped' else raw


def _fresh_scenario(seed, regime, *, p_break=None, qday=None, distance=None,
                    qber=None, pool_bits=None, mask_bits=None, deadline=None,
                    gold=None, predicted=None):
    s = make_scenario(seed, regime, max_segments=1)
    if p_break is not None:
        s.p_break = p_break
    if qday is not None:
        s.at_or_after_qday = qday
    if distance is not None:
        s.link.distance_km = distance
    if qber is not None:
        s.link.qber = qber
    if pool_bits is not None:
        s.link.pool.level_bits = pool_bits
    if mask_bits is not None:
        s.link.channel.mask_bits = mask_bits
    if gold is not None:
        s.gold_levels = (Level(gold),)
    if predicted is not None:
        s.features = (replace(s.features[0], predicted_level=Level(predicted)),)
    if deadline is not None:
        s.segments = (replace(s.segments[0], deadline_s=deadline),)
    f = s.features[0]
    s.features = (replace(f, distance_km=s.link.distance_km,
                          qber_estimate=(_qber_estimate(seed, s.link.qber)
                                         if qber is not None else f.qber_estimate),
                          pool_bits=s.link.pool.level_bits,
                          p_break=s.p_break, at_or_after_qday=s.at_or_after_qday,
                          deadline_s=s.segments[0].deadline_s),)
    return s


def _one(s, name, policy):
    link = copy.deepcopy(s.link)
    sealer = ModeSealer(link)
    requests = _assign(name, policy, s, link, sealer, 0)
    return _live_packet(s, requests, link, sealer)


def _training(seed):
    scenarios = [make_scenario(202700001+i, ('H', 'S')[i % 2],
                               max_segments=6) for i in range(1000)]
    learned, info = train_policy(scenarios, random_state=seed)
    return learned, info


def experiment_h2(seed, quick, learned):
    policies = _policies(learned)
    n = 8 if quick else 40
    rows = []
    for regime in ('H', 'S'):
        for p_break in (0.0, .001, .01, .1):
            for qday in (False, True):
                scenarios = []
                for i in range(n):
                    s = make_scenario(SEED_BASE+10_000+i+int(qday)*1000+
                                      int(p_break*10000)*10000, regime,
                                      max_segments=3)
                    s.p_break, s.at_or_after_qday = p_break, qday
                    s.features = tuple(replace(f, p_break=p_break,
                                               at_or_after_qday=qday)
                                       for f in s.features)
                    scenarios.append(s)
                for name, policy in policies.items():
                    results = [_one(s, name, policy) for s in scenarios]
                    record = {'regime': regime, 'p_break': p_break, 'qday': qday,
                              'policy': name, 'n': n}
                    for key in ('violations', 'exposure', 'pool_bits',
                                'quantum_channel_s', 'payload_bytes', 'J'):
                        record[key] = _ci([r[key] for r in results], seed+len(rows)+len(key))
                    record['quantum_payload_fraction_per_packet_mean'] = _ci([
                        r['quantum_payload_bytes']/r['payload_bytes']
                        for r in results], seed+len(rows)+19)
                    record['quantum_payload_byte_share'] = _pooled_ratio_ci(
                        [r['quantum_payload_bytes'] for r in results],
                        [r['payload_bytes'] for r in results], seed+len(rows)+29)
                    rows.append(record)
    return {'rows': rows, 'seeds': {'start': SEED_BASE+10_000,
                                   'formula': 'start + packet + qday*1000 + int(p_break*10000)*10000'}}


def experiment_h2b(seed, quick, learned):
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import accuracy_score
    n = 40 if quick else 200
    base = SEED_BASE+100_000
    rows = []
    for padding in (None, 256, 1024):
        x, y, paid, raw = [], [], [], []
        for i in range(n):
            s = _fresh_scenario(base+i, 'H', gold=Level(i % 4),
                                predicted=Level(i % 4))
            result = _one(s, 'rule_table', RuleTablePolicy())
            wire = result['wire_bytes']
            observed = math.ceil(wire/padding)*padding if padding else wire
            x.append([observed])
            y.append(int(s.gold_levels[0] >= Level.L2))
            paid.append(observed-wire)
            raw.append(wire)
        split = n//2
        model = LogisticRegression(random_state=seed).fit(x[:split], y[:split])
        accuracy = accuracy_score(y[split:], model.predict(x[split:]))
        rows.append({'padding_bucket_bytes': padding or 0,
                     'accuracy': accuracy, 'test_n': n-split,
                     'padding_bytes': _ci(paid[split:], seed+(padding or 0)),
                     'raw_wire_bytes': _ci(raw[split:], seed+1+(padding or 0)),
                     'observed_wire_bytes': _ci([v[0] for v in x[split:]],
                                                seed+1+(padding or 0))})
    return {'rows': rows, 'seeds': {'start': base, 'count': n},
            'attacker_features': ['observed wire bytes'],
            'label': 'gold level at least L2; balanced by construction'}


def experiment_h3(seed, quick, learned):
    policies = _policies(learned)
    distances = [5, 10, 20, 35, 50, 75, 100]
    qbers = [.01, .04, .08, .12]
    reps = 4 if quick else 20
    rows = []
    for distance in distances:
        for qber in qbers:
            scenarios = [_fresh_scenario(SEED_BASE+200_000+i+100*distances.index(distance)+
                            1000*qbers.index(qber), 'H', distance=distance, qber=qber,
                            gold=Level.L3, predicted=Level.L3) for i in range(reps)]
            for name in ('rule_table', 'learned_clamped', 'all_M4', 'all_M5'):
                results = [_one(s, name, policies[name]) for s in scenarios]
                rows.append({'distance_km': distance, 'qber': qber, 'policy': name,
                             'mode_share': {m.value: _ci([r['effective'].count(m.value) for r in results],
                                                         seed+len(rows)+int(m.value[1])) for m in Mode},
                             'exposure': _ci([r['exposure'] for r in results], seed+len(rows)+20),
                             'violations': _ci([r['violations'] for r in results], seed+len(rows)+30)})
    starvation = []
    for bits in (0, 128, 255, 256, 300, 512, 1024):
        s = _fresh_scenario(SEED_BASE+201_000, 'H', gold=Level.L3,
                            predicted=Level.L3, pool_bits=bits)
        r = _one(s, 'all_M4', policies['all_M4'])
        starvation.append({'initial_pool_bits': bits, 'effective': r['effective'][0],
                           'violations': r['violations'], 'fallback_events': r['events']})
    return {'rows': rows, 'starvation': starvation,
            'seeds': {'start': SEED_BASE+200_000, 'reps_per_cell': reps}}


def experiment_h4(seed, quick, learned):
    rows = []
    reps = 4 if quick else 20
    for distance in (5, 10, 20, 30, 35, 50, 75, 100):
        for deadline in (60.0, DEFAULTS['tight_deadline_s']):
            for mode in Mode:
                results = []
                for i in range(reps):
                    s = _fresh_scenario(SEED_BASE+300_000+distance*100+i,
                                        'H', distance=distance, deadline=deadline,
                                        gold=Level.L3, predicted=Level.L3)
                    results.append(_one(s, 'all_'+mode.value, UniformPolicy(mode)))
                latency = _ci([r['latency_s'] for r in results],
                              seed+distance+len(rows))
                rows.append({'distance_km': distance, 'deadline_s': deadline,
                             'requested_mode': mode.value,
                             'effective_mode_share': {m.value: _mean([
                                 int(r['effective'][0] == m.value) for r in results])
                                 for m in Mode},
                             'added_latency_s': latency['mean'],
                             'fits_budget': _mean([r['latency_s'] <= deadline
                                                   for r in results]),
                             'n': reps, 'added_latency_ci95': latency['ci95']})
    return {'rows': rows, 'seeds': {'start': SEED_BASE+300_000},
            'tight_budget_s': DEFAULTS['tight_deadline_s']}


def _session_packets(session_seed, regime, k, base_link, tier=None):
    if tier is None:
        tier = _fresh_scenario(session_seed, regime).features[0].tier
    packets = []
    for i in range(k):
        s = _fresh_scenario(session_seed+i, regime)
        f = s.features[0]
        s.features = (replace(f, tier=tier,
                              distance_km=base_link.distance_km,
                              qber_estimate=_qber_estimate(session_seed+i,
                                                           base_link.qber),
                              rtt_s=base_link.rtt_s,
                              link_up=base_link.up,
                              saturation=base_link.channel.saturation),)
        packets.append(s)
    return packets


def _session(session_seed, regime, k, scarcity, learned):
    base = _fresh_scenario(session_seed, regime,
                           distance=scarcity.get('distance_km'))
    link = base.link
    if 'mask_bits' in scarcity:
        link.channel.mask_bits = scarcity['mask_bits']
    if 'pool_ratio' in scarcity:
        link.pool.level_bits *= scarcity['pool_ratio']
    packets = _session_packets(session_seed, regime, k, link,
                               tier=base.features[0].tier)
    policies = _policies(learned)
    results = {}
    for name, policy in policies.items():
        if name == 'whole_packet':
            # Every H5 packet has one field, so this assignment and state
            # trajectory are exactly the rule table's for the entire session.
            continue
        local = copy.deepcopy(link)
        sealer = ModeSealer(local)
        outcomes = []
        for i, packet in enumerate(packets):
            f = packet.features[0]
            packet.features = (replace(f, pool_bits=local.pool.level_bits),)
            req = _assign(name, policy, packet, local, sealer, i)
            outcomes.append(_live_packet(packet, req, local, sealer, i))
        results[name] = {'J': sum(r['J'] for r in outcomes),
                         'violations': sum(r['violations'] for r in outcomes)/k,
                         'session_violation': int(any(r['violations'] for r in outcomes)),
                         'exposure': sum(r['exposure'] for r in outcomes)/k,
                         'cost': sum(r['cost'] for r in outcomes)/k,
                         'mode_share': dict(Counter(m for r in outcomes for m in r['effective'])),
                         'final_pool_bits': local.pool.level_bits,
                         'final_mask_bits': local.channel.mask_bits}
    results['whole_packet'] = copy.deepcopy(results['rule_table'])
    return results


def _h5_cells():
    cells = []
    for k in H5_LEVELS['S1']:
        cells.append(('S1', k, k, {}))
    for mask in H5_LEVELS['S2']:
        cells.append(('S2', mask, 16, {'mask_bits': mask}))
    for ratio in H5_LEVELS['S3']:
        cells.append(('S3', ratio, 16, {'pool_ratio': ratio}))
    for distance in H5_LEVELS['S4']:
        cells.append(('S4', distance, 16, {'distance_km': distance}))
    for k, mask in H5_GRID:
        cells.append(('S1xS2', [k, mask], k, {'mask_bits': mask}))
    return cells


def _crossover(rows, axis, regime, name):
    subset = [r for r in rows if r['axis'] == axis and r['regime'] == regime]
    if axis == 'S1':
        ordered = sorted(subset, key=lambda r: r['level'])
    elif axis in ('S2', 'S3'):
        ordered = sorted(subset, key=lambda r: -r['level'])
    else:
        ordered = sorted(subset, key=lambda r: r['level'])
    for i, row in enumerate(ordered):
        if all(r['policies'][name]['paired_J_minus_best_uniform']['ci95'][1] < 0
               for r in ordered[i:]):
            return row['level']
    return 'no crossover on this axis'


def experiment_h5(seed, quick, learned):
    reps = QUICK_REPS if quick else H5_REPS
    rows = []
    for cell_id, (axis, level, k, scarcity) in enumerate(_h5_cells()):
        for regime_id, regime in enumerate(('H', 'S')):
            # All 200 seed starts are disjoint across cells and regimes.
            starts = [SEED_BASE+1_000_000+cell_id*1_000_000+
                      regime_id*100_000+i*100 for i in range(reps)]
            sessions = [_session(s, regime, k, scarcity, learned) for s in starts]
            best_uniform = min(UNIFORMS,
                key=lambda name: (_mean([s[name]['J'] for s in sessions]), name))
            policies = {}
            for name in POLICY_NAMES:
                packet_j = [s[name]['J']/k for s in sessions]
                oracle_j = [s['per_packet_oracle']['J']/k for s in sessions]
                uniform_j = [s[best_uniform]['J']/k for s in sessions]
                metrics = {}
                for metric in ('violations', 'session_violation', 'exposure', 'cost'):
                    metrics[metric] = _ci([s[name][metric] for s in sessions],
                                          seed+cell_id*100+regime_id*10+len(name)+len(metric))
                metrics['J'] = _ci(packet_j, seed+cell_id*100+regime_id*10+len(name)+1)
                metrics['J_regret_per_packet_oracle'] = _ci(
                    [a-b for a, b in zip(packet_j, oracle_j)],
                    seed+cell_id*100+regime_id*10+len(name)+2)
                metrics['paired_J_minus_best_uniform'] = _ci(
                    [a-b for a, b in zip(packet_j, uniform_j)],
                    seed+cell_id*100+regime_id*10+len(name)+3)
                for metric in ('violations', 'session_violation', 'exposure', 'cost'):
                    metrics['paired_'+metric+'_minus_best_uniform'] = _ci(
                        [s[name][metric]-s[best_uniform][metric] for s in sessions],
                        seed+cell_id*100+regime_id*10+len(name)+len(metric)+40)
                metrics['paired_J_regret_minus_best_uniform'] = metrics[
                    'paired_J_minus_best_uniform']
                policies[name] = metrics
            rows.append({'axis': axis, 'level': level, 'K': k,
                         'scarcity': scarcity, 'regime': regime,
                         'sessions': reps, 'seed_starts': starts,
                         'best_uniform_policy': best_uniform, 'policies': policies})
    crossover = {regime: {axis: {name: _crossover(rows, axis, regime, name)
                                 for name in ('rule_table', 'learned_raw', 'learned_clamped')}
                          for axis in H5_LEVELS} for regime in ('H', 'S')}
    return {'rows': rows, 'crossover': crossover,
            'levels': H5_LEVELS, 'grid': H5_GRID,
            'seed_formula': '700000000 + 1000000 + cell_id*1000000 + regime_id*100000 + session_id*100 + packet_index',
            'sessions_per_cell_per_regime': reps,
            'oracle_label': 'per-packet oracle; not a session optimum'}


def experiment_h6(seed, quick, learned):
    """C2b frozen BERT predictions, filtered by token softmax confidence."""
    import xml.etree.ElementTree as ET
    import torch
    from .corpus import make_corpus
    from .learned import BertNER, TAGS, decode_bio
    from .labels import result_from_spans
    from .types import iter_leaf_paths
    selection = json.loads(Path('results/c2b/selection.json').read_text())
    artifacts = [a for a in selection['artifacts'] if a['family'] == 'bert']
    artifact = sorted(artifacts, key=lambda a: a['seed'])[0]
    detector = BertNER(artifact['path'])
    examples = make_corpus(4 if quick else 24, 'heldout', seed+999)
    cache = []
    for example in examples:
        leaves = []
        for path, el in iter_leaf_paths(ET.fromstring(example.xml)):
            value = el.text or ''
            item = detector.tokenizer(value, add_special_tokens=True,
                                      return_offsets_mapping=True, return_tensors='pt')
            with torch.inference_mode():
                logits = detector.model(input_ids=item['input_ids'],
                                        attention_mask=item['attention_mask']).logits[0]
            probs = logits.softmax(-1)
            ids = probs.argmax(-1).tolist()[1:-1]
            confidence = probs.max(-1).values.tolist()[1:-1]
            leaves.append((path, value, item['offset_mapping'][0].tolist()[1:-1],
                           ids, confidence))
        cache.append((example, leaves))
    rows = []
    for threshold in (.1, .3, .5, .7, .9):
        misses, sensitive, exposure, fn_exposure, fn_excess, n = 0, 0, 0.0, 0.0, 0.0, 0
        for j, (example, leaves) in enumerate(cache):
            for path, value, offsets, ids, conf in leaves:
                tags = [TAGS[t] if p >= threshold else 'O' for t, p in zip(ids, conf)]
                predicted = result_from_spans(decode_bio(offsets, tags)).level
                gold = example.levels[path]
                if gold >= Level.L2:
                    sensitive += 1
                    misses += int(predicted < gold)
                s = _fresh_scenario(SEED_BASE+2_000_000+j*100+n, 'S',
                                    gold=gold, predicted=predicted, p_break=.1,
                                    qday=True)
                # Match the actual leaf size, while retaining a valid XML text leaf.
                s.segments = (Segment(b'x'*max(1, len(value.encode('utf-8'))),
                                      deadline_s=s.segments[0].deadline_s),)
                s.features = (replace(s.features[0], payload_bytes=len(s.segments[0].plaintext)),)
                actual = _one(s, 'rule_table', RuleTablePolicy())['exposure']
                exposure += actual
                if gold >= Level.L2 and predicted < gold:
                    fn_exposure += actual
                    gold_s = copy.deepcopy(s)
                    gold_s.features = (replace(s.features[0], predicted_level=gold),)
                    fn_excess += actual - _one(gold_s, 'rule_table',
                                               RuleTablePolicy())['exposure']
                n += 1
        rows.append({'threshold': threshold, 'misses': misses,
                     'sensitive': sensitive, 'miss_rate': misses/sensitive if sensitive else 0,
                     'exposure_per_leaf': exposure/n if n else 0,
                     'false_negative_exposure': fn_exposure,
                     'false_negative_excess_exposure': fn_excess,
                     'leaves': n})
    return {'rows': rows, 'detector_artifact': artifact['path'],
            'model_choice': 'Softmax of selected C2b BERT token logits; low-confidence tags become O',
            'seeds': {'corpus': seed+999, 'traffic_start': SEED_BASE+2_000_000}}


def _h7_features(scenario, tier, link):
    """Bind every network-link input before the H7 rule table sees a packet."""
    return replace(scenario.features[0], tier=tier,
                   distance_km=link.distance_km,
                   qber_estimate=_qber_estimate(scenario.seed, link.qber),
                   pool_bits=link.pool.level_bits, rtt_s=link.rtt_s,
                   link_up=link.up,
                   saturation=link.channel.saturation if link.channel else 'flat')


def experiment_h7(seed, quick, learned):
    rows = []
    rounds = 2 if quick else 10
    for n in (5, 10, 20, 50):
        for arch in ('star', 'mesh', 'star+witness'):
            for tier in ('intra', 'inter'):
                # Each tier starts from the same unspent network state.
                network = CommsNetwork.build(n, arch, seed=seed+n,
                                             init_fill_ratio=0.0)
                edges = [e for e in network.edges if e.tier == tier and
                         not (e.a == 'witness' or e.b == 'witness')]
                edges = edges[:min(len(edges), 12 if quick else 40)]
                outcomes = []
                links = {edge.link_id: network.link_state(edge, seed=seed+n,
                         options={'saturation': 'flat'}) for edge in edges}
                sealers = {key: ModeSealer(link) for key, link in links.items()}
                for turn in range(rounds):
                    network.advance(.25)
                    for index, edge in enumerate(edges):
                        link = links[edge.link_id]
                        s = _fresh_scenario(SEED_BASE+3_000_000+n*10_000+
                                            index*100+turn, 'H', gold=Level.L3,
                                            predicted=Level.L3)
                        s.link = link
                        s.features = (_h7_features(s, tier, link),)
                        request = RuleTablePolicy().assign(s.features)
                        outcomes.append(_live_packet(s, request, link,
                                                     sealers[edge.link_id], turn))
                count = len(outcomes)
                rows.append({'n_microgrids': n, 'topology': arch, 'tier': tier,
                    'edge_count': len(edges), 'rounds_per_edge': rounds,
                    'mode_share': {m.value: _ci([int(r['effective'][0] == m.value) for r in outcomes],
                                                  seed+n+len(rows)+int(m.value[1])) for m in Mode},
                    'exposure': _ci([r['exposure'] for r in outcomes], seed+n+len(rows)+10),
                    'starvation': _ci([int(any(e.get('reason') == 'pool_short'
                        for e in r['events'])) for r in outcomes], seed+n+len(rows)+11),
                    'downgrades': _ci([r['violations'] for r in outcomes], seed+n+len(rows)+12),
                    'mean_hub_share': _mean([network.shares[e.link_id] for e in edges]),
                    'mean_refill_bps': _mean([network.pools[e.pool_id].effective_refill_rate(
                        secret_fraction_bb84(network.params['qber'])) for e in edges])})
    return {'rows': rows, 'backend': 'analytic quantum backend only',
            'seeds': {'network': 'seed + n', 'traffic_start': SEED_BASE+3_000_000}}


def experiment_h8(seed, quick, learned):
    rows = []
    reps = 20 if quick else 200
    for f in (0.0, .1, .25, .5, .75, 1.0):
        qber = min(1.0, .01+.25*f)
        outcomes = []
        for i in range(reps):
            s = _fresh_scenario(SEED_BASE+4_000_000+int(f*1000)*1000+i,
                                'H', distance=30, qber=qber,
                                gold=Level.L3, predicted=Level.L3)
            outcomes.append(_one(s, 'all_M5', UniformPolicy(Mode.M5)))
        detection = m5_detection(f, k=128, trials=reps, seed=seed+int(f*1000))
        rows.append({'intercept_fraction': f, 'qber': qber,
                     'pqc_downgrade_share': _ci([int(r['effective'][0] == 'M2') for r in outcomes],
                                                seed+int(f*1000)),
                     'violations': _ci([r['violations'] for r in outcomes], seed+int(f*1000)+1),
                     'fallback_reasons': dict(Counter(e['reason'] for r in outcomes
                         for e in r['events'] if e['kind'] == 'fallback')),
                     'detection': detection})
    return {'rows': rows, 'seeds': {'start': SEED_BASE+4_000_000},
            'label': 'C3 M5 binomial sampling and fallback; statistical model, not QSDC secrecy proof'}


EXPERIMENTS = {'H2': experiment_h2, 'H2b': experiment_h2b,
               'H3': experiment_h3, 'H4': experiment_h4,
               'H5': experiment_h5, 'H6': experiment_h6,
               'H7': experiment_h7, 'H8': experiment_h8}


def run(exp='all', *, quick=False, seed=2027, out=Path('results/c5b')):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    start = time.perf_counter()
    learned, training = _training(seed)
    names = list(EXPERIMENTS) if exp == 'all' else [exp]
    summary = {'seed': seed, 'quick': quick, 'training': training,
               'training_seed_range': [202700001, 202701000],
               'model_choices': MODEL_CHOICES, 'experiments': {}}
    for name in names:
        begin = time.perf_counter()
        result = EXPERIMENTS[name](seed, quick, learned)
        data = {'experiment': name, 'seed': seed, 'quick': quick,
                'model_choices': MODEL_CHOICES, **result}
        payload = json.dumps(data, indent=2, sort_keys=True, allow_nan=False)+'\n'
        (out / (name+'.json')).write_text(payload)
        summary['experiments'][name] = {
            'sha256': hashlib.sha256(payload.encode()).hexdigest(),
            'rows': len(result.get('rows', []))}
        print(json.dumps({'experiment': name, 'wall_time_s': time.perf_counter()-begin,
                          **summary['experiments'][name]}, sort_keys=True), flush=True)
    (out / 'run.json').write_text(json.dumps(summary, indent=2, sort_keys=True)+'\n')
    print(json.dumps({'total_wall_time_s': time.perf_counter()-start}), flush=True)
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--exp', choices=['all', *EXPERIMENTS], default='all')
    parser.add_argument('--quick', action='store_true')
    parser.add_argument('--seed', type=int, default=2027)
    parser.add_argument('--out', type=Path, default=Path('results/c5b'))
    args = parser.parse_args(argv)
    run(args.exp, quick=args.quick, seed=args.seed, out=args.out)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
