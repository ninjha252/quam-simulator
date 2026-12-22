"""C4 sender-side mode selection and measured C3-ledger optimization.

All SegmentFeatures fields are visible at the sender. The QBER value is a
sample estimate, never the true link QBER. Gold labels and injected channel
failures live only in Scenario, outside every policy feature vector.
"""
from __future__ import annotations

import copy
import itertools
import random
from dataclasses import dataclass, replace

from .types import Level, Mode, REQUIRED
from .modes import LinkState, ModeSealer, QSDCChannel, Segment, resolve, exposure_weight
from .packet import encode


PARAMETERS = {
    'qber_samples': (512, 'Model choice: sender estimates errors from 512 samples'),
    'detector_error_rate': (0.15, 'Model choice: synthetic detector level error probability'),
    'tight_deadline_s': (0.5, 'Model choice: tighter control-message deadline'),
    'distance_band_km': (30.0, 'Calibration boundary for the rule table'),
    'pool_low_bits': (1024, 'Model choice: reserve threshold for rule table'),
    'm5_deadline_fraction': (0.5, 'Model choice: allow M5 half of the deadline'),
    'qber_rule_limit': (0.08, 'Model choice: conservative quantum-link rule cutoff'),
    'p_break_m3_min': (0.01, 'Model choice: require this break probability before L2 requests M3'),
    'oracle_exact_max': (8, 'Exact product search through eight segments'),
    'oracle_beam_width': (16, 'Model choice: prefix beam search above exact limit'),
    'W_viol': (1e9, 'Model choice: lexicographic priority on H violations in studied range'),
    'W_exp': (1e4, 'Model choice: price per weighted exposed segment'),
    'level_weight_L0': (0.0, 'Model choice: public leaf has no sensitive exposure'),
    'level_weight_L1': (1.0, 'Model choice: relative low-sensitivity exposure'),
    'level_weight_L2': (2.0, 'Model choice: relative medium-sensitivity exposure'),
    'level_weight_L3': (4.0, 'Model choice: relative high-sensitivity exposure'),
    'w_pool': (0.01, 'Model choice: price per QKD or QSDC mask bit'),
    'w_qtime': (1.0, 'Model choice: price per quantum-channel second'),
    'w_bytes': (0.001, 'Model choice: price per wire byte'),
    'w_lat': (1.0, 'Model choice: price per added second'),
    'bootstrap_reps': (200, 'Model choice: scenario bootstrap replicates'),
    'train_max_iter': (50, 'Model choice: small deterministic boosting fit'),
}
DEFAULTS = {name: value for name, (value, _) in PARAMETERS.items()}
FEATURE_NAMES = (
    'predicted_level', 'payload_bytes', 'deadline_s', 'tier', 'distance_km',
    'qber_estimate', 'pool_bits', 'rtt_s', 'link_up', 'saturation', 'regime',
    'position', 'segment_count', 'p_break', 'at_or_after_qday',
)


@dataclass(frozen=True)
class SegmentFeatures:
    """Sender-visible detector output, telemetry, and public threat assumptions.

    predicted_level is the detector decision; payload_bytes is the XML leaf's
    UTF-8 length; deadline_s is its service budget; tier and distance_km come
    from the selected communications edge; qber_estimate is sampled link
    telemetry; pool_bits and rtt_s are local link telemetry; link_up is link
    status; saturation is the selected M5 model; regime, p_break and
    at_or_after_qday are operator scenario settings; position and segment_count
    are packet structure known before sealing.
    """
    predicted_level: Level
    payload_bytes: int
    deadline_s: float
    tier: str
    distance_km: float
    qber_estimate: float
    pool_bits: float
    rtt_s: float
    link_up: bool
    saturation: str
    regime: str
    position: int
    segment_count: int
    p_break: float = 0.0
    at_or_after_qday: bool = False


@dataclass
class Scenario:
    seed: int
    features: tuple[SegmentFeatures, ...]
    gold_levels: tuple[Level, ...]
    segments: tuple[Segment, ...]
    link: LinkState
    regime: str
    p_break: float
    at_or_after_qday: bool


class Policy:
    def assign(self, packet_features) -> list[Mode]:
        raise NotImplementedError


class UniformPolicy(Policy):
    def __init__(self, mode):
        self.mode = Mode(mode)

    def assign(self, packet_features):
        return [self.mode] * len(packet_features)


class WholePacketPolicy(Policy):
    """Di Santo-style whole-packet comparison at highest predicted level."""
    def __init__(self, rule=None):
        self.rule = rule or RuleTablePolicy()

    def assign(self, packet_features):
        if not packet_features:
            return []
        high = max(f.predicted_level for f in packet_features)
        mode = self.rule.assign([replace(packet_features[0], predicted_level=high)])[0]
        return [mode] * len(packet_features)


class RuleTablePolicy(Policy):
    """Readable level/tier/distance/pool rule table, then M5 time gate."""
    def __init__(self, **overrides):
        self.params = dict(DEFAULTS, **overrides)
        self.table = {}
        for level in Level:
            for tier in ('intra', 'inter'):
                for distance_band in ('near', 'far'):
                    for pool_band in ('low', 'high'):
                        mode = {Level.L0: Mode.M0, Level.L1: Mode.M1,
                                Level.L2: Mode.M2, Level.L3: Mode.M4}[level]
                        if level is Level.L2 and pool_band == 'high' and (
                                tier == 'intra' or distance_band == 'near'):
                            mode = Mode.M3
                        self.table[level, tier, distance_band, pool_band] = mode

    def assign(self, packet_features):
        out = []
        p = self.params
        for f in packet_features:
            level = Level(f.predicted_level)
            near = f.distance_km <= p['distance_band_km']
            pool_high = f.pool_bits >= p['pool_low_bits']
            good = f.link_up and f.qber_estimate <= p['qber_rule_limit']
            mode = self.table[level, f.tier, 'near' if near else 'far',
                              'high' if pool_high else 'low']
            if level is Level.L1 and f.at_or_after_qday:
                mode = Mode.M2
            if level is Level.L2 and (not good or f.p_break < p['p_break_m3_min']):
                mode = Mode.M2
            if level is Level.L3:
                channel = QSDCChannel(saturation=f.saturation)
                rate = channel.rate(f.distance_km)
                if (f.link_up and rate > 0 and
                        8*f.payload_bytes/rate +
                        channel.params['qsdc_classical_rtts']*f.rtt_s <=
                        p['m5_deadline_fraction']*f.deadline_s):
                    mode = Mode.M5
            out.append(mode)
        return out


def clamp_required(requested, packet_features):
    """Lift disallowed requests using predicted levels; detector misses remain."""
    out = []
    for mode, f in zip(requested, packet_features):
        mode = Mode(mode)
        if mode not in REQUIRED[Level(f.predicted_level)]:
            mode = {Level.L1: Mode.M1, Level.L2: Mode.M2,
                    Level.L3: Mode.M4}.get(Level(f.predicted_level), Mode.M0)
        out.append(mode)
    return out


def make_scenario(seed, regime='H', shifted=False, *, max_segments=2, **overrides):
    """Seeded synthetic packet. Shifted links use longer, noisier bands."""
    p = dict(DEFAULTS, **overrides)
    rng = random.Random(seed)
    tier = rng.choice(('intra', 'inter'))
    distance = (rng.uniform(7, 10) if tier == 'intra' else rng.uniform(65, 100)) if shifted else (
        rng.uniform(0.2, 7) if tier == 'intra' else rng.uniform(3, 65))
    qber = rng.uniform(0.06, 0.12) if shifted else rng.uniform(0.001, 0.06)
    pool = rng.choice((0, 128, 256, 512, 1024, 4096, 20000))
    rtt = rng.uniform(0.005, 0.04)
    up = rng.random() >= 0.08
    saturation = rng.choice(('flat', 'loss_scaled'))
    p_break = rng.choice((0.0, 1e-3, 1e-2, 0.1))
    qday = rng.choice((False, True))
    n = rng.randint(1, max_segments)
    gold = tuple(Level(rng.randrange(4)) for _ in range(n))
    segments = []
    features = []
    for i, level in enumerate(gold):
        size = rng.choice((4, 8, 16, 32, 64))
        deadline = rng.choice((60.0, p['tight_deadline_s']))
        predicted = level
        if rng.random() < p['detector_error_rate']:
            predicted = Level(rng.choice([int(x) for x in Level if x != level]))
        errors = sum(rng.random() < qber for _ in range(p['qber_samples']))
        estimate = errors / p['qber_samples']
        segments.append(Segment(b'x'*size, deadline_s=deadline))
        features.append(SegmentFeatures(predicted, size, deadline, tier, distance,
                                        estimate, pool, rtt, up, saturation, regime,
                                        i, n, p_break, qday))
    link = LinkState.analytic(distance_km=distance, qber=qber, rtt_s=rtt,
                              up=up, pool_bits=pool, seed=seed)
    link.channel = QSDCChannel(saturation=saturation, seed=seed)
    return Scenario(seed, tuple(features), gold, tuple(segments), link,
                    regime, p_break, qday)


def score_assignment(scenario, requested, **overrides):
    """Resolve and seal on a deep copy, then read only C3 ledger totals."""
    p = dict(DEFAULTS, **overrides)
    requested = tuple(Mode(m) for m in requested)
    if len(requested) != len(scenario.segments):
        raise ValueError('one requested mode per segment required')
    original = scenario.link
    before = (original.pool.level_bits, copy.deepcopy(original.ledger.to_dict()),
              copy.deepcopy(original.reservations), original.reserved_bits,
              original.consumed_bits)
    link = copy.deepcopy(original)
    effective, events = resolve(scenario.segments, scenario.gold_levels,
                                requested, link, scenario.regime)
    xml = '<root>' + ''.join('<field>'+s.plaintext.decode('ascii')+'</field>'
                            for s in scenario.segments) + '</root>'
    labels = {f'/root[1]/field[{i+1}]': m for i, m in enumerate(effective)}
    packet = encode(xml, labels, method='POST', target='/sep', host='mgcc',
                    txn_id='c4:1', counter=1, sealer=ModeSealer(link),
                    mac_key=b'c4-descriptor', seed=scenario.seed)
    link.assert_consumed()
    link.ledger.packet(packet)
    totals = link.ledger.to_dict()['totals']
    violations = totals.get('violations', 0) if scenario.regime == 'H' else 0
    exposure = sum(p['level_weight_'+level.name] * exposure_weight(mode, {
        'p_break': scenario.p_break, 'at_or_after_qday': scenario.at_or_after_qday})
        for level, mode in zip(scenario.gold_levels, effective))
    terms = {'pool_bits': totals.get('qkd_pool_bits', 0) +
             totals.get('qsdc_mask_debit_bits', 0) - totals.get('qsdc_mask_credit_bits', 0),
             'quantum_channel_s': totals.get('quantum_channel_time_s', 0),
             'wire_bytes': totals.get('wire_bytes', 0),
             'latency_s': totals.get('added_latency_s', 0)}
    cost = sum(terms[k]*p[w] for k, w in (
        ('pool_bits', 'w_pool'), ('quantum_channel_s', 'w_qtime'),
        ('wire_bytes', 'w_bytes'), ('latency_s', 'w_lat')))
    objective = p['W_viol']*violations + p['W_exp']*exposure + cost
    after = (original.pool.level_bits, original.ledger.to_dict(),
             original.reservations, original.reserved_bits, original.consumed_bits)
    assert before == after, 'oracle evaluation mutated live link state'
    return {'J': objective, 'violations': violations, 'exposure': exposure,
            **terms, 'requested': [m.value for m in requested],
            'effective': [m.value for m in effective], 'events': events}


class OraclePolicy(Policy):
    """Exact prefix search through oracle_exact_max; prefix beam beyond it.

    Only quantum requests that deterministically become M2 before a channel
    attempt are omitted. Other modes are retained, including for L0, because
    an M5 attempt advances seeded sampling state for later segments.

    A prefix is resolved on its own copied link in packet order. Its effective
    modes, pool debits, channel time, and M5 sampling RNG state are therefore
    the same as in a complete assignment with that prefix. The bound includes
    only costs already incurred and nonnegative exposure and violation terms.
    It omits future costs and packet encoding, so it cannot exceed a completed
    score. A segment that can generate mask credit uses the reference search.
    The original product scorer remains available via assign_reference().
    """
    def __init__(self, scenario, **overrides):
        self.scenario = scenario
        self.params = dict(DEFAULTS, **overrides)
        self.best_result = None

    def _candidates(self, i):
        s = self.scenario
        f = s.features[i]
        link = s.link
        choices = [Mode.M0, Mode.M1, Mode.M2]
        if not link.up or s.segments[i].deadline_s < link.params['kms_latency_s']:
            return tuple(choices)
        reusable_m3 = link.m3_key is not None and link.m3_uses < link.params['m3_segments_per_key']
        if reusable_m3 or link.pool.level_bits >= 256:
            choices.append(Mode.M3)
        setup = 0 if link.wc_key is not None else 128
        if link.pool.level_bits >= setup + 128 + 8*f.payload_bytes:
            choices.append(Mode.M4)
        if link.channel is not None:
            rate = link.channel.rate(link.distance_km)
            if rate and (8*f.payload_bytes/rate +
                         link.channel.params['qsdc_classical_rtts']*link.rtt_s <=
                         s.segments[i].deadline_s):
                choices.append(Mode.M5)
        return tuple(choices)

    def assign_reference(self, packet_features):
        """Round 2 product search retained as the independent slow reference."""
        if tuple(packet_features) != self.scenario.features:
            raise ValueError('oracle scenario/features mismatch')
        n = len(packet_features)
        candidates = [self._candidates(i) for i in range(n)]
        if n <= self.params['oracle_exact_max']:
            assignments = itertools.product(*candidates)
        else:
            # Prefixes are scored as packets on the same initial link state.
            beam = [()]
            for i, choices in enumerate(candidates):
                prefixes = [prefix+(m,) for prefix in beam for m in choices]
                partial = Scenario(self.scenario.seed, self.scenario.features[:i+1],
                    self.scenario.gold_levels[:i+1], self.scenario.segments[:i+1],
                    self.scenario.link, self.scenario.regime, self.scenario.p_break,
                    self.scenario.at_or_after_qday)
                beam = sorted(prefixes, key=lambda x: (score_assignment(partial, x,
                    **self.params)['J'], tuple(m.value for m in x)))[:self.params['oracle_beam_width']]
            assignments = beam
        best = None
        for modes in assignments:
            result = score_assignment(self.scenario, modes, **self.params)
            key = (result['J'], tuple(m.value for m in modes))
            if best is None or key < best[0]:
                best = (key, list(modes), result)
        self.best_result = best[2]
        return best[1]

    def assign(self, packet_features):
        if tuple(packet_features) != self.scenario.features:
            raise ValueError('oracle scenario/features mismatch')
        s, p = self.scenario, self.params
        n = len(packet_features)
        if n > p['oracle_exact_max'] or any(p[k] < 0 for k in
                ('W_viol', 'W_exp', 'w_pool', 'w_qtime', 'w_bytes', 'w_lat',
                 'level_weight_L0', 'level_weight_L1', 'level_weight_L2',
                 'level_weight_L3')) or any(seg.capacity_bits is not None and
                 seg.capacity_bits > len(seg.plaintext)*8 for seg in s.segments):
            return self.assign_reference(packet_features)
        candidates = [self._candidates(i) for i in range(n)]
        before = (s.link.pool.level_bits, copy.deepcopy(s.link.ledger.to_dict()),
                  copy.deepcopy(s.link.reservations), s.link.reserved_bits,
                  s.link.consumed_bits)
        # A feasible incumbent lets the prefix bound discard most products.
        initial = [Mode.M2] * n
        best_result = score_assignment(s, initial, **p)
        best_key = (best_result['J'], tuple(m.value for m in initial))
        best_modes = list(initial)
        threat = {'p_break': s.p_break, 'at_or_after_qday': s.at_or_after_qday}

        def visit(i, link, modes, effective, reservations, events, exposure):
            nonlocal best_key, best_modes, best_result
            if i == n:
                # The real codec and sealer score only complete prefixes that
                # can still beat the incumbent. All C3 state came from resolve.
                link.reservations = reservations
                xml = '<root>' + ''.join('<field>'+seg.plaintext.decode('ascii')+
                    '</field>' for seg in s.segments) + '</root>'
                labels = {f'/root[1]/field[{j+1}]': mode
                          for j, mode in enumerate(effective)}
                packet = encode(xml, labels, method='POST', target='/sep',
                    host='mgcc', txn_id='c4:1', counter=1,
                    sealer=ModeSealer(link), mac_key=b'c4-descriptor', seed=s.seed)
                link.assert_consumed()
                link.ledger.packet(packet)
                totals = link.ledger.to_dict()['totals']
                violations = totals.get('violations', 0) if s.regime == 'H' else 0
                terms = {'pool_bits': totals.get('qkd_pool_bits', 0) +
                    totals.get('qsdc_mask_debit_bits', 0) -
                    totals.get('qsdc_mask_credit_bits', 0),
                    'quantum_channel_s': totals.get('quantum_channel_time_s', 0),
                    'wire_bytes': totals.get('wire_bytes', 0),
                    'latency_s': totals.get('added_latency_s', 0)}
                cost = sum(terms[k]*p[w] for k, w in (
                    ('pool_bits', 'w_pool'), ('quantum_channel_s', 'w_qtime'),
                    ('wire_bytes', 'w_bytes'), ('latency_s', 'w_lat')))
                objective = p['W_viol']*violations + p['W_exp']*exposure + cost
                key = (objective, tuple(m.value for m in modes))
                if key < best_key:
                    best_key, best_modes = key, list(modes)
                    best_result = {'J': objective, 'violations': violations,
                        'exposure': exposure, **terms,
                        'requested': [m.value for m in modes],
                        'effective': [m.value for m in effective],
                        'events': events}
                return
            for mode in candidates[i]:
                child = copy.deepcopy(link)
                got, new_events = resolve((s.segments[i],), (s.gold_levels[i],),
                    (mode,), child, s.regime)
                new_reservations = reservations + child.reservations
                child.reservations = []
                new_exposure = (exposure + p['level_weight_'+s.gold_levels[i].name] *
                    exposure_weight(got[0], threat))
                entries = child.ledger.entries.values()
                total = lambda name: sum(row.get(name, 0) for row in entries)
                violations = total('violations') if s.regime == 'H' else 0
                lower = p['W_viol']*violations + p['W_exp']*new_exposure + (
                    p['w_qtime']*total('quantum_channel_time_s') +
                    p['w_bytes']*total('wire_bytes') +
                    p['w_lat']*total('added_latency_s'))
                lower += p['w_pool']*(total('qkd_pool_bits') +
                    total('qsdc_mask_debit_bits') -
                    total('qsdc_mask_credit_bits'))
                if lower > best_key[0]:
                    continue
                adjusted = [dict(event, segment=i) if 'segment' in event else event
                            for event in new_events]
                visit(i+1, child, modes+(mode,), effective+(got[0],),
                    new_reservations, events+adjusted, new_exposure)

        visit(0, copy.deepcopy(s.link), (), (), [], [], 0.0)
        after = (s.link.pool.level_bits, s.link.ledger.to_dict(),
                 s.link.reservations, s.link.reserved_bits, s.link.consumed_bits)
        assert before == after, 'oracle evaluation mutated live link state'
        self.best_result = best_result
        return best_modes


def feature_vector(f):
    """No gold, injected-failure, or attacker state enters training."""
    return [float(int(f.predicted_level)), f.payload_bytes, f.deadline_s,
            float(f.tier == 'inter'), f.distance_km, f.qber_estimate,
            f.pool_bits, f.rtt_s, float(f.link_up), float(f.saturation == 'loss_scaled'),
            float(f.regime == 'S'), f.position, f.segment_count, f.p_break,
            float(f.at_or_after_qday)]


class LearnedPolicy(Policy):
    def __init__(self, model):
        self.model = model

    def assign(self, packet_features):
        return [Mode(label) for label in self.model.predict(
            [feature_vector(f) for f in packet_features])]


def train_policy(scenarios, *, random_state=2027, max_iter=None):
    """Lazy sklearn import, seeded gradient boosting oracle imitation."""
    from sklearn.ensemble import HistGradientBoostingClassifier
    x, y = [], []
    for scenario in scenarios:
        oracle = OraclePolicy(scenario).assign(scenario.features)
        x.extend(feature_vector(f) for f in scenario.features)
        y.extend(m.value for m in oracle)
    model = HistGradientBoostingClassifier(random_state=random_state,
        max_iter=max_iter or DEFAULTS['train_max_iter'], min_samples_leaf=2,
        max_leaf_nodes=15)
    model.fit(x, y)
    return LearnedPolicy(model), {'scenarios': len(scenarios), 'segments': len(y),
                                   'class_counts': {m.value: y.count(m.value) for m in Mode}}
