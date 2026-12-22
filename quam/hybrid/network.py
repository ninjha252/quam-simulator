"""BUILD_PLAN 1a, H3, H7: typed, pairwise fiber and key-supply model.

Ranges are assumptions informed by the cited designs, not population statistics.
QSDC forwarding through relays is not modelled. Field IEDs are endpoints, not
quantum relays. Hub transmitter sharing and trusted-node exposure are model choices.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import math
import random
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Mapping, Optional, Tuple

from quam.net import qtopology as qt
from quam.net.builder import _dev_id, feeder_sizing
from quam.quantum.analytic import QKDKeyPool, QKDLinkParameters, secret_fraction_bb84
from . import modes

PARAMETERS = {
    'dispersed_share': (0.1, 'Model choice: independent intra dispersed-site probability'),
    'regional_share': (0.1, 'Model choice: independent inter regional-stress probability'),
    'alpha_db_per_km': (0.2, 'QKDLinkParameters SMF-28 at 1550 nm default'),
    'connector_db': (1.0, 'Model choice: total connector insertion loss per edge'),
    'hub_budget_bps': (1000000.0, 'Model choice: raw zero-loss transmitter budget per owner hub'),
    'capacity_bits': (1000000.0, 'Model choice: pairwise key storage capacity'),
    'init_fill_ratio': (0.3, 'QKDKeyPool default; assumed existing post-processed keys'),
    'qber': (0.01, 'Model choice: clean-link BB84 error probability'),
    'direct_reach_km': (100.0, 'C3 upper calibration limit; may be reduced, never extended'),
    'propagation_km_s': (200000.0, 'Model choice: approximately c/1.5 in fiber'),
    'processing_s': (0.001, 'Model choice: total classical RTT processing term'),
    'trusted_node_exposure': (1.0, 'Model choice: conservative exposure conditional on any trusted node'),
}
DEFAULTS = {k: v[0] for k, v in PARAMETERS.items()}
LABELS = [
    'assumptions informed by the cited designs, not population statistics',
    'Distance evidence: BUILD_PLAN 1a, NYSERDA Clarkson Avenue and Evans et al. IPC 2019',
    'Hub-share model choice: one emitting owner per edge; receivers have no transmitter debit',
    'Owner: DERMS first, witness second, otherwise canonical first MG; all owned tiers share its budget',
    'QSDC forwarding through relays is not modelled',
    'Trusted-node exposure: any trusted node activates the configured C3 exposure parameter',
    'Beyond direct reach: ceil(distance/direct_reach)-1 trusted intermediate nodes; no repeater simulation',
    'Long-edge QKD uses full-distance attenuation conservatively; no relay rate benefit is claimed',
    'Refill is analytic asymptotic BB84 supply, not C3 finite-block authenticated net yield',
    'Witness links are QKD-only notary links, not command flows',
]


def _nonnegative(name, value):
    if not math.isfinite(value) or value < 0:
        raise ValueError(name + ' must be finite and nonnegative')


@dataclass(frozen=True)
class CommsEdge:
    a: str
    b: str
    tier: str
    fiber_km: float
    loss_db: float
    qsdc_capable: bool
    pool_id: str
    relay_hops: int = 0
    trusted_nodes: int = 0

    def __post_init__(self):
        if self.a == self.b or self.tier not in {'intra', 'inter'}:
            raise ValueError('invalid endpoints or tier')
        if self.pool_id != qt.link_key(self.a, self.b):
            raise ValueError('pool_id must be the canonical link key')
        for name in ('fiber_km', 'loss_db', 'relay_hops', 'trusted_nodes'):
            _nonnegative(name, getattr(self, name))
        if any(type(v) is not int for v in (self.relay_hops, self.trusted_nodes)):
            raise ValueError('relay counts must be integers')
        if self.qsdc_capable and (self.fiber_km > 100 or self.relay_hops or self.trusted_nodes):
            raise ValueError('QSDC requires direct calibrated fiber')

    @property
    def link_id(self):
        return self.pool_id


class CommsNetwork:
    """Pairwise pools sharing owner transmitter time (a model choice).

    The inter set is architecture.all_links union peer_links(n, 'utility').
    Intra endpoints use the existing ieee13 sizing and DER-controller/IED names.
    These are idealized direct quantum field links, not electrical line lengths.
    """

    def __init__(self, edges: Tuple[CommsEdge, ...], *, seed=2027,
                 demand_weights: Optional[Mapping[str, float]] = None, **options):
        unknown = set(options) - set(DEFAULTS)
        if unknown:
            raise ValueError('unknown network options: ' + str(sorted(unknown)))
        self.params = dict(DEFAULTS, **options)
        for key, value in self.params.items():
            _nonnegative(key, value)
        for key in ('dispersed_share', 'regional_share', 'init_fill_ratio', 'qber', 'trusted_node_exposure'):
            if self.params[key] > 1:
                raise ValueError(key + ' must be in [0,1]')
        if not 0 < self.params['direct_reach_km'] <= 100 or self.params['propagation_km_s'] <= 0:
            raise ValueError('invalid reach or propagation speed')
        self.seed = seed
        self.edges = tuple(sorted(edges, key=lambda e: e.link_id))
        self.by_id = {e.link_id: e for e in self.edges}
        if len(self.by_id) != len(self.edges):
            raise ValueError('duplicate edge')
        self.hubs = {}
        for e in self.edges:
            owner = (qt.DERMS_ID if qt.DERMS_ID in (e.a, e.b) else
                     qt.WITNESS_ID if qt.WITNESS_ID in (e.a, e.b) else qt.link_ends(e.link_id)[0])
            self.hubs[e.link_id] = owner
        weights = {e.link_id: 1.0 for e in self.edges}
        if demand_weights is not None:
            if set(demand_weights) != set(weights):
                raise ValueError('demand_weights must cover exactly all edges')
            weights.update(demand_weights)
        totals = {}
        for key, weight in weights.items():
            _nonnegative('demand weight', weight)
            hub = self.hubs[key]
            totals[hub] = totals.get(hub, 0) + weight
        if any(v <= 0 for v in totals.values()):
            raise ValueError('each hub must have positive total demand')
        self.shares = {k: weights[k] / totals[self.hubs[k]] for k in weights}
        self.pools = {}
        for e in self.edges:
            # Encode all measured loss in the existing analytic distance factor.
            # Zero km + nonzero connector loss is handled in the base rate.
            lp = QKDLinkParameters(distance_km=e.fiber_km,
                fiber_loss_db_per_km=e.loss_db/e.fiber_km if e.fiber_km else 0.0)
            raw = self.params['hub_budget_bps'] * self.shares[e.link_id]
            if not e.fiber_km:
                raw *= 10 ** (-e.loss_db / 10)
            self.pools[e.pool_id] = QKDKeyPool(self.params['capacity_bits'], raw,
                                            self.params['init_fill_ratio'], lp)

    @classmethod
    def build(cls, n=5, arch='star', *, seed=2027, fixed_distance_km=None,
              feeder='ieee13', demand_weights=None, **options):
        if type(n) is not int or not 3 <= n <= 50 or arch not in {'star', 'mesh', 'star+witness'}:
            raise ValueError('use n=3..50 and star, mesh, or star+witness')
        # Validate options before sampling or deriving relay counts.
        validated = cls((), seed=seed, **options)
        p = validated.params
        if fixed_distance_km is not None:
            _nonnegative('fixed_distance_km', fixed_distance_km)
        if feeder not in {'ieee13', 'ieee34', 'ieee123'}:
            raise ValueError('unknown feeder sizing')
        inter = set(qt.architecture(n, arch)['all_links']) | set(qt.peer_links(n, 'utility'))
        sizing = feeder_sizing(feeder)
        devices = [_dev_id(role, f'mg{i}', k) for i in range(n)
                   for role, count in (('ied', sizing['n_ied']), ('der_ctrl', sizing['n_der']))
                   for k in range(count)]
        tiers = dict.fromkeys(inter, 'inter')
        tiers.update(dict.fromkeys(qt.field_links(devices), 'intra'))
        rng = random.Random(seed)
        edges = []
        for key, tier in sorted(tiers.items()):
            if fixed_distance_km is None:
                stress = rng.random() < p['dispersed_share' if tier == 'intra' else 'regional_share']
                bounds = ((5, 10) if stress else (0.2, 2)) if tier == 'intra' else ((50, 100) if stress else (3, 30))
                distance = rng.uniform(*bounds)
            else:
                distance = float(fixed_distance_km)
            nodes = max(0, math.ceil(distance / p['direct_reach_km']) - 1)
            a, b = qt.link_ends(key)
            edges.append(CommsEdge(a, b, tier, distance,
                p['alpha_db_per_km'] * distance + p['connector_db'],
                distance <= p['direct_reach_km'] and nodes == 0, key, nodes, nodes))
        network = cls(tuple(edges), seed=seed, demand_weights=demand_weights, **options)
        network.config = dict(n=n, arch=arch, seed=seed, feeder=feeder,
                              fixed_distance_km=fixed_distance_km)
        return network

    def advance(self, dt_s):
        _nonnegative('dt_s', dt_s)
        fraction = secret_fraction_bb84(self.params['qber'])
        return {key: pool.refill(fraction, dt_s) for key, pool in self.pools.items()}

    def starvation(self, bits=256):
        """Report consume feasibility and failed draws separately per edge.

        Match frozen QKDKeyPool.consume's absolute 1e-12 bit tolerance,
        including its unconditional success for zero bits. Clamp reported
        levels to zero: tolerated draws can leave tiny negative residuals.
        The shared underlying pool and its accounting are not modified.
        """
        _nonnegative('bits', bits)
        return {key: dict(starved=not (bits == 0 or pool.level_bits + 1e-12 >= bits),
                         level_bits=max(0.0, pool.level_bits),
                         failed_consume_count=pool.failed_consume_count,
                         failed_consume_bits=pool.total_failed_consume_bits)
                for key, pool in self.pools.items()}

    def link_state(self, edge, *, seed=2027, qber=None, rtt_s=None, options=None):
        """Bridge to unmodified C3; pass saturation explicitly to enable M5.

        options accepts C3 parameters and saturation ('flat' or 'loss_scaled').
        QSDC forwarding through relays is not modelled: incapable edges get no
        channel, even when a caller supplies saturation. C3 exposure helpers can
        consume the returned state's params directly.
        """
        if self.by_id.get(edge.link_id) != edge:
            raise ValueError('edge does not belong to this network')
        opts = dict(options or {})
        saturation = opts.pop('saturation', None)
        if saturation is not None and saturation not in {'flat', 'loss_scaled'}:
            raise ValueError('invalid saturation')
        exposure = opts.get('trusted_node_exposure', self.params['trusted_node_exposure'])
        _nonnegative('trusted_node_exposure', exposure)
        if exposure > 1:
            raise ValueError('exposure must be in [0,1]')
        opts['trusted_node_exposure'] = exposure if edge.trusted_nodes else 0.0
        rtt = 2 * edge.fiber_km / self.params['propagation_km_s'] + self.params['processing_s']
        state = modes.LinkState(edge.fiber_km, self.params['qber'] if qber is None else qber,
            rtt if rtt_s is None else rtt_s, opts.get('up', True), self.pools[edge.pool_id],
            seed=seed, options=opts, link_id=edge.link_id)
        if edge.qsdc_capable and not edge.relay_hops and not edge.trusted_nodes and edge.fiber_km <= self.params['direct_reach_km']:
            if saturation is not None:
                state.channel = modes.QSDCChannel(saturation=saturation, **dict(opts, seed=seed))
        return state

    def rows(self):
        fraction = secret_fraction_bb84(self.params['qber'])
        return [dict(asdict(e), link_id=e.link_id, hub=self.hubs[e.link_id],
                     hub_share=self.shares[e.link_id],
                     allocated_raw_bps=self.params['hub_budget_bps']*self.shares[e.link_id],
                     distance_adjusted_refill_bps=self.pools[e.pool_id].distance_adjusted_refill_rate(),
                     refill_bps=self.pools[e.pool_id].effective_refill_rate(fraction)) for e in self.edges]

    def summary(self):
        tiers = {}
        for tier in ('intra', 'inter'):
            subset = [e for e in self.edges if e.tier == tier]
            distances = sorted(e.fiber_km for e in subset)
            def quantile(q):
                if not distances:
                    return None
                pos = (len(distances)-1)*q
                lo, hi = math.floor(pos), math.ceil(pos)
                return distances[lo] + (distances[hi]-distances[lo])*(pos-lo)
            tiers[tier] = dict(edges=len(subset), distance_quantiles_km={str(q): quantile(q) for q in (0, .25, .5, .75, 1)},
                               qsdc_capable_share=sum(e.qsdc_capable for e in subset)/len(subset) if subset else None)
        return dict(config=getattr(self, 'config', {'seed': self.seed}), labels=LABELS,
                    parameters=self.params, parameter_rationale={k: v[1] for k, v in PARAMETERS.items()},
                    tiers=tiers, hubs={hub: dict(budget_bps=self.params['hub_budget_bps'],
                        share_sum=math.fsum(self.shares[k] for k in self.shares if self.hubs[k] == hub))
                        for hub in sorted(set(self.hubs.values()))}, edges=self.rows())

    def table_bytes(self):
        rows = self.rows()
        stream = io.StringIO(newline='')
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]) if rows else [], lineterminator='\n')
        writer.writeheader()
        writer.writerows(rows)
        return stream.getvalue().encode()

    def write_tables(self, out):
        out = Path(out)
        out.mkdir(parents=True, exist_ok=True)
        (out / 'edges.csv').write_bytes(self.table_bytes())
        (out / 'edges.json').write_text(json.dumps(self.rows(), indent=2, sort_keys=True)+'\n')
        (out / 'summary.json').write_text(json.dumps(self.summary(), indent=2, sort_keys=True)+'\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--n', type=int, default=5)
    parser.add_argument('--arch', choices=['star', 'mesh', 'star+witness'], default='star')
    parser.add_argument('--seed', type=int, default=2027)
    parser.add_argument('--fixed-distance-km', type=float)
    parser.add_argument('--out', type=Path, default=Path('results/c5a'))
    args = parser.parse_args()
    network = CommsNetwork.build(args.n, args.arch, seed=args.seed, fixed_distance_km=args.fixed_distance_km)
    network.write_tables(args.out)
    print(json.dumps(dict(n=args.n, arch=args.arch, edges=len(network.edges), out=str(args.out)), sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
