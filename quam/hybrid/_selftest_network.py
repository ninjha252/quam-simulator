"""C5a acceptance checks, no persistent writes or network access."""
import math
import random
import time
from dataclasses import replace
import xml.etree.ElementTree as ET

from quam.net import qtopology as qt
from .network import CommsEdge, CommsNetwork, LABELS
from . import modes, packet
from .types import Mode, Level


def rejects(call):
    try:
        call()
    except ValueError:
        return
    raise AssertionError('expected ValueError')


def roundtrip(network, edge, requested, effective):
    state = network.link_state(edge, seed=2027, qber=0,
                               options={'saturation': 'flat'})
    got, events = modes.resolve([modes.Segment(b'abc')], [Level.L3], [requested], state, 'S')
    assert got == [effective], events
    xml = '<root><value>abc</value></root>'
    p = packet.encode(xml, {'/root[1]/value[1]': got[0]}, method='POST', target='/sep',
        host='mgcc', txn_id='c5a:'+requested.value, counter=1,
        sealer=modes.ModeSealer(state), mac_key=b'c5a-descriptor', seed=2027)
    state.assert_consumed()
    decoded = packet.decode(p.http_bytes(), p.quantum_frames, p.quantum_payloads,
        sealer=modes.ModeSealer(state), mac_key=b'c5a-descriptor', replay=packet.ReplayGuard())
    assert ET.canonicalize(xml) == ET.canonicalize(decoded.xml)
    state.ledger.packet(p)
    assert state.link_id == edge.link_id and state.pool is network.pools[edge.pool_id]
    assert math.isclose(state.rtt_s, 2*edge.fiber_km/200000+.001)
    return state


def main():
    start = time.perf_counter()
    from quam.deploy.spec import DeploymentSpec
    from quam.quantum.sequence_provider import SequenceQuantumLinkProvider

    cfg = DeploymentSpec.from_dict({
        'microgrids': [{'id': f'mg{i}'} for i in range(3)],
        'comms': {'qkd_links': ['mg0-mg2']},
    }).to_scenario_config()
    assert cfg.params['deployment']['qkd_links'] == ['mg0-mg2']
    assert qt.resolve_qkd_links(cfg.params, cfg.n_microgrids) is None
    promoted = replace(cfg, params=dict(cfg.params, qkd_links=['mg0-mg2']))
    assert qt.resolve_qkd_links(promoted.params, promoted.n_microgrids) == ['mg0-mg2']
    try:
        SequenceQuantumLinkProvider().setup(promoted, random.Random(2027))
    except RuntimeError as exc:
        assert str(exc) == ('qkd_topology / qkd_links are supported on the analytic '
                            'quantum backend only; the SeQUeNCe substrate keys the chain')
        print('A3: nested links -> None; promoted -> mg0-mg2; SeQUeNCe rejected: ' + str(exc))
    else:
        raise AssertionError('SeQUeNCe must reject explicit links before worker startup')
    for n in (3, 5, 50):
        for arch in ('star', 'mesh', 'star+witness'):
            net = CommsNetwork.build(n, arch)
            expected = set(qt.architecture(n, arch)['all_links']) | set(qt.peer_links(n, 'utility'))
            assert {e.link_id for e in net.edges if e.tier == 'inter'} == expected
            expected_intra = set(qt.field_links([f'{role}.mg{i}.{k}' for i in range(n)
                for role in ('ied', 'der_ctrl') for k in range(2)]))
            assert {e.link_id for e in net.edges if e.tier == 'intra'} == expected_intra
            assert len(net.pools) == len(net.edges)
            assert len({id(p) for p in net.pools.values()}) == len(net.edges)
            for e in net.edges:
                d = e.fiber_km
                assert ((.2 <= d <= 2 or 5 <= d <= 10) if e.tier == 'intra' else (3 <= d <= 30 or 50 <= d <= 100))
                assert math.isclose(e.loss_db, .2*d+1)
            assert net.table_bytes() == CommsNetwork.build(n, arch).table_bytes()
            assert net.table_bytes() != CommsNetwork.build(n, arch, seed=2028).table_bytes()
            for hub in set(net.hubs.values()):
                assert math.isclose(sum(net.shares[k] for k in net.shares if net.hubs[k] == hub), 1)
                assert math.isclose(sum(r['allocated_raw_bps'] for r in net.rows() if r['hub'] == hub), 1e6)
    print('A4/A5: exact architecture + utility union, all intra edges, ranges and deterministic CSV for 9 networks')
    for distance in (0, 2, 30, 100, 100.001, 250):
        net = CommsNetwork.build(fixed_distance_km=distance)
        assert all(e.fiber_km == distance and e.qsdc_capable == (distance <= 100) for e in net.edges)
    for stress in (0, 1):
        net = CommsNetwork.build(dispersed_share=stress, regional_share=stress)
        for e in net.edges:
            lo, hi = ((5, 10) if stress else (.2, 2)) if e.tier == 'intra' else ((50, 100) if stress else (3, 30))
            assert lo <= e.fiber_km <= hi
    net = CommsNetwork.build(fixed_distance_km=1)
    edge = next(e for e in net.edges if e.tier == 'intra')
    assert net.link_state(edge).channel is None  # Saturation remains explicit.
    for mode in (Mode.M3, Mode.M4, Mode.M5):
        roundtrip(net, edge, mode, mode)
    far = CommsNetwork.build(fixed_distance_km=250)
    edge_far = next(e for e in far.edges if e.tier == 'inter')
    state = roundtrip(far, edge_far, Mode.M5, Mode.M2)
    assert edge_far.trusted_nodes == edge_far.relay_hops == 2
    assert state.channel is None and state.params['trusted_node_exposure'] == 1
    assert modes.exposure_weight(Mode.M3, state.params) == 1
    for changes in ({'relay_hops': 1}, {'trusted_nodes': 1}):
        modified = replace(edge, qsdc_capable=False, **changes)
        custom = CommsNetwork((modified,))
        assert custom.link_state(modified, options={'saturation': 'flat'}).channel is None
        rejects(lambda: replace(modified, qsdc_capable=True))
    rejects(lambda: replace(edge, fiber_km=101))
    print('A6/A8: real M3/M4/M5 encode/decode; beyond-reach M5 -> M2; relay exclusion and C3 exposure')
    small = CommsNetwork.build(3, fixed_distance_km=1, init_fill_ratio=0)
    large = CommsNetwork.build(50, fixed_distance_km=1, init_fill_ratio=0)
    assert large.shares['mg0-derms'] < small.shares['mg0-derms']
    assert large.shares['mg0-mg1'] < small.shares['mg0-mg1']
    weights = {e.link_id: float(i+1) for i, e in enumerate(small.edges)}
    weighted = CommsNetwork.build(3, fixed_distance_km=1, demand_weights=weights, init_fill_ratio=0)
    for key, share in weighted.shares.items():
        total = sum(w for k, w in weights.items() if weighted.hubs[k] == weighted.hubs[key])
        assert math.isclose(share, weights[key]/total)
    p = small.pools['mg0-derms']
    assert not p.consume(256)
    assert small.starvation()['mg0-derms']['starved']
    assert small.starvation()['mg0-derms']['failed_consume_count'] == 1
    rates = small.advance(.25)
    for key, pool in small.pools.items():
        assert math.isclose(pool.level_bits, rates[key]*.25)
        expected_raw = 1e6*small.shares[key]*10**(-1.2/10)
        assert math.isclose(pool.distance_adjusted_refill_rate(), expected_raw)
        assert pool.level_bits >= 0
    small.advance(1e9)
    assert all(p.level_bits == p.capacity_bits for p in small.pools.values())
    dead = CommsNetwork.build(qber=.5, init_fill_ratio=0)
    assert all(v == 0 for v in dead.advance(10).values())
    starving = CommsNetwork.build(init_fill_ratio=0)
    s = starving.link_state(starving.edges[0])
    got, events = modes.resolve([b'x'], [Level.L2], [Mode.M3], s, 'S')
    assert got == [Mode.M2] and events[0]['reason'] == 'pool_short'
    assert starving.starvation()[starving.edges[0].link_id]['starved']
    boundary = CommsNetwork.build(capacity_bits=256, init_fill_ratio=1 - 2**-51)
    key = boundary.edges[0].pool_id
    pool = boundary.pools[key]
    assert not pool.can_consume(256)
    assert not boundary.starvation(256)[key]['starved']
    assert pool.consume(256)
    assert -1e-12 <= pool.level_bits < 0
    assert boundary.starvation(256)[key]['level_bits'] == 0.0
    assert boundary.starvation(256)[key]['starved']
    assert not boundary.starvation(0)[key]['starved']
    assert pool.consume(0)
    boundary.advance(0)
    assert boundary.starvation()[key]['level_bits'] == 0.0
    # Just beyond tolerance, the report and actual consume both reject.
    short = CommsNetwork.build(capacity_bits=256, init_fill_ratio=1 - 2**-46)
    assert short.starvation(256)[key]['starved']
    assert not short.pools[key].consume(256)
    print(f'A7: tolerated 256-bit draw leaves raw {pool.level_bits!r}; reported 0.0; zero draw succeeds')
    for kwargs in ({'n': 2}, {'arch': 'bad'}, {'fixed_distance_km': -1},
                   {'connector_db': -1}, {'direct_reach_km': 101},
                   {'regional_share': 2}, {'qber': float('nan')},
                   {'demand_weights': {}}, {'processing_s': -1}):
        rejects(lambda: CommsNetwork.build(**kwargs))
    rejects(lambda: small.advance(-1))
    assert all(any(term in label.lower() for label in LABELS) for term in
               ('population statistics', 'hub-share model choice', 'qsdc forwarding', 'trusted-node exposure'))
    print('A7/A9: equal and weighted conserved hub budgets, attenuation, refill, starvation, labels')
    elapsed = time.perf_counter()-start
    assert elapsed < 30
    print(f'NETWORK SELFTEST OK ({elapsed:.3f}s)')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
