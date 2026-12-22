"""C3 measured acceptance checks; no filesystem writes or downloads."""
import base64
import copy
import json
import math
import os
import subprocess
import sys
import time
from types import SimpleNamespace
from quam.quantum.analytic import QKDKeyPool
import xml.etree.ElementTree as ET

from .modes import (Mode, Level, LinkState, ModeSealer, QSDCChannel, Segment,
                    resolve, gf128_mul, exposure_weight, qkd_attack, m5_detection)
from .packet import encode, decode, ReplayGuard, IntegrityError, ReplayError, QuantumFrame
from .c3_report import run_case


def rejects(fn, error=ValueError):
    try:
        fn()
    except error:
        return
    raise AssertionError('expected rejection')


def main():
    start = time.perf_counter()
    script = '''import sys
class Block:
 def find_spec(self, fullname, path=None, target=None):
  if fullname.startswith("cryptography"): raise ImportError("blocked")
sys.meta_path.insert(0, Block())
from quam.hybrid.modes import *
s = LinkState.analytic()
resolve([b"abc"], [Level.L3], [Mode.M4], s, "H")
a = ModeSealer(s)
z = a.seal(Mode.M4,b"abc",b"aad")
assert a.open(Mode.M4,z,b"aad") == b"abc"
try: a._key(Mode.M1,b"aad")
except RuntimeError: pass
else: raise AssertionError("missing dependency not guarded")
print("STDLIB IMPORT AND M4 OK")
'''
    result = subprocess.run([sys.executable, '-B', '-c', script], capture_output=True,
                            text=True, check=True, env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'))
    print('A2:', result.stdout.strip())
    link, packet, _ = run_case(list(Mode))
    def receive(p, guard=None):
        return decode(p.http_bytes(), p.quantum_frames, p.quantum_payloads,
                      sealer=ModeSealer(link), mac_key=b'c3-descriptor', replay=guard or ReplayGuard())
    guard = ReplayGuard()
    receive(packet, guard)
    rejects(lambda: receive(packet, guard), ReplayError)
    mutations = 0
    root = ET.fromstring(packet.envelope)
    for index, item in enumerate(root[2]):
        raw = base64.b64decode(item.text)
        for pos in range(len(raw)):
            altered = bytearray(raw)
            altered[pos] ^= 1
            p = copy.deepcopy(packet)
            body = ET.fromstring(p.envelope)
            body[2][index].text = base64.b64encode(altered).decode()
            p.envelope = ET.tostring(body)
            rejects(lambda: receive(p), IntegrityError)
            mutations += 1
    for pos in range(len(packet.descriptor_bytes)):
        p = copy.deepcopy(packet)
        body = ET.fromstring(p.envelope)
        raw = bytearray(packet.descriptor_bytes)
        raw[pos] ^= 1
        body[0].text = base64.b64encode(raw).decode()
        p.envelope = ET.tostring(body)
        rejects(lambda: receive(p), IntegrityError)
        mutations += 1
    print(f'A3: M0-M5 C1 round trip, replay rejected; {mutations} byte mutations rejected')
    assert gf128_mul(1 << 127, 2) == 0x87  # x^128 reduces to x^7+x^2+x+1.
    for a in (0,1,2,0x123456789, (1<<128)-1):
        assert gf128_mul(a,1) == a and gf128_mul(a,0) == 0
        assert gf128_mul(a,37) == gf128_mul(37,a)
        assert gf128_mul(a,37^99) == gf128_mul(a,37)^gf128_mul(a,99)
    s, _, _ = run_case([Mode.M3]*7, options={'m3_segments_per_key':3})
    assert s.ledger.to_dict()['totals']['m3_key_bits'] == 768
    s.assert_consumed()
    for n in (0,8,32,128,512):
        s, _, _ = run_case([Mode.M4]*2, n)
        assert s.ledger.to_dict()['totals']['qkd_pool_bits'] == 2*(8*n+128)+128
        ranges = sorted((offset, offset+bits) for offset,(bits,_) in s.keys.draws.items())
        assert all(a[1] <= b[0] for a,b in zip(ranges,ranges[1:]))
        s.assert_consumed()
    for mode in (Mode.M1, Mode.M2, Mode.M3):
        state = LinkState.analytic(options={'m3_segments_per_key': 100})
        sender = ModeSealer(state)
        for _ in range(5):
            resolve([b'x'], [Level.L2], [mode], state, 'S')
            sender.seal(mode, b'x', b'same-aad')
        assert len(state.used_nonces) == 5
    for mode in (Mode.M3, Mode.M4):
        original = LinkState.analytic()
        sealed, states = [], []
        for _ in range(3):
            state = LinkState(30, 0.01, 0.01, True, original.pool)
            before = state.keys.offset
            resolve([b'abc'], [Level.L3], [mode], state, 'S')
            sender = ModeSealer(state)
            sealed.append(sender.seal(mode, b'abc', b'same-aad'))
            assert state.keys.offset > before
            assert sender.open(mode, sealed[-1], b'same-aad') == b'abc'
            state.assert_consumed()
            states.append(state)
        assert len(set(sealed)) == 3
        assert all(state.used_nonces is original.used_nonces for state in states)
        assert len(original.used_nonces) == (3 if mode is Mode.M3 else 0)
        ranges = sorted((o, o+b) for o, (b, _) in original.keys.draws.items())
        assert all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:]))
        if mode is Mode.M4:
            assert sum(st.ledger.to_dict()['totals'].get('wc_hash_setup_bits', 0) for st in states) == 128
            assert ModeSealer(states[-1]).open(mode, sealed[0], b'same-aad') == b'abc'
        pools = {name: QKDKeyPool(1000000, 0, 1.0) for name in ('a', 'b')}
        provider = SimpleNamespace(get_pool=pools.get)
        world = SimpleNamespace(quantum=SimpleNamespace(link_qber={'a': 0.01, 'b': 0.01}))
        outputs = []
        for name in pools:
            state = LinkState.from_provider(provider, name, world, rtt_s=0.01)
            resolve([b'abc'], [Level.L3], [mode], state, 'S')
            outputs.append(ModeSealer(state).seal(mode, b'abc', b'same-aad'))
        assert outputs[0] != outputs[1]
    for mode in (Mode.M1, Mode.M2):
        pools = {name: QKDKeyPool(1000000, 0, 1.0) for name in ('a', 'b')}
        provider = SimpleNamespace(get_pool=pools.get)
        world = SimpleNamespace(quantum=SimpleNamespace(link_qber={'a': 0.01, 'b': 0.01}))
        states, outputs, pairs = [], [], []
        for name in pools:
            state = LinkState.from_provider(provider, name, world, rtt_s=0.01)
            sender = ModeSealer(state)
            assert state.seed == 2027 and sender.connection_id == 'connection-1'
            resolve([b'abc'], [Level.L3], [mode], state, 'S')
            sealed = sender.seal(mode, b'abc', b'same-aad')
            assert len(state.used_nonces) == 1
            pairs.append(next(iter(state.used_nonces)))
            receiver_state = LinkState.from_provider(provider, name, world, rtt_s=0.01)
            assert ModeSealer(receiver_state).open(mode, sealed, b'same-aad') == b'abc'
            state.assert_consumed()
            states.append(state)
            outputs.append(sealed)
        assert pairs[0] != pairs[1]
        assert pairs[0][0] != pairs[1][0] and pairs[0][1] == pairs[1][1]
        assert outputs[0] != outputs[1]
        for source, other in ((0, 1), (1, 0)):
            rejects(lambda: ModeSealer(states[other]).open(mode, outputs[source], b'same-aad'))
    print('R3-1: M1/M2 default-seed/default-connection provider links a/b: distinct keys, (key, nonce) pairs and sealed bytes; same-link receiver round trips; cross-link decryption rejected')
    print('R2-1: M3/M4 across three wrappers: disjoint draws, distinct sealed bytes, shared nonce registry; M4 setup once; provider links a/b differ')
    print('A4/A5: real AES authenticated round trips; stdlib-only M4; GF vector/identities; M3 rekey 768 bits/7 segments; M4 exact costs at 0,8,32,128,512 B; no overlapping draws')
    for count in (1,10,100):
        s, _, _ = run_case([Mode.M2]*count)
        assert s.ledger.to_dict()['totals']['m2_key_share_bytes'] == 2272
    print('A6: M2 key-share total = 2272 B for 1,10,100 segments')
    rejects(lambda: QSDCChannel(), TypeError)
    for sat in ('flat','loss_scaled'):
        ch = QSDCChannel(saturation=sat)
        assert ch.rate(30) == 22400 and math.isclose(ch.rate(100),0.54,rel_tol=0.001)
        assert ch.rate(101) == 0
        assert ch.rate(5) == (22400 if sat == 'flat' else 22400*math.exp(-0.15190*(5-30)))
    print(f'A7: R30={ch.rate(30)}; R100={ch.rate(100):.9f}; 512B/100km={4096/ch.rate(100)/60:.6f} min; 60s={60*ch.rate(100)/8:.6f} B')
    cases = [('capacity',dict(capacity_bits=0),{}), ('samples',{}, {}),
             ('sampling',dict(sampling_ok=False),{}), ('auth',dict(auth_ok=False),{}),
             ('decoding',dict(decoding_ok=False),{}), ('deadline',dict(deadline_s=0.001,capacity_bits=1000),{}),
             ('unavailable',{},dict(distance_km=101)), ('link_down',{},dict(up=False))]
    for reason, kw, lk in cases:
        s = LinkState.analytic(qber=0, **lk)
        s.channel = QSDCChannel(saturation='flat')
        if reason == 'samples':
            s.channel = QSDCChannel(saturation='flat', min_samples=33)
        seg = Segment(b'12345678', **kw)
        effective, events = resolve([seg],[Level.L3],[Mode.M5],s,'H')
        assert effective == [Mode.M2] and events[0]['reason'] == reason, events
        assert events[1]['reason'] == 'downgrade'
        assert not s.ledger.to_dict()['totals'].get('qsdc_mask_credit_bits',0)
    s = LinkState.analytic(qber=0)
    ch = s.channel = QSDCChannel(saturation='flat',mask_initial_bits=0)
    effective, ev = resolve([b'x'],[Level.L3],[Mode.M5],s,'S')
    assert ev[0]['reason'] == 'mask_short' and len(ev)==1
    s = LinkState.analytic(qber=0)
    ch = QSDCChannel(saturation='flat')
    for ok in (True,False,True):
        before = ch.mask_bits
        result = ch.transmit(QuantumFrame('s1',64),Segment(b'12345678',auth_ok=ok,capacity_bits=1064),s)
        assert result['delivered'] == ok
        if not ok:
            assert ch.mask_bits == before-192
        else:
            assert ch.mask_bits == before-192+100
    assert [x[0] for x in ch.draws] == [0,192,384]
    print('A8: capacity/samples/sampling/auth/decoding/deadline/unavailable/link_down/mask_short rejected; rejected-frame credit zero; mask offsets 0,192,384')
    for requested in (Mode.M3,Mode.M4,Mode.M5):
        for regime in ('H','S'):
            s = LinkState.analytic(pool_bits=0)
            effective, events = resolve([b'x'],[Level.L3],[requested],s,regime)
            assert effective == [Mode.M2]
            assert len(events) == (3 if regime=='H' else 1)
    s = LinkState.analytic()
    _, events = resolve([b'x'],[Level.L3],[Mode.M2],s,'H')
    assert events[0] == {'segment':0,'kind':'violation','reason':'policy'}
    assert events[1]['kind'] == 'below_required'
    assert s.ledger.to_dict()['totals']['violations'] == 1
    for regime in ('H', 'S'):
        s = LinkState.analytic()
        _, events = resolve([b'x', b'y'], [Level.L1, Level.L2], [Mode.M0, Mode.M1], s, regime)
        assert not s.ledger.to_dict()['totals'].get('violations', 0)
        assert len(events) == (2 if regime == 'H' else 0)
        assert s.ledger.to_dict()['below_required_by_level'] == {
            'L0': 0, 'L1': int(regime == 'H'), 'L2': int(regime == 'H'), 'L3': 0}
    print('R2-2: H L1/M0 + L2/M1: two below_required events, zero L3 violations; S: neither; L3/M2: one policy violation')
    print('A9: all quantum modes fall back to M2; H downgrade/direct policy and S no-violation checks passed')
    first, p1, _ = run_case(list(Mode))
    second, p2, _ = run_case(list(Mode))
    assert p1.http_bytes() == p2.http_bytes()
    assert json.dumps(first.ledger.to_dict(),sort_keys=True) == json.dumps(second.ledger.to_dict(),sort_keys=True)
    for mode in Mode:
        s, _, _ = run_case([mode])
        ledger = s.ledger.to_dict()
        assert ledger['totals']['tls_handshake_bytes'] == 3000
        for key,total in ledger['totals'].items():
            assert total == sum(row[key] for row in ledger['per_mode'].values())
    s = LinkState.analytic(qber=0)
    s.channel = QSDCChannel(saturation='flat')
    before = s.ledger.to_dict()
    try:
        resolve([b'x', Segment(b'12345678', check_states=200)],
                [Level.L3]*2, [Mode.M4, Mode.M5], s, 'H')
    except ValueError as exc:
        assert 'C1 cannot encode check_states=200; expected 32' in str(exc)
    else:
        raise AssertionError('unsupported check count accepted')
    assert s.keys.offset == 0 and not s.reservations and s.ledger.to_dict() == before
    for size in (8, 32, 128, 512):
        state, packet, _ = run_case([Mode.M5], size, qber=0)
        totals = state.ledger.to_dict()['totals']
        assert totals['check_states'] == sum(f.check_states for f in packet.quantum_frames.values())
        assert totals['qubits_sent'] == sum(f.n_states for f in packet.quantum_frames.values())
    # A mismatched C1 frame is rejected by the post-encode ledger check.
    s = LinkState.analytic(qber=0)
    s.channel = QSDCChannel(saturation='flat')
    resolve([Segment(b'12345678', check_states=32)], [Level.L3], [Mode.M5], s, 'S')
    bad = copy.deepcopy(packet)
    rejects(lambda: s.ledger.packet(bad), AssertionError)
    print('R2-3: check_states=200 rejected before side effects; M5 ledger/frame equality at 8,32,128,512 B; mismatched encoded frame rejected')
    print('A10: same-seed packet/ledger identical; all totals sum; baseline handshake 3000 B for every mode')
    rows = [qkd_attack(f) for f in (0,0.1,0.25,0.5,1)]
    assert rows[0]['false_alarm_rate'] == rows[0]['abort_rate']
    assert all(a['abort_rate'] <= b['abort_rate'] for a,b in zip(rows,rows[1:]))
    assert rows[-1]['abort_rate'] > rows[0]['abort_rate']
    for f in (0,0.1,0.25,0.5,1):
        row = m5_detection(f)
        assert row['cp95'][0] <= row['analytic'] <= row['cp95'][1], row
    s = LinkState.analytic(pool_bits=100000)
    before = s.pool.level_bits
    auth = s.postprocess()
    assert auth['net_bits'] == max(0,int(auth['secret_bits'])-256)
    assert s.pool.level_bits == min(s.pool.capacity_bits,before+auth['net_bits'])
    assert exposure_weight(Mode.M1,{'at_or_after_qday':True}) == 1
    assert exposure_weight(Mode.M4,{'trusted_node_exposure':0.2}) == 0.2
    print('A11: finite-key abort rates='+str([r['abort_rate'] for r in rows])+'; all five M5 analytic probabilities inside CP95; auth yield debit 256 bits')
    from .c3_report import LABELS
    text = ' '.join(LABELS).lower()
    for label in ('modelled ml-kem','asymptotic calibrated model','statistical model, not a qsdc secrecy proof','trusted-node','physical pulses','hmac','computational integrity'):
        assert label in text
    print('A12: all required caveats present')
    elapsed = time.perf_counter()-start
    assert elapsed < 30, elapsed
    print(f'MODES SELFTEST OK ({elapsed:.3f}s)')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
