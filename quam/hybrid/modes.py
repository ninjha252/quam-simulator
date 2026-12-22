"""BUILD_PLAN sections 3, 3a, 4: reproducible protection and resource models.

QKD secrecy is an assumption of the model, not a property of the generator.
M2 uses modelled ML-KEM, not deployed hybrid TLS. M5 is an asymptotic
calibrated model; finite-message secrecy is unresolved, physical pulses are
not modelled. Trusted-node exposure is an explicit scenario parameter.
C1's descriptor HMAC provides computational integrity even for M4/M5.
"""
from __future__ import annotations

import hashlib
import hmac
import math
import random
from dataclasses import dataclass, field

from .types import Mode, Level, REQUIRED
from .packet import QuantumFrame
from quam.quantum.analytic import QKDKeyPool
from quam.quantum.finite_key import finite_key_estimate
from quam.crypto import tls_math

# All configurable model defaults and their rationale, also emitted by the CLI.
PARAMETERS = {
    'seed': (2027, 'Reproducible simulation, never production entropy'),
    'm3_segments_per_key': (1, 'Fresh AES key per segment by default'),
    'tls_handshake_bytes': (3000, 'Model choice including certificates; not an RFC constant'),
    'm2_key_share_bytes': (2272, 'ML-KEM-768 public key 1184 plus ciphertext 1088'),
    'm2_rtts': (1, 'Model choice for additional exchange'),
    'kms_latency_s': (0.0, 'Model choice: local key access'),
    'qkd_bootstrap_bits': (256, 'Pre-shared authentication setup per link'),
    'qkd_auth_tags': (2, 'Model choice: two authenticated post-processing messages'),
    'qkd_auth_tag_bits': (128, 'Authentication mask per message'),
    'qkd_block_bits': (10000, 'Model choice: finite-key sifted block'),
    'qkd_sacrifice_fraction': (0.1, 'Existing finite-key default'),
    'epsilon': (1e-10, 'Existing finite-key estimation/correctness/PA parameter'),
    'qkd_block_seconds': (1.0, 'Model choice for reporting net usable key rate'),
    'mask_initial_bits': (1000000, 'Pre-shared QSDC mask inventory, reported separately'),
    'mask_credit_fraction': (0.1, 'Model choice: fraction of delivered frame surplus'),
    'sample_announcement_bytes': (32, 'Model choice: sample-index seed/announcement'),
    'estimates_bytes': (16, 'Model choice: loss and error estimates'),
    'hash_seed_bytes': (32, 'Model choice: public hash seed'),
    'ack_bytes': (8, 'Model choice: acknowledgement'),
    'transaction_binding_bytes': (32, 'Model choice: transaction digest'),
    'qsdc_auth_tag_bits': (128, 'One fresh mask and transmitted tag per frame'),
    'qsdc_classical_rtts': (2, 'Model choice: sampling and delivery exchanges'),
    'min_samples': (32, 'Model choice: minimum sampling count'),
    'false_alarm_target': (0.01, 'Model choice: binomial sampling false-alarm ceiling'),
    'baseline_qber': (0.01, 'Model choice: clean link error probability'),
    'trusted_node_exposure': (0.0, 'Model choice; quantum modes still trust endpoints/relays'),
    'deadline_s': (60.0, 'Existing 2030.5 simulator budget'),
    'distance_km': (30.0, 'Calibration anchor'),
    'rtt_s': (0.01, 'Model choice: classical network RTT'),
    'pool_bits': (1000000, 'Model choice: initial QKD inventory'),
    'detection_trials': (200, 'Model choice: reproducible Monte Carlo budget'),
    'detection_samples': (128, 'Explicit M5 attack sampling count'),
    'capacity_bits': (None, 'Per-frame input: default equals payload bits, no inferred surplus'),
    'check_states': (None, 'Only C1 default max(32, payload_bits // 4) is encodable'),
    'sampling_ok': (True, 'Optional injected sampling failure; random sampling still checked'),
    'auth_ok': (True, 'Optional injected authentication failure'),
    'decoding_ok': (True, 'Optional injected decoding failure'),
    'connection_id': ('connection-1', 'Caller must use a unique ID for each connection on a link'),
    'up': (True, 'Link availability supplied by caller'),
}
DEFAULTS = {k: v[0] for k, v in PARAMETERS.items()}


def parameters(**overrides):
    unknown = set(overrides) - set(DEFAULTS)
    if unknown:
        raise ValueError('unknown parameters: ' + str(sorted(unknown)))
    return dict(DEFAULTS, **overrides)


class CostLedger:
    """One run, with shared costs assigned to M0; totals derived from entries."""
    def __init__(self, rtt_s=0.01, **overrides):
        self.params = parameters(**overrides)
        self.entries = {m.value: {} for m in Mode}
        self.below_required_by_level = {level.name: 0 for level in Level}
        self.pending_frames = []
        self.attempted_states = 0
        self.attempted_checks = 0
        self.add(Mode.M0, tls_handshake_bytes=self.params['tls_handshake_bytes'],
                 wire_bytes=self.params['tls_handshake_bytes'],
                 added_latency_s=tls_math.handshake_latency_s(rtt_s))

    def add(self, mode, **costs):
        row = self.entries[Mode(mode).value]
        for key, value in costs.items():
            row[key] = row.get(key, 0) + value

    def packet(self, packet):
        frames = list(packet.quantum_frames.values())
        assert [(f.payload_bits, f.check_states) for f in frames] == self.pending_frames, 'M5 encoded frame mismatch'
        row = self.entries[Mode.M5.value]
        assert row.get('qubits_sent', 0) == self.attempted_states, 'M5 logical-state ledger mismatch'
        assert row.get('check_states', 0) == self.attempted_checks, 'M5 check-state ledger mismatch'
        self.pending_frames.clear()
        sizes = packet.sizes()
        wire = sizes['http_header_bytes'] + sizes['body_bytes']
        overhead = tls_math.wrap_overhead_bytes(wire)
        # Envelope/HTTP are shared framing, attributed explicitly to M0.
        self.add(Mode.M0, http_bytes=wire, tls_record_bytes=overhead,
                 wire_bytes=wire + overhead)

    def to_dict(self):
        keys = sorted({k for row in self.entries.values() for k in row})
        rows = {m: {k: self.entries[m].get(k, 0) for k in keys} for m in sorted(self.entries)}
        return {'totals': {k: sum(row[k] for row in rows.values()) for k in keys},
                'per_mode': rows, 'below_required_by_level': dict(self.below_required_by_level)}


class KeyStream:
    """Shared simulated bits. Secrecy is assumed, not supplied by SHAKE-256.

    Offsets are bit offsets, draws byte-aligned. Receiver reads do not consume.
    The pool owns stream state across reconstructed LinkState wrappers.
    """
    def __init__(self, pool, seed, ledger):
        self.pool, self.seed, self.ledger = pool, seed, ledger
        state = getattr(pool, '_c3_key_state', None)
        if state is None:
            state = dict(seed=seed, offset=0, draws={}, nonces=set(), wc_key=None,
                         auth_started=False)
            pool._c3_key_state = state
        elif state['seed'] != seed:
            raise ValueError('pool already bound to a different link seed')
        self.state = state
        self.draws = state['draws']

    @property
    def offset(self):
        return self.state['offset']

    def read(self, offset, bits):
        if offset < 0 or bits < 0 or offset % 8 or bits % 8:
            raise ValueError('byte aligned key range required')
        # Counter-addressable stream avoids allocating all preceding pool bytes.
        start, end = offset // 8, (offset + bits) // 8
        out = b''.join(hashlib.shake_256(self.seed + i.to_bytes(8, 'big')).digest(32)
                       for i in range(start // 32, (end + 31) // 32))
        return out[start % 32:start % 32 + bits // 8]

    def draw(self, bits, mode, purpose):
        if bits <= 0 or bits % 8:
            raise ValueError('positive byte aligned draw required')
        if not self.pool.can_consume(bits) or not self.pool.consume(bits):
            raise ValueError('QKD pool short')
        offset = self.offset
        assert offset not in self.draws, 'offset reused'
        self.state['offset'] += bits
        self.draws[offset] = (bits, purpose)
        self.ledger.add(mode, **{purpose: bits, 'qkd_pool_bits': bits})
        return offset, self.read(offset, bits)


def _crypto():
    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        from cryptography.hazmat.primitives import hashes
        return X25519PrivateKey, AESGCM, HKDF, hashes
    except ImportError as exc:
        raise RuntimeError('M1/M2/M3 require cryptography (no automatic installation)') from exc


def gf128_mul(a, b):
    """Polynomial basis, low bit x^0, modulus x^128+x^7+x^2+x+1."""
    result = 0
    for _ in range(128):
        if b & 1:
            result ^= a
        b >>= 1
        carry = a >> 127
        a = (a << 1) & ((1 << 128) - 1)
        if carry:
            a ^= 0x87
    return result


def wc_hash(key, aad, ciphertext):
    """Polynomial universal hash; forgery bound <= blocks / 2^128.

    Separate zero padding and 64-bit byte lengths make the encoding injective.
    Fresh independent 128-bit tag masks are mandatory. No AES in M4.
    """
    data = (aad + b'\0' * (-len(aad) % 16) + ciphertext +
            b'\0' * (-len(ciphertext) % 16) +
            len(aad).to_bytes(8, 'big') + len(ciphertext).to_bytes(8, 'big'))
    result, h = 0, int.from_bytes(key, 'big')
    for i in range(0, len(data), 16):
        result = gf128_mul(result ^ int.from_bytes(data[i:i+16], 'big'), h)
    return result.to_bytes(16, 'big')


def xor(a, b):
    assert len(a) == len(b)
    return bytes(x ^ y for x, y in zip(a, b))


@dataclass
class Segment:
    plaintext: bytes
    deadline_s: float = 60.0
    capacity_bits: float = None
    check_states: int = None
    sampling_ok: bool = True
    auth_ok: bool = True
    decoding_ok: bool = True


@dataclass
class LinkState:
    distance_km: float
    qber: float
    rtt_s: float
    up: bool
    pool: QKDKeyPool
    seed: int = 2027
    ledger: CostLedger = None
    channel: object = None
    options: dict = field(default_factory=dict)
    link_id: str = 'analytic-default'

    def __post_init__(self):
        if self.distance_km < 0 or not 0 <= self.qber <= 1 or self.rtt_s < 0:
            raise ValueError('invalid link state')
        self.params = parameters(**self.options)
        self.ledger = self.ledger or CostLedger(self.rtt_s, **self.options)
        stream_seed = hashlib.shake_256(
            b'quam-c3-qkd-link-v1:' + str(self.seed).encode() + b':' + self.link_id.encode()).digest(32)
        self.keys = KeyStream(self.pool, stream_seed, self.ledger)
        self.m3_key = None
        self.m3_uses = 0
        self.reservations = []
        self.reserved_bits = 0
        self.consumed_bits = 0
        self.qkd_blocks = []
        self.used_nonces = self.keys.state['nonces']
        if self.params['m3_segments_per_key'] < 1:
            raise ValueError('m3_segments_per_key must be positive')

    @property
    def wc_key(self):
        return self.keys.state['wc_key']

    @wc_key.setter
    def wc_key(self, value):
        self.keys.state['wc_key'] = value

    @property
    def auth_started(self):
        return self.keys.state['auth_started']

    @auth_started.setter
    def auth_started(self, value):
        self.keys.state['auth_started'] = value

    @classmethod
    def analytic(cls, distance_km=30.0, qber=0.01, rtt_s=0.01, up=True,
                 pool_bits=1000000, **kwargs):
        return cls(distance_km, qber, rtt_s, up,
                   QKDKeyPool(pool_bits, 0, 1.0), **kwargs)

    @classmethod
    def from_provider(cls, provider, link, world, *, rtt_s, up=True, **kwargs):
        pool = provider.get_pool(link)
        if pool is None:
            raise ValueError('unknown provider link')
        kwargs.setdefault('link_id', str(link))
        # Both analytic and SeQUeNCe publish measured QBER to WorldState.
        return cls(pool.link_params.distance_km, world.quantum.link_qber[link],
                   rtt_s, up, pool, **kwargs)

    def postprocess(self, mode=Mode.M3):
        """Generate one finite-key block, debit auth before adding net yield.

        Bootstrap is pre-shared, external to generated pool; tags are deducted
        from this block's yield. Neither is silently counted as payload keys.
        """
        p = self.params
        if not self.auth_started:
            self.ledger.add(mode, qkd_auth_bootstrap_bits=p['qkd_bootstrap_bits'])
            self.auth_started = True
        rng = random.Random(self.seed + len(self.qkd_blocks))
        n = p['qkd_block_bits']
        alice = [rng.randrange(2) for _ in range(n)]
        bob = [a ^ (rng.random() < self.qber) for a in alice]
        result = finite_key_estimate(alice, bob, rng,
                                    sacrifice_fraction=p['qkd_sacrifice_fraction'],
                                    epsilon=p['epsilon'])
        auth = p['qkd_auth_tags'] * p['qkd_auth_tag_bits']
        gross = int(result.secret_bits)
        net = max(0, gross - auth)
        self.ledger.add(mode, qkd_per_block_auth_bits=auth,
                        qkd_gross_yield_bits=gross, qkd_net_yield_bits=net)
        self.pool.add_bits(net)
        row = dict(result.as_dict(), auth_bits=auth, net_bits=net,
                   net_rate_bps=net / p['qkd_block_seconds'], epsilon=p['epsilon'])
        self.qkd_blocks.append(row)
        return row

    def assert_consumed(self):
        assert not self.reservations, 'unconsumed reservations'
        assert self.reserved_bits == self.consumed_bits, 'reservation debit mismatch'


class ModeSealer:
    """Connection-scoped keys; receiver uses same seed and shared link state.

    The X25519/HKDF secret stands in for RFC 8446 section 7.5's TLS exporter;
    this is not an implementation of the TLS transcript/key schedule.
    """
    def __init__(self, link_state, connection_id='connection-1'):
        self.link = link_state
        self.connection_id = connection_id
        self.secret = None
        self.counter = 0
        self.nonces = self.link.used_nonces
        self.m2_started = False

    def _key(self, mode, aad):
        X25519, _, HKDF, hashes = _crypto()
        if self.secret is None:
            rng = random.Random(f'{self.link.seed}:{self.connection_id}')
            a = X25519.from_private_bytes(rng.getrandbits(256).to_bytes(32, 'big'))
            b = X25519.from_private_bytes(rng.getrandbits(256).to_bytes(32, 'big'))
            shared = a.exchange(b.public_key())
            assert shared == b.exchange(a.public_key())
            pq = rng.getrandbits(256).to_bytes(32, 'big')
            self.secret = {Mode.M1: shared, Mode.M2: shared + pq}
        # Bind the provider link even when simulation seed and connection ID match.
        # Length-prefix the ID so its boundary with the mode/AAD is unambiguous.
        link_id = self.link.link_id.encode()
        info = (b'quam-exporter-link-v1:' + len(link_id).to_bytes(8, 'big') +
                link_id + mode.value.encode() + aad)
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                    info=info).derive(self.secret[mode])

    def seal(self, mode, plaintext, aad):
        mode = Mode(mode)
        if mode not in {Mode.M1, Mode.M2, Mode.M3, Mode.M4}:
            raise ValueError('sealer only supports M1 to M4')
        link = self.link
        if not link.reservations:
            raise ValueError('resolve before encode')
        expected, expected_plain, key_id, bits = link.reservations.pop(0)
        if (mode, plaintext) != (expected, expected_plain):
            raise ValueError('encode differs from reservation')
        prefix = b''
        if mode in {Mode.M3, Mode.M4}:
            link.consumed_bits += bits
            prefix = key_id.to_bytes(8, 'big')
            link.ledger.add(mode, added_latency_s=link.params['kms_latency_s'])
        if mode is Mode.M4:
            material = link.keys.read(key_id, len(plaintext)*8 + 128)
            ciphertext = xor(plaintext, material[:len(plaintext)])
            tag = xor(wc_hash(link.wc_key, aad + prefix, ciphertext), material[-16:])
            return prefix + ciphertext + tag
        if mode is Mode.M2 and not self.m2_started:
            p = link.params
            link.ledger.add(mode, m2_key_share_bytes=p['m2_key_share_bytes'],
                            wire_bytes=p['m2_key_share_bytes'],
                            added_latency_s=p['m2_rtts'] * link.rtt_s)
            self.m2_started = True
        key = link.keys.read(key_id, 256) if mode is Mode.M3 else self._key(mode, aad)
        nonce = self.counter.to_bytes(12, 'big')
        self.counter += 1
        pair = (key, nonce)
        assert pair not in self.nonces, 'nonce reused'
        self.nonces.add(pair)
        return prefix + nonce + _crypto()[1](key).encrypt(nonce, plaintext, aad + prefix)

    def open(self, mode, sealed, aad):
        mode = Mode(mode)
        prefix = sealed[:8] if mode in {Mode.M3, Mode.M4} else b''
        data = sealed[len(prefix):]
        key_id = int.from_bytes(prefix, 'big')
        if mode in {Mode.M3, Mode.M4} and key_id not in self.link.keys.draws:
            raise ValueError('unknown key ID')
        if mode is Mode.M4:
            if len(data) < 16 or self.link.wc_key is None:
                raise ValueError('invalid M4 segment')
            ciphertext, tag = data[:-16], data[-16:]
            material = self.link.keys.read(key_id, len(ciphertext)*8 + 128)
            expected = xor(wc_hash(self.link.wc_key, aad + prefix, ciphertext), material[-16:])
            if not hmac.compare_digest(tag, expected):
                raise ValueError('M4 authentication failed')
            return xor(ciphertext, material[:len(ciphertext)])
        if mode not in {Mode.M1, Mode.M2, Mode.M3} or len(data) < 28:
            raise ValueError('invalid AES segment')
        key = self.link.keys.read(key_id, 256) if mode is Mode.M3 else self._key(mode, aad)
        try:
            return _crypto()[1](key).decrypt(data[:12], data[12:], aad + prefix)
        except RuntimeError:
            raise
        except Exception as exc:
            raise ValueError('AES authentication failed') from exc


def binomial_tail(n, p, threshold):
    """P[X > threshold], log PMF summation supports endpoint probabilities."""
    if threshold < 0:
        return 1.0
    if threshold >= n or p == 0:
        return 0.0
    if p == 1:
        return 1.0
    return min(1.0, math.fsum(math.exp(math.lgamma(n+1)-math.lgamma(i+1)-
                    math.lgamma(n-i+1)+i*math.log(p)+(n-i)*math.log1p(-p))
                    for i in range(threshold+1, n+1)))


def sampling_threshold(k, baseline, alpha):
    for threshold in range(k+1):
        if binomial_tail(k, baseline, threshold) <= alpha:
            return threshold
    return k


class QSDCChannel:
    """Asymptotic calibrated model. Physical pulses are not modelled.

    Capacity is a supplied conservative frame budget (default payload capacity
    equal to payload bits); externally supplied surplus is an explicit model
    input, not inferred from the calibrated payload rate. The credit fraction
    is a model choice, not a secrecy proof.
    """
    def __init__(self, *, saturation, **overrides):
        if saturation not in {'flat', 'loss_scaled'}:
            raise ValueError('explicit saturation must be flat or loss_scaled')
        self.saturation = saturation
        self.params = parameters(**overrides)
        self.mask_bits = self.params['mask_initial_bits']
        self.mask_offset = 0
        self.draws = []
        self.rng = random.Random(self.params['seed'])

    def rate(self, distance_km):
        if distance_km < 0:
            raise ValueError('negative distance')
        if distance_km > 100:
            return 0.0
        d = max(30, distance_km) if self.saturation == 'flat' else distance_km
        return 22400 * math.exp(-0.15190 * (d - 30))

    def transmit(self, frame, segment, link):
        p, ledger = self.params, link.ledger
        rate = self.rate(link.distance_km)
        time_s = frame.payload_bits / rate if rate else math.inf
        capacity = frame.payload_bits if segment.capacity_bits is None else segment.capacity_bits
        reason = None
        if not link.up:
            reason = 'link_down'
        elif rate <= 0:
            reason = 'unavailable'
        elif capacity <= 0 or capacity < frame.payload_bits:
            reason = 'capacity'
        elif time_s + p['qsdc_classical_rtts']*link.rtt_s > segment.deadline_s:
            reason = 'deadline'
        elif frame.check_states < p['min_samples']:
            reason = 'samples'
        debit = frame.payload_bits + p['qsdc_auth_tag_bits']
        if reason is None and self.mask_bits < debit:
            reason = 'mask_short'
        if reason is None:
            # Attempted transmissions consume masks even on later abort.
            self.draws.append((self.mask_offset, debit))
            self.mask_offset += debit
            self.mask_bits -= debit
            classical = sum(p[k] for k in ('sample_announcement_bytes', 'estimates_bytes',
                         'hash_seed_bytes', 'ack_bytes', 'transaction_binding_bytes'))
            classical += p['qsdc_auth_tag_bits'] // 8
            ledger.add(Mode.M5, qsdc_mask_debit_bits=debit, qubits_sent=frame.n_states,
                       check_states=frame.check_states, qsdc_classical_bytes=classical,
                       wire_bytes=classical, quantum_channel_time_s=time_s,
                       added_latency_s=time_s + p['qsdc_classical_rtts']*link.rtt_s)
            ledger.attempted_states += frame.n_states
            ledger.attempted_checks += frame.check_states
            errors = sum(self.rng.random() < link.qber for _ in range(frame.check_states))
            threshold = sampling_threshold(frame.check_states, p['baseline_qber'], p['false_alarm_target'])
            if not segment.sampling_ok or errors > threshold:
                reason = 'sampling'
            elif not segment.auth_ok:
                reason = 'auth'
            elif not segment.decoding_ok:
                reason = 'decoding'
            if reason is None:
                credit = int(max(0, capacity-frame.payload_bits) * p['mask_credit_fraction'])
                self.mask_bits += credit
                ledger.add(Mode.M5, qsdc_mask_credit_bits=credit)
        if reason:
            ledger.add(Mode.M5, aborts=1)
        return {'delivered': reason is None, 'reason': reason, 'channel_time_s': time_s,
                'label': 'asymptotic calibrated model'}


def resolve(segments, levels, requested_modes, link_state, regime):
    """Reserve bits immediately, then encode exactly these segments in order.

    Reservation draws are irreversible: an abandoned packet burns its keys.
    M5 delivery is simulated before C1 encode; final frame sizes are checked by
    callers. C1 binds the separately delivered plaintext with its HMAC.
    """
    if regime not in {'H', 'S'} or not len(segments) == len(levels) == len(requested_modes):
        raise ValueError('invalid resolver inputs')
    link = link_state
    if link.reservations:
        raise ValueError('previous encode still pending')
    # Validate the whole batch before any irreversible reservation or transmission.
    for segment, requested in zip(segments, requested_modes):
        if Mode(requested) is Mode.M5 and isinstance(segment, Segment):
            expected = max(32, len(segment.plaintext)*8 // 4)
            if segment.check_states is not None and (type(segment.check_states) is not int or segment.check_states != expected):
                raise ValueError(f'C1 cannot encode check_states={segment.check_states}; expected {expected}')
    modes, events = [], []
    for index, (segment, level, requested) in enumerate(zip(segments, levels, requested_modes)):
        segment = Segment(segment) if isinstance(segment, bytes) else segment
        mode, level = Mode(requested), Level(level)
        reason, key_id, bits = None, None, 0
        if mode in {Mode.M3, Mode.M4, Mode.M5}:
            if not link.up:
                reason = 'link_down'
            elif segment.deadline_s < link.params['kms_latency_s']:
                reason = 'deadline'
            elif mode is Mode.M5:
                if link.channel is None:
                    reason = 'unavailable'
                else:
                    frame = QuantumFrame('s1', len(segment.plaintext)*8, segment.check_states)
                    result = link.channel.transmit(frame, segment, link)
                    reason = result['reason']
                    if result['delivered']:
                        link.ledger.pending_frames.append((frame.payload_bits, frame.check_states))
            else:
                setup = 128 if mode is Mode.M4 and link.wc_key is None else 0
                fresh = link.m3_key is None or link.m3_uses >= link.params['m3_segments_per_key']
                bits = (256 if fresh else 0) if mode is Mode.M3 else len(segment.plaintext)*8+128
                if not link.pool.can_consume(bits + setup):
                    reason = 'pool_short'
                else:
                    # Initial pool is assumed post-processed; account bootstrap once.
                    if not link.auth_started:
                        link.ledger.add(mode, qkd_auth_bootstrap_bits=link.params['qkd_bootstrap_bits'])
                        link.auth_started = True
                    if setup:
                        _, link.wc_key = link.keys.draw(128, mode, 'wc_hash_setup_bits')
                    if mode is Mode.M3:
                        if fresh:
                            key_id, _ = link.keys.draw(256, mode, 'm3_key_bits')
                            link.m3_key, link.m3_uses = key_id, 0
                        key_id = link.m3_key
                        link.m3_uses += 1
                    else:
                        # Pad and tag are contiguous so one 8-byte ID identifies both.
                        pad = len(segment.plaintext)*8
                        if pad:
                            key_id, _ = link.keys.draw(pad, mode, 'm4_pad_bits')
                        tag_id, _ = link.keys.draw(128, mode, 'm4_tag_mask_bits')
                        if key_id is None:
                            key_id = tag_id
                    bits += setup
                    link.reserved_bits += bits
        if reason:
            mode, bits = Mode.M2, 0
            link.ledger.add(mode, fallbacks=1)
            events.append({'segment': index, 'kind': 'fallback', 'reason': reason,
                           'requested': Mode(requested).value, 'effective': 'M2'})
        if regime == 'H' and level is Level.L3 and mode not in REQUIRED[level]:
            link.ledger.add(mode, violations=1)
            events.append({'segment': index, 'kind': 'violation',
                           'reason': 'downgrade' if reason else 'policy'})
        if regime == 'H' and mode not in REQUIRED[level]:
            link.ledger.below_required_by_level[level.name] += 1
            events.append({'segment': index, 'kind': 'below_required',
                           'level': level.name, 'effective': mode.value})
        modes.append(mode)
        if mode in {Mode.M1, Mode.M2, Mode.M3, Mode.M4}:
            link.reservations.append((mode, segment.plaintext, key_id, bits))
    return modes, events


def exposure_weight(mode, scenario):
    mode = Mode(mode)
    trusted = scenario.get('trusted_node_exposure', 0.0)
    if mode is Mode.M0:
        return 1.0
    if mode is Mode.M1:
        return float(scenario.get('at_or_after_qday', False))
    if mode is Mode.M2:
        return scenario.get('p_break', 0.0)
    return trusted


def qkd_attack(f, *, seed=2027, trials=200, baseline_qber=0.01, **overrides):
    p = parameters(**overrides)
    if not 0 <= f <= 1:
        raise ValueError('intercept fraction outside [0,1]')
    rng = random.Random(seed)
    aborts, accepted_bits = 0, 0
    n = p['qkd_block_bits']
    for _ in range(trials):
        alice = [rng.randrange(2) for _ in range(n)]
        bob = [a ^ (rng.random() < min(1, baseline_qber+0.25*f)) for a in alice]
        result = finite_key_estimate(alice, bob, rng,
                                    sacrifice_fraction=p['qkd_sacrifice_fraction'], epsilon=p['epsilon'])
        usable = max(0, result.secret_bits-p['qkd_auth_tags']*p['qkd_auth_tag_bits'])
        aborts += usable <= 0
        accepted_bits += usable
    return {'f': f, 'abort_rate': aborts/trials, 'false_alarm_rate': aborts/trials if f == 0 else None,
            'accepted_block_fraction': 1-aborts/trials,
            'accepted_key_fraction': accepted_bits/(trials*n), 'epsilon': p['epsilon'],
            'trials': trials, 'label': 'finite_key_estimate; no leakage claim beyond finite-key epsilon'}


def clopper_pearson(successes, trials, alpha=0.05):
    def inverse(target, threshold):
        lo, hi = 0.0, 1.0
        for _ in range(55):
            mid = (lo+hi)/2
            if binomial_tail(trials, mid, threshold) < target:
                lo = mid
            else:
                hi = mid
        return (lo+hi)/2
    return (0.0 if successes == 0 else inverse(alpha/2, successes-1),
            1.0 if successes == trials else inverse(1-alpha/2, successes))


def m5_detection(f, *, k=128, trials=200, seed=2027, baseline_qber=0.01, alpha=0.01):
    """Statistical model, not a QSDC secrecy proof."""
    if not 0 <= f <= 1 or k < 1 or trials < 1:
        raise ValueError('invalid sampling inputs')
    threshold = sampling_threshold(k, baseline_qber, alpha)
    q = min(1, baseline_qber + 0.25*f)
    rng = random.Random(seed)
    detections = sum(sum(rng.random() < q for _ in range(k)) > threshold for _ in range(trials))
    return {'f': f, 'k': k, 'threshold': threshold, 'false_alarm_target': alpha,
            'false_alarm_actual': binomial_tail(k, baseline_qber, threshold),
            'analytic': binomial_tail(k, q, threshold), 'simulated': detections/trials,
            'cp95': clopper_pearson(detections, trials), 'trials': trials,
            'label': 'statistical model, not a QSDC secrecy proof'}
