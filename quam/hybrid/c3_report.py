"""Offline C3 tables. Run from quam_v2; existing output files are refused."""
from __future__ import annotations
import json
from pathlib import Path
import xml.etree.ElementTree as ET

from .modes import (Mode, Level, LinkState, QSDCChannel, ModeSealer, Segment,
                    resolve, PARAMETERS, qkd_attack, m5_detection)
from .packet import encode, decode, ReplayGuard

LABELS = [
    'modelled ML-KEM: seeded shared secret with real X25519 and AES-256-GCM',
    'M5: asymptotic calibrated model; finite-message secrecy unresolved',
    'M5 detection: statistical model, not a QSDC secrecy proof',
    'Trusted-node exposure parameter defaults to 0; endpoints and relays are trusted',
    'Physical pulses are not modelled; qubits count logical states only',
    'C1 descriptor MAC is HMAC: computational integrity even for M4/M5 segments',
    'Initial QKD inventory is assumed post-processed; block generation separately debits authentication',
    'QSDC initial mask inventory is pre-shared, not free generated capacity',
    'M4 forgery bound: polynomial blocks / 2^128, conditional on independent secret keys',
    'Shared HTTP/TLS framing and baseline handshake are attributed to M0 in the ledger',
    'TLS handshake size and M5 surplus capacity/credit are explicit model choices',
]


def run_case(modes, size=32, *, saturation='flat', **link_options):
    link = LinkState.analytic(**link_options)
    link.channel = QSDCChannel(saturation=saturation)
    segments = [Segment(b'x'*size) for _ in modes]
    effective, events = resolve(segments, [Level.L3]*len(modes), modes, link, 'S')
    xml = '<root>' + ''.join('<field>'+s.plaintext.decode()+'</field>' for s in segments) + '</root>'
    labels = {f'/root[1]/field[{i+1}]': mode for i, mode in enumerate(effective)}
    sealer = ModeSealer(link)
    packet = encode(xml, labels, method='POST', target='/sep', host='mgcc',
                    txn_id='c3:1', counter=1, sealer=sealer, mac_key=b'c3-descriptor', seed=2027)
    link.assert_consumed()
    decoded = decode(packet.http_bytes(), packet.quantum_frames, packet.quantum_payloads,
                     sealer=ModeSealer(link), mac_key=b'c3-descriptor', replay=ReplayGuard())
    assert ET.canonicalize(xml) == ET.canonicalize(decoded.xml)
    link.ledger.packet(packet)
    return link, packet, events


def build_tables():
    costs = []
    for mode in Mode:
        for size in (8, 32, 128, 512):
            link, packet, events = run_case([mode], size)
            total = link.ledger.to_dict()['totals']
            costs.append(dict(mode=mode.value, segment_bytes=size,
                pool_bits=total.get('qkd_pool_bits', 0),
                auth_bootstrap_bits=total.get('qkd_auth_bootstrap_bits', 0),
                mask_debit_bits=total.get('qsdc_mask_debit_bits', 0),
                mask_credit_bits=total.get('qsdc_mask_credit_bits', 0),
                wire_bytes=total['wire_bytes'], latency_s=total['added_latency_s'],
                sealed_bytes=packet.sizes()['sealed_bytes'], ledger=link.ledger.to_dict()))
    times = []
    for saturation in ('flat', 'loss_scaled'):
        channel = QSDCChannel(saturation=saturation)
        for distance in (5, 10, 20, 30, 50, 80, 100):
            rate = channel.rate(distance)
            for size in (8, 32, 128, 512):
                times.append(dict(saturation=saturation, distance_km=distance,
                                  segment_bytes=size, rate_bps=rate,
                                  channel_time_s=8*size/rate, bytes_in_60s=60*rate/8))
    amortisation = []
    for count in (1, 10, 100):
        link, _, _ = run_case([Mode.M2]*count)
        totals = link.ledger.to_dict()['totals']
        amortisation.append(dict(segments=count, key_share_bytes=totals['m2_key_share_bytes'],
            key_share_bytes_per_segment=totals['m2_key_share_bytes']/count,
            wire_bytes=totals['wire_bytes'], latency_s=totals['added_latency_s']))
    fractions = (0, 0.1, 0.25, 0.5, 1)
    auth = []
    for qber in (0.01, 0.03, 0.06, 0.1):
        link = LinkState.analytic(qber=qber, pool_bits=0)
        row = link.postprocess()
        auth.append(dict(qber=qber, **row))
    return dict(labels=LABELS, parameters={k: {'default': v, 'why': why} for k, (v, why) in PARAMETERS.items()},
                required_parameters={'saturation': 'no default; flat and loss_scaled both reported'},
                costs=costs, m5_times=times, m2_amortisation=amortisation,
                qkd_auth=auth, qkd_detection=[qkd_attack(f) for f in fractions],
                m5_detection=[m5_detection(f) for f in fractions])


def markdown(data):
    lines = ['# C3 measured model tables', ''] + ['- '+x for x in data['labels']]
    sections = [
        ('Per-mode cost (one fresh connection per row)', 'costs',
         ['mode','segment_bytes','pool_bits','auth_bootstrap_bits','mask_debit_bits','mask_credit_bits','wire_bytes','latency_s','sealed_bytes']),
        ('M5 channel time (asymptotic calibrated model)', 'm5_times',
         ['saturation','distance_km','segment_bytes','rate_bps','channel_time_s','bytes_in_60s']),
        ('M2 connection amortisation', 'm2_amortisation',
         ['segments','key_share_bytes','key_share_bytes_per_segment','wire_bytes','latency_s']),
        ('QKD finite-key authentication yield', 'qkd_auth',
         ['qber','secret_bits','auth_bits','net_bits','net_rate_bps','epsilon']),
        ('QKD active attack', 'qkd_detection',
         ['f','abort_rate','false_alarm_rate','accepted_block_fraction','accepted_key_fraction','epsilon']),
        ('M5 detection: statistical model, not a QSDC secrecy proof', 'm5_detection',
         ['f','k','threshold','false_alarm_actual','analytic','simulated','cp95'])]
    for title, name, columns in sections:
        lines += ['', '## '+title, '', '| '+' | '.join(columns)+' |',
                  '| '+' | '.join('---' for _ in columns)+' |']
        for row in data[name]:
            lines.append('| '+' | '.join(format(row[c], '.9g') if isinstance(row[c],float)
                                         else str(row[c]) for c in columns)+' |')
    lines += ['', '## Parameters', '', '| Parameter | Default | Reason |', '| --- | --- | --- |']
    for name, row in data['parameters'].items():
        lines.append(f"| {name} | {row['default']} | {row['why']} |")
    lines += ['| saturation | required, no default | Both extrapolations reported |', '']
    return '\n'.join(lines)


def main():
    out = Path('results/c3')
    targets = [out/'tables.json', out/'tables.md']
    if any(p.exists() for p in targets):
        raise FileExistsError('refusing to overwrite C3 tables')
    data = build_tables()
    out.mkdir(parents=True, exist_ok=True)
    with targets[0].open('x') as stream:
        json.dump(data, stream, indent=2, sort_keys=True, allow_nan=False)
        stream.write('\n')
    with targets[1].open('x') as stream:
        stream.write(markdown(data))
    print('C3 REPORT OK: 24 cost rows, 56 M5 time rows, 3 M2 rows, 4 auth rows, 5+5 detection rows')
    print('Output: results/c3/tables.json and tables.md')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
