"""Conversion, isolation and final-run gates; never trains a model."""
from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

from .learned import (ARTIFACT_ROOT, REPORT_ROOT, TAGS, Span, BertNER, TrainedSpacyNER,
                      configure_spacy_tokenizer, decode_bio, encode_bio, leaf_instances,
                      manifest, tokenize_exact, validate_spacy, window_ranges)
from .types import iter_leaf_paths


def must_refuse(fn, expected):
    try:
        fn()
    except expected:
        return
    raise AssertionError('Operation should have refused')


def gate_tests():
    from .final_eval import selection_gate
    from .final_paired import paired_gate
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        must_refuse(lambda: selection_gate(root), ValueError)
        artifacts = []
        for family in ('spacy', 'bert'):
            for seed in (17, 23, 31):
                path = root / f'{family}-{seed}'
                path.mkdir(); (path / 'weights').write_text(f'{family}-{seed}')
                artifacts.append(dict(manifest(path), family=family, seed=seed))
        selection = {'timestamp': datetime.now(timezone.utc).isoformat(),
                     'seeds': [17, 23, 31], 'config': {'spacy': {}, 'bert': {}},
                     'artifacts': artifacts}
        path = root / 'selection.json'
        path.write_text(json.dumps(selection))
        _, digest, _ = selection_gate(root)
        must_refuse(lambda: paired_gate(root), ValueError)
        (root / 'final.json').write_text(json.dumps({'selection_sha256': 'wrong'}))
        must_refuse(lambda: paired_gate(root), ValueError)
        (root / 'final.json').write_text(json.dumps({'selection_sha256': digest}))
        assert paired_gate(root)[2] == digest
        must_refuse(lambda: selection_gate(root), FileExistsError)
        # A changed but newly manifested artifact still cannot silently rerun.
        (root / 'spacy-17/weights').write_text('changed')
        must_refuse(lambda: selection_gate(root, True), ValueError)
        selection['artifacts'][0].update(manifest(root / 'spacy-17'))
        path.write_text(json.dumps(selection))
        must_refuse(lambda: selection_gate(root), FileExistsError)
        _, changed_digest, _ = selection_gate(root, True)
        assert changed_digest != digest
        (root / 'final.json').unlink()
        (root / 'final-started.json').write_text('{}')
        must_refuse(lambda: selection_gate(root), FileExistsError)
    print('Final selection/refusal gates OK')


def basic_tests():
    from . import train_ner
    source = Path(train_ner.__file__).read_text()
    for forbidden in ('final_paired', 'determinism_check', '_heldout_data', 'indep_eval', '"heldout"', "'heldout'"):
        assert forbidden not in source, forbidden
    script = '''
import sys
from quam.hybrid.train_ner import main
assert main(['--dry-run']) == 0
assert 'quam.hybrid._heldout_data' not in sys.modules
assert 'quam.hybrid.indep_eval' not in sys.modules
print('ISOLATION OK')
'''
    result = subprocess.run([sys.executable, '-c', script], text=True, capture_output=True, timeout=20)
    assert result.returncode == 0, result.stdout + result.stderr
    assert 'ISOLATION OK' in result.stdout
    result = subprocess.run([sys.executable, '-S', '-c',
        'import quam.hybrid.learned; import sys; '
        'assert not any(m in sys.modules for m in ("torch", "spacy", "transformers", "numpy"))'],
        text=True, capture_output=True, timeout=20)
    assert result.returncode == 0, result.stderr
    offsets = [(0, 2), (2, 4), (5, 8), (9, 10)]
    gold = [Span(0, 4, 'PERSON'), Span(5, 8, 'PERSON')]
    assert encode_bio(offsets, gold) == ['B-PERSON', 'I-PERSON', 'B-PERSON', 'O']
    assert decode_bio(offsets, encode_bio(offsets, gold)) == gold
    must_refuse(lambda: encode_bio(offsets, [Span(1, 4, 'PERSON')]), ValueError)
    must_refuse(lambda: encode_bio(offsets, [Span(0, 4, 'PERSON'), Span(2, 8, 'ADDRESS')]), ValueError)
    assert decode_bio([(0, 2)], ['I-DEVICE_ID']) == [Span(0, 2, 'DEVICE_ID')]
    for length in (0, 1, 254, 255, 508, 900):
        ranges = list(window_ranges(length))
        covered = {i for s, e in ranges for i in range(s, e)}
        assert covered == set(range(length))
        assert all(e - s <= 254 for s, e in ranges)
    gate_tests()
    print('Stdlib import, BIO boundary probes, window coverage and isolation OK')


def paired_fixture_tests():
    from copy import deepcopy
    from .final_paired import DETECTORS, METRICS, paired_bootstrap, reproduce_or_abort
    # Two messages, three fitted seeds; average seed rates (not pooled counts).
    good = [[1, 1, 1, 1, 1, 0, 1], [1, 1, 1, 1, 1, 0, 1]]
    bad = [[0, 3, 1, 0, 1, 1, 1], [0, 3, 1, 0, 1, 1, 1]]
    counts, final = {}, {'sets': {}}
    for dataset in ('held-out', 'indep_eval'):
        counts[dataset], final['sets'][dataset] = {}, {}
        for name in DETECTORS:
            learned = name in ('BERT', 'trained spacy', 'hybrid(BERT)')
            counts[dataset][name] = [good, good, bad] if learned else [bad]
            means = (2/3, 2/3, 1/3) if learned else (0, 0, 1)
            final['sets'][dataset][name] = {'headline': {
                metric: {'mean': value} for metric, value in zip(METRICS, means)}}
    reproduce_or_abort(counts, final)
    for dataset in counts:
        for name in DETECTORS:
            for metric in METRICS:
                changed = deepcopy(final)
                changed['sets'][dataset][name]['headline'][metric]['mean'] += 1e-6
                must_refuse(lambda: reproduce_or_abort(counts, changed), ValueError)
    result = paired_bootstrap([good, good, bad], [bad])
    assert abs(result['free_text_f1']['mean_difference'] - 2/3) < 1e-12
    assert result['free_text_f1']['fraction_above_zero'] == 1
    assert result['over_protection']['fraction_above_zero'] == 0
    # Identical variable message rows must cancel in every paired resample.
    variable = [good[0], bad[0]]
    zero = paired_bootstrap([variable], [variable])
    assert all(v['ci95'] == [0., 0.] and v['fraction_above_zero'] == 0 for v in zero.values())
    print('Paired refusal, reproduce-or-abort and paired seed-mean fixtures OK')


def sliding_detector_test(tokenizer):
    """Exercise the real detector's long-leaf batching without trained weights."""
    import torch
    from types import SimpleNamespace
    class Model:
        config = SimpleNamespace(id2label=dict(enumerate(TAGS)))
        def to(self, device):
            return self
        def eval(self):
            return self
        def __call__(self, **batch):
            ids = batch['input_ids']
            assert ids.shape[1] <= 256
            logits = torch.zeros((*ids.shape, len(TAGS)))
            logits[..., 0] = 1
            return SimpleNamespace(logits=logits)
    detector = BertNER(model=Model(), tokenizer=tokenizer)
    text = 'meter ' * 900
    assert detector.spans(text) == []
    assert detector.spans('') == []


def main():
    started = time.perf_counter()
    basic_tests()
    from .train_ner import load_data, load_tokenizer
    train, val = load_data()
    instances = leaf_instances(train) + leaf_instances(val)
    try:
        import spacy
        import torch
        import transformers
        nlp = configure_spacy_tokenizer(spacy.load('en_core_web_sm'))
    except (ImportError, OSError) as exc:
        print(f'LEARNED SELFTEST SKIPPED ({exc})')
        return 0
    paired_fixture_tests()
    from .final_eval import bootstrap
    perfect = bootstrap([[[1, 1, 1, 1, 1, 0, 1]] * 3])
    assert perfect['free_text_f1']['ci95'] == [1.0, 1.0]
    assert perfect['sensitive_recall']['ci95'] == [1.0, 1.0]
    assert perfect['over_protection']['ci95'] == [0.0, 0.0]
    seeds = bootstrap([[[1, 1, 1, 1, 1, 0, 1]] * 3, [[0, 1, 1, 0, 1, 1, 1]] * 3])
    assert seeds['free_text_f1']['mean'] == 0.5
    assert seeds['free_text_f1']['ci95'] == [0.5, 0.5]
    print('Message bootstrap and seed-mean probes OK')
    assert validate_spacy(nlp, instances) == 1800
    print('spaCy strict BIO round trip: 1800/1800 leaves, zero misalignment')
    # Prove that serialization preserves the tokenizer's period boundary.
    with tempfile.TemporaryDirectory() as temp:
        nlp.to_disk(temp)
        restored = spacy.load(temp)
        validate_spacy(restored, instances)
    # Local fixture exercises real tokenization/padding and long-window inference.
    # It is not a substitute for the approved checkpoint conversion check below.
    from transformers import BertTokenizerFast
    with tempfile.TemporaryDirectory() as temp:
        vocab = Path(temp) / 'vocab.txt'
        vocab.write_text('[PAD]\n[UNK]\n[CLS]\n[SEP]\n[MASK]\nmeter\n')
        fixture_tokenizer = BertTokenizerFast(vocab_file=str(vocab), do_lower_case=False)
        sliding_detector_test(fixture_tokenizer)
    print('Long-leaf BERT inference fixture: 900 tokens covered in overlapping windows')
    try:
        tokenizer = load_tokenizer(download=False)
    except OSError:
        print('LEARNED SELFTEST SKIPPED (approved BERT tokenizer absent; BERT conversion and artifact checks pending)')
        return 0
    assert len(tokenize_exact(tokenizer, instances)) == 1800
    sliding_detector_test(tokenizer)
    print('BERT exact BIO round trip: 1800/1800 leaves; long leaf covered')
    selection_path = REPORT_ROOT / 'selection.json'
    if not selection_path.exists():
        print('LEARNED SELFTEST SKIPPED (trained artifacts and frozen selection missing)')
        return 0
    selection = json.loads(selection_path.read_text())
    for artifact in selection['artifacts']:
        assert manifest(artifact['path'])['sha256'] == artifact['sha256']
        detector = (TrainedSpacyNER(artifact['path']) if artifact['family'] == 'spacy'
                    else BertNER(artifact['path'], device='cpu'))
        for x in val[:5]:
            assert set(detector.detect(x.xml)) == {p for p, _ in iter_leaf_paths(ET.fromstring(x.xml))}
            assert detector.detect(x.xml) == detector.detect(x.xml)
    assert time.perf_counter() - started < 90, 'Self-test exceeded 90 seconds'
    print('LEARNED SELFTEST OK')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
