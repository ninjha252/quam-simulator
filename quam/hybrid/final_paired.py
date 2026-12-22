"""Post-hoc paired intervals on frozen artifacts; never selects or trains."""
from __future__ import annotations

import argparse
import hashlib
import json
import time
from pathlib import Path

from .learned import REPORT_ROOT, BertNER, TrainedSpacyNER
from .final_eval import Cached, free_counts, rates, selection_gate

METRICS = ('free_text_f1', 'sensitive_recall', 'over_protection')
PAIRS = (('BERT', 'regex'), ('BERT', 'schema+regex'),
         ('trained spacy', 'regex'), ('hybrid(BERT)', 'schema+regex'))
DETECTORS = tuple(dict.fromkeys(name for pair in PAIRS for name in pair))


def paired_gate(root=REPORT_ROOT):
    root = Path(root)
    if not (root / 'final.json').is_file() or not (root / 'selection.json').is_file():
        raise ValueError('Frozen selection.json and completed final.json are required')
    final = json.loads((root / 'final.json').read_text())
    digest = hashlib.sha256((root / 'selection.json').read_bytes()).hexdigest()
    if final.get('selection_sha256') != digest:
        raise ValueError('final.json selection_sha256 mismatch')
    # Read-only reuse of the artifact validator; this never invokes final_eval.main.
    selection, checked_digest, _ = selection_gate(root, force=True)
    if checked_digest != digest:
        raise ValueError('Selection changed during validation')
    return selection, final, digest


def reproduce_or_abort(counts, final):
    """Check all three headline seed means for every compared detector and set."""
    import numpy as np
    checks = {}
    for set_name in ('held-out', 'indep_eval'):
        checks[set_name] = {}
        for name in DETECTORS:
            rows = np.asarray(counts[set_name][name], dtype=float)
            expected_seeds = 3 if name in ('BERT', 'trained spacy', 'hybrid(BERT)') else 1
            if rows.ndim != 3 or rows.shape[0] != expected_seeds or rows.shape[2] != 7 or not rows.shape[1]:
                raise ValueError('Invalid per-message counts: ' + name)
            measured = rates(rows.sum(axis=1)).mean(axis=0)
            checks[set_name][name] = {}
            for j, metric in enumerate(METRICS):
                expected = final['sets'][set_name][name]['headline'][metric]['mean']
                error = abs(float(measured[j]) - expected)
                if not np.isfinite(error) or error > 1e-9:
                    raise ValueError(f'Headline reproduction failed: {set_name}/{name}/{metric}: '
                                     f'{measured[j]} versus {expected}')
                checks[set_name][name][metric] = {'measured': float(measured[j]),
                                                'frozen': expected, 'absolute_error': error}
    return checks


def paired_bootstrap(left, right):
    import numpy as np
    left, right = np.asarray(left, dtype=float), np.asarray(right, dtype=float)
    if left.shape[1] != right.shape[1] or not left.shape[1]:
        raise ValueError('Paired detectors must have the same nonempty message sequence')
    rng = np.random.default_rng(0)
    draws = []
    for _ in range(1000):
        indices = rng.integers(0, left.shape[1], size=left.shape[1])
        draws.append(rates(left[:, indices].sum(axis=1)).mean(axis=0)
                     - rates(right[:, indices].sum(axis=1)).mean(axis=0))
    draws = np.asarray(draws)
    bounds = np.quantile(draws, [0.025, 0.975], axis=0)
    difference = rates(left.sum(axis=1)).mean(axis=0) - rates(right.sum(axis=1)).mean(axis=0)
    return {metric: {'mean_difference': float(difference[j]), 'ci95': bounds[:, j].tolist(),
                     'fraction_above_zero': float((draws[:, j] > 0).mean())}
            for j, metric in enumerate(METRICS)}


def table(results):
    lines = ['| Set | Difference (left minus right) | Metric | Mean difference | 95% interval | Fraction > 0 |',
             '|---|---|---|---:|---|---:|']
    for set_name, pairs in results.items():
        for pair, metrics in pairs.items():
            for metric, value in metrics.items():
                lo, hi = value['ci95']
                lines.append(f"| {set_name} | {pair} | {metric} | {value['mean_difference']:.6f} | "
                             f"[{lo:.6f}, {hi:.6f}] | {value['fraction_above_zero']:.3f} |")
    return '\n'.join(lines) + '\n\nPositive over-protection differences mean more over-protection.\n'


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args(argv)
    started = time.perf_counter()
    for filename in ('paired.json', 'paired-table.md'):
        if (REPORT_ROOT / filename).exists():
            raise FileExistsError('Refusing to overwrite ' + filename)
    selection, final, digest = paired_gate()
    from .corpus import make_corpus
    from .indep_eval import examples as independent_examples
    from .baselines import RegexBaseline
    from .ner import HybridDetector
    import torch
    torch.set_num_threads(4)
    sets = {'held-out': make_corpus(450, 'heldout', 29), 'indep_eval': independent_examples()}
    counts = {name: {d: [] for d in DETECTORS} for name in sets}
    def collect(name, detector):
        for set_name, examples in sets.items():
            counts[set_name][name].append(free_counts(Cached(detector, examples), examples))
        print(name, 'counted', flush=True)
    collect('regex', RegexBaseline())
    collect('schema+regex', HybridDetector(RegexBaseline()))
    for artifact in sorted(selection['artifacts'], key=lambda a: (a['family'], a['seed'])):
        if artifact['family'] == 'bert':
            detector = BertNER(artifact['path'], device='cpu')
            collect('BERT', detector)
            collect('hybrid(BERT)', HybridDetector(detector))
        else:
            detector = TrainedSpacyNER(artifact['path'])
            collect('trained spacy', detector)
        del detector
    checks = reproduce_or_abort(counts, final)
    results = {s: {f'{a} minus {b}': paired_bootstrap(rows[a], rows[b]) for a, b in PAIRS}
               for s, rows in counts.items()}
    report = {'selection_sha256': digest,
              'final_sha256': hashlib.sha256((REPORT_ROOT / 'final.json').read_bytes()).hexdigest(),
              'reproduction': checks, 'sets': results, 'per_message_counts': counts,
              'bootstrap': {'resamples': 1000, 'seed': 0, 'unit': 'message', 'scope': 'free_text',
                            'estimand': 'difference of seed-mean metrics; same indices for both detectors and all seeds'},
              'note': 'Post-hoc frozen-model analysis; no tuning or selection. Intervals condition on fitted seeds.',
              'seconds': time.perf_counter() - started}
    with (REPORT_ROOT / 'paired.json').open('x') as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write('\n')
    with (REPORT_ROOT / 'paired-table.md').open('x') as stream:
        stream.write(table(results))
    print(table(results))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
