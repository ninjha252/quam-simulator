"""One-shot evaluation after validation selection is frozen (BUILD_PLAN D4)."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import statistics
import time
import xml.etree.ElementTree as ET

from .learned import REPORT_ROOT, BertNER, TrainedSpacyNER, manifest
from .types import iter_leaf_paths


def selection_gate(root=REPORT_ROOT, force=False):
    """Validate every artifact before opening either final evaluation dataset."""
    root = Path(root)
    selection_path = root / 'selection.json'
    if not selection_path.is_file():
        raise ValueError('Frozen selection.json is required')
    selection = json.loads(selection_path.read_text())
    timestamp = datetime.fromisoformat(selection['timestamp'])
    if timestamp.tzinfo is None or timestamp > datetime.now(timezone.utc):
        raise ValueError('Invalid selection timestamp')
    if selection['seeds'] != [17, 23, 31] or set(selection['config']) != {'spacy', 'bert'}:
        raise ValueError('Incomplete frozen configuration')
    expected = {(family, seed) for family in ('spacy', 'bert') for seed in (17, 23, 31)}
    entries = selection['artifacts']
    if len(entries) != 6 or {(a['family'], a['seed']) for a in entries} != expected:
        raise ValueError('All six selected artifacts are required')
    for artifact in entries:
        actual = manifest(artifact['path'])
        for key in ('sha256', 'bytes', 'files'):
            if actual[key] != artifact[key]:
                raise ValueError('Selected artifact changed: ' + artifact['path'])
    selection_hash = hashlib.sha256(selection_path.read_bytes()).hexdigest()
    prior = None
    if (root / 'final.json').exists():
        prior = json.loads((root / 'final.json').read_text())
        if not force:
            raise FileExistsError('Final evaluation already exists; --force-rerun required')
    if (root / 'final-started.json').exists() and not force:
        raise FileExistsError('A final run already started; explicit --force-rerun required')
    return selection, selection_hash, prior


class Cached:
    def __init__(self, detector, examples):
        self.predictions = {x.xml: detector.detect(x.xml) for x in examples}

    def detect(self, xml):
        return self.predictions[xml]


def free_counts(detector, examples):
    from .ner import evaluate
    rows = []
    for example in examples:
        scope = evaluate(detector, [example])['free_text']
        micro = scope['micro']
        rows.append([micro['tp'], micro['predicted'], micro['gold'],
                     scope['sensitive_flagged'], scope['sensitive_elements'],
                     scope['over_protected'], scope['low_elements']])
    return rows


def rates(totals):
    import numpy as np
    def divide(a, b):
        return np.divide(a, b, out=np.zeros_like(a, dtype=float), where=b != 0)
    return np.stack([divide(2 * totals[..., 0], totals[..., 1] + totals[..., 2]),
                     divide(totals[..., 3], totals[..., 4]),
                     divide(totals[..., 5], totals[..., 6])], axis=-1)


def bootstrap(seed_rows):
    """Paired message resampling; learned estimand is mean metric across seeds."""
    import numpy as np
    rows = np.asarray(seed_rows, dtype=float)  # seeds x messages x seven counts
    rng = np.random.default_rng(0)
    draws = []
    for _ in range(1000):
        indices = rng.integers(0, rows.shape[1], size=rows.shape[1])
        draws.append(rates(rows[:, indices, :].sum(axis=1)).mean(axis=0))
    bounds = np.quantile(draws, [0.025, 0.975], axis=0)
    per_seed = rates(rows.sum(axis=1))
    names = ['free_text_f1', 'sensitive_recall', 'over_protection']
    return {name: {'mean': float(per_seed[:, j].mean()), 'min': float(per_seed[:, j].min()),
                   'max': float(per_seed[:, j].max()), 'ci95': bounds[:, j].tolist()}
            for j, name in enumerate(names)}


def mean_tree(values):
    first = values[0]
    if isinstance(first, dict):
        return {key: mean_tree([v[key] for v in values]) for key in first}
    if isinstance(first, list):
        return [mean_tree([v[i] for v in values]) for i in range(len(first))]
    return statistics.mean(values)


def latency(detector, examples, device):
    """Warm per-message timings divided by leaf count, including XML parsing."""
    import numpy as np
    import torch
    for example in examples[:2]:
        detector.detect(example.xml)
    samples = []
    for example in examples[:40]:
        if device == 'mps':
            torch.mps.synchronize()
        started = time.perf_counter()
        detector.detect(example.xml)
        if device == 'mps':
            torch.mps.synchronize()
        elapsed = time.perf_counter() - started
        samples.append(1000 * elapsed / len(list(iter_leaf_paths(ET.fromstring(example.xml)))))
    return {'median_ms_per_leaf': float(np.median(samples)),
            'p95_ms_per_leaf': float(np.quantile(samples, 0.95)), 'messages': len(samples),
            'method': 'Warm message wall time / leaf count, includes XML parsing; 2 warmups.'}


def honest_paragraph(sets):
    comparisons = []
    for name, result in sets.items():
        baselines = max(result[b]['headline']['free_text_f1']['mean'] for b in ('regex', 'schema+regex'))
        for family in ('trained spacy', 'BERT'):
            item = result[family]
            f1 = item['headline']['free_text_f1']['mean']
            scope = item['mean_scopes']['free_text']
            weakest = sorted(scope['per_label'], key=lambda lab: scope['per_label'][lab]['f1'])[:3]
            l3 = scope['per_level_exact_recall']['L3']['recall']
            hn = item['mean_scopes']['hard_negative']['over_protection_rate']
            comparisons.append(f"On {name}, {family} {'exceeds' if f1 > baselines else 'does not exceed'} "
                               f"both regex baselines in mean free-text F1 ({f1:.3f} versus {baselines:.3f}); "
                               f"its weakest labels are {', '.join(weakest)}, free-text exact L3 recall "
                               f"is {l3:.3f}, and hard-negative over-protection is {hn:.3f}.")
    return ' '.join(comparisons) + (' These are synthetic template and hand-written challenge sets, '
        'not deployment evidence. Message bootstrap intervals condition on the three fitted seeds; '
        'seed ranges describe training variability and are not confidence intervals. Numerical '
        'advantages are not claimed statistically significant from marginal intervals alone.')


def table(sets):
    lines = ['| Set | Detector | Free-text F1 [95% CI] | Sensitive recall [95% CI] | Over-protection [95% CI] | F1 seed min/max |',
             '|---|---|---|---|---|---|']
    for name, results in sets.items():
        for detector, value in results.items():
            h = value['headline']
            cells = []
            for metric in ('free_text_f1', 'sensitive_recall', 'over_protection'):
                v = h[metric]; low, high = v['ci95']
                cells.append(f"{v['mean']:.4f} [{low:.4f}, {high:.4f}]")
            v = h['free_text_f1']
            lines.append(f"| {name} | {detector} | " + ' | '.join(cells) + f" | {v['min']:.4f}/{v['max']:.4f} |")
    return '\n'.join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--force-rerun', action='store_true')
    args = parser.parse_args(argv)
    selection, selection_hash, prior = selection_gate(force=args.force_rerun)
    started = time.perf_counter()
    stamp = datetime.now(timezone.utc).isoformat()
    marker = REPORT_ROOT / 'final-started.json'
    history = json.loads(marker.read_text()).get('history', []) if marker.exists() else []
    history.append({'timestamp': stamp, 'force_rerun': args.force_rerun, 'selection_sha256': selection_hash})
    with marker.open('w' if args.force_rerun else 'x') as stream:
        json.dump({'history': history}, stream, indent=2)
    # No final data are opened until the frozen selection and one-shot guard pass.
    from .corpus import make_corpus
    from .indep_eval import examples as independent_examples
    from .baselines import SchemaBaseline, RegexBaseline
    from .ner import SpacyNER, HybridDetector, evaluate
    import torch
    torch.set_num_threads(4)
    sets = {'held-out': make_corpus(450, 'heldout', 29), 'indep_eval': independent_examples()}
    results = {name: {} for name in sets}
    timings = {}
    factories = [('schema', None, lambda: SchemaBaseline()),
                 ('regex', None, lambda: RegexBaseline()),
                 ('schema+regex', None, lambda: HybridDetector(RegexBaseline())),
                 ('zero-shot spacy+ruler', None, lambda: SpacyNER()),
                 ('hybrid(zero-shot)', None, lambda: HybridDetector(SpacyNER()))]
    for artifact in selection['artifacts']:
        family = 'trained spacy' if artifact['family'] == 'spacy' else 'BERT'
        loader = TrainedSpacyNER if artifact['family'] == 'spacy' else BertNER
        factories.append((family, artifact, lambda a=artifact, load=loader: load(a['path'])))
        factories.append(('hybrid(' + family + ')', artifact,
                          lambda a=artifact, load=loader: HybridDetector(load(a['path']))))
    for name, artifact, factory in factories:
        detector = factory()
        seed = artifact['seed'] if artifact else None
        for set_name, examples in sets.items():
            cached = Cached(detector, examples)
            metrics = evaluate(cached, examples)
            item = results[set_name].setdefault(name, {'seed_results': [], '_counts': []})
            item['seed_results'].append({'seed': seed, 'scopes': metrics})
            item['_counts'].append(free_counts(cached, examples))
        entry = {'seed': seed, 'cpu': latency(detector, sets['held-out'], 'cpu')}
        bert = detector.ner if hasattr(detector, 'ner') else detector
        if isinstance(bert, BertNER) and torch.backends.mps.is_available():
            bert.model.to('mps'); bert.device = 'mps'
            entry['mps'] = latency(detector, sets['held-out'], 'mps')
            bert.model.to('cpu'); bert.device = 'cpu'
        else:
            entry['mps'] = {'unavailable': 'No MPS implementation for this detector or MPS unavailable'}
        timings.setdefault(name, []).append(entry)
        print(name, seed, 'evaluated', flush=True)
        del detector
    for result in results.values():
        for item in result.values():
            item['headline'] = bootstrap(item.pop('_counts'))
            item['mean_scopes'] = mean_tree([s['scopes'] for s in item['seed_results']])
    paragraph = honest_paragraph(results)
    markdown = table(results)
    final = {'timestamp': stamp, 'completed_timestamp': datetime.now(timezone.utc).isoformat(),
             'selection_timestamp': selection['timestamp'], 'selection_sha256': selection_hash,
             'artifacts': selection['artifacts'], 'sets': results, 'latency': timings,
             'bootstrap': {'resamples': 1000, 'seed': 0, 'unit': 'message',
                           'estimand': 'mean of seed metrics, same message resample across seeds',
                           'scope': 'free_text'},
             'force_rerun_used': any(h['force_rerun'] for h in history), 'run_history': history,
             'previous_selection_sha256': prior['selection_sha256'] if prior else None,
             'seconds': time.perf_counter() - started, 'honest_paragraph': paragraph,
             'headline_table': markdown}
    target = REPORT_ROOT / 'final.json'
    with target.open('w' if args.force_rerun else 'x') as stream:
        json.dump(final, stream, indent=2, sort_keys=True)
    (REPORT_ROOT / 'final-table.md').write_text(markdown + '\n\n' + paragraph + '\n')
    print(markdown + '\n\n' + paragraph)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
