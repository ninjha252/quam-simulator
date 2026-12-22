"""Full selected-configuration CPU reproducibility, or read-only cache provenance."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time

from .learned import ARTIFACT_ROOT, REPORT_ROOT, BertNER, TrainedSpacyNER


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def inventory(root):
    """Logical file bytes, counting each inode once versus each file path once."""
    root = Path(root)
    entries, blobs, seen = [], [], set()
    unique_bytes = symlink_counted_bytes = 0
    for path in sorted(root.rglob('*')):
        row = {'path': str(path.relative_to(root)),
               'kind': 'symlink' if path.is_symlink() else 'directory' if path.is_dir() else 'file'}
        if path.is_symlink():
            row['target'] = os.readlink(path)
        if path.is_file():
            stat = path.stat()
            row['bytes'] = stat.st_size
            symlink_counted_bytes += stat.st_size
            identity = (stat.st_dev, stat.st_ino)
            if identity not in seen:
                seen.add(identity)
                unique_bytes += stat.st_size
            if 'blobs' in path.relative_to(root).parts:
                blobs.append({'path': row['path'], 'bytes': stat.st_size, 'sha256': sha256(path)})
        entries.append(row)
    return {'path': str(root), 'exists': root.exists(),
            'top_level_entries': sorted(p.name for p in root.iterdir()) if root.exists() else [],
            'listing': entries, 'blobs': blobs, 'unique_stored_bytes': unique_bytes,
            'symlink_counted_bytes': symlink_counted_bytes,
            'byte_definition': 'Logical file sizes, not allocated disk blocks; unique by device/inode, symlinks followed for file sizes.'}


def provenance():
    dedicated = inventory(ARTIFACT_ROOT / 'hf')
    global_hub = inventory(Path.home() / '.cache/huggingface/hub')
    return {'dedicated_hf': dedicated, 'global_hub': global_hub,
            'expected_model_entries': ['models--dslim--bert-base-NER'],
            'expected_models_only': [e for e in dedicated['top_level_entries'] if e.startswith('models--')]
                                    == ['models--dslim--bert-base-NER'],
            'note': "selection.json's hf_cache_entries_added: [] covers only the training run; the prepare step did the download. This is a current inventory, not a reconstructed before/after global-cache audit."}


def determinism(workdir):
    from .train_ner import load_data, load_tokenizer, train_bert, train_spacy
    parent = Path(workdir).expanduser().resolve()
    # Reject the entire cache tree, including model directories and their aliases.
    if parent == ARTIFACT_ROOT.resolve() or ARTIFACT_ROOT.resolve() in parent.parents:
        raise ValueError('--workdir must be outside the artifact cache tree')
    if not parent.is_dir():
        raise ValueError('--workdir must be an existing temporary-directory parent')
    selection = json.loads((REPORT_ROOT / 'selection.json').read_text())
    if (selection['config']['bert']['lr'] != 5e-5 or selection['config']['bert']['epochs'] != 3
            or selection['config']['spacy']['epochs'] != 10 or selection['train_n'] != 450):
        raise ValueError('Frozen selected configuration differs from R1-1')
    import spacy
    spacy.require_cpu()
    train, val = load_data()
    tokenizer = load_tokenizer(download=False)
    results = {}
    with tempfile.TemporaryDirectory(prefix='c2b-full-cpu-', dir=parent) as temp:
        for family in ('bert', 'spacy'):
            runs = []
            for repeat in range(2):
                started = time.perf_counter()
                path = Path(temp) / f'{family}-{repeat}'
                def log(row):
                    print(f"{family} run {repeat + 1} epoch {row['epoch']} ({row['seconds']:.1f}s)", flush=True)
                if family == 'bert':
                    train_bert(train, val, tokenizer, 17, 5e-5, 3, path, log, 'cpu')
                    detector = BertNER(path, device='cpu')
                else:
                    train_spacy(train, val, 17, 10, path, log)
                    detector = TrainedSpacyNER(path)
                predictions = []
                for example in val:
                    prediction = detector.detect(example.xml)
                    predictions.append([(key, repr(prediction[key])) for key in sorted(prediction)])
                digest = hashlib.sha256(json.dumps(predictions, separators=(',', ':')).encode()).hexdigest()
                runs.append({'prediction_sha256': digest, 'seconds': time.perf_counter() - started})
                del detector
            results[family] = {'runs': runs, 'matches': runs[0]['prediction_sha256'] == runs[1]['prediction_sha256']}
    return {'device': 'cpu', 'seed': 17, 'train_messages': len(train), 'val_messages': len(val),
            'config': {'bert': {'lr': 5e-5, 'epochs': 3, 'batch': 16, 'scheduler_epochs': 5,
                                'weight_decay': 0.01, 'warmup_fraction': 0.1},
                       'spacy': {'epochs': 10}}, 'results': results,
            'temporary_models_deleted': True, 'matches': all(r['matches'] for r in results.values()),
            'note': 'The reported models were trained on mps. MPS runs are not claimed bit-identical. These CPU runs are separate full-configuration checks.'}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--provenance', action='store_true', help='Inventory caches only; no training')
    parser.add_argument('--workdir', help='Existing parent for a temporary child deleted after the CPU check')
    args = parser.parse_args(argv)
    if not args.provenance and not args.workdir:
        parser.error('--workdir is required for the CPU determinism check')
    if args.provenance and args.workdir:
        parser.error('--provenance does not use --workdir')
    target = REPORT_ROOT / ('provenance.json' if args.provenance else 'determinism.json')
    if target.exists():
        raise FileExistsError('Refusing to overwrite ' + str(target))
    started = time.perf_counter()
    result = provenance() if args.provenance else determinism(args.workdir)
    result['seconds'] = time.perf_counter() - started
    with target.open('x') as stream:
        json.dump(result, stream, indent=2, sort_keys=True)
        stream.write('\n')
    print(str(target), f"{result['seconds']:.1f}s", flush=True)
    return 0 if args.provenance or result['matches'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
