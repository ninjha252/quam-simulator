"""Train and freeze validation-selected NER artifacts (BUILD_PLAN D4)."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import math
import random
import time
from pathlib import Path

from .corpus import make_corpus
from .learned import (ARTIFACT_ROOT, REPORT_ROOT, CHECKPOINT, LABELS, TAGS,
                      BertNER, TrainedSpacyNER, configure_spacy_tokenizer,
                      leaf_instances, manifest, tokenize_exact, validate_spacy, window_ranges)

SEEDS = (17, 23, 31)


def load_data():
    return make_corpus(450, 'train', 17), make_corpus(450, 'val', 17)


def seed_all(seed):
    import numpy as np
    import torch
    from spacy.util import fix_random_seed
    random.seed(seed); np.random.seed(seed); torch.manual_seed(seed)
    fix_random_seed(seed)
    torch.set_num_threads(4)
    torch.use_deterministic_algorithms(True)


def score(metrics):
    ft = metrics['free_text']
    return ft['micro']['f1'], ft['sensitive_element_recall']


def write_json(path, value, exclusive=False):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x' if exclusive else 'w') as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write('\n')


def new_spacy(instances):
    import spacy
    from spacy.training import Example
    source = spacy.load('en_core_web_sm', exclude=['tagger', 'parser', 'attribute_ruler', 'lemmatizer'])
    # Preserve the sourced tok2vec weights and architecture of the sourced NER.
    config = dict(source.config['components']['ner'])
    config.pop('factory', None)
    source.remove_pipe('ner')
    ner = source.add_pipe('ner', config=config)
    for label in LABELS:
        ner.add_label(label)
    configure_spacy_tokenizer(source)
    validate_spacy(source, instances)
    examples = [Example.from_dict(source.make_doc(text), {'entities': list(spans)})
                for text, spans in instances]
    ner.initialize(lambda: examples, nlp=source)
    assert set(ner.labels) == set(LABELS)
    return source, examples


def train_spacy(train, val, seed, epochs, path, log, select=False):
    from spacy.util import minibatch
    from .ner import evaluate
    seed_all(seed)
    started = time.perf_counter()
    nlp, examples = new_spacy(leaf_instances(train))
    validate_spacy(nlp, leaf_instances(val))
    optimizer = nlp.resume_training()
    best, stale, best_epoch = (-1.0, -1.0), 0, 0
    rng = random.Random(seed)
    for epoch in range(1, epochs + 1):
        rng.shuffle(examples)
        losses = {}
        for batch in minibatch(examples, size=16):
            nlp.update(batch, sgd=optimizer, losses=losses)
        metrics = evaluate(TrainedSpacyNER(nlp=nlp), val)
        row = {'family': 'spacy', 'seed': seed, 'epoch': epoch, 'losses': losses,
               'scopes': metrics, 'seconds': time.perf_counter() - started, 'selection_run': select}
        log(row)
        if score(metrics) > best:
            best, best_epoch, stale = score(metrics), epoch, 0
            if select:
                nlp.to_disk(path)
        else:
            stale += 1
        if select and stale >= 5:
            break
    if not select:
        nlp.to_disk(path)
    return {'epochs': best_epoch if select else epochs, 'score': best,
            'seconds': time.perf_counter() - started}


def load_tokenizer(download=False):
    from transformers import AutoTokenizer
    return AutoTokenizer.from_pretrained(CHECKPOINT, cache_dir=str(ARTIFACT_ROOT / 'hf'),
                                         local_files_only=not download, use_fast=True)


def bert_batches(rows, tokenizer):
    features = []
    for row in rows:
        for s, e in window_ranges(len(row['input_ids'])):
            feature = tokenizer.prepare_for_model(row['input_ids'][s:e], add_special_tokens=True,
                                                  return_attention_mask=True)
            feature['labels'] = [-100] + row['labels'][s:e] + [-100]
            assert len(feature['input_ids']) <= 256
            features.append(feature)
    return features


def train_bert(train, val, tokenizer, seed, lr, epochs, path, log, device, select=False):
    import torch
    from transformers import (AutoModelForTokenClassification, DataCollatorForTokenClassification,
                              get_linear_schedule_with_warmup)
    from .ner import evaluate
    seed_all(seed)
    started = time.perf_counter()
    model = AutoModelForTokenClassification.from_pretrained(
        CHECKPOINT, cache_dir=str(ARTIFACT_ROOT / 'hf'), local_files_only=True,
        num_labels=len(TAGS), id2label=dict(enumerate(TAGS)),
        label2id={t: i for i, t in enumerate(TAGS)}, ignore_mismatched_sizes=True)
    model.to(device)
    features = bert_batches(tokenize_exact(tokenizer, leaf_instances(train)), tokenizer)
    tokenize_exact(tokenizer, leaf_instances(val))
    collate = DataCollatorForTokenClassification(tokenizer)
    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=0.01)
    # Keep the five-epoch schedule used during grid search when retraining a
    # selected earlier checkpoint; stopping earlier must not change its LR path.
    steps = math.ceil(len(features) / 16) * 5
    scheduler = get_linear_schedule_with_warmup(optimizer, math.ceil(steps * 0.1), steps)
    rng = random.Random(seed)
    best, best_epoch = (-1.0, -1.0), 0
    for epoch in range(1, epochs + 1):
        model.train(); rng.shuffle(features); total_loss = 0.0
        for start in range(0, len(features), 16):
            batch = {k: v.to(device) for k, v in collate(features[start:start + 16]).items()}
            optimizer.zero_grad(set_to_none=True)
            loss = model(**batch).loss
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step(); scheduler.step()
            total_loss += float(loss.detach().cpu())
        metrics = evaluate(BertNER(model=model, tokenizer=tokenizer, device=device), val)
        log({'family': 'bert', 'seed': seed, 'lr': lr, 'epoch': epoch, 'loss': total_loss,
             'scopes': metrics, 'seconds': time.perf_counter() - started, 'selection_run': select})
        if score(metrics) > best:
            best, best_epoch = score(metrics), epoch
            if select:
                model.save_pretrained(path); tokenizer.save_pretrained(path)
    if not select:
        model.save_pretrained(path); tokenizer.save_pretrained(path)
    return {'epochs': best_epoch if select else epochs, 'lr': lr, 'score': best,
            'scheduler_epochs': 5,
            'seconds': time.perf_counter() - started}


def cpu_determinism(train, val, tokenizer, root, log):
    """Two independent initializations/updates with the same seed, on CPU."""
    import tempfile
    import hashlib
    check = {}
    # A bounded training probe tests the actual optimizer paths, not just inference.
    for family in ('spacy', 'bert'):
        digests = []
        for repeat in range(2):
            with tempfile.TemporaryDirectory(dir=root, prefix='determinism-') as temp:
                path = Path(temp) / 'model'
                if family == 'spacy':
                    train_spacy(train[:10], val[:10], 17, 1, path, log)
                    detector = TrainedSpacyNER(path)
                else:
                    train_bert(train[:10], val[:10], tokenizer, 17, 3e-5, 1, path, log, 'cpu')
                    detector = BertNER(path, device='cpu')
                predictions = [repr(detector.detect(x.xml)) for x in val]
                digests.append(hashlib.sha256('\n'.join(predictions).encode()).hexdigest())
        assert digests[0] == digests[1], family + ' CPU training is not deterministic'
        check[family] = {'prediction_sha256': digests, 'training_probe_messages': 10,
                         'validation_messages': len(val), 'epochs': 1}
    return check


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--download', action='store_true', help='Fetch only the approved checkpoint')
    parser.add_argument('--prepare-only', action='store_true', help='Check conversion and cache weights, no training')
    parser.add_argument('--device', choices=['auto', 'cpu', 'mps'], default='auto')
    args = parser.parse_args(argv)
    train, val = load_data()
    if args.dry_run:
        print(json.dumps({'train_messages': len(train), 'val_messages': len(val),
                          'train_leaves': len(leaf_instances(train)),
                          'val_leaves': len(leaf_instances(val)), 'tags': TAGS}))
        return 0
    import torch
    from .ner import evaluate
    started = time.perf_counter()
    if (REPORT_ROOT / 'selection.json').exists():
        raise FileExistsError('Selection is frozen; refusing to retrain')
    ARTIFACT_ROOT.mkdir(parents=True, exist_ok=True)
    REPORT_ROOT.mkdir(parents=True, exist_ok=True)
    hf_before = {str(p.relative_to(ARTIFACT_ROOT / 'hf'))
                 for p in (ARTIFACT_ROOT / 'hf').rglob('*') if p.is_file()}
    device = ('mps' if torch.backends.mps.is_available() else 'cpu') if args.device == 'auto' else args.device
    tokenizer = load_tokenizer(args.download)
    # Complete conversion checks before any training or checkpoint selection.
    import spacy
    nlp = configure_spacy_tokenizer(spacy.load('en_core_web_sm'))
    conversion = {split: {'spacy': validate_spacy(nlp, leaf_instances(data)),
                           'bert': len(tokenize_exact(tokenizer, leaf_instances(data)))}
                  for split, data in [('train', train), ('val', val)]}
    del nlp
    if args.download:
        from transformers import AutoModelForTokenClassification
        base = AutoModelForTokenClassification.from_pretrained(
            CHECKPOINT, cache_dir=str(ARTIFACT_ROOT / 'hf'))
        del base
    write_json(REPORT_ROOT / 'conversion.json', conversion)
    if args.prepare_only:
        print('CONVERSION OK; no training performed', flush=True)
        return 0
    def log(row):
        with (REPORT_ROOT / 'selection-log.jsonl').open('a') as stream:
            stream.write(json.dumps(row, sort_keys=True) + '\n')
        print(json.dumps({k: v for k, v in row.items() if k != 'scopes'}), flush=True)
    deterministic = cpu_determinism(train, val, tokenizer, ARTIFACT_ROOT, log)
    spacy_config = train_spacy(train, val, 17, 30, ARTIFACT_ROOT / 'grid-spacy', log, True)
    candidates = [train_bert(train, val, tokenizer, 17, lr, 5,
                            ARTIFACT_ROOT / ('grid-bert-' + str(lr)), log, device, True)
                  for lr in (3e-5, 5e-5)]
    bert_config = max(candidates, key=lambda c: tuple(c['score']))
    artifacts = []
    for family, config in [('spacy', spacy_config), ('bert', bert_config)]:
        for seed in SEEDS:
            path = ARTIFACT_ROOT / (family + '-' + str(seed))
            if family == 'spacy':
                timing = train_spacy(train, val, seed, config['epochs'], path, log)
                detector = TrainedSpacyNER(path)
            else:
                timing = train_bert(train, val, tokenizer, seed, config['lr'], config['epochs'],
                                    path, log, device)
                detector = BertNER(path, device='cpu')
            metrics = evaluate(detector, val)
            # Each saved detector must retain exactly every leaf path on validation data.
            artifacts.append(dict(manifest(path), family=family, seed=seed,
                                  val_scopes=metrics, training=timing))
            del detector
    hf_after = {str(p.relative_to(ARTIFACT_ROOT / 'hf'))
                for p in (ARTIFACT_ROOT / 'hf').rglob('*') if p.is_file()}
    record = {'timestamp': datetime.now(timezone.utc).isoformat(), 'train_n': 450,
              'val_n': 450, 'data_seed': 17, 'seeds': SEEDS, 'artifacts': artifacts,
              'config': {'spacy': spacy_config, 'bert': bert_config}, 'bert_grid': candidates,
              'selection_metric': ['free_text.micro.f1', 'free_text.sensitive_element_recall'],
              'conversion': conversion, 'cpu_determinism': deterministic, 'device': device,
              'mps_determinism': 'Not assumed; strict torch deterministic algorithms enabled. CPU probe recorded.',
              'seconds': time.perf_counter() - started,
              'hf_cache_entries_added': sorted(hf_after - hf_before),
              'checkpoint': CHECKPOINT, 'download_manifest': manifest(ARTIFACT_ROOT / 'hf')}
    write_json(REPORT_ROOT / 'selection.json', record, exclusive=True)
    print('SELECTION FROZEN', flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
