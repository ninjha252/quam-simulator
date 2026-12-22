"""Learned span detectors and exact BIO conversion (BUILD_PLAN D4)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import xml.etree.ElementTree as ET

from .labels import ENTITY_LEVEL, Span, result_from_spans
from .types import iter_leaf_paths

LABELS = tuple(sorted(ENTITY_LEVEL))
TAGS = ('O',) + tuple(prefix + label for label in LABELS for prefix in ('B-', 'I-'))
TAG_ID = {tag: i for i, tag in enumerate(TAGS)}
CHECKPOINT = 'dslim/bert-base-NER'
ARTIFACT_ROOT = Path.home() / '.cache/quam/results'
REPORT_ROOT = Path('results/c2b')


def leaf_instances(examples):
    """Include every leaf, including negatives and structured fields."""
    return [(el.text or '', sorted(Span(s, e, lab) for p, s, e, lab in x.spans if p == path))
            for x in examples for path, el in iter_leaf_paths(ET.fromstring(x.xml))]


def decode_bio(offsets, tags):
    """Repair orphan I tags as B; adjacent B tags remain distinct entities."""
    if len(offsets) != len(tags):
        raise ValueError('Offset/tag length mismatch')
    spans, active = [], None
    for (start, end), tag in zip(offsets, tags):
        if end <= start:
            continue
        if tag not in TAG_ID:
            raise ValueError('Unknown BIO tag: ' + tag)
        if tag == 'O':
            if active is not None:
                spans.append(Span(*active)); active = None
            continue
        label = tag[2:]
        if tag.startswith('I-') and active is not None and active[2] == label:
            active[1] = end
        else:
            if active is not None:
                spans.append(Span(*active))
            active = [start, end, label]
    if active is not None:
        spans.append(Span(*active))
    return spans


def encode_bio(offsets, spans):
    """First entity subtoken is B; subsequent subtokens are I. Never snap bounds."""
    spans = sorted(Span(*span) for span in spans)
    if any(a.end > b.start for a, b in zip(spans, spans[1:])):
        raise ValueError('Overlapping gold spans')
    tags = ['O'] * len(offsets)
    for span in spans:
        if span.label not in ENTITY_LEVEL:
            raise ValueError('Unknown gold label')
        selected = [i for i, (s, e) in enumerate(offsets)
                    if e > s and s < span.end and e > span.start]
        if (not selected or offsets[selected[0]][0] != span.start
                or offsets[selected[-1]][1] != span.end
                or any(offsets[i][0] < span.start or offsets[i][1] > span.end for i in selected)):
            raise ValueError('Gold span is not exactly token aligned: ' + repr(span))
        for j, i in enumerate(selected):
            tags[i] = ('B-' if j == 0 else 'I-') + span.label
    if decode_bio(offsets, tags) != spans:
        raise ValueError('BIO round trip failed')
    return tags


def configure_spacy_tokenizer(nlp):
    # A generic terminal-period boundary fixes V./kW. without consulting gold.
    from spacy.util import compile_suffix_regex
    nlp.tokenizer.suffix_search = compile_suffix_regex(list(nlp.Defaults.suffixes) + [r'\.']).search
    return nlp


def validate_spacy(nlp, instances):
    for text, spans in instances:
        doc = nlp.make_doc(text)
        for s, e, label in spans:
            if doc.char_span(s, e, label=label, alignment_mode='strict') is None:
                raise ValueError('spaCy strict alignment failed: ' + repr((text, s, e, label)))
        offsets = [(t.idx, t.idx + len(t)) for t in doc]
        assert decode_bio(offsets, encode_bio(offsets, spans)) == spans
    return len(instances)


def tokenize_exact(tokenizer, instances):
    rows = []
    for text, spans in instances:
        item = tokenizer(text, add_special_tokens=False, return_offsets_mapping=True,
                         truncation=False)
        offsets = item['offset_mapping']
        tags = encode_bio(offsets, spans)
        rows.append({'input_ids': item['input_ids'], 'labels': [TAG_ID[t] for t in tags],
                     'offsets': offsets})
    return rows


def window_ranges(length, width=254, stride=128):
    """Cover every subtoken, retaining overlap for context at window edges."""
    if width < 1 or stride < 1 or stride > width:
        raise ValueError('Invalid sliding window')
    for start in range(0, max(1, length), stride):
        end = min(start + width, length)
        yield start, end
        if end == length:
            break


def manifest(path):
    path = Path(path).resolve()
    files = []
    for file in sorted(path.rglob('*')):
        if file.is_file():
            digest = hashlib.sha256()
            with file.open('rb') as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b''):
                    digest.update(block)
            files.append({'file': str(file.relative_to(path)), 'bytes': file.stat().st_size,
                          'sha256': digest.hexdigest()})
    if not files:
        raise ValueError('Empty artifact: ' + str(path))
    digest = hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()
    return {'path': str(path), 'files': files, 'bytes': sum(f['bytes'] for f in files), 'sha256': digest}


class TrainedSpacyNER:
    def __init__(self, path=None, *, nlp=None):
        if nlp is None:
            import spacy
            nlp = spacy.load(path)
        self.nlp = nlp

    def detect(self, xml):
        leaves = list(iter_leaf_paths(ET.fromstring(xml)))
        return {path: result_from_spans([Span(e.start_char, e.end_char, e.label_) for e in doc.ents])
                for (path, _), doc in zip(leaves, self.nlp.pipe([el.text or '' for _, el in leaves]))}


class BertNER:
    def __init__(self, path=None, device='cpu', *, model=None, tokenizer=None):
        import torch
        if model is None or tokenizer is None:
            from transformers import AutoModelForTokenClassification, AutoTokenizer
            tokenizer = AutoTokenizer.from_pretrained(str(path), local_files_only=True, use_fast=True)
            model = AutoModelForTokenClassification.from_pretrained(str(path), local_files_only=True)
        self.model, self.tokenizer, self.device = model.to(device).eval(), tokenizer, device
        self.torch = torch
        if tuple(self.model.config.id2label[i] for i in range(len(TAGS))) != TAGS:
            raise ValueError('Artifact BIO tag mapping differs')

    def spans(self, text):
        torch = self.torch
        item = self.tokenizer(text, add_special_tokens=False, return_offsets_mapping=True,
                              truncation=False)
        ids, offsets = item['input_ids'], item['offset_mapping']
        if not ids:
            return []
        totals = torch.zeros((len(ids), len(TAGS)), dtype=torch.float32)
        counts = torch.zeros(len(ids))
        windows = list(window_ranges(len(ids)))
        with torch.inference_mode():
            for batch_start in range(0, len(windows), 16):
                ranges = windows[batch_start:batch_start + 16]
                encoded = self.tokenizer.pad([
                    self.tokenizer.prepare_for_model(ids[s:e], add_special_tokens=True,
                                                     return_attention_mask=True)
                    for s, e in ranges], padding=True, return_tensors='pt')
                logits = self.model(**{k: v.to(self.device) for k, v in encoded.items()}).logits.cpu()
                for j, (s, e) in enumerate(ranges):
                    totals[s:e] += logits[j, 1:1 + e - s]
                    counts[s:e] += 1
        assert bool((counts > 0).all()), 'Uncovered token'
        predicted = (totals / counts[:, None]).argmax(-1).tolist()
        return decode_bio(offsets, [TAGS[i] for i in predicted])

    def detect(self, xml):
        return {path: result_from_spans(self.spans(el.text or ''))
                for path, el in iter_leaf_paths(ET.fromstring(xml))}
