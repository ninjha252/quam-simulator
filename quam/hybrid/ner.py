"""Whole-element sensitivity and exact-span evaluation (BUILD_PLAN section 6 D3/D4)."""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Dict

from .types import Level, iter_leaf_paths, local_name

from .labels import (ENTITY_LEVEL, ElementResult, Span, result_from_spans,
                     TRAIN_FILLERS, GRID_PATTERNS, ADDRESS_PATTERN, FREE_TEXT,
                     DEVICE_PREFIXES, ACCOUNT_PREFIXES)


class SpacyUnavailable(RuntimeError):
    """The optional dependency or local model is unavailable."""


class SpacyNER:
    def __init__(self, model="en_core_web_sm"):
        try:
            import spacy
        except ImportError as exc:
            raise SpacyUnavailable("spaCy not installed") from exc
        try:
            self.nlp = spacy.load(model)
        except (OSError, ImportError) as exc:
            raise SpacyUnavailable("spaCy model not installed") from exc

        # Tokenize train surfaces with the actual model tokenizer. No heldout access.
        ruler = self.nlp.add_pipe("entity_ruler", before="ner")
        patterns = []
        for label in GRID_PATTERNS:
            for surface in TRAIN_FILLERS[label]:
                tokens = []
                for token in self.nlp.make_doc(surface):
                    if token.like_num:
                        tokens.append({"LIKE_NUM": True})
                    elif re.fullmatch("(?:" + "|".join(DEVICE_PREFIXES + ACCOUNT_PREFIXES) + r")-\d+", token.text):
                        prefix = token.text.split("-")[0]
                        tokens.append({"TEXT": {"REGEX": "^" + prefix + r"-\d+$"}})
                    elif label == "USAGE_POINT_ID":
                        tokens.append({"TEXT": {"REGEX": r"^[a-fA-F0-9]{32}$"}})
                    elif label == "CREDENTIAL" and token.i == len(self.nlp.make_doc(surface)) - 1:
                        tokens.append({"TEXT": {"REGEX": r"^\w+$"}})
                    else:
                        tokens.append({"LOWER": token.lower_})
                patterns.append({"label": label, "pattern": tokens})
        ruler.add_patterns(patterns)

    def detect(self, xml: str) -> Dict[str, ElementResult]:
        leaves = list(iter_leaf_paths(ET.fromstring(xml)))
        results = {}
        for (path, el), doc in zip(leaves, self.nlp.pipe([el.text or "" for _, el in leaves])):
            spans = []
            for ent in doc.ents:
                label = ent.label_
                if label in {"GPE", "LOC", "FAC"}:
                    # Address context: a street suffix and street number in the same
                    # leaf. Expand a contained geographic span to the whole address.
                    addresses = list(re.finditer(ADDRESS_PATTERN, doc.text))
                    match = next((m for m in addresses if m.start() <= ent.start_char
                                  and ent.end_char <= m.end()), None)
                    if match:
                        spans.append(Span(match.start(), match.end(), "ADDRESS"))
                    continue
                if label in ENTITY_LEVEL:
                    spans.append(Span(ent.start_char, ent.end_char, label))
            results[path] = result_from_spans(sorted(set(spans)))
        return results


class HybridDetector:
    def __init__(self, ner=None):
        from .baselines import SchemaBaseline
        self.schema = SchemaBaseline()
        self.ner = ner if ner is not None else SpacyNER()

    def detect(self, xml: str) -> Dict[str, ElementResult]:
        schema, detected = self.schema.detect(xml), self.ner.detect(xml)
        return {path: ElementResult(max(schema[path].level, item.level), item.entities)
                for path, item in detected.items()}


def _prf(tp, predicted, gold):
    precision = tp / predicted if predicted else 0.0
    recall = tp / gold if gold else 0.0
    return {"precision": precision, "recall": recall,
            "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
            "tp": tp, "predicted": predicted, "gold": gold}


def _summarize(rows):
    labels = {}
    for label in ENTITY_LEVEL:
        gold = {(i, p, s, e, lab) for i, p, _, _, gs, _ in rows for s, e, lab in gs if lab == label}
        pred = {(i, p, s, e, lab) for i, p, _, _, _, ps in rows for s, e, lab in ps if lab == label}
        labels[label] = _prf(len(gold & pred), len(pred), len(gold))
    sensitive = sum(g >= Level.L2 for _, _, g, _, _, _ in rows)
    low = len(rows) - sensitive
    flagged = sum(g >= Level.L2 and p >= Level.L2 for _, _, g, p, _, _ in rows)
    over = sum(g < Level.L2 and p >= Level.L2 for _, _, g, p, _, _ in rows)
    confusion = [[sum(g == a and p == b for _, _, g, p, _, _ in rows)
                  for b in range(4)] for a in range(4)]
    return {
        "level_confusion": confusion,
        "per_level_exact_recall": {f"L{i}": {"correct": confusion[i][i],
            "gold": sum(confusion[i]), "recall": confusion[i][i] / sum(confusion[i])
            if sum(confusion[i]) else 0.0} for i in range(4)},
        "per_label": labels,
        "micro": _prf(sum(x["tp"] for x in labels.values()),
                      sum(x["predicted"] for x in labels.values()), sum(x["gold"] for x in labels.values())),
        "level_accuracy": sum(g == p for _, _, g, p, _, _ in rows) / len(rows) if rows else 0.0,
        "sensitive_element_recall": flagged / sensitive if sensitive else 0.0,
        "over_protection_rate": over / low if low else 0.0,
        "elements": len(rows), "sensitive_elements": sensitive, "sensitive_flagged": flagged,
        "low_elements": low, "over_protected": over,
    }


def evaluate(detector, examples) -> dict:
    """Rates use zero for empty denominators; counts accompany every rate."""
    buckets = {"overall": [], "free_text": [], "intra": [], "inter": [],
               "intra_free_text": [], "inter_free_text": [], "hard_negative": [], "free_text_no_hn": []}
    for i, example in enumerate(examples):
        detected = detector.detect(example.xml)
        leaves = dict(iter_leaf_paths(ET.fromstring(example.xml)))
        if set(detected) != set(leaves):
            raise ValueError("Detector must return exactly every leaf path")
        for path, el in leaves.items():
            gold = [Span(s, e, label) for p, s, e, label in example.spans if p == path]
            item = detected[path]
            row = (i, path, example.levels[path], item.level, gold, item.entities)
            if path in example.hard_negative_paths:
                buckets["hard_negative"].append(row)
            buckets["overall"].append(row)
            buckets[example.tier].append(row)
            if local_name(el.tag) in FREE_TEXT:
                buckets["free_text"].append(row)
                if path not in example.hard_negative_paths:
                    buckets["free_text_no_hn"].append(row)
                buckets[example.tier + "_free_text"].append(row)
    return {scope: _summarize(rows) for scope, rows in buckets.items()}
