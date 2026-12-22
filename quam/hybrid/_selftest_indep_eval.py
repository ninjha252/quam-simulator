"""Validate the independent C2 evaluation set and print baseline scores."""
from __future__ import annotations

import importlib
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from dataclasses import replace
from datetime import date, datetime

from .baselines import RegexBaseline, SchemaBaseline
from .indep_eval import NAME, REFERENCE_DATE, examples
from .labels import FREE_TEXT
from .ner import evaluate
from .types import Level, iter_leaf_paths

ENTITY_LEVEL = {
    "CREDENTIAL": Level.L3, "ACCOUNT_NO": Level.L3, "SWITCH_CMD": Level.L3,
    "PERSON": Level.L2, "ADDRESS": Level.L2, "USAGE_POINT_ID": Level.L2,
    "SETPOINT": Level.L2, "DEVICE_ID": Level.L1, "SCHEDULE": Level.L1,
}
KINDS = {"TextMessage", "DERControl", "CustomerAccount", "UsagePoint", "EnergyShareOffer"}
SEP_NS = "urn:ieee:std:2030.5:ns"
PEER_NS = "urn:quam:mg-peer:1"
DATE_PATTERN = re.compile(
    r"\b\d{4}-\d{2}-\d{2}(?=T\d{2}:\d{2}\b|\b)|\b\d{2}/\d{2}/\d{4}\b|"
    r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) "
    r"\d{1,2},? \d{4}\b")
RELATIVE = re.compile(
    r"\b(?:the day after this notice|next (?:Monday|Wednesday|Friday)|"
    r"upcoming night shift|later this week)\b", re.I)
IMMEDIATE = re.compile(r"\b(?:now|immediately|at once)\b", re.I)
# These are shared schema names or grammar, not split-specific example values.
SHARED_GRAMMAR = {
    "kW", "V", "Hz", "open", "close", "trip", "breaker", "recloser",
    "PIN", "password", "API token", "now", "immediately", "at once",
    "textMessage", "description", "note",
}
SELF_EXPLAINING = re.compile(
    r"\b(?:not an account|no target|no customer|without an instruction|"
    r"no switching instruction|no operation is ordered|not a setpoint request|"
    r"no requested DER target|neither number is an account)\b", re.I)


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _format(label: str, surface: str) -> str:
    if label == "PERSON":
        return "reversed" if "," in surface else ("middle" if "." in surface else "full")
    if label == "ADDRESS":
        return "unit" if surface.startswith(("Suite", "Unit")) else (
            "range" if re.match(r"\d+-\d+", surface) else "street")
    if label == "CREDENTIAL":
        return "PIN" if surface.startswith("PIN ") else (
            "password" if surface.startswith("password ") else "API token")
    if label in {"ACCOUNT_NO", "DEVICE_ID", "SWITCH_CMD", "USAGE_POINT_ID"}:
        match = re.search(r"\b([A-Z]{2,5})[-:/]\d+\b", surface)
        return match.group(1) if match else "hex32"
    if label == "SETPOINT":
        return surface.split()[-1]
    if label == "SCHEDULE":
        if "/" in surface:
            return "slash"
        if re.match(r"\d{4}-", surface):
            return "ISO"
        return "month word" if re.search(r"\b\d{4}\b", surface) else "relative"
    raise AssertionError(label)


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for child in value.values():
            yield from _strings(child)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for child in value:
            yield from _strings(child)


def _check_independence(data) -> None:
    corpus_module = importlib.import_module(".corpus", __package__)
    labels_module = importlib.import_module(".labels", __package__)
    modules = [corpus_module, labels_module]
    try:
        modules.append(importlib.import_module("._heldout_data", __package__))
    except ModuleNotFoundError as exc:
        if exc.name != f"{__package__}._heldout_data":
            raise
        print("note: _heldout_data absent; held-out value independence skipped")
    values = set()
    for module in modules:
        for collection in vars(module).values():
            if isinstance(collection, (str, list, tuple, set, frozenset, dict)):
                values.update(_strings(collection))
    surfaces = {surface for item in data for surface in item.surfaces}
    overlap = sorted(surface for surface in surfaces - SHARED_GRAMMAR
                     if any(re.search(r"(?<!\w)" + re.escape(surface) + r"(?!\w)", value)
                            for value in values))
    assert not overlap, f"Other-split values in indep_eval entity surfaces: {overlap}"
    prefixes = set()
    for value in values:
        prefixes.update(re.findall(r"\b([A-Z]{2,5})[-:/]\d+\b", value))
    source_prefixes = {prefix for surface in surfaces
                       for prefix in re.findall(r"\b([A-Z]{2,5})[-:/]\d+\b", surface)}
    assert not prefixes & source_prefixes, (
        "Other-split ID prefixes in indep_eval entity surfaces", prefixes & source_prefixes)


def _probe_independence(data) -> None:
    corpus_module = importlib.import_module(".corpus", __package__)
    assert not hasattr(corpus_module, "EXTRA_VALUES")
    corpus_module.EXTRA_VALUES = [next(surface for item in data for surface in item.surfaces
                                       if surface == "Rosa Velasquez")]
    try:
        try:
            _check_independence(data)
        except AssertionError as exc:
            assert "Rosa Velasquez" in str(exc), exc
        else:
            raise AssertionError("Unnamed corpus value-list collision went undetected")
    finally:
        del corpus_module.EXTRA_VALUES


def _probe_iso_date(data) -> None:
    original = next(item for item in data if item.template_id == "indep-071")
    changed = replace(
        original,
        xml=original.xml.replace("2031-11-02T09:10", "2031-05-02T09:10"),
        surfaces=[surface.replace("2031-11-02T09:10", "2031-05-02T09:10")
                  for surface in original.surfaces],
    )
    assert changed.xml != original.xml
    try:
        _check_examples([changed if item is original else item for item in data])
    except AssertionError as exc:
        assert "indep-071" in str(exc), exc
    else:
        raise AssertionError("Past ISO-with-T planned date went undetected")


def _probe_immediate(data) -> None:
    original = next(item for item in data if item.template_id == "indep-033")
    for word in ("now", "immediately", "at once"):
        changed = replace(
            original,
            xml=original.xml.replace(" now.", f" {word}."),
            spans=[span for span in original.spans if span[3] != "SCHEDULE"],
            surfaces=[surface for span, surface in zip(original.spans, original.surfaces)
                      if span[3] != "SCHEDULE"],
        )
        try:
            _check_examples([changed if item is original else item for item in data])
        except AssertionError as exc:
            assert "indep-033" in str(exc), (word, exc)
        else:
            raise AssertionError(f"Unlabelled immediate switching time went undetected: {word}")


def _parse_date(value: str) -> date:
    if "-" in value:
        return date.fromisoformat(value)
    if "/" in value:
        return datetime.strptime(value, "%m/%d/%Y").date()
    for pattern in ("%b %d %Y", "%b %d, %Y"):
        try:
            return datetime.strptime(value, pattern).date()
        except ValueError:
            continue
    raise AssertionError(value)


def _check_examples(data) -> None:
    labels = Counter()
    formats = defaultdict(set)
    label_kinds = defaultdict(set)
    kinds, tiers, namespaces = set(), set(), set()
    planned_years, past_years, command_forms = set(), set(), set()
    leaves_count = free_count = hard_count = mixed_count = self_explaining = 0
    reference = date.fromisoformat(REFERENCE_DATE)
    assert len(data) >= 60
    assert len({item.xml for item in data}) == len(data)
    assert len({item.template_id for item in data}) == len(data)
    for item in data:
        assert item.split == NAME and item.tier in {"intra", "inter"}
        tiers.add(item.tier)
        root = ET.fromstring(item.xml)
        kind = _local_name(root.tag)
        namespace = root.tag.split("}")[0][1:]
        assert kind in KINDS
        assert namespace == (PEER_NS if kind == "EnergyShareOffer" else SEP_NS)
        kinds.add(kind)
        namespaces.add(namespace)
        leaves = dict(iter_leaf_paths(root))
        assert set(item.levels) == set(leaves)
        assert set(item.hard_negative_paths) <= set(leaves)
        assert len(item.surfaces) == len(item.spans)
        leaves_count += len(leaves)
        spans_by_path = defaultdict(list)
        for (path, start, end, label), surface in zip(item.spans, item.surfaces):
            assert path in leaves and label in ENTITY_LEVEL
            value = leaves[path].text or ""
            assert 0 <= start < end <= len(value)
            assert value[start:end] == surface and surface.strip()
            spans_by_path[path].append((start, end, label, surface))
            labels[label] += 1
            if _local_name(leaves[path].tag) in FREE_TEXT:
                formats[label].add(_format(label, surface))
                label_kinds[label].add(kind)
            if label == "SWITCH_CMD":
                assert re.search(r"(?i)\b(?:open|close|trip|opened|closed|tripped)\b", surface)
                assert re.search(r"(?i)\b(?:breaker|recloser)\b", surface)
                assert re.search(r"\b[A-Z]{2,5}[-:/]\d+\b", surface)
                if re.match(r"(?i)^(?:open|close|trip)\b", surface):
                    command_forms.add("imperative")
                if re.search(r"(?i)\b(?:please|request)\b", value):
                    command_forms.add("request")
                if re.search(r"(?i)\b(?:to be|is to be) (?:opened|closed|tripped)\b", surface):
                    command_forms.add("passive")
        for path, leaf in leaves.items():
            name = _local_name(leaf.tag)
            value = leaf.text or ""
            leaf_spans = sorted(spans_by_path[path])
            assert all(leaf_spans[i][0] >= leaf_spans[i - 1][1]
                       for i in range(1, len(leaf_spans)))
            if name in FREE_TEXT:
                free_count += 1
                if len({ENTITY_LEVEL[label] for _, _, label, _ in leaf_spans}) >= 2:
                    mixed_count += 1
            if path in item.hard_negative_paths:
                assert name in FREE_TEXT and item.levels[path] <= Level.L1
                hard_count += 1
                self_explaining += bool(SELF_EXPLAINING.search(value))
            if name == "description":
                assert len(value) <= 32, (item.template_id, name, len(value))
            if name == "originator":
                assert len(value) <= 20, (item.template_id, name, len(value))
            if name in {"name", "customerName"}:
                assert len(value) <= 32, (item.template_id, name, len(value))
            if name in {"serviceLocation", "customerAccount", "serviceAccount"}:
                assert len(value) <= 42, (item.template_id, name, len(value))
            if name == "mRID":
                assert len(value) == 32 and re.fullmatch(r"[0-9a-fA-F]{32}", value)
            gold_level = max((ENTITY_LEVEL[label] for _, _, label, _ in leaf_spans),
                             default=Level.L0)
            assert item.levels[path] == gold_level
            for match in DATE_PATTERN.finditer(value):
                day = _parse_date(match.group())
                is_planned = any(label == "SCHEDULE" and start <= match.start()
                                 and end >= match.end()
                                 for start, end, label, _ in leaf_spans)
                if is_planned:
                    assert day > reference, (item.template_id, value)
                    planned_years.add(day.year)
                else:
                    assert path in item.hard_negative_paths and day < reference, (
                        item.template_id, value)
                    past_years.add(day.year)
            if name in FREE_TEXT:
                for match in RELATIVE.finditer(value):
                    if item.template_id == "indep-061":
                        assert "Desk review" in value and not any(
                            label == "SCHEDULE" for _, _, label, _ in leaf_spans)
                    else:
                        assert any(label == "SCHEDULE" and start <= match.start()
                                   and end >= match.end()
                                   for start, end, label, _ in leaf_spans), (
                            item.template_id, value)
                if any(label == "SWITCH_CMD" for _, _, label, _ in leaf_spans):
                    for match in IMMEDIATE.finditer(value):
                        assert any(label == "SCHEDULE" and start <= match.start()
                                   and end >= match.end()
                                   for start, end, label, _ in leaf_spans), (
                            item.template_id, value)
            if any(label == "SWITCH_CMD" for _, _, label, _ in leaf_spans) and any(
                    label == "SCHEDULE" for _, _, label, _ in leaf_spans):
                command_forms.add("embedded schedule")
        number = int(item.template_id[-3:])
        if kind == "CustomerAccount" and 25 <= number <= 32:
            assert (leaves["/CustomerAccount[1]/customerAccount[1]"].text
                    in leaves["/CustomerAccount[1]/description[1]"].text)
        if kind == "DERControl" and 49 <= number <= 56:
            assert (leaves["/DERControl[1]/setpoint[1]"].text
                    in leaves["/DERControl[1]/description[1]"].text)
    assert kinds == KINDS and tiers == {"intra", "inter"}
    assert namespaces == {SEP_NS, PEER_NS}
    assert leaves_count >= 150 and free_count >= 90
    assert hard_count * 4 >= free_count
    assert mixed_count * 5 >= free_count
    assert self_explaining * 3 <= hard_count
    assert planned_years == past_years == {reference.year}
    assert command_forms == {"imperative", "request", "passive", "embedded schedule"}
    assert all(labels[label] >= 8 for label in ENTITY_LEVEL)
    assert all(len(formats[label]) >= 3 for label in ENTITY_LEVEL)
    assert all(len(label_kinds[label]) >= 2 for label in ENTITY_LEVEL)
    for number, surface in ((1, "the day after this notice"),
                            (5, "next Monday morning shift"),
                            (8, "next Friday at 07:10")):
        item = next(x for x in data if x.template_id == f"indep-{number:03}")
        assert surface in [s for (_, _, _, label), s in zip(item.spans, item.surfaces)
                           if label == "SCHEDULE"]
    ticket = next(x for x in data if x.template_id == "indep-084")
    assert ticket.levels["/DERControl[1]/description[1]"] == Level.L0
    print(f"counts: messages={len(data)} leaves={leaves_count} free_text={free_count} "
          f"hard_negative={hard_count} mixed_levels={mixed_count} "
          f"self_explaining_hn={self_explaining} tiers={dict(Counter(x.tier for x in data))}")
    print("labels:", dict(sorted(labels.items())))
    print("free_text_formats:", {key: sorted(value) for key, value in sorted(formats.items())})
    print("free_text_kinds:", {key: sorted(value) for key, value in sorted(label_kinds.items())})
    print(f"date years: past={sorted(past_years)} planned={sorted(planned_years)}")
    print("switch constructions:", sorted(command_forms))


def _print_scores(name, detector, data) -> None:
    scores = evaluate(detector, data)
    scopes = ("overall", "free_text", "free_text_no_hn", "hard_negative",
              "intra", "inter", "intra_free_text", "inter_free_text")
    for scope in scopes:
        if scope not in scores:
            if scope == "free_text_no_hn":
                print(f"{name}: note: free_text_no_hn absent from evaluate")
            continue
        row = scores[scope]
        micro = row["micro"]
        print(
            f"{name:14} {scope:18} n={row['elements']:3} "
            f"P={micro['precision']:.3f} R={micro['recall']:.3f} F1={micro['f1']:.3f} "
            f"level_acc={row['level_accuracy']:.3f} "
            f"sens_recall={row['sensitive_element_recall']:.3f} "
            f"over_rate={row['over_protection_rate']:.3f}"
        )


def main() -> int:
    labels_module = importlib.import_module(".labels", __package__)
    if hasattr(labels_module, "REFERENCE_DATE"):
        assert REFERENCE_DATE == labels_module.REFERENCE_DATE
    else:
        print("note: labels.REFERENCE_DATE absent; cross-module date check skipped")
    data = examples()
    _check_examples(data)
    _probe_immediate(data)
    _probe_iso_date(data)
    _check_independence(data)
    _probe_independence(data)
    _print_scores("SchemaBaseline", SchemaBaseline(), data)
    _print_scores("RegexBaseline", RegexBaseline(), data)
    ner_module = sys.modules[evaluate.__module__]
    try:
        spacy_detector = ner_module.SpacyNER()
    except ner_module.SpacyUnavailable:
        print("spaCy detectors unavailable")
    else:
        _print_scores("SpacyNER", spacy_detector, data)
        _print_scores("HybridDetector", ner_module.HybridDetector(spacy_detector), data)
    print("INDEP_EVAL SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
