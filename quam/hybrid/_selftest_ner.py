"""Offline corpus and detector acceptance checks for BUILD_PLAN C2 part a."""
from __future__ import annotations

import ast
from datetime import datetime, date
from itertools import combinations
from collections import Counter, defaultdict
import inspect
import json
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

from . import baselines, corpus, ner, labels
from .baselines import RegexBaseline, SchemaBaseline
from .corpus import FILLERS, FREE_TEXT, PEER_NS, SEP_NS, TEMPLATES, make_corpus
from .labels import ENTITY_LEVEL, ElementResult, Span
from .ner import HybridDetector, SpacyNER, SpacyUnavailable, evaluate
from .types import Level, iter_leaf_paths, local_name


def _data(name, split):
    if split == "heldout":
        return getattr(sys.modules["quam.hybrid._heldout_data"], name)
    return getattr(corpus, name)[split]


def _validate(examples):
    limits = {"originator": 20, "description": 32, "customerAccount": 42, "customerName": 42}
    for example in examples:
        root = ET.fromstring(example.xml)
        namespace = PEER_NS if local_name(root.tag) == "EnergyShareOffer" else SEP_NS
        assert root.tag.startswith("{" + namespace + "}")
        assert example.tier in {"intra", "inter"}
        if namespace == PEER_NS:
            assert example.tier == "inter"
        leaves = dict(iter_leaf_paths(root))
        _cross_field_check(leaves)
        assert set(leaves) == set(example.levels)
        assert len(example.spans) == len(example.surfaces)
        for (path, start, end, label), surface in zip(example.spans, example.surfaces):
            text = leaves[path].text or ""
            assert 0 <= start < end <= len(text)
            assert text[start:end] == surface
            assert label in ENTITY_LEVEL
            if label == "SWITCH_CMD":
                assert re.search(r"\b[A-Z]{2,4}[-:/]\d+\b", surface), surface
                assert re.match(r"[a-z]+ (?:breaker|recloser) ", surface), surface
        for path, el in leaves.items():
            name, text = local_name(el.tag), el.text or ""
            assert name not in limits or len(text) <= limits[name]
            if name == "mRID":
                assert re.fullmatch(r"[0-9a-fA-F]{32}", text)
            spans = [(s, e, label) for p, s, e, label in example.spans if p == path]
            assert example.levels[path] == max((ENTITY_LEVEL[label] for _, _, label in spans), default=Level.L0)
            for (_, end, _), (start, _, _) in zip(sorted(spans), sorted(spans)[1:]):
                assert end <= start


def _cross_field_check(leaves):
    setpoints = {el.text.strip().lower() for el in leaves.values()
                 if local_name(el.tag) == "setpoint" and el.text and el.text.strip()}
    if not setpoints:
        return
    for el in leaves.values():
        if local_name(el.tag) not in FREE_TEXT:
            continue
        text = (el.text or "").lower()
        assert not re.search(r"\bno (?:setpoint|target)\b", text), text
        if re.search(r"\bnot (?:a |an |the )?(?:setpoint|(?:power )?target)\b", text):
            quantities = set(re.findall(r"\b\d+(?:\.\d+)?\s+(?:kw|v|hz)\b", text))
            assert not quantities & setpoints, (text, setpoints)


def _cross_field_probes():
    for description, setpoint, rejected in (
        ("Logged 17 kW, no setpoint.", "42 kW", True),
        ("Sampled 32 kW, no target.", "43 kW", True),
        ("Was 32 kW, not a setpoint.", "32 kW", True),
        ("Logged 17 kW; not a setpoint.", "17 kW", True),
        ("Sampled 32 kW; not a target.", "43 kW", False),
    ):
        root = ET.fromstring(f"<DERControl><description>{description}</description>"
                             f"<setpoint>{setpoint}</setpoint></DERControl>")
        try:
            _cross_field_check(dict(iter_leaf_paths(root)))
        except AssertionError:
            assert rejected, description
        else:
            assert not rejected, description


def _hard_negative_check(examples, source):
    counts, texts = Counter(), defaultdict(set)
    free_count = 0
    for ex in examples:
        leaves = dict(iter_leaf_paths(ET.fromstring(ex.xml)))
        free_count += sum(local_name(el.tag) in FREE_TEXT for el in leaves.values())
        for path in ex.hard_negative_paths:
            if "-hard-" in ex.template_id:
                template = _data("HARD_TEMPLATES", source)[int(ex.template_id.rsplit("-", 1)[1])]
            else:
                template = _data("SHORT_TEMPLATES", source)[int(ex.template_id.rsplit("-", 1)[1])]
            counts[template] += 1
            text = leaves[path].text or ""
            texts[template].add(text)
            assert ex.levels[path] < Level.L2
            gold = [label for p, _, _, label in ex.spans if p == path]
            if "{past}" in template:
                assert "was restored at" in text or "occurred on" in text
                assert "SCHEDULE" not in gold and ex.levels[path] == Level.L0
            if "{ticket}" in template:
                assert "internal" in text.lower()
                assert "ACCOUNT_NO" not in gold and ex.levels[path] == Level.L0
    total = sum(counts.values())
    assert total / free_count >= .15
    assert len(counts) >= 6
    assert max(counts.values()) / total <= .20
    assert all(len(values) > 1 for values in texts.values())
    print(f"{examples[0].split}: hard negatives {total}/{free_count}; "
          f"templates={len(counts)}; max share={max(counts.values()) / total:.6f}")


def _round3_checks(train, val, heldout):
    code = ("import sys; from quam.hybrid.corpus import make_corpus; "
            "make_corpus(450, 'train', 17); make_corpus(450, 'val', 17); "
            "assert 'quam.hybrid._heldout_data' not in sys.modules")
    run = subprocess.run([sys.executable, "-B", "-S", "-c", code],
                         capture_output=True, text=True, timeout=20)
    assert run.returncode == 0, run.stderr
    splits = (train, val, heldout)
    texts = [{el.text for ex in examples for _, el in iter_leaf_paths(ET.fromstring(ex.xml))
              if local_name(el.tag) in FREE_TEXT} for examples in splits]
    xmls = [{ex.xml for ex in examples} for examples in splits]
    for a, b in combinations(range(3), 2):
        assert not texts[a] & texts[b], texts[a] & texts[b]
        assert not xmls[a] & xmls[b]
        for name in ("FILLERS", "NEGATIVE_FILLERS"):
            left = {v for values in _data(name, splits[a][0].split).values() for v in values}
            right = {v for values in _data(name, splits[b][0].split).values() for v in values}
            assert not left & right, left & right
    # Validation preserves training token conventions, including separators.
    train_values, val_values = FILLERS["train"], FILLERS["val"]
    for label in ("ACCOUNT_NO", "DEVICE_ID", "SWITCH_CMD", "SETPOINT", "SCHEDULE"):
        form = lambda value: re.sub(r"\d+", "#", value)
        assert {form(v) for v in train_values[label]} == {form(v) for v in val_values[label]}
    assert {v.split()[-1] for v in train_values["ADDRESS"]} == {
        v.split()[-1] for v in val_values["ADDRESS"]}
    assert {v.rsplit(" ", 1)[0] for v in train_values["CREDENTIAL"]} == {
        v.rsplit(" ", 1)[0] for v in val_values["CREDENTIAL"]}
    reference = date.fromisoformat(labels.REFERENCE_DATE)
    assert labels.REFERENCE_DATE == "2031-06-15"
    date_pattern = r"\d{4}-\d{2}-\d{2} at \d{2}:\d{2}|\d{1,2} [A-Z][a-z]+ \d{4}, \d{2}:\d{2}"

    def parse(value):
        return datetime.strptime(value, "%Y-%m-%d at %H:%M" if value[4:5] == "-"
                                 else "%d %B %Y, %H:%M").date()

    for examples in splits:
        split = examples[0].split
        planned, past = set(), set()
        positive_relative, desk_relative = set(), set()
        relatives = _data("FILLERS", split)["relative"]
        for ex in examples:
            for path, el in iter_leaf_paths(ET.fromstring(ex.xml)):
                text = el.text or ""
                gold = [(a, b, label) for p, a, b, label in ex.spans if p == path]
                for match in re.finditer(date_pattern, text):
                    day = parse(match.group())
                    assert day.year == 2031, match.group()
                    if (match.start(), match.end(), "SCHEDULE") in gold:
                        assert day > reference
                        planned.add(day.year)
                    else:
                        assert path in ex.hard_negative_paths and day < reference
                        past.add(day.year)
                for value in relatives:
                    if value not in text:
                        continue
                    start = text.index(value)
                    if "desk" in text or "deadline" in text:
                        assert ex.levels[path] == Level.L0 and not gold
                        desk_relative.add(value)
                    else:
                        assert (start, start + len(value), "SCHEDULE") in gold
                        positive_relative.add(value)
        # Validate all date fillers as well as the dates actually sampled.
        assert all(parse(v).year == 2031 and parse(v) > reference
                   for v in _data("FILLERS", split)["SCHEDULE"])
        assert all(parse(v).year == 2031 and parse(v) < reference
                   for v in _data("NEGATIVE_FILLERS", split)["past"])
        assert planned == past == {2031}
        assert positive_relative and desk_relative
        print(f"{split}: date years past={sorted(past)} planned={sorted(planned)}; "
              f"relative field/desk values={len(positive_relative)}/{len(desk_relative)}")
    print("R3 isolation: train/val subprocess clean; cross-split XML, free-text and filler overlaps=0")


def _metric_check():
    # Literal gold and literal predictions, independent of the corpus renderer.
    # Each tier: one L0, L1, L2, L3. Inter predictions deliberately differ.
    cases = [
        ("intra", "Quiet.", [], Level.L0, [], Level.L0, True),
        ("intra", "DER-104", [(0, 7, "DEVICE_ID")], Level.L1, [(0, 7, "DEVICE_ID")], Level.L1, False),
        ("intra", "Alice", [(0, 5, "PERSON")], Level.L2, [], Level.L0, False),
        ("intra", "PIN 4827", [(0, 8, "CREDENTIAL")], Level.L3, [(0, 8, "CREDENTIAL")], Level.L3, False),
        ("inter", "Normal.", [], Level.L0, [(0, 6, "PERSON")], Level.L2, True),
        ("inter", "INV-205", [(0, 7, "DEVICE_ID")], Level.L1, [], Level.L0, True),
        ("inter", "Diana", [(0, 5, "PERSON")], Level.L2, [(0, 5, "PERSON")], Level.L2, False),
        ("inter", "SA/67259", [(0, 8, "ACCOUNT_NO")], Level.L3, [], Level.L0, False),
    ]
    examples, predictions = [], {}
    for tier, text, spans, level, predicted, predicted_level, hard in cases:
        xml = "<TextMessage><textMessage>" + text + "</textMessage></TextMessage>"
        path = "/TextMessage[1]/textMessage[1]"
        examples.append(corpus.Example(xml, tier, [(path, a, b, lab) for a, b, lab in spans],
            {path: level}, [text[a:b] for a, b, _ in spans], "fixture", "train", [path] if hard else []))
        predictions[xml] = {path: ElementResult(predicted_level, [Span(*v) for v in predicted])}

    class Fixture:
        def detect(self, xml):
            return predictions[xml]

    metrics = evaluate(Fixture(), examples)
    expected = {
        "overall": ([[1, 0, 1, 0], [1, 1, 0, 0], [1, 0, 1, 0], [1, 0, 0, 1]], 3, 4, 6, 2, 4, 1, 4),
        "intra": ([[1, 0, 0, 0], [0, 1, 0, 0], [1, 0, 0, 0], [0, 0, 0, 1]], 2, 2, 3, 1, 2, 0, 2),
        "inter": ([[0, 0, 1, 0], [1, 0, 0, 0], [0, 0, 1, 0], [1, 0, 0, 0]], 1, 2, 3, 1, 2, 1, 2),
        "free_text_no_hn": ([[0, 0, 0, 0], [0, 1, 0, 0], [1, 0, 1, 0], [1, 0, 0, 1]], 3, 3, 5, 2, 4, 0, 1),
        "hard_negative": ([[1, 0, 1, 0], [1, 0, 0, 0], [0, 0, 0, 0], [0, 0, 0, 0]], 0, 1, 1, 0, 0, 1, 3),
    }
    for scope, (matrix, tp, pred, gold, flagged, sensitive, over, low) in expected.items():
        result = metrics[scope]
        assert result["level_confusion"] == matrix
        assert result["micro"]["tp"] == tp
        assert result["micro"]["predicted"] == pred
        assert result["micro"]["gold"] == gold
        precision, recall = tp / pred, tp / gold
        assert result["micro"]["precision"] == precision
        assert result["micro"]["recall"] == recall
        assert result["micro"]["f1"] == (2*precision*recall/(precision+recall) if tp else 0)
        assert result["sensitive_flagged"] == flagged
        assert result["sensitive_elements"] == sensitive
        assert result["sensitive_element_recall"] == (flagged/sensitive if sensitive else 0)
        assert result["over_protected"] == over
        assert result["low_elements"] == low
        assert result["over_protection_rate"] == over/low
        assert result["level_accuracy"] == sum(matrix[i][i] for i in range(4)) / (sensitive+low)
        for i in range(4):
            assert result["per_level_exact_recall"][f"L{i}"]["recall"] == (matrix[i][i]/sum(matrix[i]) if sum(matrix[i]) else 0)
    for tier in ("intra", "inter"):
        assert metrics[tier] == metrics[tier + "_free_text"]
    assert metrics["overall"] == metrics["free_text"]
    assert evaluate(Fixture(), [])["overall"]["micro"]["f1"] == 0


def _leakage_check(model):
    def words(text):
        return set(re.findall(r"[a-z]+", re.sub(r"\{[^}]*\}", "", text).lower()))

    template_words = {}
    for split in ("train", "heldout"):
        template_words[split] = words(" ".join(t for _, t in _data("TEMPLATES", split)) +
                                      " ".join(_data("SHORT_TEMPLATES", split)))
    forbidden = set(v for values in _data("FILLERS", "heldout").values() for v in values)
    forbidden |= {v for values in _data("NEGATIVE_FILLERS", "heldout").values() for v in values}
    forbidden |= template_words["heldout"] - template_words["train"]
    forbidden |= {v.split()[-1] for v in _data("FILLERS", "heldout")["ADDRESS"]}
    forbidden |= {re.split(r"[-:/]", v)[0] for label in ("DEVICE_ID", "ACCOUNT_NO")
                  for v in _data("FILLERS", "heldout")[label]}
    # Check actual regexes, actual compiled ruler dicts, shared keyword lists,
    # and string constants in detector code (including address-context regexes).
    sources = [json.dumps(labels.REGEX_PATTERNS), labels.ADDRESS_PATTERN,
               json.dumps(model.nlp.get_pipe("entity_ruler").patterns)]
    for name in ("TRAIN_FILLERS", "ADDRESS_SUFFIXES", "ACCOUNT_PREFIXES", "DEVICE_PREFIXES",
                 "SWITCH_VERBS", "SWITCH_NOUNS", "SWITCH_PREFIXES", "UNITS", "CREDENTIAL_KEYWORDS"):
        sources.append(json.dumps(getattr(labels, name)))
    for obj in (ner.SpacyNER, baselines.RegexBaseline):
        sources.extend(node.value for node in ast.walk(ast.parse(inspect.getsource(obj)))
                       if isinstance(node, ast.Constant) and isinstance(node.value, str))

    def assert_clean(rule_sources):
        for value in forbidden:
            assert not any(re.search(r"(?<![a-z0-9])" + re.escape(value.lower()) + r"(?![a-z0-9])",
                                     source.lower()) for source in rule_sources), value
    assert_clean(sources)
    # Regression control: the original leaky suffix alternation must be rejected.
    try:
        assert_clean(sources + [r"(?:Street|Road|Avenue|Lane|Drive|Boulevard)"])
    except AssertionError:
        pass
    else:
        raise AssertionError("Leakage guard accepted the old address rule")


def _offline_checks():
    # -S removes site packages. Also exercise the exact optional-dependency skip.
    code = ("from quam.hybrid.corpus import make_corpus; "
            "from quam.hybrid.baselines import SchemaBaseline, RegexBaseline; "
            "x=make_corpus(2, 'train', 1)[0]; "
            "assert SchemaBaseline().detect(x.xml); assert RegexBaseline().detect(x.xml); "
            "from quam.hybrid._selftest_ner import main; raise SystemExit(main())")
    run = subprocess.run([sys.executable, "-B", "-S", "-c", code], capture_output=True, text=True, timeout=20)
    assert run.returncode == 0, run.stderr
    assert run.stdout.strip() == "NER SELFTEST SKIPPED (spaCy not installed)", run.stdout
    for module in (corpus, baselines, ner, labels, sys.modules[__name__]):
        for node in ast.walk(ast.parse(inspect.getsource(module))):
            names = [n.name for n in node.names] if isinstance(node, ast.Import) else []
            if isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            assert not any(name.split(".")[0] in {"transformers", "torch"} for name in names)


def main() -> int:
    started = time.monotonic()
    try:
        model = SpacyNER()
    except SpacyUnavailable:
        print("NER SELFTEST SKIPPED (spaCy not installed)")
        return 0
    try:
        SpacyNER("quam_c2_deliberately_missing_model")
    except SpacyUnavailable:
        pass
    else:
        raise AssertionError("Missing model must report optional dependency unavailable")
    train, heldout = make_corpus(450, "train", 17), make_corpus(450, "heldout", 29)
    val = make_corpus(450, "val", 17)
    _validate(train + val + heldout)
    _cross_field_probes()
    assert val == make_corpus(450, "val", 17)
    assert val != make_corpus(450, "val", 18)
    assert all(ex.split == "val" for ex in val)
    assert [ex.xml for ex in val] != [ex.xml for ex in train]
    assert make_corpus(450, "val", 17) == val
    _round3_checks(train, val, heldout)
    assert {ex.template_id for ex in val} <= {ex.template_id for ex in train}
    _hard_negative_check(val, "train")
    assert make_corpus(450, "heldout", 29) == heldout
    assert make_corpus(450, "heldout", 30) != heldout
    assert make_corpus(0, "train", 0) == []
    for split in ("train", "heldout"):
        assert {s[3] for ex in (train if split == "train" else heldout) for s in ex.spans} == set(ENTITY_LEVEL)
        assert {ex.levels[p] for ex in (train if split == "train" else heldout)
                for p, el in iter_leaf_paths(ET.fromstring(ex.xml)) if local_name(el.tag) in FREE_TEXT} == set(Level)
    assert not ({x.template_id for x in train} & {x.template_id for x in heldout})
    assert not (({t for _, t in TEMPLATES["train"]} | set(corpus.SHORT_TEMPLATES["train"])) &
                ({t for _, t in _data("TEMPLATES", "heldout")} | set(_data("SHORT_TEMPLATES", "heldout"))))
    filler_sets = [{v for items in _data("FILLERS", split).values() for v in items} for split in ("train", "heldout")]
    assert not filler_sets[0] & filler_sets[1]
    prefixes = [{re.split(r"[-:/]", v)[0] for label in ("DEVICE_ID", "ACCOUNT_NO") for v in _data("FILLERS", split)[label]}
                for split in ("train", "heldout")]
    assert not prefixes[0] & prefixes[1]
    for split, examples in (("train", train), ("heldout", heldout)):
        assert all(len(set(_data("FILLERS", split)[label])) >= 8 for label in ENTITY_LEVEL)
        for kind in ("TextMessage", "DERControl", "CustomerAccount", "UsagePoint", "EnergyShareOffer"):
            assert len({ex.template_id for ex in examples if local_name(ET.fromstring(ex.xml).tag) == kind}) >= 6
        _hard_negative_check(examples, split)
    shared_names = {"Span", "ElementResult", "ENTITY_LEVEL", "result_from_spans", "GRID_PATTERNS", "TRAIN_FILLERS"}
    for module in (corpus, baselines, ner):
        for node in ast.walk(ast.parse(inspect.getsource(module))):
            if isinstance(node, ast.ImportFrom) and node.module in {"corpus", "baselines", "ner"}:
                assert not shared_names & {item.name for item in node.names}
    _leakage_check(model)
    _metric_check()
    _offline_checks()
    assert model.nlp.pipe_names.index("entity_ruler") < model.nlp.pipe_names.index("ner")
    print("Heldout n=450 seed=29; train n=450 seed=17")
    print("detector | scope | entity P | entity R | entity F1 | level accuracy | sensitive recall | over-protection | exact recall L0 L1 L2 L3 | elements sensitive low | confusion (gold rows, predicted columns)")
    metrics = {}
    for name, detector in [("schema", SchemaBaseline()), ("regex", RegexBaseline()),
                           ("ner_only", model), ("schema+regex", HybridDetector(RegexBaseline())),
                           ("hybrid", HybridDetector(model))]:
        result = evaluate(detector, heldout)
        metrics[name] = result
        for scope, values in result.items():
            micro = values["micro"]
            numbers = [micro["precision"], micro["recall"], micro["f1"], values["level_accuracy"],
                       values["sensitive_element_recall"], values["over_protection_rate"]]
            print(name + " | " + scope + " | " + " | ".join(f"{v:.6f}" for v in numbers) + " | " +
                  " ".join(f"{values['per_level_exact_recall'][f'L{i}']['recall']:.6f}" for i in range(4)) +
                  f" | {values['elements']} {values['sensitive_elements']} {values['low_elements']} | " + json.dumps(values["level_confusion"]))
    assert metrics["schema"]["free_text"]["sensitive_elements"] > 0
    assert metrics["schema"]["free_text"]["sensitive_element_recall"] == 0
    print("PER_LABEL_AND_COUNTS_JSON " + json.dumps(metrics, sort_keys=True))
    print("NER SELFTEST OK")
    elapsed = time.monotonic() - started
    print(f"Elapsed: {elapsed:.3f} s")
    assert elapsed < 90, f"self-test exceeded 90 s: {elapsed}"
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
