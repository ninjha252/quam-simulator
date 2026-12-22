"""Small synthetic resources, not full XSD fixtures (BUILD_PLAN sections 1 and 1a)."""
from __future__ import annotations

import random
import string
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from .types import Level, iter_leaf_paths
from .labels import ENTITY_LEVEL, TRAIN_FILLERS, FREE_TEXT

SEP_NS = "urn:ieee:std:2030.5:ns"
PEER_NS = "urn:quam:mg-peer:1"

FILLERS = {"train": TRAIN_FILLERS, "val": {'PERSON': ['Nora Adams',
            'Henry Baker',
            'Laura Scott',
            'David Hill',
            'Emma White',
            'Simon Green',
            'Julia King',
            'Mark Lewis'],
 'ADDRESS': ['32 Alder Street',
             '33 Beech Road',
             '34 Chestnut Street',
             '35 Cypress Road',
             '36 Fir Street',
             '37 Linden Road',
             '38 Palm Street',
             '39 Redwood Road'],
 'CREDENTIAL': ['PIN 6142',
                'PIN 5283',
                'password gridCopper',
                'password gridTeal',
                'API token tkCopper',
                'API token tkTeal',
                'LFDI B222222222222222222222222222222222222222',
                'SFDI 23456789012'],
 'ACCOUNT_NO': ['AC-22048',
                'AC-22049',
                'AC-22050',
                'AC-22051',
                'AC-22052',
                'AC-22053',
                'AC-22054',
                'AC-22055'],
 'DEVICE_ID': ['DER-204',
               'INV-205',
               'BRK-206',
               'RCL-207',
               'DER-208',
               'INV-209',
               'BRK-210',
               'RCL-211'],
 'SWITCH_CMD': ['open breaker BRK-406',
                'close recloser RCL-407',
                'trip breaker BRK-408',
                'open breaker BRK-409',
                'close recloser RCL-410',
                'trip breaker BRK-411',
                'open breaker BRK-412',
                'close recloser RCL-413'],
 'SETPOINT': ['82 kW',
              '83 V',
              '84 Hz',
              '85 kW',
              '86 V',
              '87 Hz',
              '88 kW',
              '89 V'],
 'SCHEDULE': ['2031-09-12 at 09:30',
              '2031-09-13 at 09:30',
              '2031-09-14 at 09:30',
              '2031-09-15 at 09:30',
              '2031-09-16 at 09:30',
              '2031-09-17 at 09:30',
              '2031-09-18 at 09:30',
              '2031-09-19 at 09:30'],
 'USAGE_POINT_ID': ['b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1',
                    'b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2',
                    'b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3',
                    'b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4',
                    'b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5',
                    'b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6',
                    'b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7',
                    'b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8'],
 'originator': ['LocalDesk8',
                'LocalDesk9',
                'LocalDesk10',
                'LocalDesk11',
                'LocalDesk12',
                'LocalDesk13',
                'LocalDesk14',
                'LocalDesk15'],
 'relative': ['next Thursday 06:00',
              'next Friday 06:00',
              'the evening shift',
              'tomorrow morning'],
 'status': ['Regional telemetry batch 0',
            'Regional telemetry batch 1',
            'Regional telemetry batch 2',
            'Regional telemetry batch 3',
            'Regional telemetry batch 4',
            'Regional telemetry batch 5',
            'Regional telemetry batch 6',
            'Regional telemetry batch 7']}}

TEMPLATES = {'train': [('train-crew',
            'Dispatch {PERSON} to {ADDRESS}; crew visit {SCHEDULE}.'),
           ('train-auth',
            'Operator access requires {CREDENTIAL}; account {ACCOUNT_NO} owns '
            '{DEVICE_ID}.'),
           ('train-switch', 'Please {SWITCH_CMD} after inspection.'),
           ('train-power',
            'Apply a DER setpoint of {SETPOINT} to {DEVICE_ID}.'),
           ('train-usage',
            'Review usage point {USAGE_POINT_ID} before billing.'),
           ('train-clean', '{status} remains stable.'),
           ('train-lookalike',
            'The manual has {pages} pages; stopwatch duration 09:30 is a '
            'benchmark.'),
           ('train-outage', 'Notify {PERSON}: outage planned for {SCHEDULE}.'),
           ('train-offer',
            'Offer surplus power near {ADDRESS}; contact {PERSON}.'),
           ('train-device', 'Check telemetry from {DEVICE_ID}.'),
           ('train-schedule', 'Crew visit planned for {SCHEDULE}.'),
           ('train-account-only', 'Customer account {ACCOUNT_NO}.'),
           ('train-hard-0',
            'Measured output was {reading}; no target was issued.'),
           ('train-hard-1',
            'Breaker {DEVICE_ID} is listed without an instruction.'),
           ('train-hard-2',
            'Past outage was restored at {past}; no visit is planned.'),
           ('train-hard-3', 'Public utility {utility} publishes tariffs.'),
           ('train-hard-4',
            'Internal ticket {ticket} tracks a manual revision.'),
           ('train-hard-5',
            'The manual contains {pages} pages, not a power target.'),
           ('train-relative-dispatch', 'Dispatch crew {relative}.'),
           ('train-relative-switch', 'Switching witness attends {relative}.'),
           ('train-hard-6', 'Waveform review at the desk is due {relative}.')]}

NEGATIVE_FILLERS = {'train': {'reading': ['17 kW',
                       '18 kW',
                       '19 kW',
                       '20 kW',
                       '21 kW',
                       '22 kW',
                       '23 kW',
                       '24 kW'],
           'past': ['2031-04-12 at 09:30',
                    '2031-04-13 at 09:30',
                    '2031-04-14 at 09:30',
                    '2031-04-15 at 09:30',
                    '2031-04-16 at 09:30',
                    '2031-04-17 at 09:30',
                    '2031-04-18 at 09:30',
                    '2031-04-19 at 09:30'],
           'ticket': ['AC-88000',
                      'AC-88001',
                      'AC-88002',
                      'AC-88003',
                      'AC-88004',
                      'AC-88005',
                      'AC-88006',
                      'AC-88007'],
           'utility': ['Central Utility 0',
                       'Central Utility 1',
                       'Central Utility 2',
                       'Central Utility 3',
                       'Central Utility 4',
                       'Central Utility 5',
                       'Central Utility 6',
                       'Central Utility 7'],
           'pages': ['480', '481', '482', '483', '484', '485', '486', '487']},
 'val': {'reading': ['101 kW',
                     '102 kW',
                     '103 kW',
                     '104 kW',
                     '105 kW',
                     '106 kW',
                     '107 kW',
                     '108 kW'],
         'past': ['2031-03-12 at 09:30',
                  '2031-03-13 at 09:30',
                  '2031-03-14 at 09:30',
                  '2031-03-15 at 09:30',
                  '2031-03-16 at 09:30',
                  '2031-03-17 at 09:30',
                  '2031-03-18 at 09:30',
                  '2031-03-19 at 09:30'],
         'ticket': ['AC-89000',
                    'AC-89001',
                    'AC-89002',
                    'AC-89003',
                    'AC-89004',
                    'AC-89005',
                    'AC-89006',
                    'AC-89007'],
         'utility': ['Central Utility 8',
                     'Central Utility 9',
                     'Central Utility 10',
                     'Central Utility 11',
                     'Central Utility 12',
                     'Central Utility 13',
                     'Central Utility 14',
                     'Central Utility 15'],
         'pages': ['580', '581', '582', '583', '584', '585', '586', '587']}}

HARD_TEMPLATES = {'train': ['Measured output was {reading}; no target was issued.',
           'Breaker {DEVICE_ID} is listed without an instruction.',
           'Past outage was restored at {past}; no visit is planned.',
           'Public utility {utility} publishes tariffs.',
           'Internal ticket {ticket} tracks a manual revision.',
           'The manual contains {pages} pages, not a power target.',
           'Waveform review at the desk is due {relative}.']}

SHORT_TEMPLATES = {'train': ['Apply {SETPOINT}.',
           'Use {SETPOINT}.',
           'Set {SETPOINT}.',
           'Target {SETPOINT}.',
           'Demand {SETPOINT}.',
           'Maintain {SETPOINT}.',
           'Measured {reading}; not a target.',
           'Reading {reading}, no command.',
           'Output was {reading}, no order.',
           'Logged {reading}; not a setpoint.',
           'Past peak {reading}, no request.',
           'Recorded {reading}, no demand.']}


@dataclass(eq=True)
class Example:
    xml: str
    tier: str
    spans: List[Tuple[str, int, int, str]]
    levels: Dict[str, Level]
    surfaces: List[str]
    template_id: str
    split: str
    hard_negative_paths: List[str] = field(default_factory=list)


def _render(template, values):
    text, spans, surfaces = "", [], []
    for literal, field, _, _ in string.Formatter().parse(template):
        text += literal
        if field:
            value = values[field]
            label = "SCHEDULE" if field == "relative" and not ("desk" in template or "deadline" in template) else field
            if label in ENTITY_LEVEL:
                spans.append((len(text), len(text) + len(value), label))
                surfaces.append(value)
            text += value
    return text, spans, surfaces


def make_corpus(n: int, split: str, seed: int) -> List[Example]:
    """Generate seeded examples; val uses separate values with train forms.

    Validation is for model selection; heldout is for the final comparison.
    Small prefixes may not cover all templates or meet diversity quotas.
    """
    if split not in {"train", "val", "heldout"} or n < 0:
        raise ValueError("Expected nonnegative n and split train, val or heldout")
    source = "train" if split == "val" else split
    if split == "heldout":
        from . import _heldout_data
        fillers = _heldout_data.FILLERS
        negatives = _heldout_data.NEGATIVE_FILLERS
        templates = _heldout_data.TEMPLATES
        short_templates = _heldout_data.SHORT_TEMPLATES
    else:
        fillers, negatives = FILLERS[split], NEGATIVE_FILLERS[split]
        templates, short_templates = TEMPLATES["train"], SHORT_TEMPLATES["train"]
    rng = random.Random(f"val:{seed}" if split == "val" else seed)
    examples = []
    kinds = ["TextMessage", "DERControl", "CustomerAccount", "UsagePoint", "EnergyShareOffer"]
    for i in range(n):
        values = {key: rng.choice(items) for key, items in fillers.items()}
        values.update({key: rng.choice(items) for key, items in negatives.items()})
        template_id, template = templates[(i // len(kinds)) % len(templates)]
        kind = kinds[i % len(kinds)]
        ns = PEER_NS if kind == "EnergyShareOffer" else SEP_NS
        root = ET.Element("{" + ns + "}" + kind)
        fields = []
        short_index = (i // len(kinds)) % len(short_templates)
        short = short_templates[short_index]
        hard = "-hard-" in template_id
        if kind == "TextMessage":
            fields = [("textMessage", template), ("originator", values["originator"])]
        elif kind == "DERControl":
            fields = [("description", short), ("setpoint", "{SETPOINT}")]
            template_id = source + f"-der-{short_index}"
            hard = short_index >= 6
        elif kind == "CustomerAccount":
            fields = [("customerAccount", "{ACCOUNT_NO}"), ("customerName", "{PERSON}"), ("description", short)]
            template_id = source + f"-account-{short_index}"
            hard = short_index >= 6
        elif kind == "UsagePoint":
            fields = [("mRID", "{USAGE_POINT_ID}"), ("description", short)]
            template_id = source + f"-usage-resource-{short_index}"
            hard = short_index >= 6
        else:
            fields = [("note", template)]
        annotations = []
        for name, pattern in fields:
            text, spans, surfaces = _render(pattern, values)
            ET.SubElement(root, "{" + ns + "}" + name).text = text
            annotations.append((spans, surfaces))
        gold, surfaces, levels, hard_paths = [], [], {}, []
        for (path, leaf), (spans, words) in zip(iter_leaf_paths(root), annotations):
            if hard and leaf.tag.rsplit("}", 1)[-1] in FREE_TEXT:
                hard_paths.append(path)
            gold.extend((path, start, end, label) for start, end, label in spans)
            surfaces.extend(words)
            levels[path] = max((ENTITY_LEVEL[label] for _, _, label in spans), default=Level.L0)
        tier = "inter" if kind == "EnergyShareOffer" else ("intra" if (i // 5) % 2 == 0 else "inter")
        examples.append(Example(ET.tostring(root, encoding="unicode"), tier, gold, levels,
                                surfaces, template_id, split, hard_paths))
    return examples
