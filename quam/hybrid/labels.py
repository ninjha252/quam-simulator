"""Shared labels and train-only rules (BUILD_PLAN section 2).

SCHEDULE (L1) covers planned or future dispatch, outage, crew and switching
times, including relative field-work times. Desk-work times, historical events and reading timestamps are L0.
Internal ticket, case and work-order references are
L0. References tied to a customer or service account are ACCOUNT_NO (L3),
regardless of format.
"""
import re
from dataclasses import dataclass
from typing import List, NamedTuple
from .types import Level

# Every absolute corpus date is in 2031; past/planned dates fall
# strictly before/after this reference, so the year carries no label signal.
REFERENCE_DATE = "2031-06-15"

ENTITY_LEVEL = {
    "CREDENTIAL": Level.L3, "ACCOUNT_NO": Level.L3, "SWITCH_CMD": Level.L3,
    "PERSON": Level.L2, "ADDRESS": Level.L2, "USAGE_POINT_ID": Level.L2,
    "SETPOINT": Level.L2, "DEVICE_ID": Level.L1, "SCHEDULE": Level.L1,
}


class Span(NamedTuple):
    start: int
    end: int
    label: str


@dataclass
class ElementResult:
    level: Level
    entities: List[Span]


def result_from_spans(spans: List[Span]) -> ElementResult:
    return ElementResult(max((ENTITY_LEVEL[s.label] for s in spans), default=Level.L0), spans)


TRAIN_FILLERS = {
    "PERSON": ["Alice Morgan", "Robert Chen", "Helen Smith", "James Brown", "Mary Jones", "Peter Davis", "Susan Clark", "Thomas Young"],
    "ADDRESS": [f"{12+i} {street} {suffix}" for i, (street, suffix) in enumerate(zip(
        ["Maple", "Cedar", "Oak", "Pine", "Elm", "Ash", "Spruce", "Poplar"], ["Street", "Road"] * 4))],
    "CREDENTIAL": ["PIN 4827", "PIN 3916", "password gridAmber", "password gridBlue", "API token tkAmber", "API token tkBlue", "LFDI A" + "1"*39, "SFDI 12345678901"],
    "ACCOUNT_NO": [f"AC-{12048+i}" for i in range(8)],
    "DEVICE_ID": [f"{prefix}-{104+i}" for i, prefix in enumerate(["DER", "INV", "BRK", "RCL"]*2)],
    "SWITCH_CMD": [f"{verb} {device} {prefix}-{306+i}" for i, (verb, device, prefix) in enumerate(
        [("open", "breaker", "BRK"), ("close", "recloser", "RCL"), ("trip", "breaker", "BRK")]*3)][:8],
    "SETPOINT": [f"{42+i} {unit}" for i, unit in enumerate(["kW", "V", "Hz", "kW", "V", "Hz", "kW", "V"])],
    "SCHEDULE": [f"2031-08-{12+i} at 09:30" for i in range(8)],
    "USAGE_POINT_ID": [f"{161+i:02x}"*16 for i in range(8)],
    "relative": ['tomorrow', 'tonight', 'the morning shift', 'next Tuesday 06:00'],
    "status": ['Local telemetry batch 0', 'Local telemetry batch 1', 'Local telemetry batch 2', 'Local telemetry batch 3', 'Local telemetry batch 4', 'Local telemetry batch 5', 'Local telemetry batch 6', 'Local telemetry batch 7'],
    "originator": [f"LocalDesk{i}" for i in range(8)],
}

# All lexical alternatives are extracted exclusively from TRAIN_FILLERS.
ADDRESS_SUFFIXES = tuple(sorted({v.split()[-1] for v in TRAIN_FILLERS["ADDRESS"]}))
ACCOUNT_PREFIXES = tuple(sorted({v.split("-")[0] for v in TRAIN_FILLERS["ACCOUNT_NO"]}))
DEVICE_PREFIXES = tuple(sorted({v.split("-")[0] for v in TRAIN_FILLERS["DEVICE_ID"]}))
SWITCH_VERBS = tuple(sorted({v.split()[0] for v in TRAIN_FILLERS["SWITCH_CMD"]}))
SWITCH_NOUNS = tuple(sorted({v.split()[1] for v in TRAIN_FILLERS["SWITCH_CMD"]}))
SWITCH_PREFIXES = tuple(sorted({v.split()[2].split("-")[0] for v in TRAIN_FILLERS["SWITCH_CMD"]}))
UNITS = tuple(sorted({v.split()[-1] for v in TRAIN_FILLERS["SETPOINT"]}))
CREDENTIAL_KEYWORDS = tuple(sorted({v.rsplit(" ", 1)[0] for v in TRAIN_FILLERS["CREDENTIAL"]}))
FREE_TEXT = frozenset({"textMessage", "description", "note"})


def _alternatives(values):
    return "(?:" + "|".join(re.escape(v) for v in values) + ")"


GRID_PATTERNS = {
    "CREDENTIAL": r"\b" + _alternatives(CREDENTIAL_KEYWORDS) + r" \w+\b",
    "ACCOUNT_NO": r"\b" + _alternatives(ACCOUNT_PREFIXES) + r"-\d+\b",
    "DEVICE_ID": r"\b" + _alternatives(DEVICE_PREFIXES) + r"-\d+\b",
    "SWITCH_CMD": r"\b" + _alternatives(SWITCH_VERBS) + " " + _alternatives(SWITCH_NOUNS) + " " + _alternatives(SWITCH_PREFIXES) + r"-\d+\b",
    "SETPOINT": r"\b\d+(?:\.\d+)? " + _alternatives(UNITS) + r"\b",
    "SCHEDULE": r"\b\d{4}-\d{2}-\d{2} at \d{2}:\d{2}\b",
    "USAGE_POINT_ID": r"\b[a-fA-F0-9]{32}\b",
    "ADDRESS": r"\b\d+ [A-Z][a-z]+ " + _alternatives(ADDRESS_SUFFIXES) + r"\b",
}
ADDRESS_PATTERN = GRID_PATTERNS["ADDRESS"]
REGEX_PATTERNS = dict(GRID_PATTERNS, PERSON=r"\b" + _alternatives(TRAIN_FILLERS["PERSON"]) + r"\b")
