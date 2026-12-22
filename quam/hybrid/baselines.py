"""Schema and train-convention regex baselines (BUILD_PLAN section 2)."""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from .labels import ElementResult, Span, result_from_spans, GRID_PATTERNS, REGEX_PATTERNS
from .types import Level, iter_leaf_paths, local_name

SCHEMA_LEVEL = {
    "customerAccount": Level.L3, "serviceAccount": Level.L3,
    "customerName": Level.L2, "serviceLocation": Level.L2,
    "mRID": Level.L2, "setpoint": Level.L2,
}

class SchemaBaseline:
    def detect(self, xml: str):
        return {path: ElementResult(SCHEMA_LEVEL.get(local_name(el.tag), Level.L0), [])
                for path, el in iter_leaf_paths(ET.fromstring(xml))}


class RegexBaseline:
    def detect(self, xml: str):
        results = {}
        for path, el in iter_leaf_paths(ET.fromstring(xml)):
            text = el.text or ""
            candidates = [Span(m.start(), m.end(), label)
                          for label, pattern in REGEX_PATTERNS.items()
                          for m in re.finditer(pattern, text)]
            # Prefer a whole switching command over its contained device identifier.
            chosen = []
            for span in sorted(candidates, key=lambda s: (-(s.end - s.start), s.start, s.label)):
                if not any(span.start < other.end and other.start < span.end for other in chosen):
                    chosen.append(span)
            results[path] = result_from_spans(sorted(chosen))
        return results
