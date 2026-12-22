"""Cover-traffic cost accounting for QAN.

Ported (cleaned) from v1 ``quam_microgrid/quam/threat.py`` ``CoverTrafficTracker``
(lines 551-599). Tracks the volume / byte / energy overhead of the cover traffic
the orchestrator emits to anonymize each real notification, plus a per-event
timeseries useful for plots.
"""
from __future__ import annotations

import csv
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List

from quam.comms.messages import Message


@dataclass
class CoverTrafficTracker:
    """Track QAN cover-traffic costs (messages, bytes, energy, overhead ratio)."""

    cover_messages_sent: int = 0
    cover_bytes_sent: int = 0
    real_qan_messages_sent: int = 0
    real_qan_bytes_sent: int = 0
    energy_per_byte_j: float = 5e-6
    cover_timeseries: List[Dict[str, Any]] = field(default_factory=list)

    def record_cover(self, t_s: int, msg: Message) -> None:
        self.cover_messages_sent += 1
        self.cover_bytes_sent += int(getattr(msg, "size_bytes", 0))
        self.cover_timeseries.append({
            "t_s": int(t_s),
            "type": "cover",
            "bytes": int(getattr(msg, "size_bytes", 0)),
        })

    def record_real_qan(self, t_s: int, msg: Message) -> None:
        self.real_qan_messages_sent += 1
        self.real_qan_bytes_sent += int(getattr(msg, "size_bytes", 0))
        self.cover_timeseries.append({
            "t_s": int(t_s),
            "type": "real_qan",
            "bytes": int(getattr(msg, "size_bytes", 0)),
        })

    def get_summary(self) -> Dict[str, Any]:
        total_qan_bytes = self.cover_bytes_sent + self.real_qan_bytes_sent
        cover_energy_kwh = (self.cover_bytes_sent * self.energy_per_byte_j) / 3.6e6
        return {
            "cover_messages_total": self.cover_messages_sent,
            "cover_bytes_total": self.cover_bytes_sent,
            "real_qan_messages_total": self.real_qan_messages_sent,
            "real_qan_bytes_total": self.real_qan_bytes_sent,
            "cover_overhead_ratio": self.cover_bytes_sent / max(1, total_qan_bytes),
            "cover_energy_kwh": cover_energy_kwh,
            "cover_messages_per_real_event": self.cover_messages_sent / max(1, self.real_qan_messages_sent),
        }

    def write_csv(self, path: str) -> None:
        if not self.cover_timeseries:
            return
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=["t_s", "type", "bytes"])
            writer.writeheader()
            writer.writerows(self.cover_timeseries)


__all__ = ["CoverTrafficTracker"]
