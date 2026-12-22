"""Metrics, ns-3 subprocess runner and comparison for the W3 network cross-check.

``message_metrics`` is the ONE post-processing function applied to the QuAM records and the ns-3
records alike. Nothing here imports ns-3; the ns-3 program is a subprocess (like the ANDES worker).
"""
from __future__ import annotations

import json
import math
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, Iterable, List, Optional

NS3_DIR = Path(os.environ.get("QUAM_NS3_DIR", Path.home() / ".cache" / "quam" / "ns3"))
DPORT_CLASS = {9001: "C37_118", 9002: "MMS", 9003: "flood"}


# ---------------------------------------------------------------------------
# ns-3 availability and subprocess
# ---------------------------------------------------------------------------

def ns3_binary() -> Optional[Path]:
    """Path of the built ``netcheck`` program, or ``None`` when ns-3 has not been built."""
    f = NS3_DIR / "netcheck.path"
    if not f.exists():
        return None
    p = Path(f.read_text().strip())
    return p if p.exists() else None


def ns3_available() -> bool:
    return ns3_binary() is not None


def ns3_version() -> str:
    f = NS3_DIR / "ns3_version.txt"
    return f.read_text().strip() if f.exists() else "not built"


def run_ns3(schedule: str, timeout: float = 900.0) -> dict:
    binary = ns3_binary()
    if binary is None:
        raise RuntimeError("ns-3 netcheck binary not built (see quam/validation/ns3_worker/build_ns3.sh)")
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "schedule.txt"
        path.write_text(schedule)
        proc = subprocess.run([str(binary), f"--schedule={path}"], capture_output=True, text=True,
                              timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(f"ns-3 worker failed ({proc.returncode}): {proc.stderr[-800:]}")
    return json.loads(proc.stdout)


def ns3_records(quam_records: List[dict], ns3_out: dict, seed: int) -> List[dict]:
    """Join the ns-3 per-message trace with the QuAM message attributes (class, deadline, tick)."""
    by_id = {int(r["id"]): r for r in quam_records}
    out = []
    for mid, tx, rx, nfrag, nrecv in ns3_out["messages"]:
        q = by_id[int(mid)]
        ok = nrecv == nfrag and rx >= 0.0
        out.append({**q, "seed": int(seed), "delay_ms": (rx - tx) * 1000.0 if ok else None,
                    "delivered_ms": rx * 1000.0 if ok else None,
                    "frag_lost": int(nfrag - nrecv)})
    return out


# ---------------------------------------------------------------------------
# Metrics (one function, both simulators)
# ---------------------------------------------------------------------------

def wilson(k: int, n: int, z: float = 1.96):
    """Wilson score interval for a binomial proportion."""
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1.0 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def percentile(xs: List[float], q: float) -> float:
    """Linear-interpolation percentile (numpy default), q in [0, 100]."""
    if not xs:
        return float("nan")
    s = sorted(xs)
    pos = (len(s) - 1) * q / 100.0
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    return s[lo] + (s[hi] - s[lo]) * (pos - lo)


def message_metrics(records: Iterable[dict]) -> dict:
    """Mean and p95 delay, jitter, loss and deadline-miss over a set of message records.

    A record has ``delay_ms`` (None if lost), ``deadline_ms``, ``seed``, ``src``, ``dst``, ``cls``,
    ``t_ms`` and ``delivered_ms``. Late means ``delay_ms > deadline_ms`` (QuAM's own rule in
    ``Message.mark_delivered``). Jitter is FlowMonitor's definition: the mean absolute difference of
    the delays of consecutive delivered messages of one flow (seed, src, dst, class), in delivery order.
    """
    recs = list(records)
    n = len(recs)
    got = [r for r in recs if r["delay_ms"] is not None]
    lost = n - len(got)
    late = sum(1 for r in got if r["delay_ms"] > r["deadline_ms"])
    delays = [r["delay_ms"] for r in got]
    flows: Dict[tuple, List[dict]] = {}
    for r in got:
        flows.setdefault((r["seed"], r["src"], r["dst"], r["cls"]), []).append(r)
    dsum = 0.0
    dcnt = 0
    for fl in flows.values():
        fl.sort(key=lambda r: (r["delivered_ms"], r["id"]))
        for a, b in zip(fl, fl[1:]):
            dsum += abs(b["delay_ms"] - a["delay_ms"])
            dcnt += 1
    lo, hi = wilson(lost, n)
    return {
        "n_sent": n, "n_delivered": len(got), "n_lost": lost,
        "loss_rate": lost / n if n else float("nan"), "loss_ci95": [lo, hi],
        "mean_ms": sum(delays) / len(delays) if delays else float("nan"),
        "p95_ms": percentile(delays, 95.0),
        "jitter_ms": dsum / dcnt if dcnt else float("nan"),
        "late_of_delivered": late / len(got) if got else float("nan"),
        "miss_rate": (late + lost) / n if n else float("nan"),
    }


def select(records: Iterable[dict], *, window_ms=None, cls: Optional[str] = None,
           direction: Optional[str] = None, nodes: Optional[List[str]] = None) -> List[dict]:
    """Filter control records: creation tick inside ``window_ms`` = (lo, hi), class, direction.

    ``direction`` is ``fwd`` (source index below destination index: the direction the flood runs)
    or ``rev``; ``None`` keeps both.
    """
    idx = {n: i for i, n in enumerate(nodes or [])}
    out = []
    for r in records:
        if r["cls"] == "flood":
            continue
        if cls is not None and r["cls"] != cls:
            continue
        if window_ms is not None and not (window_ms[0] <= r["t_ms"] < window_ms[1]):
            continue
        if direction is not None:
            fwd = idx[r["src"]] < idx[r["dst"]]
            if (direction == "fwd") != fwd:
                continue
        out.append(r)
    return out


def errors(quam: dict, ns3: dict) -> dict:
    """QuAM minus ns-3, in ms (and percent of ns-3 where the ns-3 value is non-zero)."""
    out = {}
    for k in ("mean_ms", "p95_ms", "jitter_ms"):
        d = quam[k] - ns3[k]
        out[k] = d
        out[k + "_pct"] = 100.0 * d / ns3[k] if ns3[k] and not math.isnan(ns3[k]) else None
    out["loss_pp"] = 100.0 * (quam["loss_rate"] - ns3["loss_rate"])
    out["miss_pp"] = 100.0 * (quam["miss_rate"] - ns3["miss_rate"])
    out["loss_ci_overlap"] = not (quam["loss_ci95"][1] < ns3["loss_ci95"][0]
                                  or ns3["loss_ci95"][1] < quam["loss_ci95"][0])
    return out


def flowmon_summary(ns3_outs: List[dict]) -> Dict[str, dict]:
    """FlowMonitor totals per class pooled over runs: mean delay, jitter, packet loss."""
    acc: Dict[str, dict] = {}
    for out in ns3_outs:
        for f in out["flows"]:
            c = DPORT_CLASS.get(int(f["dport"]), str(f["dport"]))
            a = acc.setdefault(c, {"tx": 0, "rx": 0, "lost": 0, "dsum": 0.0, "jsum": 0.0, "jden": 0})
            a["tx"] += f["tx_packets"]
            a["rx"] += f["rx_packets"]
            a["lost"] += f["lost_packets"]
            a["dsum"] += f["delay_sum_s"]
            a["jsum"] += f["jitter_sum_s"]
            a["jden"] += max(0, f["rx_packets"] - 1)
    res = {}
    for c, a in acc.items():
        res[c] = {"tx_packets": a["tx"], "rx_packets": a["rx"], "lost_packets": a["lost"],
                  "mean_delay_ms": 1000.0 * a["dsum"] / a["rx"] if a["rx"] else float("nan"),
                  "jitter_ms": 1000.0 * a["jsum"] / a["jden"] if a["jden"] else float("nan"),
                  "loss_rate": a["lost"] / a["tx"] if a["tx"] else float("nan")}
    return res
