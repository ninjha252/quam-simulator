"""Fast smoke test for the verify and bench command paths (under 60 seconds)."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path
from time import perf_counter


def main():
    from .runner import run as verify
    from .bench import run as bench
    start = perf_counter()
    old = os.environ.get("MPLCONFIGDIR")
    with tempfile.TemporaryDirectory(prefix="quam-verify-smoke-", dir=None) as temp:
        # Preserve a caller-provided pre-warmed cache for SeQUeNCe's worker.
        os.environ["MPLCONFIGDIR"] = old or temp
        try:
            rows = verify(quick=True, out=Path(temp))["checks"]
            assert len(rows) == 19, len(rows)
            assert {x["id"] for x in rows} == {"V-P1", "V-P2", "V-P3", "V-P4", "V-C1",
                                               "V-C1E", "V-C2", "V-Q1", "V-Q2", "V-Q3", "V-PR1",
                                               "V-PR1D", "V-PR1M", "V-H2", "V-H2L",
                                               "V-K1", "V-K2", "V-D1", "V-H1"}
            assert all(x["verdict"] in ("PASS", "FAIL", "SKIPPED", "reference UNVERIFIED") for x in rows)
            result = bench(quick=True, out=Path(temp))
        finally:
            if old is None:
                os.environ.pop("MPLCONFIGDIR", None)
            else:
                os.environ["MPLCONFIGDIR"] = old
    assert len(result["reference_runs"]) == 3
    assert len(result["scaling"]) == 5
    assert perf_counter()-start < 60, "quick verification exceeded 60 s"
    print(f"verify/bench smoke: {len(rows)} rows, {perf_counter()-start:.2f} s")


if __name__ == "__main__":
    main()
