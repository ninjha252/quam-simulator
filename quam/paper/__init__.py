"""``quam.paper`` — regenerate the experiments, tables and figures.

One command reproduces every result::

    quam figures --out artifacts/

Each experiment writes a CSV (the table), a JSON (the same numbers plus the finding
and any limitations), and a PNG, alongside a ``RESULTS.md`` index. The experiments
are written against QuAM's public API, so each one doubles as a worked example.
"""
from __future__ import annotations

import csv
import json
import os
from typing import Any, Dict, Iterable, List, Optional

from quam.paper.experiments import EXPERIMENTS, Experiment, ExperimentResult, get, keys

__all__ = ["EXPERIMENTS", "Experiment", "ExperimentResult", "get", "keys",
           "run_experiment", "run_all", "write_result"]


def run_experiment(key: str, *, quick: bool = False) -> ExperimentResult:
    """Run one experiment by key (``"E1"`` … ``"E7"``)."""
    return get(key).run(quick=quick)


def write_result(result: ExperimentResult, outdir: str, *, figures: bool = True) -> Dict[str, str]:
    """Write one result's CSV, JSON and figure; return the paths written."""
    os.makedirs(outdir, exist_ok=True)
    written: Dict[str, str] = {}

    csv_path = os.path.join(outdir, f"{result.key}.csv")
    columns = result.columns()
    with open(csv_path, "w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=columns)
        writer.writeheader()
        for row in result.rows:
            writer.writerow({c: row.get(c, "") for c in columns})
    written["csv"] = csv_path

    json_path = os.path.join(outdir, f"{result.key}.json")
    with open(json_path, "w") as fh:
        json.dump({
            "key": result.key, "title": result.title, "question": result.question,
            "finding": result.finding, "notes": result.notes, "rows": result.rows,
        }, fh, indent=2, default=str)
    written["json"] = json_path

    if figures:
        from quam.paper import figures as _figures

        png = _figures.render(result, os.path.join(outdir, f"{result.key}.png"))
        if png:
            written["figure"] = png
    return written


def run_all(outdir: str = "artifacts", *, only: Optional[Iterable[str]] = None,
            quick: bool = False, figures: bool = True,
            log: Optional[Any] = print) -> List[ExperimentResult]:
    """Run the requested experiments, write every artifact, and index them in RESULTS.md."""
    selected = [k.upper() for k in (only or keys())]
    results: List[ExperimentResult] = []
    for key in selected:
        experiment = get(key)
        if log:
            log(f"[{key}] {experiment.title} …")
        result = experiment.run(quick=quick)
        paths = write_result(result, outdir, figures=figures)
        results.append(result)
        if log:
            log(f"      {result.finding}")
            for note in result.notes:
                log(f"      NOTE: {note}")
            log(f"      wrote {', '.join(sorted(paths.values()))}")
    _write_index(results, outdir, quick=quick)
    return results


def _write_index(results: List[ExperimentResult], outdir: str, *, quick: bool) -> str:
    from quam.paper import figures as _figures

    path = os.path.join(outdir, "RESULTS.md")
    lines = [
        "# QuAM — generated results",
        "",
        "Regenerate with `quam figures --out <dir>`. Every number below is produced by the "
        "committed code path the regression gate also exercises.",
        "",
    ]
    if quick:
        lines += ["> **Quick mode**: shortened horizons. Use the full run for reported numbers.",
                  ""]
    if not _figures.available():
        lines += ["> matplotlib is not installed, so no figures were rendered "
                  "(`pip install 'quam-microgrid[viz]'`).", ""]
    for result in results:
        lines += [f"## {result.key}. {result.title}", "",
                  f"*{result.question}*", "", f"{result.finding}", ""]
        for note in result.notes:
            lines += [f"> **Note.** {note}", ""]
        columns = result.columns()
        lines += ["| " + " | ".join(columns) + " |",
                  "|" + "|".join("---" for _ in columns) + "|"]
        for row in result.rows:
            lines.append("| " + " | ".join(str(row.get(c, "")) for c in columns) + " |")
        lines += ["", f"![{result.key}]({result.key}.png)", ""]
    os.makedirs(outdir, exist_ok=True)
    with open(path, "w") as fh:
        fh.write("\n".join(lines))
    return path
