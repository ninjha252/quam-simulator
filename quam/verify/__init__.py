"""Reproducible verification and performance measurements."""

from pathlib import Path


def report_dir() -> Path:
    return Path(__file__).resolve().parents[2] / "results" / "verify"
