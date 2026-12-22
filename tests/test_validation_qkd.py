"""V3a: the independent QKD reference reproduces the published distances, and the
comparison script runs. Pure Python, no extra dependencies."""
from __future__ import annotations

import importlib.util
import json
from dataclasses import replace
from pathlib import Path

from quam.validation import qkd_reference as ref

ROOT = Path(__file__).resolve().parents[1]


def test_reference_decoy_distance():
    d = ref.max_distance(ref.rate_decoy)
    assert d > 140.0                       # published: "over 140 km"
    assert abs(d - 142.05) < 3.0           # 142.05 is UNVERIFIED (read from a summary)


def test_reference_upper_bound_208():
    assert abs(ref.upper_bound_distance() - 208.0) < 3.0


def test_reference_mu_opt_decoy():
    assert abs(ref.mu_opt_decoy(0.0) - 0.48) < 0.02
    assert abs(ref.mu_opt_decoy(0.0, replace(ref.GYS, f=1.0)) - 0.54) < 0.02


def test_reference_nodecoy_documented_miss():
    """Published 'about 30 km'. The transcribed Eq. 12 gives ~40 km: a KNOWN, REPORTED
    miss. Pinned so a silent change is caught; this
    does NOT assert agreement with 30 km."""
    d = ref.max_distance(ref.rate_nodecoy)
    assert 39.5 < d < 41.0
    assert abs(d - 30.0) > 3.0


def test_q_is_prefactor():
    p1 = replace(ref.GYS, q=1.0)
    assert abs(ref.rate_decoy(50.0, 0.48, p1) - 2.0 * ref.rate_decoy(50.0, 0.48)) < 1e-15


import pytest  # noqa: E402


@pytest.mark.xfail(strict=True, reason="published 'about 30 km' not reproduced: reference gives ~40.2 km "
                   "(43.8 km as printed without f). Gap UNEXPLAINED, see qkd.md section 4 diagnostic.")
def test_reference_nodecoy_matches_published_30km():
    assert abs(ref.max_distance(ref.rate_nodecoy) - 30.0) <= 3.0
