"""Self-test for ``qba_math.py`` — pure reference-point checks, no substrate.

Run:  python3 -m quam.quantum.primitives._selftest_qba_math
"""
from __future__ import annotations

from .qba_math import detectable_agree, fault_tolerance_ok


def _check_fault_tolerance_threshold() -> None:
    # n=3,f=1: classically impossible (needs n>=3f+1=4); the quantum bound
    # (n>=2f+1=3) is exactly met -- this is the headline "beats 3f+1" case.
    assert fault_tolerance_ok(n=3, f=1) is True
    assert fault_tolerance_ok(n=4, f=1) is True   # comfortably above threshold
    assert fault_tolerance_ok(n=2, f=1) is False  # need n>=3
    assert fault_tolerance_ok(n=5, f=2) is True   # n=2f+1 exactly
    assert fault_tolerance_ok(n=4, f=2) is False  # n=2f exactly -- one short
    assert fault_tolerance_ok(n=1, f=0) is True   # trivial: no Byzantine tolerance needed
    try:
        fault_tolerance_ok(n=0, f=0)
        raise AssertionError("n=0 should raise")
    except ValueError:
        pass
    print("[1] fault_tolerance_ok: n>=2f+1 threshold correct at reference points "
          "(n=3,f=1 -> True, the classically-impossible case the quantum bound solves) OK")


def _check_detectable_agree_commit_all_honest() -> None:
    committed, value = detectable_agree(["D", "D", "D"], default="ABORT_DEFAULT")
    assert committed is True and value == "D"

    committed2, value2 = detectable_agree([{"forced_shed_frac": 0.6}], default=None)
    assert committed2 is True and value2 == {"forced_shed_frac": 0.6}
    print("[2] detectable_agree: all-consistent verified copies -> COMMIT the agreed value OK")


def _check_detectable_agree_abort_two_faced() -> None:
    # The two-faced-proposer signature: two verified-but-DIFFERENT decisions.
    committed, value = detectable_agree(["D", "D_PRIME"], default="SAFE_DEFAULT")
    assert committed is False and value == "SAFE_DEFAULT", (
        f"disagreeing verified copies must ABORT to default, got ({committed}, {value})"
    )
    print("[3] detectable_agree: disagreeing verified copies (two-faced proposer) -> "
          "ABORT to the safe default, never commits either forged value OK")


def _check_detectable_agree_abort_zero_copies() -> None:
    committed, value = detectable_agree([], default="SAFE_DEFAULT")
    assert committed is False and value == "SAFE_DEFAULT"
    print("[4] detectable_agree: zero verified copies (no valid proposal reached this party) "
          "-> ABORT to default OK")


def main() -> int:
    _check_fault_tolerance_threshold()
    _check_detectable_agree_commit_all_honest()
    _check_detectable_agree_abort_two_faced()
    _check_detectable_agree_abort_zero_copies()
    print("QBA_MATH SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
