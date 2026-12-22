"""Self-test for the deployment-spec validator.

Asserts a valid spec passes, and each class of malformed spec is REJECTED with a
useful, specific message (the errors a real user writing a site spec will make).

Run:  python3 -m quam.deploy._selftest_validate
"""
from __future__ import annotations


def _valid_spec_dict():
    return {
        "name": "ok_site", "seed": 1, "horizon_s": 60.0, "step_s": 1.0,
        "power_backend": "solver", "quantum_backend": "analytic",
        "feeder": {
            "buses": [{"name": "pcc", "vn_kv": 20.0}, {"name": "b1", "vn_kv": 20.0}],
            "lines": [{"name": "l0", "from_bus": "pcc", "to_bus": "b1", "length_km": 0.5}],
            "pcc": "pcc",
        },
        "microgrids": [
            {"name": "mg0", "bus": "b1",
             "load": {"base_load_kw": 200, "critical_load_kw": 100},
             "ders": [
                 {"kind": "solar", "capacity_kw": 300, "bus": "b1"},
                 {"kind": "battery", "capacity_kw": 150, "params": {"capacity_kwh": 300}},
             ]},
        ],
        "comms": {"coordination": "centralized", "size_tier": "ieee13"},
    }


def _check_valid_passes() -> None:
    from quam.deploy.spec import DeploymentSpec
    from quam.deploy.validate import validate_deployment, validate_or_raise

    spec = DeploymentSpec.from_dict(_valid_spec_dict())
    errors = validate_deployment(spec)
    assert errors == [], f"a valid spec produced errors: {errors}"
    validate_or_raise(spec)  # must not raise
    print("[1] a well-formed custom-feeder spec passes validation (no errors, no raise) OK")


def _assert_rejected(mutate, needle: str, label: str) -> None:
    """Apply ``mutate`` to a fresh valid dict, assert the resulting spec is
    rejected AND that some error message contains ``needle``."""
    from quam.deploy.spec import DeploymentSpec
    from quam.deploy.validate import DeploymentValidationError, validate_deployment, validate_or_raise

    d = _valid_spec_dict()
    mutate(d)
    spec = DeploymentSpec.from_dict(d)
    errors = validate_deployment(spec)
    assert errors, f"{label}: expected validation errors, got none"
    assert any(needle in e for e in errors), (
        f"{label}: no error mentioned {needle!r}; errors were:\n" + "\n".join(errors)
    )
    raised = False
    try:
        validate_or_raise(spec)
    except DeploymentValidationError:
        raised = True
    assert raised, f"{label}: validate_or_raise did not raise"


def _check_malformed_rejected() -> None:
    def bad_kind(d):
        d["microgrids"][0]["ders"][0]["kind"] = "fusion_reactor"

    def neg_capacity(d):
        d["microgrids"][0]["ders"][0]["capacity_kw"] = -5

    def ev_as_generator(d):
        d["microgrids"][0]["ders"].append({"kind": "ev_charging", "role": "generator", "capacity_kw": 50})

    def battery_no_kwh(d):
        d["microgrids"][0]["ders"][1]["params"] = {}  # battery missing capacity_kwh

    def der_bad_bus(d):
        d["microgrids"][0]["ders"][0]["bus"] = "nonexistent_bus"

    def feeder_no_pcc(d):
        d["feeder"].pop("pcc")

    def feeder_dangling_line(d):
        d["feeder"]["lines"][0]["to_bus"] = "ghost"

    def two_feeder_sources(d):
        d["feeder"]["catalog"] = "ieee13"  # inline + catalog both set

    def bad_mg_names(d):
        d["microgrids"][0]["name"] = "mgX"

    def empty_portfolio(d):
        d["microgrids"][0]["ders"] = []

    def bad_backend(d):
        d["power_backend"] = "quantum_annealer"

    _assert_rejected(bad_kind, "unknown DER kind", "unknown-kind")
    _assert_rejected(neg_capacity, "capacity_kw must be > 0", "negative-capacity")
    _assert_rejected(ev_as_generator, "ev_charging", "ev-as-generator")
    _assert_rejected(battery_no_kwh, "capacity_kwh", "battery-missing-kwh")
    _assert_rejected(der_bad_bus, "not a bus on the custom feeder", "der-bad-bus")
    _assert_rejected(feeder_no_pcc, "must set `pcc`", "feeder-no-pcc")
    _assert_rejected(feeder_dangling_line, "is not a declared bus", "feeder-dangling-line")
    _assert_rejected(two_feeder_sources, "more than one feeder source", "two-feeder-sources")
    _assert_rejected(bad_mg_names, "mg{i} convention", "bad-mg-names")
    _assert_rejected(empty_portfolio, "no DER units", "empty-portfolio")
    _assert_rejected(bad_backend, "power_backend", "bad-backend")
    print("[2] malformed specs rejected with specific messages: unknown kind, negative capacity, "
          "EV-as-generator, battery w/o kWh, DER on ghost bus, feeder w/o PCC, dangling line, "
          "double feeder source, bad mg names, empty portfolio, bad backend OK")


def _check_multi_error_report() -> None:
    """validate_or_raise reports ALL errors at once, not just the first."""
    from quam.deploy.spec import DeploymentSpec
    from quam.deploy.validate import DeploymentValidationError

    d = _valid_spec_dict()
    d["microgrids"][0]["ders"][0]["kind"] = "fusion_reactor"
    d["microgrids"][0]["ders"][1]["capacity_kw"] = -1
    d["feeder"].pop("pcc")
    spec = DeploymentSpec.from_dict(d)
    try:
        from quam.deploy.validate import validate_or_raise
        validate_or_raise(spec)
        raise AssertionError("expected DeploymentValidationError")
    except DeploymentValidationError as e:
        msg = str(e)
        assert "3 error(s)" in msg, f"expected 3 errors reported at once, got: {msg}"
    print("[3] validate_or_raise reports ALL errors at once (3/3 here), not one-at-a-time OK")


def main() -> int:
    _check_valid_passes()
    _check_malformed_rejected()
    _check_multi_error_report()
    print("DEPLOY VALIDATE SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
