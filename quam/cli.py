"""``quam`` — the command-line interface.

Installed as a console script by ``pip install quam-microgrid``::

    quam info                      # what is installed, which backends are usable
    quam list attacks              # the catalog
    quam describe industroyer      # options, defaults, citation
    quam run scenario.yaml         # one run
    quam batch scenario.yaml       # multi-seed mean +/- CI
    quam regression                # the integrated regression gate

Everything here is a thin wrapper over the Python API, so anything the CLI can do
is scriptable, and the CLI never becomes the only way to reach a feature.
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, List, Optional, Sequence


def _coerce(text: str) -> Any:
    """Parse a ``--set key=value`` value as JSON, falling back to a plain string."""
    try:
        return json.loads(text)
    except ValueError:
        return text


def _apply_sets(overrides: Dict[str, Any], sets: Sequence[str]) -> Dict[str, Any]:
    """Apply ``--set a.b=1`` paths into the overrides dict (dotted = nested params)."""
    for item in sets or ():
        if "=" not in item:
            raise SystemExit(f"--set expects key=value, got {item!r}")
        key, _, raw = item.partition("=")
        value = _coerce(raw)
        path = key.split(".")
        if len(path) == 1:
            from quam.api import _TOP_FIELDS

            target = overrides if path[0] in _TOP_FIELDS else overrides.setdefault("params", {})
            target[path[0]] = value
        else:
            node: Dict[str, Any] = overrides.setdefault("params", {})
            for part in path[:-1]:
                node = node.setdefault(part, {})
            node[path[-1]] = value
    return overrides


def _load_scenario(path: Optional[str], sets: Sequence[str]):
    from quam.api import Scenario

    if path in (None, "-"):
        overrides: Dict[str, Any] = json.load(sys.stdin) if path == "-" else {}
    elif path.endswith((".yaml", ".yml")):
        import yaml

        with open(path) as fh:
            overrides = yaml.safe_load(fh) or {}
    elif path.endswith(".json"):
        with open(path) as fh:
            overrides = json.load(fh)
    else:
        raise SystemExit(f"unsupported scenario file {path!r} (use .yaml, .json, or - for stdin)")
    return Scenario.from_dict(_apply_sets(dict(overrides), sets))


def _seed_list(spec: str) -> List[int]:
    """``"1-8"`` or ``"1,3,7"`` -> a list of seeds."""
    spec = str(spec).strip()
    if "-" in spec and "," not in spec:
        lo, _, hi = spec.partition("-")
        return list(range(int(lo), int(hi) + 1))
    return [int(x) for x in spec.split(",") if x.strip()]


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------

def cmd_info(args: argparse.Namespace) -> int:
    import quam

    print(f"QuAM {quam.__version__} — quantum-augmented microgrid co-simulation testbed")
    print(f"  python        {sys.version.split()[0]} ({sys.executable})")
    optional = {
        "numpy": "state estimation (FDI/GPS/QMA/QCSN)",
        "pandapower": "AC power flow — the 'solver' power backend",
        "yaml": "YAML scenarios and deployment specs",
        "matplotlib": "figures",
        "pandas": "tabular results",
    }
    print("  optional dependencies:")
    missing = []
    for mod, why in optional.items():
        try:
            __import__(mod)
            mark, note = "yes", ""
        except ImportError:
            mark, note = "NO ", "  <- missing"
            missing.append(mod)
        print(f"    [{mark}] {mod:<12} {why}{note}")
    solver = "pandapower" not in missing and "numpy" not in missing
    print("  backends:")
    print(f"    power    analytic (always), solver {'available' if solver else 'UNAVAILABLE — falls back to analytic'}")
    print(f"    comms    layered (always), ns3 (always — in-repo packet queue)")
    import os

    from quam.quantum.sequence_provider import _venv_python_path

    have_sequence = os.path.exists(_venv_python_path())
    print(f"    quantum  analytic (always), sequence "
          f"{'available' if have_sequence else 'UNAVAILABLE — run quam/quantum/sequence_worker/setup_env.sh'}")
    if missing:
        print(f"\n  install the full stack:  pip install 'quam-microgrid[full]'")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    import quam

    what = args.what
    if what == "attacks":
        rows = quam.list_attacks()
    elif what == "defenses":
        rows = quam.list_defenses()
    elif what == "protocols":
        table = quam.list_qkd_protocols()
        if args.json:
            print(json.dumps(table, indent=2, default=str))
            return 0
        print(f"{'protocol':<12} {'abort QBER':>10} {'sifting':>8}  {'PNS-robust':<11} citation")
        for key, row in table.items():
            print(f"{key:<12} {row['abort_qber']:>10.3f} {row['sifting_efficiency']:>8.3f}  "
                  f"{str(row['pns_robust']):<11} {row['citation']}")
        return 0
    elif what == "slots":
        from quam.scenarios.runner import CHAIN_SLOTS

        print("provider chain slots, in execution order (anchors for with_provider):")
        for i, slot in enumerate(CHAIN_SLOTS):
            print(f"  {i:>2}. {slot}")
        return 0
    elif what == "feeders":
        from quam.power.feeders import _FEEDER_SPECS

        names = ("cigre_mv", "case33bw", "mv_oberrhein")
        rows = {name: _FEEDER_SPECS[name][0] for name in names}
    else:  # pragma: no cover - argparse restricts choices
        raise SystemExit(f"unknown list target {what!r}")

    if args.json:
        print(json.dumps(rows, indent=2, default=str))
        return 0
    width = max((len(k) for k in rows), default=0)
    for name, summary in rows.items():
        print(f"  {name:<{width}}  {summary}")
    return 0


def cmd_describe(args: argparse.Namespace) -> int:
    import quam
    from quam.registry import attacks, defenses

    name = args.name
    if name in attacks():
        info = quam.describe_attack(name)
    elif name in defenses():
        info = quam.describe_defense(name)
    else:
        raise SystemExit(f"unknown component {name!r}; try 'quam list attacks' or 'quam list defenses'")
    if args.json:
        print(json.dumps(info, indent=2, default=str))
        return 0
    print(f"{info['kind']}: {info['name']}")
    print(f"  {info['summary']}")
    if info["params_key"]:
        print(f"  params block: {info['params_key']!r}")
    if info["module"]:
        print(f"  implemented in: {info['module']}")
    if info["citation"]:
        print(f"  citation: {info['citation']}")
    if info["options"]:
        print("  options:")
        width = max(len(k) for k in info["options"])
        for key, meta in info["options"].items():
            default = "provider-derived" if meta["default"] is None else repr(meta["default"])
            print(f"    {key:<{width}}  {meta['doc']}  (default {default})")
    for req in info["requires"]:
        want = "set" if req["presence_only"] else repr(req["equals"])
        level = "REQUIRES" if req["hard"] else "prefers "
        print(f"  {level} params[{req['param']!r}] = {want} — {req['reason']}")
    if info["conflicts"]:
        print(f"  conflicts with: {', '.join(info['conflicts'])}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    scenario = _load_scenario(args.scenario, args.set)
    if args.describe:
        print(scenario.describe())
        print()
    result = scenario.run(validate=not args.no_validate)
    if args.json:
        text = result.to_json(path=None if args.json == "-" else args.json)
        if args.json == "-":
            print(text)
        else:
            print(f"wrote {args.json}")
        return 0
    for key, value in sorted(result.scalars().items()):
        print(f"  {key:<32} {value:.6g}")
    return 0


def cmd_batch(args: argparse.Namespace) -> int:
    scenario = _load_scenario(args.scenario, args.set)
    batch = scenario.batch(seeds=_seed_list(args.seeds))
    rows = getattr(batch, "metrics", None) or {}
    print(f"{len(_seed_list(args.seeds))} seeds")
    for name in sorted(rows):
        stats = rows[name]
        mean = getattr(stats, "mean", None)
        lo = getattr(stats, "ci_low", None)
        hi = getattr(stats, "ci_high", None)
        if mean is None:
            continue
        span = f"  [{lo:.6g}, {hi:.6g}]" if lo is not None and hi is not None else ""
        print(f"  {name:<32} {mean:.6g}{span}")
    return 0


def cmd_sweep(args: argparse.Namespace) -> int:
    scenario = _load_scenario(args.scenario, args.set)
    values = [_coerce(v) for v in args.values.split(",")]
    out = scenario.sweep(args.param, values, seeds=_seed_list(args.seeds))
    print(json.dumps(out, indent=2, default=str) if not hasattr(out, "__dict__")
          else json.dumps(getattr(out, "__dict__", {}), indent=2, default=str))
    return 0


def cmd_regression(args: argparse.Namespace) -> int:
    from quam.scenarios.regression import main as regression_main

    return int(regression_main())


def cmd_verify(args: argparse.Namespace) -> int:
    from quam.verify.runner import main as verify_main

    return int(verify_main(quick=args.quick))


def cmd_bench(args: argparse.Namespace) -> int:
    from quam.verify.bench import main as bench_main

    return int(bench_main(quick=args.quick))


def cmd_reproduce(args: argparse.Namespace) -> int:
    from quam.analysis.reproduce import main as reproduce_main

    return int(reproduce_main() or 0)


def cmd_figures(args: argparse.Namespace) -> int:
    from quam.paper import run_all

    only = [k.strip().upper() for k in args.only.split(",")] if args.only else None
    results = run_all(args.out, only=only, quick=args.quick, figures=not args.no_figures)
    print(f"\n{len(results)} experiment(s) written to {args.out}/ (see RESULTS.md)")
    return 0


# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    import quam

    p = argparse.ArgumentParser(
        prog="quam",
        description="QuAM — a co-simulation testbed for quantum-augmented microgrid cybersecurity.",
    )
    p.add_argument("--version", action="version", version=f"quam {quam.__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("info", help="installed version, optional dependencies, usable backends")
    s.set_defaults(func=cmd_info)

    s = sub.add_parser("list", help="enumerate the catalog")
    s.add_argument("what", choices=["attacks", "defenses", "protocols", "feeders", "slots"])
    s.add_argument("--json", action="store_true", help="machine-readable output")
    s.set_defaults(func=cmd_list)

    s = sub.add_parser("describe", help="options, defaults and citation for one component")
    s.add_argument("name")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_describe)

    def _scenario_args(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("scenario", nargs="?", default=None,
                        help="scenario .yaml/.json, or '-' for JSON on stdin (default: baseline)")
        sp.add_argument("--set", action="append", default=[], metavar="KEY=VALUE",
                        help="override a field or param; dotted paths nest into params "
                             "(e.g. --set industroyer.mode=flood)")

    s = sub.add_parser("run", help="run one scenario")
    _scenario_args(s)
    s.add_argument("--json", nargs="?", const="-", default=None, metavar="PATH",
                   help="write the full summary as JSON ('-' for stdout)")
    s.add_argument("--describe", action="store_true", help="print the scenario before running")
    s.add_argument("--no-validate", action="store_true",
                   help="run even if the preflight finds blocking issues")
    s.set_defaults(func=cmd_run)

    s = sub.add_parser("batch", help="multi-seed run with mean +/- confidence intervals")
    _scenario_args(s)
    s.add_argument("--seeds", default="1-8", help="e.g. 1-8 or 1,3,7 (default: 1-8)")
    s.set_defaults(func=cmd_batch)

    s = sub.add_parser("sweep", help="sensitivity curve over one parameter")
    _scenario_args(s)
    s.add_argument("--param", required=True, help="param path, e.g. quantum_base_qber")
    s.add_argument("--values", required=True, help="comma-separated values")
    s.add_argument("--seeds", default="1-4")
    s.set_defaults(func=cmd_sweep)

    s = sub.add_parser("regression", help="run the full regression gate")
    s.set_defaults(func=cmd_regression)

    s = sub.add_parser("verify", help="run verification checks")
    s.add_argument("--quick", action="store_true", help="short smoke run")
    s.set_defaults(func=cmd_verify)

    s = sub.add_parser("bench", help="run performance harness")
    s.add_argument("--quick", action="store_true", help="short smoke run")
    s.set_defaults(func=cmd_bench)

    s = sub.add_parser("reproduce", help="regenerate the headline results (mean +/- CI)")
    s.set_defaults(func=cmd_reproduce)

    s = sub.add_parser("figures", help="regenerate the experiments, tables and figures")
    s.add_argument("--out", default="artifacts", help="output directory (default: artifacts)")
    s.add_argument("--only", default=None, metavar="E1,E3",
                   help="comma-separated experiment keys (default: all)")
    s.add_argument("--quick", action="store_true", help="shortened horizons for a smoke run")
    s.add_argument("--no-figures", action="store_true", help="tables only, skip matplotlib")
    s.set_defaults(func=cmd_figures)

    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:  # pragma: no cover
        return 130


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
