"""Optional-dependency checks shared by regen.py and tests/test_tutorial_snippets.py.

A snippet declares its needs in a first-line comment::

    # requires: pandapower, matplotlib
"""

import importlib.util
import os
import re
import sys
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parents[3]  # the repository root


def _module_present(name):
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def _sequence_worker_present():
    # The SeQUeNCe worker lives in its own environment (QUAM_SEQUENCE_VENV overrides).
    sys.path.insert(0, str(PACKAGE_ROOT))
    try:
        from quam.quantum.sequence_provider import _venv_python_path
        return os.path.exists(_venv_python_path())
    except Exception:
        return False
    finally:
        sys.path.remove(str(PACKAGE_ROOT))


CHECKS = {
    "sequence": _sequence_worker_present,
    "pandapower": lambda: _module_present("pandapower"),
    "andes": lambda: _module_present("andes"),
    "matplotlib": lambda: _module_present("matplotlib"),
    "cryptography": lambda: _module_present("cryptography"),
    "mldsa": lambda: _module_present("dilithium_py"),
}


def declared(path):
    """Names listed in the ``# requires:`` first line of a snippet (empty list if none)."""
    first = Path(path).read_text().splitlines()[0] if Path(path).stat().st_size else ""
    match = re.match(r"#\s*requires:\s*(.+)$", first)
    if not match:
        return []
    return [n.strip() for n in match.group(1).split(",") if n.strip()]


def missing(path):
    """Declared requirements that are not available. Unknown names raise KeyError."""
    return [n for n in declared(path) if not CHECKS[n]()]
